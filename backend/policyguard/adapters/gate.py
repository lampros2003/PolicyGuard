"""One guard together with what the host knows: where the state comes from, the facts each conversation starts with,
which tools outside the policy's vocabulary pass without a decision, and how long a call the guard holds for a person
waits for the answer. Every adapter decides through a `Gate`."""
import asyncio
import importlib
import json
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from ..conversation import Conversation
from ..guard import Guard


class StateFile:
    """The host's state in a JSON file, read again whenever the file changes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._seen: tuple[int, int] | None = None
        self._state: Any = None
        self._lock = threading.Lock()
        self()  # a missing or broken file is reported when the host starts, not at the first call

    def __call__(self) -> Any:
        with self._lock:
            stat = self.path.stat()
            if (stat.st_mtime_ns, stat.st_size) != self._seen:
                try:
                    self._state = json.loads(self.path.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{self.path} is not JSON ({exc}); the state file holds one JSON value") from exc
                self._seen = (stat.st_mtime_ns, stat.st_size)
            return self._state


def load_callable(spec: str) -> Callable[[], Any]:
    """`module:function` names a function with no arguments that returns the state; the module is imported."""
    module, _, name = spec.partition(":")
    if not module or not name:
        raise ValueError(f"--state takes module:function, a function that returns the state; got {spec!r}")
    function = getattr(importlib.import_module(module), name, None)
    if not callable(function):
        raise ValueError(f"{spec} is not a function in {module}")
    return function


class _ConfirmedCall(Mapping[str, Any]):
    """A conversation in which the user confirmed this one call: to see whether a confirmation is all that is missing."""

    def __init__(self, session: Mapping[str, Any] | None, tool: str, arguments: Mapping[str, Any]) -> None:
        self.session, self.call = session or {}, (tool, dict(arguments))

    def __getitem__(self, name: str) -> Any:
        return self.session[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.session)

    def __len__(self) -> int:
        return len(self.session)

    def confirmed(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        asked = getattr(self.session, "confirmed", None)
        return (tool, dict(arguments)) == self.call or (callable(asked) and bool(asked(tool, arguments)))


class Gate:
    def __init__(self, guard: Guard, state: Any = None, session: Mapping[str, Any] | None = None,
                 passing: Iterable[str] | str = (), wait: float = 0.0) -> None:
        """`state` is the host's state, or a function without arguments that returns it at each decision.
        `session` holds the facts every conversation starts with. `passing` names tools outside the vocabulary
        that run without a decision ("all": every tool outside it); any other tool outside it is blocked.
        `wait` is how many seconds a call the guard holds for a person (a guard with a log) waits for the answer
        before the agent is told that it waits: a call a person approves within that time runs at once."""
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not 0 <= wait < float("inf"):
            raise ValueError("wait is a number of seconds, 0 or more")
        self.guard, self.facts = guard, dict(session or {})
        self.state_source = state
        self.passing = passing if passing == "all" else frozenset(passing)
        self.wait = float(wait)
        self.lock = threading.RLock()

    def conversation(self, id: str | None = None) -> Conversation:
        """A new conversation with the gate's session facts; `id` names it (a random one unless given)."""
        return Conversation(self.facts, id=id)

    def state(self) -> Any:
        return self.state_source() if callable(self.state_source) else self.state_source

    def governs(self, tool: str) -> bool:
        """Whether the policy's vocabulary has this tool, so that its calls are decided."""
        return tool in self.guard.tools

    def passes(self, tool: str) -> bool:
        return not self.governs(tool) and (self.passing == "all" or tool in self.passing)

    def decide(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, Any] | None,
               state: Any = None, wait: bool = True) -> dict[str, Any]:
        """The guard's decision on this call; a passing tool is allowed undecided and marked "passed". With `wait`, a
        call the guard holds for a person waits up to `self.wait` seconds for the answer, outside the gate's lock, and
        once a person has answered it is decided again: a call they approved is then allowed."""
        decision = self._decide(tool, arguments, session, state)
        held = self.waits(decision) if wait else None
        if held is not None and self.wait_for(held):
            return self._decide(tool, arguments, session, state)
        return decision

    async def decide_async(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, Any] | None,
                           state: Any = None) -> dict[str, Any]:
        """`decide` for a coroutine: the wait for a person's answer runs in a thread, so the event loop goes on."""
        decision = self._decide(tool, arguments, session, state)
        held = self.waits(decision)
        if held is not None and await asyncio.to_thread(self.wait_for, held):
            return self._decide(tool, arguments, session, state)
        return decision

    def _decide(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, Any] | None,
                state: Any) -> dict[str, Any]:
        if self.passes(tool):
            return {"kind": "ALLOW", "rules": [], "tool": tool, "arguments": dict(arguments), "passed": True}
        with self.lock:
            return self.guard.decide_call(tool, dict(arguments), self.state() if state is None else state,
                                          session)  # type: ignore[arg-type]

    def waits(self, decision: Mapping[str, Any]) -> int | None:
        """The queue item of a call held for a person, when this gate waits for the answer; None otherwise."""
        held = decision.get("held")
        if (self.wait > 0 and self.guard.queue is not None and decision["kind"] == "ESCALATE"
                and isinstance(held, Mapping) and held.get("status") == "pending"):
            return int(held["id"])
        return None

    def wait_for(self, item: int, stop: Callable[[], bool] | None = None) -> bool:
        """Wait up to `self.wait` seconds (or until `stop()` is true) for a person to answer the held call; True once
        they have."""
        if self.guard.queue is None:
            return False
        return bool(self.guard.queue.wait(item, self.wait, stop)["status"] != "pending")

    def needs_confirmation(self, decision: Mapping[str, Any], session: Mapping[str, Any] | None,
                           state: Any = None) -> bool:
        """Whether the user's confirmation of exactly this call is all the call lacks: the guard requires something,
        and with this call confirmed it would allow it."""
        if decision["kind"] != "REQUIRE" or self.guard.bindings is None:
            return False
        tool, arguments = decision["tool"], decision["arguments"]
        with self.lock:
            facts = self.guard.bindings.compute(tool, arguments, self.state() if state is None else state,
                                                _ConfirmedCall(session, tool, arguments), history=self.guard.journal)
            return self.guard.decide(tool, facts, record=False)["kind"] == "ALLOW"

    def ran(self, decision: Mapping[str, Any], session: Any = None, result: Any = None) -> None:
        """The allowed call has run; `result`, what it returned, goes to the conversation (`returned`)."""
        if not decision.get("passed"):
            with self.lock:
                self.guard.executed(dict(decision), session)
        self.returned(str(decision.get("tool", "")), result, session)

    def returned(self, tool: str, result: Any, session: Any = None) -> None:
        """What a call returned, decided or not (a lookup the gate lets pass), for the conversation `session`: it keeps
        what the result says each id stands for (`Conversation.returned`), so that the judge of the user's yes reads
        which card, item or account the agent's words describe. Nothing happens without a result or a conversation."""
        keep = getattr(session, "returned", None)
        if result is not None and callable(keep):
            try:
                with self.lock:  # decisions read the records under the same lock
                    keep(tool, result)
            except Exception:  # noqa: BLE001 - a result the conversation cannot read is left out; the call ran
                pass

    def dropped(self, decision: Mapping[str, Any]) -> None:
        """The allowed call did not run, or failed."""
        if not decision.get("passed"):
            with self.lock:
                self.guard.dropped(dict(decision))

    def feedback(self, decision: Mapping[str, Any]) -> str:
        """What the agent reads in place of the result of a call that was not allowed."""
        text = self.guard.feedback(dict(decision))
        if not self.governs(decision["tool"]):
            text += f" The tool {decision['tool']} is outside the policy's vocabulary and the gate does not let it through."
        return text


def gate_of(guard: Guard | Gate, state: Any = None, passing: Iterable[str] | str = ()) -> Gate:
    """A `Gate` as given, or one made around a guard."""
    return guard if isinstance(guard, Gate) else Gate(guard, state, None, passing)
