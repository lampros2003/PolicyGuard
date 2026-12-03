"""One guard together with what the host knows: where the state comes from, the facts each conversation starts with,
and which tools outside the policy's vocabulary pass without a decision. Every adapter decides through a `Gate`."""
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
                 passing: Iterable[str] | str = ()) -> None:
        """`state` is the host's state, or a function without arguments that returns it at each decision.
        `session` holds the facts every conversation starts with. `passing` names tools outside the vocabulary
        that run without a decision ("all": every tool outside it); any other tool outside it is blocked."""
        self.guard, self.facts = guard, dict(session or {})
        self.state_source = state
        self.passing = passing if passing == "all" else frozenset(passing)
        self.lock = threading.RLock()

    def conversation(self) -> Conversation:
        return Conversation(self.facts)

    def state(self) -> Any:
        return self.state_source() if callable(self.state_source) else self.state_source

    def governs(self, tool: str) -> bool:
        """Whether the policy's vocabulary has this tool, so that its calls are decided."""
        return tool in self.guard.tools

    def passes(self, tool: str) -> bool:
        return not self.governs(tool) and (self.passing == "all" or tool in self.passing)

    def decide(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, Any] | None,
               state: Any = None) -> dict[str, Any]:
        """The guard's decision on this call; a passing tool is allowed undecided and marked "passed"."""
        if self.passes(tool):
            return {"kind": "ALLOW", "rules": [], "tool": tool, "arguments": dict(arguments), "passed": True}
        with self.lock:
            return self.guard.decide_call(tool, dict(arguments), self.state() if state is None else state,
                                          session)  # type: ignore[arg-type]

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

    def ran(self, decision: Mapping[str, Any], session: Any = None) -> None:
        """The allowed call has run."""
        if not decision.get("passed"):
            with self.lock:
                self.guard.executed(dict(decision), session)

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
