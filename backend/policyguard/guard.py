"""The gate itself, for any agent: one draft of rules, one vocabulary, a decision per proposed tool call.

    guard = Guard.load("my-domain", "rules.json", "policy.md")
    decision = guard.decide("send_money", {"recipient.named_by_user": False, "recipient.known_counterparty": False})
    if decision["kind"] == "ALLOW":
        run_the_tool()
    else:
        tell_the_agent(guard.feedback(decision))

The caller computes the facts from state it trusts (its database, its session, the user's own message), never from the
agent's text or a tool result. A fact it cannot establish is passed as None or left out; it is then unknown, never false.

A guard with a log holds every call it ESCALATEs for a person (`guard.queue`): once a person approves the call, the
same call is allowed once; once a person denies it, the same call is blocked with their reason.
"""

import json
from pathlib import Path
from typing import Any

from .facts import Bindings, load_vocabulary
from . import paths
from .journal import Journal, reads_history
from .lowering import IN_PROCESS, InProcess, evaluate_lowered, lower
from .models import DOMAINS, PolicyDraft, SourceDocument, load_recorded_draft, use_domain
from .policy import OpaServer, guard_decision, opa_server
from .queue import Queue, conversation_of

ADVICE = {"REQUIRE": "Satisfy the requirement first, then propose the call again.",
          "BLOCK": "This call is not permitted as proposed; do not retry it unchanged.",
          "ESCALATE": "The guard could not decide; a person has to."}
CONFIRMING = ("Show the user this call as it will run, with every value it changes, and ask them to confirm it; if they "
              "asked you a question, answer it first. Propose the call again after their yes.")
WAITING = ("The call waits for a person to approve or deny it, as queue item {id}. Tell the user that it waits for "
           "approval, and propose the same call again once a person has answered.")
UNRESOLVED = {"UNSUPPORTED", "NEEDS_CLARIFICATION"}
ENGINES = ("auto", "opa", "python")


def _registered(domain: str) -> None:
    if domain not in DOMAINS:
        raise ValueError(f"Unknown policy domain: {domain}. Register it with policyguard.register_domain")


class _Evaluation:
    """A guard's rules evaluated for one call by the guard's engine, which `engine_name` names."""

    def __init__(self, guard: "Guard") -> None:
        self.guard, self.engine_name = guard, guard.engine_name

    def __call__(self, tool: str, facts: dict[str, Any]) -> dict[str, Any]:
        guard = self.guard
        return evaluate_lowered(guard.draft, guard.source, tool, facts, guard.engine, guard.timeout)


class Guard:
    def __init__(self, domain: str, draft: PolicyDraft, source: SourceDocument,
                 executable: str | Path | None = None, timeout: float = 3.0, server: bool = True,
                 bindings: Bindings | None = None, engine: str = "auto", log: str | Path | Journal | None = None,
                 shadow: bool = False) -> None:
        """`engine` names what evaluates the rules: "opa" the OPA binary (`policyguard install-opa`), "python" this
        process, "auto" OPA when its binary is there (or `executable` names one) and this process otherwise. Both give the same decisions;
        `engine_name` says which one this guard uses and every decision carries it as "engine".
        With OPA, `server=True` keeps one OPA server running for this process, so a decision takes about a
        millisecond; `server=False` starts one OPA process per decision, which suits a single call from a script.
        `bindings` say where the facts come from, for `decide_call`.
        `log` (a file, or a `Journal`) is where the guard keeps every decision and what happened to each call it
        let through; facts about earlier calls are counted from it, so bindings that read `history` need it. It also
        holds every call the guard escalates for a person to answer: `queue` reads and answers them (None without a
        log). With `shadow` every call is decided and logged as usual and the guard answers ALLOW, with what it would
        have answered under "shadow"; a call it would have held is recorded and nothing waits."""
        _registered(domain)
        self.domain, self.draft, self.source, self.bindings = domain, draft, source, bindings
        self.confirming = frozenset(bindings.confirming() if bindings is not None else ())
        counting = reads_history(bindings)
        if counting and log is None:
            raise ValueError(f"The facts {', '.join(counting)} count earlier calls; pass log= (a file, or a Journal; "
                             "--log on the command line) so the guard keeps the calls it lets through")
        self.journal = log if isinstance(log, Journal) or log is None else Journal(log)
        self.queue = None if self.journal is None else Queue(self.journal)
        self.shadow = shadow
        if engine not in ENGINES:
            raise ValueError(f"engine is one of {', '.join(ENGINES)}, not {engine!r}")
        found = paths.find_opa(executable)
        if engine == "opa" and found is None:
            raise ValueError(f"No OPA binary at {executable or paths.OPA}: run `policyguard install-opa`, put `opa` on "
                             'PATH, or decide in this process with engine="python" (--engine python)')
        # "auto" with a binary named by the caller is OPA: a named binary that is missing ESCALATEs every call
        self.engine_name = "opa" if engine != "python" and (found or executable) else "python"
        self.executable, self.timeout = Path(found or executable or paths.OPA), timeout
        self.engine: Path | OpaServer | InProcess = (
            IN_PROCESS if self.engine_name == "python" else opa_server(self.executable, timeout) if server
            else self.executable)
        self._evaluate = _Evaluation(self)
        with use_domain(domain):
            self.draft_hash = lower(draft, source)["draft_hash"]  # refuses an invalid draft up front
        self.tools = frozenset(DOMAINS[domain]["tools"])
        self.quotes = {rule.rule_id: rule.source.quote for rule in draft.rules}
        # A clause the draft leaves unresolved holds its tools: none of their calls is allowed until a person
        # resolves it. `open_clauses` is what that person has to settle.
        unresolved = [clause for clause in draft.clauses if clause.disposition in UNRESOLVED]
        self.open_clauses: list[dict[str, Any]] = [
            {"clause_id": clause.clause_id, "quote": clause.source.quote, "tools": list(clause.affected_tools),
             "question": clause.clarification} for clause in unresolved]
        self.held: dict[str, list[str]] = {
            tool: [clause.clause_id for clause in unresolved if tool in clause.affected_tools]
            for tool in sorted({tool for clause in unresolved for tool in clause.affected_tools})}

    @classmethod
    def load(cls, domain: str, draft: str | Path, policy: str | Path, executable: str | Path | None = None,
             timeout: float = 3.0, server: bool = True, bindings: Bindings | None = None, **options: Any) -> "Guard":
        """From a recorded draft file ({"document_id": ..., "draft": ...}) and the policy document it quotes."""
        _registered(domain)
        loaded, source, _ = load_recorded_draft(draft, policy, domain)
        return cls(domain, loaded, source, executable, timeout, server, bindings, **options)

    @classmethod
    def from_bundle(cls, domain: str, folder: str | Path, executable: str | Path | None = None,
                    timeout: float = 3.0, server: bool = True, bindings: Bindings | None = None, **options: Any) -> "Guard":
        """From the folder `policyguard compile` writes (draft.json and source.json)."""
        _registered(domain)
        folder = Path(folder)
        source = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
        with use_domain(domain):
            draft = PolicyDraft.model_validate(json.loads((folder / "draft.json").read_text(encoding="utf-8")))
        return cls(domain, draft, source, executable, timeout, server, bindings, **options)

    @classmethod
    def from_files(cls, vocabulary: str | Path, bundle: str | Path, executable: str | Path | None = None,
                   timeout: float = 3.0, server: bool = True, **options: Any) -> "Guard":
        """From the two things `policyguard compile` works with: the vocabulary file it was given as --domain-file
        and the folder it wrote. A vocabulary made from tool schemas brings its bindings, so `decide_call` works."""
        domain, bindings = load_vocabulary(vocabulary)
        return cls.from_bundle(domain, bundle, executable, timeout, server, bindings, **options)

    def decide(self, tool: str, facts: dict[str, Any], record: bool = True) -> dict[str, Any]:
        """{"kind": ALLOW | REQUIRE | BLOCK | ESCALATE, "rules": [the rules that stopped it], "facts": facts}.

        A tool outside the vocabulary is BLOCKed, and every engine failure is ESCALATE: nothing here can allow by accident.
        A call that goes to a person because a clause about its tool is unresolved also names those clauses
        ("open_clauses"). A guard with a log logs the decision (with no arguments) unless `record` is False, and holds
        an ESCALATEd call for a person ("held"); the call is then known by its tool and facts.
        """
        if self.journal is None or not record:
            return self._answer(self._decide(tool, facts), tool, None, None, False)
        with self.journal.deciding():
            return self._answer(self._decide(tool, facts), tool, None, None, True)

    def _decide(self, tool: str, facts: dict[str, Any]) -> dict[str, Any]:
        if tool not in self.tools:
            return {"kind": "BLOCK", "rules": [], "facts": facts, "error": f"{tool} is not a registered tool",
                    "engine": self.engine_name}
        with use_domain(self.domain):
            decision = guard_decision(self._evaluate, tool, facts)
        if decision["kind"] == "ESCALATE" and tool in self.held and not decision["rules"] and "error" not in decision:
            decision["open_clauses"] = self.held[tool]
        return decision

    def decide_call(self, tool: str, arguments: dict[str, Any], state: Any = None,
                    session: dict[str, Any] | None = None, record: bool = True) -> dict[str, Any]:
        """Decide a proposed call from its arguments: the bindings compute the facts from the call, the host's
        `state` and what the host established about the `session`. Nothing the agent says becomes a fact unless a
        binding reads it from the call's own arguments.

        A guard with a log logs the decision, and an allowed call counts as run from now on (see `executed` and
        `dropped`). An ESCALATEd call waits for a person as an item of `queue` ("held": {"id"}); a call a person
        approved is allowed once ("approved": {"id", "by", "note"}) and one a person denied is blocked ("denied":
        {"id", "by", "reason"}), in the conversation `session` is (a `Conversation` has an id) or, without one, for
        calls without one. With `record=False` the call is decided the same way but neither logged nor counted, and
        nothing is held or used: for previews and dry runs.

        A call that is not allowed while a fact that reads the user's confirmation of it ({"confirmed": "call"},
        directly or through a defined name) is False carries why the call is not confirmed ("confirmation"), when the
        session can say (`Conversation.unconfirmed`); `feedback` hands it to the agent."""
        if self.bindings is None:
            raise ValueError("This guard has no bindings; pass the facts to decide() or give it bindings")
        conversation = conversation_of(session)
        if self.journal is None or not record:
            return self._answer(self._call(tool, arguments, state, session), tool, arguments, conversation, False)
        with self.journal.deciding():  # counting, logging and the queue in one transaction: no two callers take one slot
            return self._answer(self._call(tool, arguments, state, session), tool, arguments, conversation, True)

    def _call(self, tool: str, arguments: dict[str, Any], state: Any, session: Any) -> dict[str, Any]:
        assert self.bindings is not None
        facts = self.bindings.compute(tool, arguments, state, session, history=self.journal)
        decision = {**self._decide(tool, facts), "tool": tool, "arguments": dict(arguments)}
        if decision["kind"] != "ALLOW" and any(facts.get(fact) is False for fact in self.confirming):
            why = getattr(session, "unconfirmed", None)
            reason = why(tool, arguments) if callable(why) else None
            if isinstance(reason, str) and reason:
                decision["confirmation"] = reason
        return decision

    def _answer(self, decision: dict[str, Any], tool: str, arguments: dict[str, Any] | None,
                conversation: str | None, record: bool) -> dict[str, Any]:
        """Settle the decision with what a person answered about the call, log it and keep it in the queue when asked
        to and, in shadow mode, answer ALLOW with the decision under "shadow"."""
        if self.queue is not None and not self.shadow:  # in shadow mode nothing waits for, or uses, an answer
            decision = self.queue.settle(decision, tool, arguments, conversation)
        if decision["kind"] == "ALLOW" and "confirmation" in decision:  # a person approved the call
            decision = {key: value for key, value in decision.items() if key != "confirmation"}
        logged = {**decision, "tool": tool, **({} if arguments is None else {"arguments": dict(arguments)})}
        entry: dict[str, Any] = {}
        if record and self.journal is not None:
            entry["log_id"] = self.journal.decided(logged, self.draft_hash, self.shadow)
            if self.queue is not None:
                marks = self.queue.keep(logged, entry["log_id"], conversation, self.draft_hash, self.shadow)
                decision, logged = {**decision, **marks}, {**logged, **marks}
        if not self.shadow:
            return {**decision, **entry}
        call: dict[str, Any] = {key: decision[key] for key in ("tool", "arguments") if key in decision}
        return {"kind": "ALLOW", "rules": [], "facts": decision["facts"], **call, "shadow": logged, **entry}

    def executed(self, decision: dict[str, Any], session: Any = None) -> None:
        """Tell the guard that a call it decided has run. The log keeps it (an allowed call counts from the moment it
        was allowed; this confirms it, and logs a call the guard never logged), and a conversation given as `session`
        uses up the confirmation it held for exactly this call. A person's approval was used when the call was allowed."""
        if self.journal is not None:
            self.journal.executed(decision)
        used = getattr(session, "executed", None)
        if callable(used) and "arguments" in decision:
            used(decision["tool"], decision["arguments"])

    def dropped(self, decision: dict[str, Any]) -> None:
        """Tell the guard that an allowed call did not run after all (the host did not run it, or the tool failed):
        it stops counting toward the facts about earlier calls, and a person's approval it used holds again."""
        if self.journal is not None:
            self.journal.dropped(decision)

    def allows(self, tool: str, facts: dict[str, Any]) -> bool:
        return bool(self.decide(tool, facts)["kind"] == "ALLOW")

    def feedback(self, decision: dict[str, Any]) -> str:
        """What to hand back to the agent in place of the tool result when a call was not allowed; nothing ("") for an
        allowed call, which includes every call in shadow mode. A call blocked because no rule permits it, with no
        rule to cite, is told so with the sentences that do permit its tool. A call held for a person is told that it
        waits and under which queue item; a call a person denied is told their reason. A call whose user's
        confirmation is missing (`decide_call` gives why as "confirmation") is also told why, and to show the user the
        call as it will run, ask them to confirm it, answer their question first if they asked one, and propose the call
        again after their yes."""
        if decision["kind"] == "ALLOW":
            return ""
        quotes = {clause["clause_id"]: clause["quote"] for clause in self.open_clauses}
        cited = "; ".join([*(f'{rule}: "{self.quotes.get(rule, "")}"' for rule in decision["rules"]),
                           *(f'unresolved clause {clause}: "{quotes.get(clause, "")}"'
                             for clause in decision.get("open_clauses", ()))])
        denied, held = decision.get("denied"), decision.get("held")
        advice = ADVICE[decision["kind"]]
        if decision["kind"] == "ESCALATE" and held and held.get("status") == "pending":
            advice = WAITING.format(id=held["id"])
        if denied:
            cited = " ".join(part for part in (f'A person denied exactly this call (queue item {denied["id"]}): '
                                               f'"{denied["reason"]}".', cited) if part)
        elif decision["kind"] == "BLOCK" and not cited and "error" not in decision:
            tool = decision.get("tool")
            grants = list(dict.fromkeys(rule.source.quote for rule in self.draft.rules
                                        if rule.kind == "permission" and tool in rule.tools))
            cited = "No sentence of the policy permits this call." + (
                f" The policy permits {tool} here: " + "; ".join(f'"{quote}"' for quote in grants[:3]) if grants else "")
        confirmation = decision.get("confirmation")
        return " ".join(part for part in (f"POLICY_GUARD {decision['kind']}: this call was NOT executed.", cited,
                                          advice, *((confirmation, CONFIRMING) if confirmation else ())) if part)
