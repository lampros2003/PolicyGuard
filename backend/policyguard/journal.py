"""The guard's own log: every decision it made and what happened to each call it let through.

Facts about earlier calls ("at most three resets a day", "an order is modified once") are counted from it, shadow mode
writes what would have been refused into it, and `policyguard report` reads it.

A call counts as run from the moment the guard allowed it (in shadow mode, where every call goes through, from the
moment it was decided), so a host that never reports back still has its limits enforced. The host takes a call back
with `dropped` when it did not run it or the tool failed, and confirms it with `executed`.

The calls the guard held for a person, and the answers people gave, are kept in the same file (see `queue`).
"""
import json
import os
import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT,
    facts TEXT NOT NULL,
    kind TEXT NOT NULL,
    rules TEXT NOT NULL,
    draft TEXT,
    shadow INTEGER NOT NULL,
    counts INTEGER NOT NULL,
    outcome TEXT,
    outcome_at REAL
);
CREATE INDEX IF NOT EXISTS decisions_counted ON decisions (tool, counts, at);
CREATE TABLE IF NOT EXISTS held (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    call TEXT NOT NULL,
    conversation TEXT,
    tool TEXT NOT NULL,
    arguments TEXT,
    facts TEXT NOT NULL,
    rules TEXT NOT NULL,
    open_clauses TEXT NOT NULL,
    error TEXT,
    draft TEXT,
    decision INTEGER,
    status TEXT NOT NULL,
    answered_by TEXT,
    answer TEXT,
    answered_at REAL,
    expires REAL,
    used_by INTEGER,
    used_at REAL
);
CREATE INDEX IF NOT EXISTS held_call ON held (call, conversation, id);
CREATE INDEX IF NOT EXISTS held_status ON held (status, id);
"""
REFUSED = ("REQUIRE", "BLOCK", "ESCALATE")


def _plain(value: Any) -> Any:
    if hasattr(type(value), "__members__"):
        return value.value
    dump = getattr(value, "model_dump", None)
    return dump(mode="json") if callable(dump) else str(value)


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_plain)


def _matches(name: str, value: Any) -> tuple[str, list[Any]]:
    """The SQL condition that an entry's argument `name` holds `value`, with its parameters."""
    if '"' in name or "\\" in name:
        raise ValueError(f"An argument counted by history cannot have quotes in its name: {name}")
    path, value = f'$."{name}"', _plain(value) if hasattr(type(value), "__members__") else value
    if value is None:
        return "json_type(arguments, ?) = 'null'", [path]
    if isinstance(value, bool):
        return "json_type(arguments, ?) = ?", [path, "true" if value else "false"]
    if isinstance(value, (int, float)):
        return "json_type(arguments, ?) IN ('integer', 'real') AND json_extract(arguments, ?) = ?", [path, path, value]
    if isinstance(value, str):
        return "json_type(arguments, ?) = 'text' AND json_extract(arguments, ?) = ?", [path, path, value]
    if isinstance(value, (Mapping, list, tuple)):
        return "json_type(arguments, ?) IN ('object', 'array') AND json_extract(arguments, ?) = ?", [path, path, _json(value)]
    return "json_extract(arguments, ?) = ?", [path, str(value)]


def reads_history(bindings: Any) -> list[str]:
    """The facts of these bindings that count earlier calls (use the `history` operator)."""
    def uses(node: Any) -> bool:
        if isinstance(node, Mapping):
            return "history" in node or any(uses(value) for value in node.values())
        return isinstance(node, list) and any(uses(item) for item in node)
    return [] if bindings is None else sorted(name for name, binding in bindings.facts.items() if uses(binding.source))


class Journal:
    """A durable log in one SQLite file, or in memory when no path (or ":memory:") is given.

    Several threads may share one journal, and several processes may open the same file: each sees the others' entries
    as soon as they are written. `clock` gives the time in seconds; the same clock stamps every entry and sets the
    window of `count`, so the two never disagree.
    """

    def __init__(self, path: str | Path | None = None, clock: Callable[[], float] = time.time,
                 timeout: float = 30.0) -> None:
        self.path = None if path is None or str(path) == ":memory:" else Path(path)
        self.clock, self.timeout = clock, timeout
        self._lock = threading.RLock()
        self._depth = 0
        self._pid = -1
        self._connection: sqlite3.Connection | None = None
        self._connect()

    def _connect(self) -> sqlite3.Connection:
        if self._connection is None or (self.path is not None and self._pid != os.getpid()):
            connection = sqlite3.connect(":memory:" if self.path is None else self.path, timeout=self.timeout,
                                         isolation_level=None, check_same_thread=False)
            if self.path is not None:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=NORMAL")
            connection.executescript(SCHEMA)
            self._connection, self._pid, self._depth = connection, os.getpid(), 0
        return self._connection

    @contextmanager
    def deciding(self) -> Iterator[sqlite3.Connection]:
        """Hold the log for one decision: what is counted inside and what is written inside form one transaction, so
        two processes deciding at the same moment cannot both take the last free slot of a limit."""
        with self._lock:
            connection = self._connect()
            if self._depth == 0:
                connection.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield connection
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    connection.execute("ROLLBACK")
                raise
            self._depth -= 1
            if self._depth == 0:
                connection.execute("COMMIT")

    @contextmanager
    def reading(self) -> Iterator[sqlite3.Connection]:
        """The log's connection for reading: inside `deciding`, the decision's transaction sees what it wrote."""
        with self._lock:
            yield self._connect()

    def decided(self, decision: Mapping[str, Any], draft: str | None = None, shadow: bool = False) -> int:
        """Keep one decision (its "tool", "arguments" when it has them, facts, kind and rules) with the hash of the draft
        that made it and whether the guard was in shadow mode; return the entry's id.

        An allowed call counts as run from now on, and so does every call decided in shadow mode, where the host lets
        every call through. A refused call does not count."""
        counts = shadow or decision["kind"] == "ALLOW"
        arguments = decision.get("arguments")
        with self.deciding() as connection:
            cursor = connection.execute(
                "INSERT INTO decisions (at, tool, arguments, facts, kind, rules, draft, shadow, counts)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.clock(), decision["tool"], None if arguments is None else _json(arguments),
                 _json(decision.get("facts", {})), decision["kind"], _json(list(decision.get("rules", ()))), draft,
                 int(shadow), int(counts)))
            return int(cursor.lastrowid or 0)

    def executed(self, decision: Mapping[str, Any]) -> None:
        """Keep that the call of this decision has run: it counts, whatever the guard answered. A decision that was
        never logged (decided with `record=False`, or by another guard) is logged now, as a call that ran."""
        self._outcome(decision, "executed")

    def dropped(self, decision: Mapping[str, Any]) -> None:
        """Take back the call of this decision: the host did not run it or the tool failed, so it stops counting, and a
        person's approval it used can be used again. A decision that was never logged counts for nothing already."""
        self._outcome(decision, "dropped")

    def _outcome(self, decision: Mapping[str, Any], outcome: str) -> None:
        with self.deciding() as connection:
            entry = decision.get("log_id")
            updated = entry is not None and connection.execute(
                "UPDATE decisions SET outcome = ?, outcome_at = ?, counts = ? WHERE id = ?",
                (outcome, self.clock(), int(outcome == "executed"), entry)).rowcount
            if updated and outcome == "dropped":
                connection.execute("UPDATE held SET used_by = NULL, used_at = NULL WHERE used_by = ?", (entry,))
            if not updated and outcome == "executed":
                if "tool" not in decision:
                    raise ValueError("Report the decision that decide_call returned: it names the call's tool")
                logged = self.decided(decision.get("shadow", decision))
                connection.execute("UPDATE decisions SET outcome = ?, outcome_at = at, counts = 1 WHERE id = ?",
                                   (outcome, logged))

    def count(self, tool: str, same: Mapping[str, Any], hours: float | None = None) -> int:
        """How many calls of `tool` count as run whose arguments hold the values in `same`, decided within the last
        `hours` (None: ever).

        A call counts as run from the moment the guard allowed it (in shadow mode: from the moment it was decided)
        until the host drops it; a refused call counts only if the host reports that it ran anyway. The call being
        decided is not logged yet, so it never counts itself."""
        conditions, parameters = ["tool = ?", "counts = 1"], list[Any]([tool])
        if hours is not None:
            conditions.append("at > ?")
            parameters.append(self.clock() - hours * 3600)
        for name, value in same.items():
            condition, values = _matches(name, value)
            conditions.append(condition)
            parameters.extend(values)
        with self._lock:
            row = self._connect().execute(f"SELECT COUNT(*) FROM decisions WHERE {' AND '.join(conditions)}",
                                          parameters).fetchone()
        return int(row[0])

    def entries(self, since: float | None = None) -> list[dict[str, Any]]:
        """Every logged decision since that time (seconds; None: all), oldest first."""
        with self._lock:
            rows = self._connect().execute(
                "SELECT id, at, tool, arguments, facts, kind, rules, draft, shadow, counts, outcome FROM decisions"
                " WHERE at >= ? ORDER BY id", (since if since is not None else float("-inf"),)).fetchall()
        return [{"id": id_, "at": at, "tool": tool, "arguments": None if arguments is None else json.loads(arguments),
                 "facts": json.loads(facts), "kind": kind, "rules": json.loads(rules), "draft": draft,
                 "shadow": bool(shadow), "counts": bool(counts), "outcome": outcome}
                for id_, at, tool, arguments, facts, kind, rules, draft, shadow, counts, outcome in rows]

    def report(self, since: float | None = None, quotes: Mapping[str, str] | None = None,
               draft: str | None = None, latest: int = 10) -> dict[str, Any]:
        """What the guard did: totals, per tool the answers it gave, per rule the calls it stopped (with its policy
        sentence from `quotes`), what shadow mode would have refused, the latest refused calls, and the calls it held
        for a person with how long they waited."""
        from .queue import Queue
        entries = self.entries(since)
        quotes = quotes or {}
        live = [entry for entry in entries if not entry["shadow"]]
        shadowed = [entry for entry in entries if entry["shadow"]]
        tools: dict[str, Counter[str]] = {}
        for entry in live:
            row = tools.setdefault(entry["tool"], Counter())
            row[entry["kind"]] += 1
            if entry["kind"] == "ALLOW":
                row[entry["outcome"] or "unreported"] += 1

        def by_rule(group: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
            rules: dict[str, dict[str, Any]] = {}
            for entry in group:
                for rule in entry["rules"]:
                    row = rules.setdefault(rule, {"stopped": 0, "tools": Counter(), "kinds": Counter()})
                    row["stopped"] += 1
                    row["tools"][entry["tool"]] += 1
                    row["kinds"][entry["kind"]] += 1
            ordered = sorted(rules.items(), key=lambda item: (-item[1]["stopped"], item[0]))
            return {rule: {"stopped": row["stopped"], "tools": dict(row["tools"].most_common()),
                           "kinds": dict(row["kinds"]), **({"quote": quotes[rule]} if rule in quotes else {})}
                    for rule, row in ordered}

        def refused(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [entry for entry in group if entry["kind"] in REFUSED]

        def stamp(at: float) -> str:
            return datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds")

        unexplained = Counter(entry["tool"] for entry in refused(entries) if not entry["rules"])
        report: dict[str, Any] = {
            "log": str(self.path) if self.path else ":memory:",
            "since": stamp(since) if since is not None else None,
            "first": stamp(entries[0]["at"]) if entries else None,
            "last": stamp(entries[-1]["at"]) if entries else None,
            "decisions": len(entries),
            "enforced": {"decisions": len(live), "allowed": sum(entry["kind"] == "ALLOW" for entry in live),
                         "refused": len(refused(live)),
                         **{kind.lower(): sum(entry["kind"] == kind for entry in live) for kind in REFUSED}},
            "tools": {tool: {"calls": sum(row[kind] for kind in ("ALLOW", *REFUSED)), "allowed": row["ALLOW"],
                             "required": row["REQUIRE"], "blocked": row["BLOCK"], "escalated": row["ESCALATE"],
                             "ran": row["executed"], "dropped": row["dropped"], "unreported": row["unreported"]}
                      for tool, row in sorted(tools.items())},
            "rules": by_rule(live),
            "shadow": {"decisions": len(shadowed), "would_refuse": len(refused(shadowed)),
                       "by_kind": dict(Counter(entry["kind"] for entry in refused(shadowed))),
                       "by_tool": dict(Counter(entry["tool"] for entry in refused(shadowed)).most_common()),
                       "rules": by_rule(shadowed)},
            "refused_without_rule": dict(unexplained.most_common()),
            "latest_refused": [{"at": stamp(entry["at"]), "tool": entry["tool"], "arguments": entry["arguments"],
                                "kind": entry["kind"], "rules": entry["rules"], "shadow": entry["shadow"]}
                               for entry in reversed(refused(entries)[-latest:])],
            "drafts": dict(Counter(entry["draft"] or "unknown" for entry in entries).most_common()),
            "queue": Queue(self).summary(since),
        }
        if draft is not None:
            report["other_drafts"] = sum(entry["draft"] != draft for entry in entries)
        return report

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None


def _since(text: str | None) -> float | None:
    if text is None:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"--since takes an ISO time like 2026-12-01 or 2026-12-01T09:00:00+01:00, got {text}") from None
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).timestamp()


def report(args: Any, domain: str | None) -> dict[str, Any]:
    """The `report` command: what the guard logged in --log, optionally with the policy sentences of --draft."""
    if not Path(args.log).is_file():
        raise ValueError(f"No log at {args.log}; give the file the guard was opened with as log=")
    quotes: dict[str, str] = {}
    draft_hash = None
    if args.draft is not None:
        if domain is None:
            raise ValueError("--draft needs the vocabulary it was compiled for: --domain or --domain-file")
        from .lowering import lower
        from .models import PolicyDraft, SourceDocument, use_domain
        source = SourceDocument.model_validate_json((Path(args.draft) / "source.json").read_bytes())
        with use_domain(domain):
            draft = PolicyDraft.model_validate(json.loads((Path(args.draft) / "draft.json").read_text(encoding="utf-8")))
            draft_hash = lower(draft, source)["draft_hash"]
        quotes = {rule.rule_id: rule.source.quote for rule in draft.rules}
    journal = Journal(args.log)
    try:
        return journal.report(_since(args.since), quotes, draft_hash, args.latest)
    finally:
        journal.close()


def add_commands(commands: Any, with_vocabulary: Callable[[Any], None]) -> dict[str, Callable[[Any, Any], Any]]:
    """This module's commands for the command line: {command name: handler(args, domain)}."""
    reporting = commands.add_parser("report", help="What the guard did, from the log it kept (Guard(log=...))")
    reporting.add_argument("--log", type=Path, required=True, help="The guard's log file")
    reporting.add_argument("--since", help="Only decisions from this ISO time on (UTC unless it names a zone)")
    reporting.add_argument("--draft", type=Path, help="The bundle folder, to quote each rule's policy sentence")
    reporting.add_argument("--latest", type=int, default=10, help="How many of the latest refused calls to list")
    with_vocabulary(reporting)
    return {"report": report}
