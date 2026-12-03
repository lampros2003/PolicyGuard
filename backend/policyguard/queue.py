"""The calls the guard held for a person, and the person's answers.

A guard with a log holds every call it ESCALATEs: the call waits in the log as an item with its tool, its arguments, the
conversation it came from, the facts, the rules the guard could not settle and the open clauses that hold its tool. The
agent is told that the call waits and under which item. A person answers the item:

    queue = guard.queue                     # or Queue("guard-log.sqlite3") in another process
    queue.pending()
    queue.approve(7, by="rita", note="Checked with the account owner.")
    queue.deny(8, by="rita", reason="Card freezes go through the fraud desk.")

An approval is bound to exactly that call: the same tool with equal arguments, in the same conversation (a
conversation-less call only matches calls without one). It holds for `hours` (24 by default) and is used once: the
next time the guard escalates that call it allows it instead, and the decision carries "approved". The approval is used
from the moment the call is allowed, as the log counts an allowed call; a call the host reports dropped gives it back. A
denial makes the guard block that same call, with the person's reason in the feedback, until it expires. An answer
settles only what the guard left to a person: a call the rules allow, require something for or block on their own
keeps that decision. While an item waits, the same call proposed again is held under the same item.

In shadow mode nothing waits: a call the guard would have held is recorded as an item with status "shadow", which
shows what would have waited and cannot be answered.
"""
import json
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from typing import Any

from .conversation import call_key
from .journal import Journal, _json

HOURS = 24.0
POLL = 0.1  # seconds between looks at the log while a call waits for an answer from another process
LONGEST = 2000  # characters of a note or a reason
STATUSES = ("pending", "approved", "used", "denied", "expired", "shadow")
_COLUMNS = ("id, at, tool, arguments, conversation, facts, rules, open_clauses, error, draft, decision, status, "
            "answered_by, answer, answered_at, expires, used_by, used_at")


class Answered(ValueError):
    """The item does not wait for an answer: a person answered it already, or the guard decided it in shadow mode."""


def call_of(tool: str, arguments: Mapping[str, Any] | None, facts: Mapping[str, Any]) -> str:
    """The key of one call: its tool with these arguments whatever their order, or with these facts when the guard was
    given facts and no arguments."""
    return call_key(tool, arguments) if arguments is not None else "facts:" + call_key(tool, facts)


def conversation_of(session: Any) -> str | None:
    """The id of the conversation a session is (a `Conversation` has one), or None."""
    identifier = getattr(session, "id", None)
    return identifier if isinstance(identifier, str) and identifier else None


def _stamp(at: float | None) -> str | None:
    return None if at is None else datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds")


def _text(value: Any, name: str, required: bool) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required: a non-empty text" if required else f"{name} is a text")
    if len(value) > LONGEST:
        raise ValueError(f"{name} is at most {LONGEST} characters")
    return value.strip()


class Queue:
    """The held calls of one guard's log. Several processes may answer and decide over the same file: each answer and
    each use of an approval is one transaction, so an item is answered once and an approval used once."""

    def __init__(self, log: str | Path | Journal) -> None:
        self.journal = log if isinstance(log, Journal) else Journal(log)

    # Reading.

    def _state(self, status: str, expires: float | None, used_by: int | None, now: float) -> str:
        if status == "approved" and used_by is not None:
            return "used"
        if status in ("approved", "denied") and expires is not None and expires <= now:
            return "expired"
        return status

    def _item(self, row: tuple[Any, ...], now: float) -> dict[str, Any]:
        (identifier, at, tool, arguments, conversation, facts, rules, open_clauses, error, draft, decision, status,
         by, answer, answered_at, expires, used_by, used_at) = row
        answered = None
        if status in ("approved", "denied"):
            answered = {"approved": status == "approved", "by": by, "note" if status == "approved" else "reason": answer,
                        "at": _stamp(answered_at), "expires": _stamp(expires)}
        return {"id": identifier, "status": self._state(status, expires, used_by, now), "at": _stamp(at), "tool": tool,
                "arguments": None if arguments is None else json.loads(arguments), "conversation": conversation,
                "facts": json.loads(facts), "rules": json.loads(rules), "open_clauses": json.loads(open_clauses),
                "error": error, "draft": draft, "decision": decision, "answer": answered,
                "used": None if used_by is None else {"at": _stamp(used_at), "decision": used_by},
                "waited_seconds": round((answered_at if answered_at is not None
                                         else at if status == "shadow" else now) - at, 3)}

    def _rows(self, where: str = "", parameters: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        with self.journal.reading() as connection:
            return list(connection.execute(f"SELECT {_COLUMNS} FROM held {where} ORDER BY id", parameters).fetchall())

    def items(self, status: str | None = "pending", conversation: str | None = None) -> list[dict[str, Any]]:
        """The held calls with this status (one of STATUSES; None for every item), oldest first; only those of one
        conversation when it is given."""
        if status is not None and status not in STATUSES:
            raise ValueError(f"status is one of {', '.join(STATUSES)}, not {status!r}")
        now = self.journal.clock()
        where, parameters = [], list[Any]()
        if conversation is not None:
            where.append("conversation = ?")
            parameters.append(conversation)
        if status is not None:
            stored = {"used": ("approved",), "expired": ("approved", "denied")}.get(status, (status,))
            where.append(f"status IN ({', '.join('?' for _ in stored)})")
            parameters.extend(stored)
        found = [self._item(row, now) for row in self._rows(f"WHERE {' AND '.join(where)}" if where else "",
                                                            tuple(parameters))]
        return [item for item in found if status is None or item["status"] == status]

    def pending(self) -> list[dict[str, Any]]:
        """The calls that wait for a person, oldest first."""
        return self.items("pending")

    def get(self, item: int) -> dict[str, Any]:
        """One held call; LookupError when the log holds no such item."""
        rows = self._rows("WHERE id = ?", (int(item),))
        if not rows:
            raise LookupError(f"No held call {item} in this log")
        return self._item(rows[0], self.journal.clock())

    def wait(self, item: int, seconds: float, stop: Callable[[], bool] | None = None) -> dict[str, Any]:
        """The item once a person has answered it, or as it is when `seconds` have passed (or `stop()` is true)."""
        deadline = time.monotonic() + seconds
        while True:
            found = self.get(item)
            left = deadline - time.monotonic()
            if found["status"] != "pending" or left <= 0 or (stop is not None and stop()):
                return found
            time.sleep(min(POLL, left))

    # Answering.

    def approve(self, item: int, by: str, note: str | None = None, hours: float = HOURS) -> dict[str, Any]:
        """A person lets exactly this call run once within `hours`."""
        return self._answer(item, "approved", _text(by, "by", True), _text(note, "note", False), hours)

    def deny(self, item: int, by: str, reason: str, hours: float = HOURS) -> dict[str, Any]:
        """A person refuses exactly this call for `hours`; the agent is told the reason."""
        return self._answer(item, "denied", _text(by, "by", True), _text(reason, "reason", True), hours)

    def _answer(self, item: int, status: str, by: str | None, text: str | None, hours: float) -> dict[str, Any]:
        if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours < float("inf"):
            raise ValueError("hours is a positive number")
        with self.journal.deciding() as connection:
            row = connection.execute("SELECT status, answered_by FROM held WHERE id = ?", (int(item),)).fetchone()
            if row is None:
                raise LookupError(f"No held call {item} in this log")
            if row[0] == "shadow":
                raise Answered(f"Item {item} was decided in shadow mode: the call went through and nothing waits for "
                               "an answer")
            if row[0] != "pending":
                raise Answered(f"Item {item} was already {row[0]} by {row[1]}")
            now = self.journal.clock()
            connection.execute("UPDATE held SET status = ?, answered_by = ?, answer = ?, answered_at = ?, expires = ?"
                               " WHERE id = ?", (status, by, text, now, now + hours * 3600, int(item)))
        return self.get(item)

    # What the guard asks of the queue, inside the transaction of a decision.

    def settle(self, decision: dict[str, Any], tool: str, arguments: Mapping[str, Any] | None,
               conversation: str | None) -> dict[str, Any]:
        """The decision with what a person answered about this call: an ESCALATE of a call a person approved is ALLOW
        with "approved", of a call a person denied BLOCK with "denied", and of a call that already waits keeps that item
        as "held". Every other decision is returned as it is. Writes nothing."""
        if decision["kind"] != "ESCALATE":
            return decision
        now = self.journal.clock()
        with self.journal.reading() as connection:
            row = connection.execute(
                "SELECT id, status, answered_by, answer FROM held WHERE call = ? AND conversation IS ? AND"
                " (status = 'pending' OR (status = 'approved' AND used_by IS NULL AND expires > ?)"
                " OR (status = 'denied' AND expires > ?)) ORDER BY id DESC LIMIT 1",
                (call_of(tool, arguments, decision["facts"]), conversation, now, now)).fetchone()
        if row is None:
            return decision
        identifier, status, by, answer = row
        if status == "approved":
            kept = {key: value for key, value in decision.items() if key not in ("rules", "open_clauses", "error")}
            return {**kept, "kind": "ALLOW", "rules": [], "approved": {"id": identifier, "by": by, "note": answer}}
        if status == "denied":
            return {**decision, "kind": "BLOCK", "denied": {"id": identifier, "by": by, "reason": answer}}
        return {**decision, "held": {"id": identifier, "status": "pending"}}

    def keep(self, decision: Mapping[str, Any], entry: int, conversation: str | None, draft: str | None,
             shadow: bool) -> dict[str, Any]:
        """Write what the logged decision (log entry `entry`) does to the queue: the approval it used is used by it,
        and an ESCALATE that holds no item yet holds a new one (in shadow mode, one that only records it). Returns
        what to add to the decision."""
        approved = decision.get("approved")
        with self.journal.deciding() as connection:
            if approved is not None:
                connection.execute("UPDATE held SET used_by = ?, used_at = ? WHERE id = ? AND used_by IS NULL",
                                   (entry, self.journal.clock(), approved["id"]))
                return {}
            if decision["kind"] != "ESCALATE" or "held" in decision:
                return {}
            arguments, status = decision.get("arguments"), "shadow" if shadow else "pending"
            cursor = connection.execute(
                "INSERT INTO held (at, call, conversation, tool, arguments, facts, rules, open_clauses, error, draft,"
                " decision, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.journal.clock(), call_of(decision["tool"], arguments, decision["facts"]), conversation,
                 decision["tool"], None if arguments is None else _json(arguments), _json(decision["facts"]),
                 _json(list(decision.get("rules", ()))), _json(list(decision.get("open_clauses", ()))),
                 decision.get("error"), draft, entry, status))
            return {"held": {"id": int(cursor.lastrowid or 0), "status": status}}

    # The report.

    def summary(self, since: float | None = None) -> dict[str, Any]:
        """How many calls were held since that time (seconds; None: ever), by status, and how long they waited: for
        the answered ones from being held to being answered, and for the oldest that still waits."""
        now = self.journal.clock()
        with self.journal.reading() as connection:
            rows = connection.execute("SELECT at, status, answered_at, expires, used_by FROM held WHERE at >= ?",
                                      (since if since is not None else float("-inf"),)).fetchall()
        states = [self._state(status, expires, used_by, now) for _, status, _, expires, used_by in rows]
        waited = [answered_at - at for at, _, answered_at, _, _ in rows if answered_at is not None]
        waiting = [now - at for at, status, _, _, _ in rows if status == "pending"]
        return {"held": sum(state != "shadow" for state in states), **{state: states.count(state) for state in STATUSES},
                "answered": len(waited),
                "waited_seconds": {"median": round(median(waited), 3), "longest": round(max(waited), 3)} if waited else None,
                "pending_longest_seconds": round(max(waiting), 3) if waiting else None}


def queue_command(args: Any, domain: str | None) -> Any:
    """The `queue` command: list, show, approve or deny the calls a guard held, in its log --log."""
    if not Path(args.log).is_file():
        raise ValueError(f"No log at {args.log}; give the file the guard was opened with as log=")
    queue = Queue(args.log)
    try:
        if args.action == "list":
            return queue.items(None if args.status == "all" else args.status, args.conversation)
        if args.action == "show":
            return queue.get(args.item)
        if args.action == "approve":
            return queue.approve(args.item, args.by, args.note, args.hours)
        return queue.deny(args.item, args.by, args.why, args.hours)
    except LookupError as exc:
        raise ValueError(str(exc.args[0] if exc.args else exc)) from None
    finally:
        queue.journal.close()


def add_commands(commands: Any, with_vocabulary: Callable[[Any], None]) -> dict[str, Callable[[Any, Any], Any]]:
    """This module's commands for the command line: {command name: handler(args, domain)}."""
    queue = commands.add_parser("queue", help="The calls the guard held for a person: list them, approve or deny one")
    queue.add_argument("--log", type=Path, required=True, help="The guard's log file")
    actions = queue.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="The held calls, oldest first (by default those that wait)")
    listing.add_argument("--status", choices=[*STATUSES, "all"], default="pending")
    listing.add_argument("--conversation", help="Only the calls of this conversation")
    actions.add_parser("show", help="One held call with its facts, rules and open clauses").add_argument("item", type=int)
    approving = actions.add_parser("approve", help="Let exactly this call run once")
    denying = actions.add_parser("deny", help="Refuse exactly this call; the agent is told why")
    for answering in (approving, denying):
        answering.add_argument("item", type=int)
        answering.add_argument("--by", required=True, help="Who answers")
        answering.add_argument("--hours", type=float, default=HOURS, help=f"How long the answer holds ({HOURS:g} h)")
    approving.add_argument("--note", help="Why, kept with the approval")
    denying.add_argument("--why", required=True, help="The reason, which the agent is told")
    return {"queue": queue_command}
