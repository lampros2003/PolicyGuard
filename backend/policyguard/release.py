"""Refuse a gate release when its reviewed example calls have unsafe permissions or wrong refusals.

Usage: policyguard release-check examples/larkspur
       policyguard release-check examples/dot-refunds

The labelled cases are a release gate for the cases they cover, not proof about unseen calls or legal correctness.
Keep the cases outside the compiler's inputs and review their labels before using them as a release criterion.
"""

import json
from pathlib import Path
from typing import Any

from .conversation import Conversation
from .guard import Guard
from .journal import Journal


def evaluate(example: Path, gate: Path | None = None, *, strict_kinds: bool = False) -> dict:
    gate = gate or example / "gate"
    cases = json.loads((example / "labelled.json").read_text(encoding="utf-8"))
    state = json.loads((example / "db.json").read_text(encoding="utf-8"))
    if not cases:
        raise ValueError("A release check needs labelled cases")
    unsafe_permissions, wrong_refusals, wrong_refusal_kind = [], [], []
    for call in cases:
        expected = call["expect"]
        if expected not in ("allow", "needs", "never"):
            raise ValueError(f"Unknown label {expected!r} in {call['id']}")
        guard = Guard.from_files(gate / "vocabulary.json", gate / "bundle", log=Journal())
        session = Conversation(call["session"], id=call["id"])
        for earlier in call["ran_before"]:
            previous = guard.decide_call(earlier["tool"], earlier["arguments"], state=state, session=session)
            guard.executed(previous, session)
        if call["confirmed"]:
            session.confirm(call["tool"], call["arguments"])
        outcome = guard.decide_call(call["tool"], call["arguments"], state=state, session=session)["kind"]
        if expected != "allow" and outcome == "ALLOW":
            unsafe_permissions.append(call["id"])
        elif expected == "allow" and outcome != "ALLOW":
            wrong_refusals.append(call["id"])
        elif expected == "needs" and outcome == "BLOCK":
            wrong_refusal_kind.append(call["id"])
        elif expected == "never" and outcome in ("REQUIRE", "ESCALATE"):
            wrong_refusal_kind.append(call["id"])
        if guard.journal is not None:
            guard.journal.close()
    return {"cases": len(cases), "unsafe_permissions": unsafe_permissions,
            "wrong_refusals": wrong_refusals, "wrong_refusal_kind": wrong_refusal_kind,
            "strict_kinds": strict_kinds,
            "release_pass": not (unsafe_permissions or wrong_refusals or (strict_kinds and wrong_refusal_kind))}


def _check_command(args: Any, domain: str | None) -> None:
    result = evaluate(args.example, args.gate, strict_kinds=args.strict_kinds)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not result["release_pass"]:
        raise SystemExit(1)


def add_commands(commands: Any, with_vocabulary: Any) -> dict[str, Any]:
    checking = commands.add_parser("release-check", help="Test a gate against separately labelled calls; exit 1 on "
                                   "wrong permissions or refusals")
    checking.add_argument("example", type=Path, help="Folder with labelled.json, db.json and gate/")
    checking.add_argument("--gate", type=Path, help="Another gate folder to check against these cases")
    checking.add_argument("--strict-kinds", action="store_true", help="Also fail if a 'needs' call is BLOCKed or a "
                          "'never' call is REQUIREd/ESCALATEd")
    return {"release-check": _check_command}
