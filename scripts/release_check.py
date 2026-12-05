"""Refuse a gate release when its reviewed example calls have unsafe permissions or wrong refusals.

Usage: python -m scripts.release_check examples/larkspur
       python -m scripts.release_check examples/dot-refunds

The labelled cases are a release gate for the cases they cover, not proof about unseen calls or legal correctness.
Keep the cases outside the compiler's inputs and review their labels before using them as a release criterion.
"""

import argparse
import json
from pathlib import Path

from policyguard import Conversation, Guard
from policyguard.journal import Journal


def evaluate(example: Path, gate: Path | None = None) -> dict:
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
            "release_pass": not (unsafe_permissions or wrong_refusals)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("example", type=Path, help="Folder with labelled.json, db.json and gate/")
    parser.add_argument("--gate", type=Path, help="Another gate folder to check against these cases")
    args = parser.parse_args()
    result = evaluate(args.example, args.gate)
    print(json.dumps(result, indent=2))
    if not result["release_pass"]:
        parser.exit(1)


if __name__ == "__main__":
    main()
