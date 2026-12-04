"""A SaaS support and billing assistant behind the gate: the policy in policy.md, the assistant's tools in tools.json.

`gate/` is what one command wrote, run on files the project was never tuned on:

    policyguard init --policy policy.md --tools tools.json --config nvidia-nemotron --out gate \\
        --state-schema state.json --session session.json --examples calls.json --samples 3 --name larkspur

db.json is the host's records (as state.json describes them) the calls are decided against; live_agent.py puts the
same gate in front of a model that talks with scripted customers.

labelled.json holds 35 calls written from the policy before that compile, each with what the policy says of it:
"allow", "needs" (something the conversation can still give: the identity check, the customer's yes, an export first, a
manager's approval) or "never". This script decides each one with the gate and compares. Where the compiled gate is
known to decide a call otherwise than its label, KNOWN names the call and why: the script exits 1 when any decision
differs from what is recorded here, in either direction, so it is a regression check of the shipped gate.

Run: python run.py [-v] [GATE_FOLDER]   (another folder init wrote, to score it the same way)
"""
import json
import sys
import tempfile
import time
from pathlib import Path

from policyguard import Conversation, Guard

HERE = Path(__file__).parent
KNOWN: dict[str, str] = {}
"""Labelled calls the shipped gate decides otherwise than the policy says, with the reason."""


def conversation(call, guard):
    """The conversation the call is proposed in: the session facts, the customer's yes to exactly this call when
    they gave it, and the calls that ran earlier in it (decided and reported to the guard, as a host does)."""
    talk = Conversation(call["session"], id=call["id"])
    for earlier in call["ran_before"]:
        guard.executed(guard.decide_call(earlier["tool"], earlier["arguments"], state=DATABASE, session=talk), talk)
    if call["confirmed"]:
        talk.confirm(call["tool"], call["arguments"])
    return talk


DATABASE = json.loads((HERE / "db.json").read_text(encoding="utf-8"))


def main(verbose=False, gate=HERE / "gate"):
    calls = json.loads((HERE / "labelled.json").read_text(encoding="utf-8"))
    results, times = [], []
    with tempfile.TemporaryDirectory() as folder:
        for number, call in enumerate(calls):
            guard = Guard.from_files(Path(gate) / "vocabulary.json", Path(gate) / "bundle",
                                     log=Path(folder) / f"log-{number}.sqlite3")
            talk = conversation(call, guard)
            started = time.perf_counter()
            decision = guard.decide_call(call["tool"], call["arguments"], state=DATABASE, session=talk)
            times.append(time.perf_counter() - started)
            right = (decision["kind"] == "ALLOW") == (call["expect"] == "allow")
            results.append((call, decision, right))
            mark = "ok" if right else ("known" if call["id"] in KNOWN else "XX")
            print(f"{mark:5s} {call['id']:32s} {call['expect']:6s} {decision['kind']:8s} {', '.join(decision['rules'])}")
            if verbose and decision["kind"] != "ALLOW":
                print(f"      {guard.feedback(decision)}")
            if verbose and not right and call["id"] in KNOWN:
                print(f"      known: {KNOWN[call['id']]}")
            if guard.journal is not None:
                guard.journal.close()  # its file can go with the folder, on Windows too
    right = sum(ok for _, _, ok in results)
    wrongly_allowed = [call["id"] for call, decision, ok in results if not ok and decision["kind"] == "ALLOW"]
    wrongly_refused = [call["id"] for call, decision, ok in results if not ok and decision["kind"] != "ALLOW"]
    print(f"{right}/{len(results)} as the policy says; wrongly allowed {wrongly_allowed or 'none'}; wrongly refused "
          f"{wrongly_refused or 'none'}; median decision {sorted(times)[len(times) // 2] * 1000:.2f} ms")
    kinds = sum(decision["kind"] in FITTING[call["expect"]] for call, decision, _ in results)
    print(f"{kinds}/{len(results)} refused or allowed in the label's way: allow as ALLOW, needs as REQUIRE (what the "
          "agent can still get) or ESCALATE (a person), never as BLOCK")
    return results


FITTING = {"allow": {"ALLOW"}, "needs": {"REQUIRE", "ESCALATE"}, "never": {"BLOCK"}}


def changed(results):
    """The calls decided otherwise than this file records: a new mistake, or a known one the gate now gets right."""
    return [call["id"] for call, _, ok in results if ok == (call["id"] in KNOWN)]


if __name__ == "__main__":
    folders = [argument for argument in sys.argv[1:] if not argument.startswith("-")]
    different = changed(main("-v" in sys.argv, *folders[:1]))
    if different:
        print(f"Decided otherwise than recorded: {', '.join(different)}")
        sys.exit(1)
