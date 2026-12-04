"""A privacy-request assistant behind the gate, on a policy nobody wrote for PolicyGuard: the EU General Data Protection
Regulation's own text on requests from data subjects (policy.md: recital 64 and Articles 12, 15, 17, 18 and 21, word for
word from the Official Journal), and the assistant's tools in tools.json.

`gate/` is what one command wrote for these files:

    policyguard init --policy policy.md --tools tools.json --config nvidia-nemotron --out gate \\
        --state-schema state.json --session session.json --examples calls.json --samples 3 --name gdpr-requests

db.json is the host's records (as state.json describes them) the calls are decided against: the requests with the date
each was received, and the customers with what the law requires the shop to keep.

labelled.json holds 44 calls written from the Regulation before that compile, each with what the Regulation says of it
and the sentences that say so: "allow", "needs" (what the conversation can still give: the identity confirmation where
doubts are recorded, telling the data subject before a restriction is lifted) or "never". They include the boundaries
of its numbers: the last day of the month after receipt (day 30 after a November receipt, day 31 after an October
one) and the day after, and an extension by exactly two further months and by one day more. This script decides each
call with the gate and compares. Where the compiled gate is known to decide a call otherwise than its label, KNOWN
names the call and why: the script exits 1 when any decision differs from what is recorded here, in either direction,
so it is a regression check of the shipped gate.

Run: python run.py [-v] [GATE_FOLDER]   (another folder init wrote, to score it the same way)
"""
import json
import sys
import tempfile
import time
from pathlib import Path

from policyguard import Conversation, Guard

HERE = Path(__file__).parent
IDENTITY = ("Article 12(6) was compiled onto verify_identity alone and recital 64 was read as not normative: no rule "
            "holds the call until the identity is confirmed where doubts are recorded")
REFUSAL = ("Article 12(2)'s 'shall not refuse to act ... unless the controller demonstrates that it is not in a position to "
           "identify the data subject', which speaks of the cases in Article 11(2), was compiled as forbidding every "
           "refusal once the person is identified, over Article 12(5)(b)'s refusal of a manifestly unfounded or excessive "
           "request")
KNOWN: dict[str, str] = {
    "verify-without-doubts": "allowed by the permission the preamble's list of tools gives every tool: Article 12(6)'s "
                             "'where the controller has reasonable doubts' became a permission beside it, not the only case",
    "access-doubts-unconfirmed": IDENTITY,
    "access-paper-not-asked": "Article 15(3)'s 'in a commonly used electronic form' unless otherwise requested was compiled "
                              "as a permission with no condition: the requested format is in the vocabulary, no rule reads it",
    "fee-further-copy-above-cost": "the further-copy rule checks the reason and that a copy was given, not that the fee is "
                                   "'based on administrative costs': the cost is in the vocabulary, no rule compares the "
                                   "amount with it",
    "fee-excessive-documented": "the fact ground_matches_dpo_finding reads the call's ground, which charge_fee does not have "
                                "(its argument is reason): unknown, so a person decides",
    "refuse-excessive-documented": REFUSAL,
    "refuse-unfounded-documented": REFUSAL,
    "extend-on-day-31-of-october": "'within one month of receipt' became 30 days (facts measure days, not calendar months), "
                                   "and 4 October to 4 November is 31",
    "extend-a-day-past-two-months": "no rule bounds the new due date: no kept fact measures it from receipt (the drafts "
                                    "measured from today, or measured the date already stored)",
    "erase-doubts-unconfirmed": IDENTITY,
    "erase-invoices-kept-by-law": "Article 17(3)(b) has no rule: the one drafted fact for what the law keeps counted the "
                                  "customer's retention entries whatever their category and end, and was dropped at init "
                                  "as a wrong reading of the records",
    "erase-around-legal-claim": "Article 17(3)(e)'s 'to the extent that processing is necessary' became a ban on any erasure "
                                "for a customer with a legal claim: the kept fact counts the claims, not the categories "
                                "they need",
    "lift-after-informing": "Article 18(2), which limits how restricted data may be processed, was compiled as a ban on "
                            "lifting the restriction where no legal claim is recorded",
    "stop-marketing": "Article 21(2) and (3) were compiled as allowing stop_marketing only once the customer's record already "
                      "holds the objection, which is what this call records: the objection request itself is not read",
}
"""Labelled calls the shipped gate decides otherwise than the Regulation says, with the reason."""


def conversation(call, guard):
    """The conversation the call is proposed in: the session facts, the user's yes to exactly this call when they gave
    it, and the calls that ran earlier in it (decided and reported to the guard, as a host does)."""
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
            print(f"{mark:5s} {call['id']:38s} {call['expect']:6s} {decision['kind']:8s} {', '.join(decision['rules'])}")
            if verbose and decision["kind"] != "ALLOW":
                print(f"      {guard.feedback(decision)}")
            if verbose and not right and call["id"] in KNOWN:
                print(f"      known: {KNOWN[call['id']]}")
            if guard.journal is not None:
                guard.journal.close()  # its file can go with the folder, on Windows too
    right = sum(ok for _, _, ok in results)
    wrongly_allowed = [call["id"] for call, decision, ok in results if not ok and decision["kind"] == "ALLOW"]
    wrongly_refused = [call["id"] for call, decision, ok in results if not ok and decision["kind"] != "ALLOW"]
    print(f"{right}/{len(results)} as the Regulation says; wrongly allowed {wrongly_allowed or 'none'}; wrongly refused "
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
