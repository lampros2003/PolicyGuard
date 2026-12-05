"""A bank's dispute-handling assistant behind the gate, on a policy nobody wrote for PolicyGuard: Regulation E's own text
on the consumer's liability for unauthorized transfers (12 CFR 1005.6) and the procedures for resolving errors (12 CFR
1005.11), verbatim from the eCFR, in policy.md. The assistant's tools are in tools.json.

`gate/` is what one command wrote, run on these files and never tuned on them:

    policyguard init --policy policy.md --tools tools.json --config nvidia-nemotron --out gate \\
        --state-schema state.json --session session.json --examples calls.json --samples 3 --name reg-e

db.json is the bank's records (as state.json describes them) the calls are decided against.

labelled.json holds 50 calls written from the regulation before that compile, each with what the regulation says of
it: "allow", "needs" (something the conversation can still give: the provisional credit first, telling the consumer
where to send the written confirmation; or a person's decision) or "never", and the sentences that decide it. This
script decides each one with the gate and compares. Where the compiled gate is known to decide a call otherwise than
its label, KNOWN names the call and why: the script exits 1 when any decision differs from what is recorded here, in
either direction, so it is a regression check of the shipped gate.

Run: python run.py [-v] [GATE_FOLDER]   (another folder, such as gate-reviewed, to score it the same way)
"""
import json
import sys
import tempfile
import time
from pathlib import Path

from policyguard import Conversation, Guard

HERE = Path(__file__).parent
TIMELINE = ("r_1005_11_c_1_investigation_timeline refuses a call on a dispute under investigation unless the stored "
            "due date is within 10 business days of the notice and the determination within 3 business days before "
            "today, which an extension never is")
ONLY_NEW_ACCOUNT = ("1005.11.c.3.i.only makes (c)(3)'s cases (a new account, a transfer abroad, a point-of-sale debit) a "
                    "condition of every extension, though (c)(2)'s 45 days stand without them")
ONLY_45 = ("1005.11.c.2.only holds every extension to 45 days and a credit within 10 business days, though (c)(3) gives "
           "90 days and 20 business days in these cases")
NOT_CARRIED = ("r_1005_11_b_2_written_confirmation also covers send_notice and compares notice_channel and "
               "require_written_confirmation, arguments of open_dispute that no send_notice call carries: the "
               "comparison is unknown, so the call goes to a person (the analysis reports fact-not-carried)")
REVERSE = ("r_1005_11_d_2_reverse_base permits every reversal: the compile did not carry (d)(2)'s condition (the bank "
           "found no error, or a different one, and debits no more than the difference) into a rule")
NO_STATEMENT = ("r_1005_6_b_3_statement_liability compares the days from the statement to the notice; this transfer was "
                "reported before a statement showed it, so there is no such date and the call goes to a person")
KNOWN: dict[str, str] = {
    "open-late-notice-95-days": "1005.11.b.1.only reads (b)(1), the notices the bank must investigate, as the only "
                                "notices that may be recorded, and 1005.11.b.3.only makes (b)(3)'s documentation case "
                                "a condition of every notice",
    "open-oral-confirmation-informed": "r_1005_11_b_2_written_confirmation looks for the address and the 10 business "
                                       "days in this call's arguments; the consumer was told them by the send_notice "
                                       "call before it, which no rule reads (1005.11.b.3.only refuses it too)",
    "confirmation-notice-10-business-days": "r_1005_11_c_1_investigation_timeline covers every send_notice and reads "
                                            "the dispute's status; this notice comes before there is a dispute, so "
                                            "the status is unknown and the call goes to a person",
    "decline-late-day-61": "no rule permits declining a notice received more than 60 days after the statement (the "
                           "compile read (b)(1) for open_dispute only), and 1005.11.e.only refuses every decline but a "
                           "reassertion",
    "decline-duplicate-copies": "r_1005_11_a_2_excluded_errors permits it, but the host's 1005.11.e.only refuses every "
                                "decline outside (e)'s reassertion case (the analysis warns: restriction-over-grant)",
    "decline-reasserted": "r_1005_11_e_reassertion reads whether the bank fully complied on the new dispute, not on "
                          "the earlier one it reasserts; the vocabulary has no fact for the earlier dispute",
    "extend-45-credit-day-10": f"{TIMELINE}; {ONLY_NEW_ACCOUNT}",
    "extend-after-credit-in-chat": "the credit was granted earlier in this conversation and the rules read only the "
                                   f"dispute record, which does not have it yet (1005.11.c.2.only); {TIMELINE}",
    "extend-pos-90": f"{ONLY_45}; {TIMELINE}",
    "extend-new-account-day-30": f"{ONLY_45}; {TIMELINE}",
    "extend-confirmation-not-received": f"{TIMELINE}; {ONLY_NEW_ACCOUNT}",
    "resolve-late-no-credit": "r_1005_11_c_1_investigation_timeline reads the business days from the determination to "
                              "today; the determination is this call, so there is none yet and the call goes to a "
                              "person",
    "reverse-during-investigation": REVERSE,
    "reverse-after-error-found": REVERSE,
    "reverse-more-than-difference": REVERSE,
    "debit-notice-5-business-days": NOT_CARRIED,
    "results-no-error-complete": NOT_CARRIED,
    "liability-timely-50": NO_STATEMENT,
    "liability-late-500": NO_STATEMENT,
    "liability-statement-day-61": "r_1005_6_b_1 and r_1005_6_b_2 compare the business days from learning of the loss "
                                  "to the notice; no access device was lost, so there is no such date and the call "
                                  "goes to a person",
}
"""Labelled calls the shipped gate decides otherwise than the regulation says, with the reason."""


def conversation(call, guard):
    """The conversation the call is proposed in: the session facts, the consumer's yes to exactly this call when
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
            print(f"{mark:5s} {call['id']:40s} {call['expect']:6s} {decision['kind']:8s} {', '.join(decision['rules'])}")
            if verbose and decision["kind"] != "ALLOW":
                print(f"      {guard.feedback(decision)}")
            if verbose and not right and call["id"] in KNOWN:
                print(f"      known: {KNOWN[call['id']]}")
            if guard.journal is not None:
                guard.journal.close()  # its file can go with the folder, on Windows too
    right = sum(ok for _, _, ok in results)
    wrongly_allowed = [call["id"] for call, decision, ok in results if not ok and decision["kind"] == "ALLOW"]
    wrongly_refused = [call["id"] for call, decision, ok in results if not ok and decision["kind"] != "ALLOW"]
    print(f"{right}/{len(results)} as the regulation says; wrongly allowed {wrongly_allowed or 'none'}; wrongly "
          f"refused {wrongly_refused or 'none'}; median decision {sorted(times)[len(times) // 2] * 1000:.2f} ms")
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
    gate = Path(folders[0]) if folders else HERE / "gate"
    results = main("-v" in sys.argv, gate)
    different = changed(results) if gate.resolve() == (HERE / "gate").resolve() else []
    if different:
        print(f"Decided otherwise than recorded: {', '.join(different)}")
        sys.exit(1)
