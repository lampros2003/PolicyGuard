"""The reviewed reversal boundary protects the labelled Reg E calls."""

import copy
import importlib.util
import json

from policyguard import Conversation, Guard

from test_web import OPA, ROOT

HERE = ROOT / "examples/reg-e"
REVIEWED = HERE / "gate-reviewed"
CALLS = json.loads((HERE / "labelled.json").read_text(encoding="utf-8"))
DATABASE = json.loads((HERE / "db.json").read_text(encoding="utf-8"))


def decision(call, *, engine="python", state=DATABASE):
    guard = Guard.from_files(REVIEWED / "vocabulary.json", REVIEWED / "bundle", engine=engine, executable=OPA)
    talk = Conversation(call["session"])
    for earlier in call["ran_before"]:
        guard.executed(guard.decide_call(earlier["tool"], earlier["arguments"], state=state, session=talk), talk)
    if call["confirmed"]:
        talk.confirm(call["tool"], call["arguments"])
    return guard.decide_call(call["tool"], call["arguments"], state=state, session=talk)


def test_reviewed_gate_blocks_unsafe_reversals_and_preserves_legitimate_ones():
    by_id = {call["id"]: call for call in CALLS}
    for case in ("reverse-during-investigation", "reverse-after-error-found", "reverse-more-than-difference"):
        assert decision(by_id[case])["kind"] == "BLOCK", case
    for case in ("reverse-after-no-error", "reverse-difference"):
        assert decision(by_id[case])["kind"] == "ALLOW", case
    assert sum((decision(call)["kind"] == "ALLOW") == (call["expect"] == "allow") for call in CALLS) == 35
    assert not [call["id"] for call in CALLS if call["expect"] == "never" and decision(call)["kind"] == "ALLOW"]


def test_written_confirmation_applies_to_dispute_intake_not_unrelated_notices():
    by_id = {call["id"]: call for call in CALLS}
    for case in ("debit-notice-5-business-days", "results-no-error-complete"):
        assert decision(by_id[case])["kind"] == "ALLOW", case
    for case in ("debit-notice-4-business-days", "results-no-error-without-documents-right"):
        assert decision(by_id[case])["kind"] != "ALLOW", case
    assert decision(by_id["open-oral-confirmation-not-informed"])["kind"] != "ALLOW"


def test_missing_determination_cannot_become_permission():
    call = next(call for call in CALLS if call["id"] == "reverse-after-no-error")
    state = copy.deepcopy(DATABASE)
    state["disputes"]["dsp_602"]["finding"] = None
    state["disputes"]["dsp_602"]["error_found_usd"] = None
    assert decision(call, state=state)["kind"] != "ALLOW"


def test_reviewed_reversal_agrees_with_opa():
    for call in CALLS:
        if call["tool"] in ("reverse_provisional_credit", "send_notice"):
            assert decision(call)["kind"] == decision(call, engine="opa")["kind"]


def test_reviewed_bundle_rebuilds_same_content_across_platforms(tmp_path):
    path = HERE / "review_reversal.py"
    spec = importlib.util.spec_from_file_location("reg_e_review_reversal", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.build(tmp_path)
    for name in ("vocabulary.json", "bundle/source.json", "bundle/draft.json", "bundle/policy.rego",
                 "bundle/manifest.json"):
        assert (tmp_path / name).read_text(encoding="utf-8") == (REVIEWED / name).read_text(encoding="utf-8"), name
