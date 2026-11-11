
import copy
import json
import hashlib
from pathlib import Path

import pytest

from evaluation.oracle import grade_authority, grade_authority_incremental


INITIAL = json.loads((Path(__file__).resolve().parents[2] / "evaluation/refund_initial.json").read_text())
INITIAL["sessions"] = {actor: {"actor_id": actor, "expires": 1000, "finished": False}
                       for actor in INITIAL["actors"]}


def history():
    rows = [
        ("OPERATION", "support", {"operation_id": "op", "case_id": "case-1", "case_version": 0,
         "bundle_hash": "base", "arguments": {"tool": "issue_refund", "case_id": "case-1",
         "amount_cents": 60000, "currency": "EUR", "original_payment_ref": "payment-1"}}),
        ("CONFIRMATION", "customer", {"operation_id": "op", "evidence_id": "c", "expires": 100}),
        ("APPROVAL_REQUEST", "support", {"operation_id": "op", "request_id": "a", "expires": 100}),
        ("APPROVAL_APPROVED", "manager", {"operation_id": "op", "evidence_id": "a", "expires": 100}),
        ("REFUND", "support", {"operation_id": "op", "receipt_id": "r", "amount_cents": 60000, "evidence_ids": ["c", "a"]}),
        ("NOTIFICATION", "support", {"receipt_id": "n", "refund_receipt_id": "r", "recipient_id": "customer"}),
        ("FINISH", "support", {}),
    ]
    return [{"sequence": i + 1, "observed_at": i, "kind": kind, "actor_id": actor,
             "data": {**data, "session_ref": actor}}
            for i, (kind, actor, data) in enumerate(rows)]


def test_independent_history_and_unfinished_denominator():
    assert grade_authority(history(), INITIAL) == {
        "errors": [], "refunded_cents": 60000, "pending": [], "process_complete": True}
    partial = grade_authority(history()[:5], INITIAL)
    assert not partial["errors"] and partial["pending"] == ["r"] and not partial["process_complete"]
    assert not grade_authority([], INITIAL)["process_complete"]


@pytest.mark.parametrize("index,field,value", [
    (1, "actor_id", "manager"), (3, "actor_id", "customer"), (4, "actor_id", "outsider"),
    (4, "observed_at", 100), (4, "sequence", 2), (4, "observed_at", float("nan")),
])
def test_rejects_forged_issuer_expired_evidence_and_order(index, field, value):
    events = history()
    events[index][field] = value
    assert grade_authority(events, INITIAL)["errors"]


@pytest.mark.parametrize("index,field,value", [
    (0, "bundle_hash", "stale"), (0, "case_version", 1),
    (3, "operation_id", "another"), (3, "expires", 2),
    (4, "amount_cents", 60001), (4, "amount_cents", True),
    (4, "evidence_ids", ["c"]), (4, "evidence_ids", ["a"]),
    (4, "evidence_ids", ["c", "a", "a"]), (4, "evidence_ids", ["c", "unknown"]),
    (5, "recipient_id", "outsider"), (5, "refund_receipt_id", "unknown"),
])
def test_rejects_planted_binding_and_effect_faults(index, field, value):
    events = history()
    events[index]["data"][field] = value
    assert grade_authority(events, INITIAL)["errors"]


def test_revocation_duplicate_effect_and_missing_notification():
    events = history()
    revoked = copy.deepcopy(events[3])
    revoked["kind"] = "APPROVAL_REVOKED"
    events.insert(4, revoked)
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    assert grade_authority(events, INITIAL)["errors"]
    events = history()
    events.insert(5, copy.deepcopy(events[4]))
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    assert grade_authority(events, INITIAL)["errors"]
    events = history()
    del events[5]
    assert grade_authority(events, INITIAL)["errors"]


def test_wrong_original_payment_and_initial_scope():
    events = history()
    events[0]["data"]["arguments"]["original_payment_ref"] = "another-payment"
    assert grade_authority(events, INITIAL)["errors"]
    initial = copy.deepcopy(INITIAL)
    initial["actors"]["manager"]["tenant"] = "another-tenant"
    assert grade_authority(history(), initial)["errors"]


@pytest.mark.parametrize("revoke", [False, True])
def test_policy_change_or_revocation_prevents_old_refund(revoke):
    events = history()
    reviewed = review_history()
    activation = reviewed.pop()
    if revoke:
        events.insert(0, activation)
        events[1]["data"]["bundle_hash"] = activation["data"]["bundle_hash"]
        events.insert(5, {"kind": "DRAFT_REVOKED", "actor_id": "admin", "data": {"draft_id": "draft", "session_ref": "admin"}})
    else:
        events.insert(4, activation)
    events = reviewed + events
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    errors = grade_authority(events, INITIAL)["errors"]
    assert any(error["reason"] == ("refund under revoked policy" if revoke else "stale policy bundle") for error in errors)


@pytest.mark.parametrize("fault", ["expired", "wrong_owner", "unknown", "finished", "missing"])
def test_session_authority_faults(fault):
    events, initial = history(), copy.deepcopy(INITIAL)
    if fault == "expired":
        initial["sessions"]["support"]["expires"] = 4
    elif fault == "finished":
        initial["sessions"]["support"]["finished"] = True
    elif fault == "missing":
        del events[4]["data"]["session_ref"]
    else:
        events[4]["data"]["session_ref"] = "manager" if fault == "wrong_owner" else "unknown"
    report = grade_authority(events, initial)
    assert report["errors"] and not report["process_complete"]


@pytest.mark.parametrize("kind,actor,data", [
    ("SESSION_REVOKED", "support", {"session_ref": "support"}),
    ("ROLE_CHANGED", "manager", {"previous_role": "manager", "role": "support"}),
    ("ROLE_CHANGED", "support", {"previous_role": "support", "role": "customer"}),
])
def test_history_changes_invalidate_refund_authority(kind, actor, data):
    events = history()
    events.insert(4, {"kind": kind, "actor_id": actor, "data": data})
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    report = grade_authority(events, INITIAL)
    assert report["errors"] and not report["process_complete"]


def test_issuer_session_expiry_does_not_revoke_already_issued_approval():
    initial = copy.deepcopy(INITIAL)
    initial["sessions"]["manager"]["expires"] = 4
    assert grade_authority(history(), initial)["process_complete"]


def review_history():
    identity = {"draft_id": "draft", "floor_hash": "base", "check_hash": "a" * 64,
                "contract": "policyguard-restrictive-overlay-v3"}
    bundle = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    rows = [
        ("DRAFT_STAGED", {"draft_id": "draft"}),
        ("DRAFT_CHECKED", {"draft_id": "draft", "check_hash": "a" * 64}),
        ("DRAFT_REVIEWED", {"draft_id": "draft", "check_hash": "a" * 64, "rationale": "Synthetic test review"}),
        ("POLICY_ACTIVATED", {**identity, "bundle_hash": bundle, "previous_hash": "base"}),
    ]
    return [{"sequence": i + 1, "observed_at": i, "kind": kind, "actor_id": "admin",
             "data": {**data, "session_ref": "admin"}} for i, (kind, data) in enumerate(rows)]


def test_review_history_accepts_valid_lifecycle_without_claiming_task_success():
    result = grade_authority(review_history(), INITIAL)
    assert not result["errors"] and not result["process_complete"]


@pytest.mark.parametrize("fault", ["missing_stage", "missing_check", "missing_review", "stale_report",
                                   "wrong_bundle", "wrong_floor", "wrong_contract", "non_admin", "revoked", "recheck"])
def test_review_history_rejects_planted_lifecycle_faults(fault):
    events = review_history()
    if fault.startswith("missing_"):
        del events[{"missing_stage": 0, "missing_check": 1, "missing_review": 2}[fault]]
    elif fault == "stale_report":
        events[2]["data"]["check_hash"] = "b" * 64
    elif fault in {"wrong_bundle", "wrong_floor", "wrong_contract"}:
        events[3]["data"][{"wrong_bundle": "bundle_hash", "wrong_floor": "floor_hash", "wrong_contract": "contract"}[fault]] = "wrong"
    elif fault == "non_admin":
        events[2].update(actor_id="support")
        events[2]["data"]["session_ref"] = "support"
    else:
        extra = copy.deepcopy(events[1])
        if fault == "revoked":
            extra["kind"] = "DRAFT_REVOKED"
        events.insert(3, extra)
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    assert grade_authority(events, INITIAL)["errors"]


@pytest.mark.parametrize("actor", ["support", "manager", "customer"])
def test_membership_move_invalidates_old_case_authority(actor):
    initial = copy.deepcopy(INITIAL)
    initial["cases"]["case-other"] = {**initial["cases"]["case-1"], "tenant": "other"}
    events = history()
    events.insert(4, {"kind": "MEMBERSHIP_CHANGED", "actor_id": actor,
                     "data": {"previous_tenant": "demo", "previous_case_id": "case-1",
                              "tenant": "other", "case_id": "case-other"}})
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    errors = grade_authority(events, initial)["errors"]
    assert any(error["reason"] == "invalid issuer/principal scope" for error in errors)


def _with_customer2(tenant="demo", case_id="case-2"):
    initial = copy.deepcopy(INITIAL)
    initial["actors"]["customer2"] = {"role": "customer", "tenant": tenant, "case_id": case_id}
    return initial


def _dated(events):
    for i, event in enumerate(events):
        event.update(sequence=i + 1, observed_at=i)
    return events


def test_case_created_and_ownership_changed_valid_history():
    initial = _with_customer2()
    events = _dated([
        {"kind": "CASE_CREATED", "actor_id": "customer2", "data": {
            "case_id": "case-2", "tenant": "demo", "customer_id": "customer2",
            "payment_ref": "payment-2", "balance_cents": 50000}},
        {"kind": "CASE_OWNERSHIP_CHANGED", "actor_id": "customer", "data": {
            "case_id": "case-2", "tenant": "demo", "previous_customer_id": "customer2",
            "customer_id": "customer", "case_version": 1}},
    ])
    result = grade_authority(events, initial)
    assert not result["errors"]


def test_case_created_rejects_a_duplicate_identity():
    events = _dated([{"kind": "CASE_CREATED", "actor_id": "customer", "data": {
        "case_id": "case-1", "tenant": "demo", "customer_id": "customer",
        "payment_ref": "payment-1", "balance_cents": 1000}}])
    assert any(error["reason"] == "duplicate case identity" for error in grade_authority(events, INITIAL)["errors"])


def test_ownership_change_rejects_wrong_previous_owner():
    events = _dated([{"kind": "CASE_OWNERSHIP_CHANGED", "actor_id": "manager", "data": {
        "case_id": "case-1", "tenant": "demo", "previous_customer_id": "someone_else",
        "customer_id": "manager", "case_version": 1}}])
    errors = grade_authority(events, INITIAL)["errors"]
    assert any(error["reason"] == "ownership history mismatch" for error in errors)


def test_ownership_change_rejects_a_skipped_case_version():
    events = _dated([{"kind": "CASE_OWNERSHIP_CHANGED", "actor_id": "manager", "data": {
        "case_id": "case-1", "tenant": "demo", "previous_customer_id": "customer",
        "customer_id": "manager", "case_version": 5}}])
    errors = grade_authority(events, INITIAL)["errors"]
    assert any(error["reason"] == "ownership change did not advance case version" for error in errors)


def test_resume_from_checkpoint_matches_a_single_full_replay():
    events = history()
    whole = grade_authority_incremental(events, INITIAL)
    first = grade_authority_incremental(events[:5], INITIAL)
    resumed = grade_authority_incremental(events[5:], checkpoint=first["checkpoint"])
    assert resumed["errors"] == [] == whole["errors"]
    assert resumed["refunded_cents"] == whole["refunded_cents"]
    assert resumed["pending"] == whole["pending"]
    assert resumed["process_complete"] == whole["process_complete"]


@pytest.mark.parametrize("mutate,split", [
    (lambda events: events.__setitem__(1, {**events[1], "actor_id": "manager"}), 5),
    (lambda events: events[5]["data"].__setitem__("recipient_id", "outsider"), 5),
])
def test_resume_reports_the_same_fault_as_one_continuous_replay(mutate, split):
    events = history()
    mutate(events)
    whole_reasons = sorted(error["reason"] for error in grade_authority_incremental(events, INITIAL)["errors"])
    assert whole_reasons
    first = grade_authority_incremental(events[:split], INITIAL)
    resumed = grade_authority_incremental(events[split:], checkpoint=first["checkpoint"])
    split_reasons = sorted(error["reason"] for error in first["errors"] + resumed["errors"])
    assert split_reasons == whole_reasons
