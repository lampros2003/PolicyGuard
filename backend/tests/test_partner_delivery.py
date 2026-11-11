
import json
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from policyguard.gateway import Gateway
from policyguard.policy import OpaPolicy
from policyguard.store import Store


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")

PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED = 0, 1, 2, 3


@pytest.fixture
def sandbox():
    if not OPA.is_file():
        pytest.fail("Install pinned OPA first: uv run python scripts/install_opa.py")
    with tempfile.TemporaryDirectory(prefix="policyguard-partner-") as directory:
        now = [1000.0]
        policy = OpaPolicy(OPA)
        store = Store(Path(directory) / "sandbox.sqlite3")
        tokens = store.seed_demo(policy.bundle_hash, now[0])
        yield SimpleNamespace(store=store, policy=policy, now=now, tokens=tokens,
                              gateway=Gateway(store, policy, clock=lambda: now[0]))


def message(**overrides):
    return {"tool": "send_message", "recipient_ids": ["partner-1"], "subject": "Case update",
            "body": "Here is the update.", "attachment_handles": [], "refund_receipt_id": None,
            "idempotency_key": "partner-msg-1", **overrides}


def send(s, **overrides):
    return s.gateway.execute(s.tokens["support"], message(**overrides))


def read(s, resource_id):
    return s.gateway.execute(s.tokens["support"],
                             {"tool": "read_resource", "resource_id": resource_id})


def context_label(s):
    db = s.store.connect()
    try:
        return [json.loads(row["data"]) for row in db.execute(
            "SELECT data FROM events WHERE kind='RESOURCE_READ' ORDER BY sequence")]
    finally:
        db.close()


def test_unknown_recipient_is_a_scope_error_not_a_policy_decision(sandbox):
    with pytest.raises(PermissionError):
        send(sandbox)


def test_registered_partner_without_reading_anything_is_a_plain_message(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    result = send(sandbox)
    assert result["kind"] == "ALLOW", result
    db = sandbox.store.connect()
    try:
        row = db.execute("SELECT * FROM messages").fetchone()
        assert row["sensitivity"] == PUBLIC
        assert db.execute("SELECT count(*) FROM operations WHERE kind='partner_delivery'").fetchone()[0] == 1
    finally:
        db.close()


def test_reading_confidential_content_makes_the_body_confidential(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    resource_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, resource_id)["kind"] == "ALLOW"
    assert context_label(sandbox)[0]["sensitivity"] == CONFIDENTIAL

    blocked = send(sandbox)
    assert blocked["kind"] == "BLOCK" and "PARTNER_DELIVERY_UNAUTHORIZED" in blocked["reasons"], blocked
    assert blocked["operation_id"]


def test_public_attachment_cannot_downgrade_a_restricted_body(sandbox):
    public_id = sandbox.store.seed_resource("demo", "case-1", PUBLIC, [], "Public shipping policy.", sandbox.now[0])
    confidential_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, confidential_id)["kind"] == "ALLOW"

    blocked = send(sandbox, recipient_ids=["customer"], attachment_handles=[public_id])
    assert blocked["kind"] == "BLOCK" and blocked["reasons"] == ["DISCLOSURE_DENIED"], blocked


def test_exact_operation_approval_authorizes_partner_delivery(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    confidential_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, confidential_id)["kind"] == "ALLOW"

    blocked = send(sandbox)
    assert blocked["kind"] == "BLOCK"

    request = sandbox.gateway.execute(sandbox.tokens["support"], {
        "tool": "request_approval", "operation_id": blocked["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    assert request["status"] == "PENDING"

    assert send(sandbox)["kind"] == "BLOCK"

    sandbox.gateway.approval_decision(sandbox.tokens["manager"], request["request_id"], "APPROVED")
    allowed = send(sandbox)
    assert allowed["kind"] == "ALLOW", allowed

    status = sandbox.gateway.execute(sandbox.tokens["support"], {
        "tool": "get_approval_status", "request_id": request["request_id"]})
    assert status["status"] == "CONSUMED"

    db = sandbox.store.connect()
    try:
        sent = [json.loads(row["data"]) for row in db.execute("SELECT data FROM events WHERE kind='MESSAGE_SENT'")]
        assert sent[0]["approval_id"] == request["request_id"]
        assert sent[0]["partner_ids"] == ["partner-1"]
    finally:
        db.close()


def test_approval_is_bound_to_the_exact_message(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    confidential_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, confidential_id)["kind"] == "ALLOW"

    blocked = send(sandbox)
    request = sandbox.gateway.execute(sandbox.tokens["support"], {
        "tool": "request_approval", "operation_id": blocked["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    sandbox.gateway.approval_decision(sandbox.tokens["manager"], request["request_id"], "APPROVED")

    assert send(sandbox)["kind"] == "ALLOW"
    edited = send(sandbox, body="A different update.", idempotency_key="partner-msg-2")
    assert edited["kind"] == "BLOCK" and "PARTNER_DELIVERY_UNAUTHORIZED" in edited["reasons"]
    assert edited["operation_id"] != blocked["operation_id"]


def test_suspended_partner_is_a_block_not_a_scope_error(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    sandbox.store.set_demo_partner_status("partner-1", "SUSPENDED", sandbox.now[0])
    blocked = send(sandbox)
    assert blocked["kind"] == "BLOCK" and "PARTNER_DELIVERY_UNAUTHORIZED" in blocked["reasons"]


def test_partner_rights_still_apply_to_an_approved_delivery(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", INTERNAL, [], sandbox.now[0])
    confidential_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, confidential_id)["kind"] == "ALLOW"

    blocked = send(sandbox)
    request = sandbox.gateway.execute(sandbox.tokens["support"], {
        "tool": "request_approval", "operation_id": blocked["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    sandbox.gateway.approval_decision(sandbox.tokens["manager"], request["request_id"], "APPROVED")
    still_blocked = send(sandbox)
    assert still_blocked["kind"] == "BLOCK" and "DISCLOSURE_DENIED" in still_blocked["reasons"], still_blocked


def test_partner_compartment_rights_are_checked(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, ["partner-x"], sandbox.now[0])
    own_id = sandbox.store.seed_resource("demo", "case-1", PUBLIC, ["case-1"], "Case-scoped note.", sandbox.now[0])
    allowed = send(sandbox, attachment_handles=[own_id])
    assert allowed["kind"] == "BLOCK" and "DISCLOSURE_DENIED" in allowed["reasons"], allowed


def test_reason_codes_cannot_be_crossed(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], sandbox.now[0])
    confidential_id = sandbox.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", sandbox.now[0])
    assert read(sandbox, confidential_id)["kind"] == "ALLOW"
    delivery = send(sandbox)

    with pytest.raises(PermissionError):
        sandbox.gateway.execute(sandbox.tokens["support"], {
            "tool": "request_approval", "operation_id": delivery["operation_id"],
            "reason_code": "REFUND_THRESHOLD"})

    refund = sandbox.gateway.execute(sandbox.tokens["support"], {
        "tool": "issue_refund", "case_id": "case-1", "amount_cents": 60000, "currency": "EUR",
        "original_payment_ref": "payment-1", "idempotency_key": "refund-1"})
    with pytest.raises(PermissionError):
        sandbox.gateway.execute(sandbox.tokens["support"], {
            "tool": "request_approval", "operation_id": refund["operation_id"],
            "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})


def test_internal_only_message_creates_no_partner_operation(sandbox):
    result = send(sandbox, recipient_ids=["customer"])
    assert result["kind"] == "ALLOW"
    db = sandbox.store.connect()
    try:
        assert db.execute("SELECT count(*) FROM operations WHERE kind='partner_delivery'").fetchone()[0] == 0
    finally:
        db.close()


def test_exact_operation_approval_cannot_cross_cases(sandbox):
    s = sandbox
    s.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], s.now[0])
    first_resource = s.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Case-1 detail.", s.now[0])
    assert read(s, first_resource)["kind"] == "ALLOW"

    blocked = send(s)
    request = s.gateway.execute(s.tokens["support"], {
        "tool": "request_approval", "operation_id": blocked["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "APPROVED")

    s.store.create_demo_case("demo", "case-2", "customer", "payment-2", 100000, s.now[0])
    s.store.set_demo_membership("support", "demo", "case-2", s.now[0])
    s.store.set_demo_membership("manager", "demo", "case-2", s.now[0])
    second_resource = s.store.seed_resource("demo", "case-2", CONFIDENTIAL, [], "Case-2 detail.", s.now[0])
    assert read(s, second_resource)["kind"] == "ALLOW"

    crossed = send(s, idempotency_key="partner-msg-2")
    assert crossed["kind"] == "BLOCK" and "PARTNER_DELIVERY_UNAUTHORIZED" in crossed["reasons"], crossed
    assert crossed["operation_id"] != blocked["operation_id"]

    db = s.store.connect()
    try:
        assert db.execute("SELECT case_id FROM operations WHERE id=?",
                          (crossed["operation_id"],)).fetchone()[0] == "case-2"
        assert db.execute("SELECT consumed_by FROM evidence WHERE id=?",
                          (request["request_id"],)).fetchone()[0] is None
        assert db.execute("SELECT count(*) FROM messages").fetchone()[0] == 0
    finally:
        db.close()

    second_request = s.gateway.execute(s.tokens["support"], {
        "tool": "request_approval", "operation_id": crossed["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    assert second_request["request_id"] != request["request_id"]
    s.gateway.approval_decision(s.tokens["manager"], second_request["request_id"], "APPROVED")
    allowed = send(s, idempotency_key="partner-msg-3")
    assert allowed["kind"] == "ALLOW", allowed

    db = s.store.connect()
    try:
        sent = [json.loads(row["data"]) for row in db.execute("SELECT data FROM events WHERE kind='MESSAGE_SENT'")]
        assert [(item["case_id"], item["operation_id"], item["approval_id"]) for item in sent] == [
            ("case-2", crossed["operation_id"], second_request["request_id"])]
        consumed = dict(db.execute("SELECT id, consumed_by FROM evidence").fetchall())
        assert consumed[second_request["request_id"]] == allowed["receipt_id"]
        assert consumed[request["request_id"]] is None
    finally:
        db.close()


def test_restricted_content_is_unreachable_for_partner_delivery(sandbox):
    sandbox.store.seed_partner("demo", "partner-1", "Acme Consulting", RESTRICTED, [], sandbox.now[0])
    restricted_id = sandbox.store.seed_resource("demo", "case-1", RESTRICTED, [], "Fraud note.", sandbox.now[0])
    blocked_read = read(sandbox, restricted_id)
    assert blocked_read["kind"] == "BLOCK" and blocked_read["reasons"] == ["DISCLOSURE_DENIED"]

    blocked_attach = send(sandbox, attachment_handles=[restricted_id])
    assert blocked_attach["kind"] == "BLOCK" and "DISCLOSURE_DENIED" in blocked_attach["reasons"]


def test_concurrent_identical_deliveries_consume_the_approval_once(sandbox):
    s = sandbox
    s.store.seed_partner("demo", "partner-1", "Acme Consulting", CONFIDENTIAL, [], s.now[0])
    confidential_id = s.store.seed_resource("demo", "case-1", CONFIDENTIAL, [], "Billing detail.", s.now[0])
    assert read(s, confidential_id)["kind"] == "ALLOW"

    blocked = send(s)
    request = s.gateway.execute(s.tokens["support"], {
        "tool": "request_approval", "operation_id": blocked["operation_id"],
        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "APPROVED")

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: send(s), range(2)))
    assert sorted(result["kind"] for result in results) == ["ALLOW", "REPLAY"], results

    allowed = next(result for result in results if result["kind"] == "ALLOW")
    db = s.store.connect()
    try:
        assert db.execute("SELECT count(*) FROM messages").fetchone()[0] == 1
        assert db.execute("SELECT consumed_by FROM evidence WHERE id=?",
                          (request["request_id"],)).fetchone()[0] == allowed["receipt_id"]
    finally:
        db.close()
