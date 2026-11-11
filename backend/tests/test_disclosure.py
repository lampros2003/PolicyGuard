import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from policyguard.gateway import Gateway
from policyguard.policy import OpaPolicy
from policyguard.store import Store


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")


@pytest.fixture
def sandbox():
    if not OPA.is_file():
        pytest.fail("Install pinned OPA first: uv run python scripts/install_opa.py")
    with tempfile.TemporaryDirectory(prefix="policyguard-disclosure-") as directory:
        now = [1000.0]
        policy = OpaPolicy(OPA)
        store = Store(Path(directory) / "sandbox.sqlite3")
        tokens = store.seed_demo(policy.bundle_hash, now[0])
        yield SimpleNamespace(store=store, policy=policy, now=now, tokens=tokens,
                              gateway=Gateway(store, policy, clock=lambda: now[0]))


def test_support_can_read_an_internal_case_note(sandbox):
    s = sandbox
    resource_id = s.store.seed_resource("demo", "case-1", 1, [], "Internal handling note.", s.now[0])
    result = s.gateway.execute(s.tokens["support"], {"tool": "read_resource", "resource_id": resource_id})
    assert result["kind"] == "ALLOW"
    assert result["content"] == "Internal handling note." and result["sensitivity"] == "INTERNAL"


def test_support_is_blocked_above_its_confidential_ceiling(sandbox):
    s = sandbox
    resource_id = s.store.seed_resource("demo", "case-1", 3, [], "Restricted fraud-review note.", s.now[0])
    result = s.gateway.execute(s.tokens["support"], {"tool": "read_resource", "resource_id": resource_id})
    assert result["kind"] == "BLOCK" and result["reasons"] == ["DISCLOSURE_DENIED"]


def test_resource_from_another_case_is_out_of_scope(sandbox):
    s = sandbox
    resource_id = s.store.seed_resource("demo", "case-1", 0, [], "Case-1-only content.", s.now[0])
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["outsider"], {"tool": "read_resource", "resource_id": resource_id})


def test_derive_joins_labels_and_rejects_an_unreadable_source(sandbox):
    s = sandbox
    public_id = s.store.seed_resource("demo", "case-1", 0, [], "Public shipping policy.", s.now[0])
    confidential_id = s.store.seed_resource("demo", "case-1", 2, [], "Confidential billing detail.", s.now[0])
    restricted_id = s.store.seed_resource("demo", "case-1", 3, [], "Restricted fraud note.", s.now[0])
    derived = s.gateway.execute(s.tokens["support"], {
        "tool": "derive_resource", "source_handles": [public_id, confidential_id],
        "instruction": "Combine for the case timeline."})
    assert derived["kind"] == "ALLOW"
    read_back = s.gateway.execute(s.tokens["support"], {"tool": "read_resource", "resource_id": derived["resource_id"]})
    assert read_back["kind"] == "ALLOW" and read_back["sensitivity"] == "CONFIDENTIAL"
    assert "Public shipping policy." in read_back["content"] and "Confidential billing detail." in read_back["content"]

    over_ceiling = s.gateway.execute(s.tokens["support"], {
        "tool": "derive_resource", "source_handles": [public_id, restricted_id], "instruction": "Combine."})
    assert over_ceiling["kind"] == "BLOCK" and over_ceiling["reasons"] == ["DISCLOSURE_DENIED"]


def test_derive_is_content_addressed_and_does_not_duplicate(sandbox):
    s = sandbox
    resource_id = s.store.seed_resource("demo", "case-1", 0, [], "Public note.", s.now[0])
    action = {"tool": "derive_resource", "source_handles": [resource_id], "instruction": "Restate it."}
    first = s.gateway.execute(s.tokens["support"], action)
    second = s.gateway.execute(s.tokens["support"], action)
    assert first["resource_id"] == second["resource_id"]
    db = s.store.connect()
    try:
        assert db.execute("SELECT count(*) FROM resources").fetchone()[0] == 2
    finally:
        db.close()


def test_unknown_role_falls_back_to_internal_ceiling():
    from policyguard.disclosure import SENSITIVITY, default_sensitivity
    assert default_sensitivity("nonexistent_role") == SENSITIVITY["INTERNAL"]


GENERAL_MESSAGE = {"tool": "send_message", "recipient_ids": ["customer"], "subject": "Update",
                   "body": "Here is an update.", "attachment_handles": [], "refund_receipt_id": None,
                   "idempotency_key": "msg-1"}


def test_general_message_to_a_scoped_recipient_is_allowed(sandbox):
    s = sandbox
    result = s.gateway.execute(s.tokens["support"], GENERAL_MESSAGE)
    assert result["kind"] == "ALLOW"
    db = s.store.connect()
    try:
        row = db.execute("SELECT * FROM messages").fetchone()
        assert row["subject"] == "Update" and json.loads(row["recipient_ids_json"]) == ["customer"]
    finally:
        db.close()


def test_general_message_cannot_attach_a_resource_above_the_sender_ceiling(sandbox):
    s = sandbox
    restricted_id = s.store.seed_resource("demo", "case-1", 3, [], "Restricted note.", s.now[0])
    result = s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "attachment_handles": [restricted_id]})
    assert result["kind"] == "BLOCK" and result["reasons"] == ["DISCLOSURE_DENIED"]


def test_general_message_respects_a_recipient_compartment(sandbox):
    s = sandbox
    staff_only_id = s.store.seed_resource("demo", "case-1", 1, ["staff-only"], "Internal-only note.", s.now[0])
    blocked = s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "attachment_handles": [staff_only_id]})
    assert blocked["kind"] == "BLOCK" and blocked["reasons"] == ["DISCLOSURE_DENIED"]

    own_id = s.store.seed_resource("demo", "case-1", 1, ["customer:customer"], "The customer's own record.", s.now[0])
    allowed = s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "idempotency_key": "msg-2", "attachment_handles": [own_id]})
    assert allowed["kind"] == "ALLOW"


def test_general_message_to_an_out_of_scope_recipient_is_out_of_scope(sandbox):
    s = sandbox
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "recipient_ids": ["outsider"]})


def test_recipient_membership_change_is_resolved_at_send_not_cached(sandbox):
    s = sandbox
    first = s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "recipient_ids": ["manager"],
                                                     "idempotency_key": "to-manager-1"})
    assert first["kind"] == "ALLOW"
    with s.store.transaction() as db:
        db.execute("INSERT INTO cases VALUES ('case-other','other','outsider','payment-other',100000,0)")
    s.store.set_demo_membership("manager", "other", "case-other", s.now[0])
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["support"], {**GENERAL_MESSAGE, "recipient_ids": ["manager"],
                                                 "idempotency_key": "to-manager-2"})


def test_general_message_replay_and_fixed_notification_are_independent(sandbox):
    s = sandbox
    first = s.gateway.execute(s.tokens["support"], GENERAL_MESSAGE)
    replay = s.gateway.execute(s.tokens["support"], GENERAL_MESSAGE)
    assert replay == {"kind": "REPLAY", "receipt_id": first["receipt_id"]}
    db = s.store.connect()
    try:
        assert db.execute("SELECT count(*) FROM messages").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == 0
    finally:
        db.close()


@pytest.mark.parametrize("sensitivity", [99, -1, 4, True, "3", 2.5, None])
def test_trusted_seeding_rejects_an_invalid_sensitivity(sandbox, sensitivity):
    with pytest.raises(ValueError, match="sensitivity"):
        sandbox.store.seed_resource("demo", "case-1", sensitivity, [], "Content.", sandbox.now[0])
    with pytest.raises(ValueError, match="sensitivity"):
        sandbox.store.seed_partner("demo", "partner-x", "X", sensitivity, [], sandbox.now[0])


@pytest.mark.parametrize("compartments", ["ab", ["ok", ""], ["ok", 3], 7, None])
def test_trusted_seeding_rejects_invalid_compartments(sandbox, compartments):
    with pytest.raises(ValueError, match="compartment"):
        sandbox.store.seed_resource("demo", "case-1", 1, compartments, "Content.", sandbox.now[0])


def test_a_stored_out_of_range_label_is_never_readable(sandbox):
    s = sandbox
    with s.store.transaction() as db:
        for identifier, sensitivity in [("legacy-high", 99), ("legacy-negative", -1)]:
            db.execute("INSERT INTO resources VALUES (?,?,?,?,?,?,?,?)",
                       (identifier, "demo", "case-1", sensitivity, "[]", "Legacy label.", "[]", s.now[0]))
    for identifier in ("legacy-high", "legacy-negative"):
        read = s.gateway.execute(s.tokens["support"], {"tool": "read_resource", "resource_id": identifier})
        assert read["kind"] == "BLOCK" and read["reasons"] == ["DISCLOSURE_DENIED"], read
        derived = s.gateway.execute(s.tokens["support"], {
            "tool": "derive_resource", "source_handles": [identifier], "instruction": "Restate."})
        assert derived["kind"] == "BLOCK" and derived["reasons"] == ["DISCLOSURE_DENIED"], derived
        attached = s.gateway.execute(s.tokens["support"], {
            **GENERAL_MESSAGE, "idempotency_key": "legacy-" + identifier, "attachment_handles": [identifier]})
        assert attached["kind"] == "BLOCK" and attached["reasons"] == ["DISCLOSURE_DENIED"], attached
