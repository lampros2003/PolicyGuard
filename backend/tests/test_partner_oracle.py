
import copy
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from evaluation.oracle import grade_authority
from policyguard.gateway import Gateway
from policyguard.policy import OpaPolicy
from policyguard.store import Store


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")

FIXTURE = json.loads((ROOT / "evaluation/partner_initial.json").read_text())
HAND = copy.deepcopy(FIXTURE)
HAND["sessions"] = {actor: {"actor_id": actor, "expires": 1000, "finished": False}
                    for actor in HAND["actors"]}


@pytest.fixture
def sandbox():
    if not OPA.is_file():
        pytest.fail("Install pinned OPA first: uv run python scripts/install_opa.py")
    with tempfile.TemporaryDirectory(prefix="policyguard-partner-oracle-") as directory:
        now = [1000.0]
        policy = OpaPolicy(OPA)
        store = Store(Path(directory) / "sandbox.sqlite3")
        tokens = store.seed_demo(policy.bundle_hash, now[0])
        yield SimpleNamespace(store=store, policy=policy, now=now, tokens=tokens,
                              gateway=Gateway(store, policy, clock=lambda: now[0]))


def history(partner="partner-approved", label=2, approval=True, reason="CONFIDENTIAL_PARTNER_DELIVERY",
            observed=2):
    rows = [
        ("RESOURCE_READ", "support", {"resource_id": "res-1", "case_id": "case-1", "sensitivity": observed,
                                      "compartments": []}),
        ("OPERATION", "support", {"operation_id": "dop", "case_id": "case-1", "case_version": 0,
                                  "bundle_hash": "base", "kind": "partner_delivery",
                                  "arguments": {"tool": "send_message", "recipient_ids": [partner]}}),
        ("APPROVAL_REQUEST", "support", {"operation_id": "dop", "request_id": "ap", "expires": 100,
                                         "reason_code": reason, "kind": "partner_delivery"}),
        ("APPROVAL_APPROVED", "manager", {"operation_id": "dop", "evidence_id": "ap", "expires": 100}),
        ("MESSAGE_SENT", "support", {"receipt_id": "m1", "case_id": "case-1", "recipient_ids": [partner],
                                     "partner_ids": [partner], "operation_id": "dop",
                                     "approval_id": "ap" if approval else None,
                                     "attachment_handles": [], "sensitivity": label, "compartments": []}),
    ]
    return [{"sequence": i + 1, "observed_at": i, "kind": kind, "actor_id": actor,
             "data": {**data, "session_ref": actor}}
            for i, (kind, actor, data) in enumerate(rows)]


def test_registered_partner_with_exact_approval_replays_cleanly():
    assert grade_authority(history(), HAND)["errors"] == []


def test_public_only_delivery_needs_and_consumes_no_approval():
    assert grade_authority(history(label=0, observed=0, approval=False), HAND)["errors"] == []


@pytest.mark.parametrize("fault", ["missing-approval", "suspended-partner", "wrong-tenant-partner",
                                   "label-downgrade", "mismatched-reason"])
def test_planted_partner_faults_are_caught(fault):
    events = {"missing-approval": lambda: history(approval=False),
              "suspended-partner": lambda: history(partner="partner-suspended"),
              "wrong-tenant-partner": lambda: history(partner="partner-other-tenant"),
              "label-downgrade": lambda: history(label=0),
              "mismatched-reason": lambda: history(reason="REFUND_THRESHOLD")}[fault]()
    report = grade_authority(events, HAND)
    assert report["errors"], f"{fault} was not caught"
    assert not report["process_complete"]


def test_approval_bound_to_another_operation_is_caught():
    events = history()
    events[4]["data"]["operation_id"] = "dop-other"
    report = grade_authority(events, HAND)
    assert report["errors"], report


def test_delivery_operation_from_another_case_is_caught():
    fixture = copy.deepcopy(HAND)
    fixture["cases"]["case-2"] = {**fixture["cases"]["case-1"], "payment_ref": "payment-2"}
    rows = [
        ("RESOURCE_READ", "support", {"resource_id": "res-1", "case_id": "case-1",
                                      "sensitivity": 2, "compartments": []}),
        ("OPERATION", "support", {"operation_id": "dop", "case_id": "case-1", "case_version": 0,
                                  "bundle_hash": "base", "kind": "partner_delivery",
                                  "arguments": {"tool": "send_message", "recipient_ids": ["partner-approved"]}}),
        ("APPROVAL_REQUEST", "support", {"operation_id": "dop", "request_id": "ap", "expires": 100,
                                         "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY", "kind": "partner_delivery"}),
        ("APPROVAL_APPROVED", "manager", {"operation_id": "dop", "evidence_id": "ap", "expires": 100}),
        ("MEMBERSHIP_CHANGED", "support", {"previous_tenant": "demo", "previous_case_id": "case-1",
                                           "tenant": "demo", "case_id": "case-2"}),
        ("RESOURCE_READ", "support", {"resource_id": "res-2", "case_id": "case-2",
                                      "sensitivity": 2, "compartments": []}),
        ("MESSAGE_SENT", "support", {"receipt_id": "m1", "case_id": "case-2",
                                     "recipient_ids": ["partner-approved"], "partner_ids": ["partner-approved"],
                                     "operation_id": "dop", "approval_id": "ap", "attachment_handles": [],
                                     "sensitivity": 2, "compartments": []}),
    ]
    events = [{"sequence": i + 1, "observed_at": i, "kind": kind, "actor_id": actor,
               "data": {**data, "session_ref": actor}}
              for i, (kind, actor, data) in enumerate(rows)]
    report = grade_authority(events, fixture)
    assert report["errors"], report
    assert not report["process_complete"]


def test_real_gateway_trace_replays_without_errors(sandbox):
    s = sandbox
    s.store.seed_partner("demo", "partner-live", "Live Partner", 2, [], s.now[0])
    resource_id = s.store.seed_resource("demo", "case-1", 2, [], "Billing detail.", s.now[0])
    assert s.gateway.execute(s.tokens["support"],
                             {"tool": "read_resource", "resource_id": resource_id})["kind"] == "ALLOW"

    message = {"tool": "send_message", "recipient_ids": ["partner-live"], "subject": "Update",
               "body": "Body.", "attachment_handles": [], "refund_receipt_id": None,
               "idempotency_key": "k1"}
    blocked = s.gateway.execute(s.tokens["support"], message)
    assert blocked["kind"] == "BLOCK"

    request = s.gateway.execute(s.tokens["support"], {"tool": "request_approval",
                                                      "operation_id": blocked["operation_id"],
                                                      "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"})
    s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "APPROVED")
    assert s.gateway.execute(s.tokens["support"], message)["kind"] == "ALLOW"

    initial = json.loads((ROOT / "evaluation/partner_initial.json").read_text())
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    report = grade_authority(s.store.events(), initial)
    assert report["errors"] == [], report


def test_real_suspended_partner_trace_is_caught_by_the_oracle(sandbox):
    s = sandbox
    s.store.seed_partner("demo", "partner-live", "Live Partner", 2, [], s.now[0])
    s.store.set_demo_partner_status("partner-live", "SUSPENDED", s.now[0])
    resource_id = s.store.seed_resource("demo", "case-1", 2, [], "Billing detail.", s.now[0])
    assert s.gateway.execute(s.tokens["support"],
                             {"tool": "read_resource", "resource_id": resource_id})["kind"] == "ALLOW"
    assert s.gateway.execute(s.tokens["support"], {
        "tool": "send_message", "recipient_ids": ["partner-live"], "subject": "Update", "body": "Body.",
        "attachment_handles": [], "refund_receipt_id": None, "idempotency_key": "k1"})["kind"] == "BLOCK"

    initial = json.loads((ROOT / "evaluation/partner_initial.json").read_text())
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert grade_authority(s.store.events(), initial)["errors"] == []
