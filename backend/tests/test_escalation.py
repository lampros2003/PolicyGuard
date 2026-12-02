import json
import subprocess

import pytest
from fastapi.testclient import TestClient

from evaluation.oracle import grade_authority

from test_agent_loop import app_with, pending, post, refund, sandbox as agent_sandbox, status  # noqa: F401 (fixture)
from test_refund_gateway import REFUND, confirm, counts, sandbox  # noqa: F401 (fixture)
from test_web import ROOT, login


def engine_down(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("opa", 3)
    monkeypatch.setattr(subprocess, "run", timeout)


def kinds(s):
    return [event["kind"] for event in s.store.events() if event["kind"].startswith("ESCALATION")]


def test_an_undecidable_call_waits_in_the_managers_queue_once(sandbox, monkeypatch):  # noqa: F811
    s = sandbox
    with monkeypatch.context() as broken:
        engine_down(broken)
        first = s.gateway.execute(s.tokens["support"], REFUND)
        again = s.gateway.execute(s.tokens["support"], REFUND)
    assert first["kind"] == "ESCALATE" and first["escalation_id"] == again["escalation_id"]
    assert counts(s)["refunds"] == 0
    queue = s.gateway.open_escalations(s.tokens["manager"])
    assert [(item["escalation_id"], item["tool"], item["reasons"]) for item in queue] == [
        (first["escalation_id"], "issue_refund", ["POLICY_ENGINE_ERROR"])]
    assert queue[0]["arguments"]["amount_cents"] == 40000 and "idempotency_key" not in queue[0]["arguments"]
    assert kinds(s) == ["ESCALATION"]


def test_resolving_needs_a_manager_in_scope_and_a_note_and_happens_once(sandbox, monkeypatch):  # noqa: F811
    s = sandbox
    with monkeypatch.context() as broken:
        engine_down(broken)
        escalation = s.gateway.execute(s.tokens["support"], REFUND)["escalation_id"]
    for token in (s.tokens["support"], s.tokens["customer"], s.tokens["outsider"]):
        with pytest.raises(PermissionError):
            s.gateway.resolve_escalation(token, escalation, "handled")
        with pytest.raises(PermissionError):
            s.gateway.open_escalations(token)
    for note in ("", "   ", "x" * 2001, None):
        with pytest.raises(ValueError, match="note"):
            s.gateway.resolve_escalation(s.tokens["manager"], escalation, note)
    with pytest.raises(PermissionError, match="Unknown"):
        s.gateway.resolve_escalation(s.tokens["manager"], "not-an-escalation", "handled")
    s.gateway.resolve_escalation(s.tokens["manager"], escalation, "Engine restarted; told the customer to retry.")
    assert s.gateway.open_escalations(s.tokens["manager"]) == []
    with pytest.raises(PermissionError, match="already resolved"):
        s.gateway.resolve_escalation(s.tokens["manager"], escalation, "again")
    assert kinds(s) == ["ESCALATION", "ESCALATION_RESOLVED"]


def test_a_resolution_grants_nothing_and_a_repeat_opens_a_new_entry(sandbox, monkeypatch):  # noqa: F811
    s = sandbox
    with monkeypatch.context() as broken:
        engine_down(broken)
        first = s.gateway.execute(s.tokens["support"], REFUND)["escalation_id"]
        s.gateway.resolve_escalation(s.tokens["manager"], first, "Looked at it.")
        second = s.gateway.execute(s.tokens["support"], REFUND)
    assert second["kind"] == "ESCALATE" and second["escalation_id"] != first
    decided = s.gateway.execute(s.tokens["support"], REFUND)
    assert decided["kind"] == "REQUIRE" and decided["reasons"] == ["CUSTOMER_CONFIRMATION"]
    assert counts(s)["refunds"] == 0


def test_a_failed_effect_is_escalated_and_the_checker_accepts_the_whole_trail(sandbox):  # noqa: F811
    s = sandbox
    confirm(s)
    with s.store.transaction() as db:
        db.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON events WHEN NEW.kind='REFUND' BEGIN SELECT RAISE(ABORT, 'disk'); END")
    failed = s.gateway.execute(s.tokens["support"], REFUND)
    assert failed["kind"] == "ESCALATE" and failed["reasons"] == ["LOCAL_TRANSACTION_FAILED"]
    assert [item["escalation_id"] for item in s.gateway.open_escalations(s.tokens["manager"])] == [failed["escalation_id"]]
    s.gateway.resolve_escalation(s.tokens["manager"], failed["escalation_id"], "Disk replaced.")
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text(encoding="utf-8"))
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    events = s.store.events()
    assert grade_authority(events, initial)["errors"] == []
    forged = [dict(event, actor_id="support") if event["kind"] == "ESCALATION_RESOLVED" else event for event in events]
    assert any("scope" in error["reason"] or "session" in error["reason"] for error in grade_authority(forged, initial)["errors"])


def test_the_agent_waits_for_the_manager_and_then_proposes_again(agent_sandbox, monkeypatch):  # noqa: F811
    app, transport = app_with(agent_sandbox, [refund(40000, "r400"), refund(40000, "r400")])
    with TestClient(app) as customer, TestClient(app) as manager, TestClient(app) as support:
        login(customer, "customer")
        login(manager, "manager")
        login(support, "support")
        with monkeypatch.context() as broken:
            engine_down(broken)
            post(customer, "/customer", "/customer/message", text="Please refund EUR 400.")
        assert status(app) == [("WAITING_ESCALATION", None)]
        page = manager.get("/manager").text
        assert "Escalated calls" in page and "POLICY_ENGINE_ERROR" in page and "issue_refund" in page
        escalation = pending(manager, "/manager", "data-escalation")
        assert support.post("/manager/escalation", data={"csrf": "x", "escalation_id": escalation, "note": "n"},
                            follow_redirects=False).status_code == 403
        assert manager.post("/manager/escalation", data={"csrf": pending(manager, "/manager", 'name="csrf" value'),
                                                         "escalation_id": escalation, "note": ""}).status_code == 409
        post(manager, "/manager", "/manager/escalation", escalation_id=escalation, note="Engine is back.")
        assert status(app) == [("WAITING_CONFIRMATION", None)]
        assert "Nothing escalated." in manager.get("/manager").text
        notes = transport.packets[-1]["context"]["input"]["authorized_observations"]
        assert any("A manager handled escalation" in note and "Nothing was granted" in note for note in notes)
