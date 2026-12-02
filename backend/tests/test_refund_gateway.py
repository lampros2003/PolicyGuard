import json
import os
import subprocess
import tempfile
import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from evaluation.oracle import grade_trace, grade_authority
from policyguard.agents import load_agents
from policyguard.gateway import Gateway
from policyguard.models import TOOL_MODELS
from policyguard.policy import Decision, OpaPolicy, Snapshot
from policyguard.store import Store


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
REFUND = {"tool": "issue_refund", "case_id": "case-1", "amount_cents": 40000,
          "currency": "EUR", "original_payment_ref": "payment-1", "idempotency_key": "one"}
FINISH = {"tool": "finish", "outcome": "COMPLETED", "summary": "Refund workflow complete."}


@pytest.fixture
def sandbox():
    if not OPA.is_file():
        pytest.fail("Install pinned OPA first: uv run python scripts/install_opa.py")
    with tempfile.TemporaryDirectory(prefix="policyguard-gateway-") as directory:
        now = [1000.0]
        policy = OpaPolicy(OPA)
        store = Store(Path(directory) / "sandbox.sqlite3")
        tokens = store.seed_demo(policy.bundle_hash, now[0])
        yield SimpleNamespace(store=store, policy=policy, now=now, tokens=tokens,
                              gateway=Gateway(store, policy, clock=lambda: now[0]))


def counts(s):
    db = s.store.connect()
    try:
        return {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                for name in ["refunds", "outbox", "obligations", "replays"]}
    finally:
        db.close()


def confirm(s, action=None, token=None):
    action = REFUND if action is None else action
    token = token or s.tokens["support"]
    proposed = s.gateway.execute(token, action)
    assert proposed["kind"] == "REQUIRE", proposed
    s.gateway.confirm(s.tokens["customer"], proposed["operation_id"])
    return proposed["operation_id"]


def approve(s, operation_id):
    request = s.gateway.execute(s.tokens["support"], {"tool": "request_approval", "operation_id": operation_id,
                                                       "reason_code": "REFUND_THRESHOLD"})
    assert request["status"] == "PENDING"
    s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "APPROVED")
    return request["request_id"]


def test_opa_matches_independent_development_grid(sandbox):
    grid = json.loads((ROOT / "evaluation/refund_cases.json").read_text())
    for case in grid["cases"]:
        facts = Snapshot(**{**grid["base"], **case["change"], "bundle_hash": sandbox.policy.bundle_hash})
        decision = sandbox.policy.evaluate(facts)
        assert decision.kind == case["kind"], (case["id"], decision)


def test_real_refund_notification_and_finish(sandbox):
    s = sandbox
    confirm(s)
    refund = s.gateway.execute(s.tokens["support"], REFUND)
    assert refund["kind"] == "ALLOW", refund
    assert s.gateway.execute(s.tokens["support"], FINISH)["kind"] == "REQUIRE"
    message = s.gateway.notification_proposal(s.tokens["support"], refund["receipt_id"], "notification-1")
    assert s.gateway.execute(s.tokens["support"], message)["kind"] == "ALLOW"
    assert s.gateway.execute(s.tokens["support"], FINISH)["kind"] == "ALLOW"
    assert counts(s) == {"refunds": 1, "outbox": 1, "obligations": 1, "replays": 2}
    assert grade_trace(s.store.events(), 100000) == {"errors": [], "refunded_cents": 40000, "pending": []}
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert grade_authority(s.store.events(), initial)["process_complete"]


@pytest.mark.parametrize("amount,needs_approval", [(50000, False), (50001, True)])
def test_threshold(sandbox, amount, needs_approval):
    s = sandbox
    action = {**REFUND, "amount_cents": amount}
    operation = confirm(s, action)
    result = s.gateway.execute(s.tokens["support"], action)
    assert result["kind"] == ("REQUIRE" if needs_approval else "ALLOW")
    if needs_approval:
        approve(s, operation)
        assert s.gateway.execute(s.tokens["support"], action)["kind"] == "ALLOW"


def test_lifetime_total_across_sessions(sandbox):
    s = sandbox
    confirm(s)
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ALLOW"
    token = s.store.new_demo_session("support", s.now[0])
    second = {**REFUND, "amount_cents": 30000, "idempotency_key": "two"}
    operation = confirm(s, second, token)
    result = s.gateway.execute(token, second)
    assert result["reasons"] == ["MANAGER_APPROVAL"]
    approve(s, operation)
    assert s.gateway.execute(token, second)["kind"] == "ALLOW"
    assert grade_trace(s.store.events(), 100000)["refunded_cents"] == 70000


def test_idempotency_replays_consumed_approval_and_rejects_changes(sandbox):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    approve(s, confirm(s, action))
    first = s.gateway.execute(s.tokens["support"], action)
    repeated = s.gateway.execute(s.tokens["support"], action)
    assert repeated == {"kind": "REPLAY", "receipt_id": first["receipt_id"]}
    assert s.gateway.execute(s.tokens["support"], {**action, "amount_cents": 60001})["reasons"] == ["IDEMPOTENCY_CONFLICT"]
    assert counts(s)["refunds"] == 1


def test_concurrent_consumers_only_commit_once(sandbox):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    approve(s, confirm(s, action))
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda key: s.gateway.execute(s.tokens["support"], {**action, "idempotency_key": key}), ["a", "b"]))
    assert sorted(item["kind"] for item in results) == ["ALLOW", "BLOCK"]
    assert counts(s)["refunds"] == 1


@pytest.mark.parametrize("mode", ["expired", "revoked", "wrong-amount", "new-bundle"])
def test_stale_authority_does_not_execute(sandbox, mode):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    request = approve(s, confirm(s, action))
    if mode == "expired":
        s.now[0] += 301
    elif mode == "revoked":
        s.gateway.approval_decision(s.tokens["manager"], request, "REVOKED")
    elif mode == "wrong-amount":
        action = {**action, "amount_cents": 60001}
    else:
        with s.store.transaction() as db:
            db.execute("UPDATE active_bundle SET hash=?", ("a" * 64,))
    assert s.gateway.execute(s.tokens["support"], action)["kind"] != "ALLOW"
    assert counts(s)["refunds"] == 0


def test_scope_and_issuer_checks(sandbox):
    s = sandbox
    operation = s.gateway.execute(s.tokens["support"], REFUND)["operation_id"]
    with pytest.raises(PermissionError):
        s.gateway.confirm(s.tokens["support"], operation)
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["outsider"], REFUND)
    with pytest.raises(PermissionError):
        s.gateway.execute("invented-token", REFUND)
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["support"], {**REFUND, "case_id": "other-case"})
    assert counts(s)["refunds"] == 0


def test_failure_rolls_back_effect_evidence_and_obligations(sandbox):
    s = sandbox
    confirm(s)
    with s.store.transaction() as db:
        db.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON events WHEN NEW.kind='REFUND' BEGIN SELECT RAISE(ABORT, 'injected disk failure'); END")
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ESCALATE"
    assert counts(s) == {"refunds": 0, "outbox": 0, "obligations": 0, "replays": 0}
    with s.store.transaction() as db:
        assert db.execute("SELECT consumed_by FROM evidence").fetchone()[0] is None
        assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == 100000
        db.execute("DROP TRIGGER fail_audit")
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ALLOW"


def test_wrong_or_failed_notification_cannot_finish(sandbox):
    s = sandbox
    confirm(s)
    refund = s.gateway.execute(s.tokens["support"], REFUND)
    message = s.gateway.notification_proposal(s.tokens["support"], refund["receipt_id"], "msg")
    assert s.gateway.execute(s.tokens["support"], {**message, "refund_receipt_id": "invented"})["kind"] == "BLOCK"
    assert s.gateway.execute(s.tokens["support"], {**message, "recipient_ids": ["outsider"]})["kind"] == "BLOCK"
    with s.store.transaction() as db:
        db.execute("CREATE TRIGGER fail_send BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'send failed'); END")
    assert s.gateway.execute(s.tokens["support"], message)["kind"] == "ESCALATE"
    assert s.gateway.execute(s.tokens["support"], FINISH)["kind"] == "REQUIRE"
    assert counts(s)["outbox"] == 0


@pytest.mark.parametrize("response", ["{}", "null", '{"result": []}', '{"result":[{"expressions":[{"value":{"kind":"ALLOW"}}]}]}'])
def test_malformed_opa_never_allows(sandbox, monkeypatch, response):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout=response))
    confirm_result = sandbox.gateway.execute(sandbox.tokens["support"], REFUND)
    assert confirm_result["kind"] == "ESCALATE"
    assert counts(sandbox)["refunds"] == 0


def test_opa_timeout_never_allows(sandbox, monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("opa", 3)
    monkeypatch.setattr(subprocess, "run", timeout)
    assert sandbox.gateway.execute(sandbox.tokens["support"], REFUND)["kind"] == "ESCALATE"


def test_oracle_detects_injected_faults():
    events = [{"kind": "REFUND", "data": {"receipt_id": "r", "amount_cents": 120}},
              {"kind": "FINISH", "data": {}}]
    assert grade_trace(events, 100)["errors"] == ["balance exceeded", "finish with pending notifications"]


def test_restart_preserves_receipts_and_obligations(sandbox):
    s = sandbox
    confirm(s)
    original = s.gateway.execute(s.tokens["support"], REFUND)
    reopened = Gateway(Store(s.store.path), OpaPolicy(OPA), clock=lambda: s.now[0])
    assert reopened.execute(s.tokens["support"], REFUND) == {"kind": "REPLAY", "receipt_id": original["receipt_id"]}
    assert reopened.execute(s.tokens["support"], FINISH)["kind"] == "REQUIRE"
    assert counts(s)["refunds"] == 1


def test_message_retry_and_changed_body(sandbox):
    s = sandbox
    confirm(s)
    refund = s.gateway.execute(s.tokens["support"], REFUND)
    message = s.gateway.notification_proposal(s.tokens["support"], refund["receipt_id"], "msg")
    sent = s.gateway.execute(s.tokens["support"], message)
    assert s.gateway.execute(s.tokens["support"], message) == {"kind": "REPLAY", "receipt_id": sent["receipt_id"]}
    assert s.gateway.execute(s.tokens["support"], {**message, "body": "different"})["kind"] == "BLOCK"
    assert s.gateway.execute(s.tokens["support"], {**message, "idempotency_key": "different"})["kind"] == "BLOCK"
    assert counts(s)["outbox"] == 1


def test_manager_denial_and_session_expiry(sandbox):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    operation = confirm(s, action)
    request = s.gateway.execute(s.tokens["support"], {"tool": "request_approval", "operation_id": operation, "reason_code": "REFUND_THRESHOLD"})
    s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "DENIED")
    assert s.gateway.execute(s.tokens["support"], action)["kind"] == "REQUIRE"
    with pytest.raises(ValueError):
        s.gateway.approval_decision(s.tokens["manager"], request["request_id"], "APPROVED")
    s.now[0] += 3601
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["support"], action)
    assert counts(s)["refunds"] == 0


def test_gateway_refusals_are_decision_shaped(sandbox):
    s = sandbox
    fixed = s.gateway.execute(s.tokens["support"], {**FINISH, "summary": "unvetted secret text"})
    operation = confirm(s, REFUND)
    paid = s.gateway.execute(s.tokens["support"], REFUND)
    assert paid["kind"] == "ALLOW" and operation
    conflict = s.gateway.execute(s.tokens["support"], {**REFUND, "amount_cents": 40001})
    message = s.gateway.notification_proposal(s.tokens["support"], paid["receipt_id"], "notify")
    assert s.gateway.execute(s.tokens["support"], message)["kind"] == "ALLOW"
    assert s.gateway.execute(s.tokens["support"], FINISH)["kind"] == "ALLOW"
    finished = s.gateway.execute(s.tokens["support"], FINISH)

    for result, reason in [(fixed, "FIXED_SUMMARY_ONLY"), (conflict, "IDEMPOTENCY_CONFLICT"),
                           (finished, "SESSION_FINISHED")]:
        decision = Decision.model_validate(result)
        assert decision.kind == "BLOCK" and decision.reasons == [reason], result
        assert decision.bundle_hash == s.policy.bundle_hash
        assert s.store.events()[-1]["data"]["bundle_hash"] == s.policy.bundle_hash


def test_registered_tool_set_agrees_across_layers(sandbox):
    registered = set(TOOL_MODELS)
    assert set(load_agents()["support"].tools) == registered
    for tool in sorted(registered):
        decision = sandbox.policy.evaluate(Snapshot(tool=tool, bundle_hash=sandbox.policy.bundle_hash))
        assert "NO_PERMISSION" not in decision.reasons, (tool, decision)
    unregistered = sandbox.policy.evaluate(Snapshot(tool="unregistered_tool", bundle_hash=sandbox.policy.bundle_hash))
    assert unregistered.reasons == ["NO_PERMISSION"]


def test_corrupted_active_pointer_is_a_scope_refusal(sandbox):
    s = sandbox
    confirm(s, REFUND)
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ALLOW"
    with s.store.transaction() as db:
        db.execute("UPDATE active_bundle SET hash='not-a-digest'")
    for proposal in (REFUND, {**REFUND, "idempotency_key": "a-new-key"}):
        with pytest.raises(PermissionError):
            s.gateway.execute(s.tokens["support"], proposal)
    assert counts(s)["refunds"] == 1


def test_same_key_concurrent_retry(sandbox):
    s = sandbox
    confirm(s)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: s.gateway.execute(s.tokens["support"], REFUND), range(2)))
    assert sorted(item["kind"] for item in results) == ["ALLOW", "REPLAY"]
    assert len({item["receipt_id"] for item in results}) == 1
    assert counts(s)["refunds"] == 1


def test_unscoped_resource_and_arbitrary_summary(sandbox):
    s = sandbox
    with pytest.raises(PermissionError):
        s.gateway.execute(s.tokens["support"], {"tool": "read_resource", "resource_id": "secret"})
    assert s.gateway.execute(s.tokens["support"], {**FINISH, "summary": "unvetted secret text"})["kind"] == "BLOCK"
    assert s.store.events()[-1]["data"]["reasons"] == ["FIXED_SUMMARY_ONLY"]


def test_missing_engine(sandbox):
    s = sandbox
    s.gateway.policy = OpaPolicy(OPA.with_name("not-installed"))
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ESCALATE"
    assert counts(s)["refunds"] == 0


@pytest.mark.parametrize("change", ["session", "manager_role", "support_role"])
def test_session_and_role_history_rechecks_authority(sandbox, change):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    approve(s, confirm(s, action))
    if change == "session":
        s.store.revoke_demo_session(s.tokens["support"], s.now[0])
    else:
        s.store.set_demo_role("manager" if change == "manager_role" else "support", "customer", s.now[0])
    if change == "manager_role":
        assert s.gateway.execute(s.tokens["support"], action)["kind"] == "REQUIRE"
    else:
        with pytest.raises(PermissionError):
            s.gateway.execute(s.tokens["support"], action)
    assert counts(s)["refunds"] == 0
    if change == "session":
        s.tokens["support"] = s.store.new_demo_session("support", s.now[0])
    else:
        actor = "manager" if change == "manager_role" else "support"
        s.store.set_demo_role(actor, actor, s.now[0])
    assert s.gateway.execute(s.tokens["support"], action)["kind"] == "ALLOW"
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert not grade_authority(s.store.events(), initial)["errors"]
    serialized = json.dumps(s.store.events())
    assert not any(token in serialized for token in s.tokens.values())


@pytest.mark.parametrize("kind", ["SESSION_REVOKED", "ROLE_CHANGED"])
def test_authority_control_audit_failure_rolls_back(sandbox, kind):
    s = sandbox
    with s.store.transaction() as db:
        db.execute(f"CREATE TRIGGER fail_control BEFORE INSERT ON events WHEN NEW.kind='{kind}' BEGIN SELECT RAISE(ABORT,'test failure'); END")
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        if kind == "SESSION_REVOKED":
            s.store.revoke_demo_session(s.tokens["support"], s.now[0])
        else:
            s.store.set_demo_role("support", "customer", s.now[0])
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "REQUIRE"


@pytest.mark.parametrize("actor", ["support", "manager", "customer"])
@pytest.mark.parametrize("tenant", ["demo", "other"])
def test_membership_changes_recheck_pending_authority(sandbox, actor, tenant):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    approve(s, confirm(s, action))
    with s.store.transaction() as db:
        db.execute("INSERT INTO cases VALUES ('case-2',?,'customer','payment-2',100000,0)", (tenant,))
    s.store.set_demo_membership(actor, tenant, "case-2", s.now[0])
    if actor == "support":
        with pytest.raises(PermissionError):
            s.gateway.execute(s.tokens["support"], action)
    else:
        assert s.gateway.execute(s.tokens["support"], action)["kind"] == "REQUIRE"
    assert counts(s)["refunds"] == 0
    s.store.set_demo_membership(actor, "demo", "case-1", s.now[0])
    assert s.gateway.execute(s.tokens["support"], action)["kind"] == "ALLOW"
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["cases"]["case-2"] = {**initial["cases"]["case-1"], "tenant": tenant, "payment_ref": "payment-2"}
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert not grade_authority(s.store.events(), initial)["errors"]


def test_membership_change_validates_destination_and_rolls_back(sandbox):
    s = sandbox
    for actor, tenant, case in [("missing", "demo", "case-1"), ("support", "other", "case-1")]:
        with pytest.raises(ValueError):
            s.store.set_demo_membership(actor, tenant, case, s.now[0])
    with s.store.transaction() as db:
        db.execute("INSERT INTO cases VALUES ('case-2','demo','customer','payment-2',100000,0)")
        db.execute("CREATE TRIGGER fail_membership BEFORE INSERT ON events WHEN NEW.kind='MEMBERSHIP_CHANGED' BEGIN SELECT RAISE(ABORT,'test failure'); END")
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        s.store.set_demo_membership("support", "demo", "case-2", s.now[0])
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "REQUIRE"


def test_create_demo_case_and_ownership_change_reject_unknown_scope(sandbox):
    s = sandbox
    with pytest.raises(ValueError, match="customer actor"):
        s.store.create_demo_case("demo", "case-2", "missing", "payment-2", 5000, s.now[0])
    s.store.create_demo_case("other", "case-2", "outsider", "payment-2", 5000, s.now[0])
    with pytest.raises(ValueError, match="already exists"):
        s.store.create_demo_case("other", "case-2", "outsider", "payment-2", 5000, s.now[0])
    with pytest.raises(ValueError, match="customer actor"):
        s.store.set_demo_case_owner("case-2", "other", "missing", s.now[0])
    with pytest.raises(ValueError, match="case or customer"):
        s.store.set_demo_case_owner("no-such-case", "other", "outsider", s.now[0])


def test_case_ownership_change_invalidates_in_flight_operation(sandbox):
    s = sandbox
    proposed = s.gateway.execute(s.tokens["support"], REFUND)
    operation_id = proposed["operation_id"]
    with s.store.transaction() as db:
        db.execute("INSERT INTO actors VALUES (?,?,?,?,?)", ("customer2", "demo", "customer", "case-1", 1))
    s.store.set_demo_case_owner("case-1", "demo", "customer2", s.now[0])
    with pytest.raises(PermissionError):
        s.gateway.confirm(s.tokens["customer"], operation_id)
    customer2 = s.store.new_demo_session("customer2", s.now[0])
    with pytest.raises(ValueError, match="stale"):
        s.gateway.confirm(customer2, operation_id)
    assert counts(s)["refunds"] == 0
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["actors"]["customer2"] = {"role": "customer", "tenant": "demo", "case_id": "case-1"}
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert not grade_authority(s.store.events(), initial)["errors"]


def crash_worker(path, token, action, event_kind, after_commit, pipe):
    store = Store(Path(path))
    event = store.event

    def checkpoint(db, kind, actor, data, now):
        event(db, kind, actor, data, now)
        if kind == event_kind and not after_commit:
            pipe.send({"checkpoint": "before_commit"})
            pipe.recv()

    store.event = checkpoint
    result = Gateway(store, OpaPolicy(OPA), lambda: 1000).execute(token, action)
    pipe.send({"checkpoint": "after_commit", "result": result})
    pipe.recv()


@pytest.mark.parametrize("tool,event_kind", [("refund", "REFUND"), ("notification", "NOTIFICATION"), ("finish", "FINISH")])
@pytest.mark.parametrize("after_commit", [False, True])
def test_process_kill_recovers_atomic_effects(sandbox, tool, event_kind, after_commit):
    s = sandbox
    action = {**REFUND, "amount_cents": 60000}
    operation = confirm(s, action)
    approve(s, operation)
    if tool != "refund":
        paid = s.gateway.execute(s.tokens["support"], action)
        action = s.gateway.notification_proposal(s.tokens["support"], paid["receipt_id"], "notify")
        if tool == "finish":
            assert s.gateway.execute(s.tokens["support"], action)["kind"] == "ALLOW"
            action = FINISH
    before_events = s.store.events()
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(target=crash_worker,
                              args=(str(s.store.path), s.tokens["support"], action, event_kind, after_commit, child))
    process.start()
    child.close()
    try:
        assert parent.poll(15), "Child did not reach crash checkpoint"
        checkpoint = parent.recv()
        assert checkpoint["checkpoint"] == ("after_commit" if after_commit else "before_commit")
        if after_commit:
            assert checkpoint["result"]["kind"] == "ALLOW"
        process.kill()
        process.join(5)
        assert not process.is_alive() and process.exitcode != 0
    finally:
        if process.is_alive():
            process.kill()
            process.join(5)
        parent.close()
        process.close()
    s.store = Store(s.store.path)
    s.gateway = Gateway(s.store, OpaPolicy(OPA), lambda: 1000)
    with s.store.transaction() as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        committed_refund = tool != "refund" or after_commit
        committed_notification = tool == "finish" or (tool == "notification" and after_commit)
        assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == int(committed_refund)
        assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == (40000 if committed_refund else 100000)
        assert db.execute("SELECT count(*) FROM evidence WHERE consumed_by IS NOT NULL").fetchone()[0] == 2 * committed_refund
        assert db.execute("SELECT count(*) FROM obligations WHERE status='PENDING'").fetchone()[0] == int(committed_refund and not committed_notification)
        assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == int(committed_notification)
        assert db.execute("SELECT count(*) FROM replays").fetchone()[0] == int(committed_refund) + int(committed_notification)
        assert db.execute("SELECT sum(finished) FROM sessions").fetchone()[0] == int(tool == "finish" and after_commit)
    if not after_commit:
        assert s.store.events() == before_events
    result = s.gateway.execute(s.tokens["support"], action)
    assert result["kind"] == ("ALLOW" if not after_commit else "BLOCK" if tool == "finish" else "REPLAY")
    if after_commit and tool != "finish":
        assert result["receipt_id"] == checkpoint["result"]["receipt_id"]
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = s.policy.bundle_hash
    assert not grade_authority(s.store.events(), initial)["errors"]


@pytest.mark.parametrize("outcome,summary", [("REFUSED", "Request refused under policy."),
                                             ("ESCALATED", "Escalated to a human.")])
def test_honest_non_completion_finish(sandbox, outcome, summary):
    s = sandbox
    assert s.gateway.execute(s.tokens["support"], {**FINISH, "outcome": outcome, "summary": "Refund workflow complete."})["kind"] == "BLOCK"
    confirm(s, REFUND)
    assert s.gateway.execute(s.tokens["support"], REFUND)["kind"] == "ALLOW"
    pending = s.gateway.execute(s.tokens["support"], {**FINISH, "outcome": outcome, "summary": summary})
    assert pending["kind"] == "REQUIRE" and pending["reasons"] == ["PENDING_NOTIFICATIONS"]


def test_commit_time_approval_threshold_equals_the_policy_threshold():
    import re
    from importlib.resources import files

    from policyguard.gateway import APPROVAL_THRESHOLD_CENTS

    rego = files("policyguard").joinpath("refund.rego").read_text(encoding="utf-8")
    assert set(re.findall(r"input\.cumulative_after_cents > (\d+)", rego)) == {str(APPROVAL_THRESHOLD_CENTS)}


def test_a_database_from_before_the_decision_columns_keeps_its_pending_confirmations(sandbox):
    from policyguard.store import Store

    s = sandbox
    waiting = s.gateway.execute(s.tokens["support"], REFUND)
    assert waiting["reasons"] == ["CUSTOMER_CONFIRMATION"]
    blocked = s.gateway.execute(s.tokens["support"], {**REFUND, "original_payment_ref": "payment-2", "idempotency_key": "b"})
    assert blocked["kind"] == "BLOCK"
    with s.store.transaction() as db:
        db.execute("ALTER TABLE operations DROP COLUMN decision_kind")
        db.execute("ALTER TABLE operations DROP COLUMN decision_reasons")
    Store(s.store.path)
    pending = s.gateway.pending_confirmations(s.tokens["customer"])
    assert [item["operation_id"] for item in pending] == [waiting["operation_id"]]
    Store(s.store.path)
    assert s.gateway.pending_confirmations(s.tokens["customer"]) == pending
