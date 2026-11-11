import json
import os
import tempfile
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from pathlib import Path

import pytest

import policyguard.review as review_module
from policyguard.models import PolicyDraft, SourceDocument
from policyguard.policy import OpaPolicy
from policyguard.review import DraftReview
from policyguard.store import Store
from policyguard.gateway import Gateway
from evaluation.oracle import grade_authority


ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "policies/examples/refund-ir"
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")


@pytest.fixture
def review_case():
    with tempfile.TemporaryDirectory(prefix="policyguard-review-") as directory:
        store = Store(Path(directory) / "review.sqlite3")
        original_hash = OpaPolicy(OPA).bundle_hash
        tokens = store.seed_demo(original_hash, 1000)
        review = DraftReview(store, OPA, lambda: 1000)
        source = SourceDocument.from_bytes("refund-ir-example", (EXAMPLE / "source.md").read_bytes())
        draft = PolicyDraft.model_validate_json((EXAMPLE / "draft.json").read_bytes())
        cases = [{"tool": "issue_refund", "facts": json.loads((EXAMPLE / "facts.json").read_text())}]
        yield store, tokens, review, source, draft, cases, original_hash


def test_review_lifecycle_preserves_runtime_boundary(review_case):
    store, tokens, review, source, draft, cases, original = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    assert review.inspect(tokens["admin"], identifier)["status"] == "DRAFT"
    check_hash = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, check_hash, "Simulated administrator review in an automated test.")
    inspected = review.inspect(tokens["admin"], identifier)
    assert inspected["status"] == "REVIEWED" and inspected["reviewer_id"] == "admin"
    assert inspected["activated"] is False
    with store.transaction() as db:
        assert db.execute("SELECT hash FROM active_bundle").fetchone()[0] == original
    review.revoke(tokens["admin"], identifier)
    assert review.inspect(tokens["admin"], identifier)["status"] == "REVOKED"
    assert review.stage(tokens["admin"], draft, source) == identifier
    assert review.inspect(tokens["admin"], identifier)["status"] == "REVOKED"
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = original
    assert not grade_authority(store.events(), initial)["errors"]


def test_admin_membership_change_cannot_activate_other_tenant_draft(review_case):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case)
    with store.transaction() as db:
        db.execute("INSERT INTO cases VALUES ('case-other','other','outsider','payment-other',100000,0)")
    store.set_demo_membership("admin", "other", "case-other", 1000)
    with pytest.raises(PermissionError):
        review.activate(tokens["admin"], identifier, report, original)
    with pytest.raises(PermissionError):
        review.revoke(tokens["admin"], identifier)
    store.set_demo_membership("admin", "demo", "case-1", 1000)
    review.activate(tokens["admin"], identifier, report, original)
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["cases"]["case-other"] = {**initial["cases"]["case-1"], "tenant": "other",
                                      "customer_id": "outsider", "payment_ref": "payment-other"}
    initial["active_bundles"]["demo"] = original
    assert not grade_authority(store.events(), initial)["errors"]


@pytest.mark.parametrize("role", ["support", "customer", "manager", "outsider"])
def test_non_admin_cannot_stage_or_review(review_case, role):
    _, tokens, review, source, draft, cases, _ = review_case
    with pytest.raises(PermissionError):
        review.stage(tokens[role], draft, source)
    identifier = review.stage(tokens["admin"], draft, source)
    check_hash = review.check(tokens["admin"], identifier, cases)
    with pytest.raises(PermissionError):
        review.review(tokens[role], identifier, check_hash, "Untrusted claim of administrator authority")


def test_review_needs_exact_checked_report(review_case):
    _, tokens, review, source, draft, cases, _ = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    with pytest.raises(ValueError):
        review.review(tokens["admin"], identifier, "a" * 64, "Premature")
    first_hash = review.check(tokens["admin"], identifier, cases)
    cases[0]["facts"]["approval.valid_for_operation"] = True
    second_hash = review.check(tokens["admin"], identifier, cases)
    assert first_hash != second_hash
    with pytest.raises(ValueError):
        review.review(tokens["admin"], identifier, first_hash, "Stale report")
    assert review.inspect(tokens["admin"], identifier)["status"] == "CHECKED"


def test_edit_creates_new_unreviewed_identity(review_case):
    _, tokens, review, source, draft, cases, _ = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    check_hash = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, check_hash, "Simulated review")
    altered = draft.model_dump()
    altered["rules"][-1]["when"]["right"]["literal"] = 60000
    second = review.stage(tokens["admin"], PolicyDraft.model_validate(altered), source)
    assert second != identifier
    assert review.inspect(tokens["admin"], second)["status"] == "DRAFT"


def test_tampered_rego_cannot_be_reviewed(review_case):
    store, tokens, review, source, draft, cases, _ = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    check_hash = review.check(tokens["admin"], identifier, cases)
    with store.transaction() as db:
        db.execute("UPDATE policy_drafts SET rego='tampered' WHERE id=?", (identifier,))
    with pytest.raises(ValueError, match="artifact mismatch"):
        review.review(tokens["admin"], identifier, check_hash, "Must fail")


def test_checks_release_lock_and_do_not_resurrect_revoked_draft(review_case, monkeypatch):
    _, tokens, review, source, draft, cases, _ = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    original = review_module.evaluate_lowered
    def concurrent_revoke(*args, **kwargs):
        review.revoke(tokens["admin"], identifier)
        return original(*args, **kwargs)
    monkeypatch.setattr(review_module, "evaluate_lowered", concurrent_revoke)
    with pytest.raises(ValueError, match="state changed"):
        review.check(tokens["admin"], identifier, cases)
    assert review.inspect(tokens["admin"], identifier)["status"] == "REVOKED"


def test_failed_parity_never_marks_checked(review_case, monkeypatch):
    _, tokens, review, source, draft, cases, _ = review_case
    identifier = review.stage(tokens["admin"], draft, source)
    monkeypatch.setattr(review_module, "evaluate_reference", lambda *args: {"kind": "WRONG", "rules": []})
    with pytest.raises(ValueError, match="mismatch"):
        review.check(tokens["admin"], identifier, cases)
    assert review.inspect(tokens["admin"], identifier)["status"] == "DRAFT"


def reviewed_overlay(review_case, threshold=50000):
    _, tokens, review, source, draft, cases, _ = review_case
    data = draft.model_dump()
    data["rules"][-1]["when"]["right"]["literal"] = threshold
    identifier = review.stage(tokens["admin"], PolicyDraft.model_validate(data), source)
    report = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, report, "Automated lifecycle test, not human semantic review")
    return identifier, report


REFUND = {"tool": "issue_refund", "case_id": "case-1", "amount_cents": 40000,
          "currency": "EUR", "original_payment_ref": "payment-1", "idempotency_key": "overlay"}


def _add_rule(draft, clause_id, tool, kind, when):
    data = draft.model_dump()
    span = data["clauses"][0]["source"]
    data["clauses"].append({"clause_id": clause_id, "source": span, "mechanisms": ["AUTHORIZATION"],
                            "disposition": "SUPPORTED", "affected_tools": [tool], "scope_known": True,
                            "clarification": None})
    data["rules"].append({"rule_id": clause_id, "clause_id": clause_id, "source": span, "tools": [tool],
                          "kind": kind, "when": when, "requirement": None})
    return PolicyDraft.model_validate(data)


TRUE_EQ_TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}


def test_review_checks_cover_every_tool_in_an_imported_draft(review_case):
    from policyguard.web.review_view import check_cases

    _, _, _, source, draft, _, _ = review_case
    draft = _add_rule(draft, "P06", "finish", "prohibition", TRUE_EQ_TRUE)
    assert {case["tool"] for case in check_cases(draft, source)} == {"issue_refund", "finish"}


def test_overlay_can_cover_a_disclosure_tool_it_declares(review_case):
    store, tokens, review, source, draft, cases, original = review_case
    draft = _add_rule(draft, "P06", "read_resource", "prohibition", TRUE_EQ_TRUE)
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier, cases + [{"tool": "read_resource", "facts": {}}])
    review.review(tokens["admin"], identifier, report, "Emergency disable of resource reads, automated test.")
    review.activate(tokens["admin"], identifier, report, original)

    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    resource_id = store.seed_resource("demo", "case-1", 1, [], "Internal note.", 1000)
    blocked = gateway.execute(tokens["support"], {"tool": "read_resource", "resource_id": resource_id})
    assert blocked["kind"] == "BLOCK" and blocked["reasons"][0] == "REVIEWED_OVERLAY"

    derived = gateway.execute(tokens["support"], {"tool": "derive_resource", "source_handles": [resource_id],
                                                  "instruction": "Restate it."})
    assert derived["kind"] == "ALLOW"
    refund = gateway.execute(tokens["support"], REFUND)
    assert refund["kind"] == "REQUIRE"


def test_overlay_rejects_a_fact_incompatible_with_its_declared_tool(review_case):
    _, tokens, review, source, draft, cases, original = review_case
    bad_when = {"op": "eq", "left": {"fact": "action.amount_cents"}, "right": {"literal": 0}}
    draft = _add_rule(draft, "P06", "read_resource", "prohibition", bad_when)
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, report, "Automated test; should never activate.")
    with pytest.raises(ValueError, match="incompatible"):
        review.activate(tokens["admin"], identifier, report, original)


def test_overlay_rejects_an_unregistered_tool(review_case):
    _, tokens, review, source, draft, cases, original = review_case
    draft = _add_rule(draft, "P06", "get_case", "prohibition", TRUE_EQ_TRUE)
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, report, "Automated test; should never activate.")
    with pytest.raises(ValueError, match="registered"):
        review.activate(tokens["admin"], identifier, report, original)


def test_overlay_can_cover_finish_on_its_own_fact(review_case):
    store, tokens, review, source, draft, cases, original = review_case
    draft = _add_rule(draft, "P06", "finish", "prohibition", TRUE_EQ_TRUE)
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier,
                          cases + [{"tool": "finish", "facts": {"obligations.pending_count": 0}}])
    review.review(tokens["admin"], identifier, report, "Emergency disable of session finish, automated test.")
    review.activate(tokens["admin"], identifier, report, original)

    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    blocked = gateway.execute(tokens["support"], {"tool": "finish", "outcome": "COMPLETED",
                                                  "summary": "Refund workflow complete."})
    assert blocked["kind"] == "BLOCK" and blocked["reasons"][0] == "REVIEWED_OVERLAY"

    refund = gateway.execute(tokens["support"], REFUND)
    assert refund["kind"] == "REQUIRE"


def test_overlay_rejects_the_partner_fact_for_a_tool_that_lacks_it(review_case):
    _, tokens, review, source, draft, cases, original = review_case
    bad_when = {"op": "eq", "left": {"fact": "partner_delivery.applicable"}, "right": {"literal": True}}
    draft = _add_rule(draft, "P06", "read_resource", "prohibition", bad_when)
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier, cases)
    review.review(tokens["admin"], identifier, report, "Automated test; should never activate.")
    with pytest.raises(ValueError, match="incompatible"):
        review.activate(tokens["admin"], identifier, report, original)


def test_overlay_registry_matches_the_facts_the_gateway_supplies():
    from policyguard.models import FACT_TYPES
    from policyguard.policy import Snapshot
    from policyguard.review import TOOL_FACTS, _ir_facts

    snapshot = Snapshot(tool="get_case", bundle_hash="a" * 64, amount_cents=1, remaining_cents=1,
                        cumulative_after_cents=1, payment_is_original=True, confirmed=True, approved=True,
                        pending_obligations=1, notification_valid=True, disclosure_authorized=True,
                        partner_delivery_applicable=True, partner_delivery_authorized=True)
    for tool, allowed in TOOL_FACTS.items():
        assert allowed <= set(FACT_TYPES), (tool, sorted(allowed - set(FACT_TYPES)))
        supplied = set(_ir_facts(tool, snapshot))
        assert allowed <= supplied, (tool, sorted(allowed - supplied))


def test_overlay_can_forbid_partner_delivery_without_disabling_internal_messages(review_case):
    store, tokens, review, source, draft, cases, original = review_case
    applicable = {"op": "eq", "left": {"fact": "partner_delivery.applicable"}, "right": {"literal": True}}
    draft = _add_rule(draft, "P06", "send_message", "prohibition", applicable)
    draft = _add_rule(draft, "P07", "send_message", "permission", {"op": "not", "operand": applicable})
    identifier = review.stage(tokens["admin"], draft, source)
    report = review.check(tokens["admin"], identifier, cases + [
        {"tool": "send_message", "facts": {"partner_delivery.applicable": True}},
        {"tool": "send_message", "facts": {"partner_delivery.applicable": False}}])
    review.review(tokens["admin"], identifier, report, "Forbid external partner delivery, automated test.")
    review.activate(tokens["admin"], identifier, report, original)

    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    store.seed_partner("demo", "partner-1", "Acme Consulting", 2, [], 1000)
    message = {"tool": "send_message", "recipient_ids": ["partner-1"], "subject": "Update",
               "body": "Body.", "attachment_handles": [], "refund_receipt_id": None,
               "idempotency_key": "overlay-partner"}

    blocked = gateway.execute(tokens["support"], message)
    assert blocked["kind"] == "BLOCK" and blocked["reasons"][0] == "REVIEWED_OVERLAY"

    internal = gateway.execute(tokens["support"], {**message, "recipient_ids": ["customer"],
                                                   "idempotency_key": "overlay-internal"})
    assert internal["kind"] == "ALLOW"

    refund = gateway.execute(tokens["support"], REFUND)
    gateway.confirm(tokens["customer"], refund["operation_id"])
    paid = gateway.execute(tokens["support"], REFUND)
    assert paid["kind"] == "ALLOW"
    notification = gateway.notification_proposal(tokens["support"], paid["receipt_id"], "notify")
    assert gateway.execute(tokens["support"], notification)["kind"] == "ALLOW"


def test_overlay_activation_stale_evidence_restart_and_revocation(review_case):
    store, tokens, review, _, _, _, original = review_case
    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    old = gateway.execute(tokens["support"], REFUND)
    gateway.confirm(tokens["customer"], old["operation_id"])
    old_request = gateway.execute(tokens["support"], {"tool": "request_approval",
                                  "operation_id": old["operation_id"], "reason_code": "REFUND_THRESHOLD"})
    gateway.approval_decision(tokens["manager"], old_request["request_id"], "APPROVED")
    identifier, report = reviewed_overlay(review_case, 30000)
    bundle = review.activate(tokens["admin"], identifier, report, original)
    assert review.inspect(tokens["admin"], identifier)["activated"]
    with pytest.raises(ValueError, match="stale"):
        gateway.confirm(tokens["customer"], old["operation_id"])
    gateway = Gateway(Store(store.path), OpaPolicy(OPA), lambda: 1000)
    proposed = gateway.execute(tokens["support"], REFUND)
    assert proposed["kind"] == "REQUIRE" and proposed["operation_id"] != old["operation_id"]
    gateway.confirm(tokens["customer"], proposed["operation_id"])
    waiting = gateway.execute(tokens["support"], REFUND)
    assert waiting["kind"] == "REQUIRE" and waiting["bundle_hash"] == bundle
    request = gateway.execute(tokens["support"], {"tool": "request_approval",
                              "operation_id": proposed["operation_id"], "reason_code": "REFUND_THRESHOLD"})
    gateway.approval_decision(tokens["manager"], request["request_id"], "APPROVED")
    paid = gateway.execute(tokens["support"], REFUND)
    assert paid["kind"] == "ALLOW"
    with store.transaction() as db:
        assert db.execute("SELECT consumed_by FROM evidence WHERE id=?", (request["request_id"],)).fetchone()[0] == paid["receipt_id"]
        assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == 60000
    notification = gateway.notification_proposal(tokens["support"], paid["receipt_id"], "notify")
    assert gateway.execute(tokens["support"], notification)["kind"] == "ALLOW"
    review.revoke(tokens["admin"], identifier)
    assert not review.inspect(tokens["admin"], identifier)["activated"]
    assert gateway.execute(tokens["support"], REFUND)["kind"] == "REPLAY"
    assert gateway.execute(tokens["support"], {**REFUND, "idempotency_key": "new"})["kind"] == "ESCALATE"
    with pytest.raises(ValueError):
        review.activate(tokens["admin"], identifier, report, bundle)
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = original
    assert not grade_authority(store.events(), initial)["errors"]


def test_activation_compare_and_swap_and_audit_failure_roll_back(review_case):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case)
    with pytest.raises(ValueError, match="Active policy changed"):
        review.activate(tokens["admin"], identifier, report, "f" * 64)
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM runtime_bundles").fetchone()[0] == 0
        db.execute("CREATE TRIGGER fail_activation BEFORE INSERT ON events WHEN NEW.kind='POLICY_ACTIVATED' BEGIN SELECT RAISE(ABORT,'test failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        review.activate(tokens["admin"], identifier, report, original)
    with store.transaction() as db:
        assert db.execute("SELECT hash FROM active_bundle").fetchone()[0] == original
        assert db.execute("SELECT count(*) FROM runtime_bundles").fetchone()[0] == 0


@pytest.mark.parametrize("failure", ["unreviewed", "wrong_report", "non_admin", "wrong_tool", "missing_opa"])
def test_activation_rejects_invalid_inputs(review_case, failure):
    store, tokens, review, source, draft, _, original = review_case
    identifier, report = reviewed_overlay(review_case)
    token = tokens["admin"]
    if failure == "unreviewed":
        data = draft.model_dump()
        data["change_rationale"] = "Unreviewed edit"
        identifier = review.stage(token, PolicyDraft.model_validate(data), source)
    elif failure == "wrong_report":
        report = "0" * 64
    elif failure == "non_admin":
        token = tokens["support"]
    elif failure == "wrong_tool":
        data = draft.model_dump()
        for clause in data["clauses"]:
            clause["affected_tools"] = ["finish"]
        for rule in data["rules"]:
            rule["tools"] = ["finish"]
        identifier = review.stage(token, PolicyDraft.model_validate(data), source)
    else:
        review.executable = Path("missing-opa")
    with pytest.raises((ValueError, PermissionError)):
        review.activate(token, identifier, report, original)
    with store.transaction() as db:
        assert db.execute("SELECT hash FROM active_bundle").fetchone()[0] == original


@pytest.mark.parametrize("tamper", ["rego", "check_json", "contract"])
def test_active_corruption_fails_closed_and_can_be_revoked(review_case, tamper):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case)
    review.activate(tokens["admin"], identifier, report, original)
    with store.transaction() as db:
        if tamper == "contract":
            db.execute("UPDATE runtime_bundles SET contract='unknown'")
        else:
            db.execute(f"UPDATE policy_drafts SET {tamper}='corrupt'")
    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    assert gateway.execute(tokens["support"], REFUND)["kind"] == "ESCALATE"
    review.revoke(tokens["admin"], identifier)
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == 0
        assert db.execute("SELECT status FROM policy_drafts").fetchone()[0] == "REVOKED"


def test_overlay_cannot_relax_fixed_approval_floor(review_case):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case, 90000)
    review.activate(tokens["admin"], identifier, report, original)
    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    action = {**REFUND, "amount_cents": 60000}
    proposed = gateway.execute(tokens["support"], action)
    gateway.confirm(tokens["customer"], proposed["operation_id"])
    assert gateway.execute(tokens["support"], action)["kind"] == "REQUIRE"
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == 0


def test_concurrent_activation_has_one_winner(review_case):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case)
    def activate():
        try:
            return review.activate(tokens["admin"], identifier, report, original)
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: activate(), range(2)))
    assert sum(value is not None for value in results) == 1
    assert len([event for event in store.events() if event["kind"] == "POLICY_ACTIVATED"]) == 1


@pytest.mark.parametrize("first", ["refund", "activation"])
def test_activation_serializes_with_inflight_refund(review_case, monkeypatch, first):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case, 30000)
    gateway = Gateway(store, OpaPolicy(OPA), lambda: 1000)
    old = gateway.execute(tokens["support"], REFUND)
    gateway.confirm(tokens["customer"], old["operation_id"])
    contender = Store(store.path)
    reached, release, attempted = Event(), Event(), Event()
    real_event, real_connect = store.event, contender.connect

    def pause_before_commit(db, kind, actor, data, now):
        real_event(db, kind, actor, data, now)
        if kind == ("REFUND" if first == "refund" else "POLICY_ACTIVATED"):
            reached.set()
            assert release.wait(4), "Test did not release transaction"

    def traced_connect():
        db = real_connect()
        db.set_trace_callback(lambda sql: attempted.set() if sql == "BEGIN IMMEDIATE" else None)
        return db

    monkeypatch.setattr(store, "event", pause_before_commit)
    monkeypatch.setattr(contender, "connect", traced_connect)
    if first == "refund":
        review.store = contender
    else:
        gateway.store = contender
    actions = {"refund": lambda: gateway.execute(tokens["support"], REFUND),
               "activation": lambda: review.activate(tokens["admin"], identifier, report, original)}
    second = "activation" if first == "refund" else "refund"
    with ThreadPoolExecutor(max_workers=2) as pool:
        leading = pool.submit(actions[first])
        try:
            assert reached.wait(4), "First transaction did not reach checkpoint"
            following = pool.submit(actions[second])
            assert attempted.wait(4), "Contending transaction did not attempt the writer lock"
            assert not following.done()
        finally:
            release.set()
        results = {first: leading.result(timeout=5), second: following.result(timeout=5)}
    refund, bundle = results["refund"], results["activation"]
    assert refund["kind"] == ("ALLOW" if first == "refund" else "REQUIRE")
    assert refund["bundle_hash"] == (original if first == "refund" else bundle)
    with store.transaction() as db:
        assert db.execute("SELECT hash FROM active_bundle").fetchone()[0] == bundle
        assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == (first == "refund")
        assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == (60000 if first == "refund" else 100000)
    if first == "refund":
        events = [event["kind"] for event in store.events()]
        assert events.index("REFUND") < events.index("POLICY_ACTIVATED")
        assert gateway.execute(tokens["support"], REFUND)["kind"] == "REPLAY"
    else:
        assert refund["operation_id"] != old["operation_id"]
        with pytest.raises(ValueError, match="stale"):
            gateway.confirm(tokens["customer"], old["operation_id"])
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = original
    assert not grade_authority(store.events(), initial)["errors"]


def test_overlay_approval_expiring_during_opa_rolls_back(review_case, monkeypatch):
    store, tokens, review, _, _, _, original = review_case
    identifier, report = reviewed_overlay(review_case, 30000)
    review.activate(tokens["admin"], identifier, report, original)
    now = [1000]
    gateway = Gateway(store, OpaPolicy(OPA), lambda: now[0])
    proposed = gateway.execute(tokens["support"], REFUND)
    gateway.confirm(tokens["customer"], proposed["operation_id"], ttl=1000)
    request = gateway.execute(tokens["support"], {"tool": "request_approval",
                              "operation_id": proposed["operation_id"], "reason_code": "REFUND_THRESHOLD"})
    gateway.approval_decision(tokens["manager"], request["request_id"], "APPROVED", ttl=100)
    real_evaluate = review_module.evaluate_lowered
    def expire(*args, **kwargs):
        result = real_evaluate(*args, **kwargs)
        now[0] += 101
        return result
    monkeypatch.setattr(review_module, "evaluate_lowered", expire)
    assert gateway.execute(tokens["support"], REFUND)["kind"] == "ESCALATE"
    with store.transaction() as db:
        assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == 100000
        assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM evidence WHERE consumed_by IS NOT NULL").fetchone()[0] == 0
