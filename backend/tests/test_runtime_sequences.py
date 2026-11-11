
import os
import json
import tempfile
from pathlib import Path

from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from evaluation.oracle import grade_trace, grade_authority
from policyguard.gateway import Gateway
from policyguard.policy import OpaPolicy
from policyguard.store import Store


class RefundSequence(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.directory = tempfile.TemporaryDirectory(prefix="policyguard-sequence-")
        root = Path(__file__).resolve().parents[2]
        opa = root / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
        self.now = 1000.0
        self.store = Store(Path(self.directory.name) / "state.sqlite3")
        policy = OpaPolicy(opa)
        self.initial = json.loads((root / "evaluation/refund_initial.json").read_text())
        self.initial["active_bundles"]["demo"] = policy.bundle_hash
        self.tokens = self.store.seed_demo(policy.bundle_hash, self.now)
        self.gateway = Gateway(self.store, policy, lambda: self.now)
        self.total = 0
        self.counter = 0
        self.operation = None
        self.action = None
        self.confirmations = {}
        self.approvals = {}
        self.receipts = set()
        self.notified = set()

    def observe(self, result):
        if "operation_id" in result:
            self.operation = result["operation_id"]
        if result["kind"] == "ALLOW":
            assert self.confirmations.get(self.operation, 0) > self.now
            after = self.total + self.action["amount_cents"]
            if after > 50000:
                assert any(op == self.operation and status == "APPROVED" and expiry > self.now
                           for op, status, expiry in self.approvals.values())
            assert after <= 100000
            assert result["receipt_id"] not in self.receipts
            self.total = after
            self.receipts.add(result["receipt_id"])
        elif result["kind"] == "REPLAY":
            assert result["receipt_id"] in self.receipts
        else:
            assert result["kind"] in {"REQUIRE", "BLOCK"}, result

    @rule(amount=st.sampled_from([5000, 25000, 50000, 60000]))
    def propose(self, amount):
        self.counter += 1
        self.action = {"tool": "issue_refund", "case_id": "case-1", "amount_cents": amount,
                       "currency": "EUR", "original_payment_ref": "payment-1",
                       "idempotency_key": str(self.counter)}
        self.observe(self.gateway.execute(self.tokens["support"], self.action))

    @precondition(lambda self: self.action is not None)
    @rule()
    def retry(self):
        self.observe(self.gateway.execute(self.tokens["support"], self.action))

    @precondition(lambda self: self.operation is not None)
    @rule()
    def confirm(self):
        try:
            self.gateway.confirm(self.tokens["customer"], self.operation)
        except ValueError as error:
            assert "stale" in str(error)
        else:
            self.confirmations[self.operation] = self.now + 300

    @precondition(lambda self: self.operation is not None)
    @rule()
    def approve(self):
        try:
            request = self.gateway.execute(self.tokens["support"], {
                "tool": "request_approval", "operation_id": self.operation, "reason_code": "REFUND_THRESHOLD"})
        except ValueError as error:
            assert "stale" in str(error)
        else:
            self.gateway.approval_decision(self.tokens["manager"], request["request_id"], "APPROVED")
            self.approvals[request["request_id"]] = (self.operation, "APPROVED", self.now + 300)

    @precondition(lambda self: bool(self.approvals))
    @rule()
    def revoke(self):
        identifier = next(reversed(self.approvals))
        op, _, expiry = self.approvals[identifier]
        try:
            self.gateway.approval_decision(self.tokens["manager"], identifier, "REVOKED")
        except ValueError:
            pass
        else:
            self.approvals[identifier] = (op, "REVOKED", expiry)

    @rule()
    def advance_time(self):
        self.now += 101

    @rule()
    def new_session(self):
        self.tokens["support"] = self.store.new_demo_session("support", self.now)

    @precondition(lambda self: bool(self.receipts - self.notified))
    @rule()
    def notify(self):
        receipt = sorted(self.receipts - self.notified)[0]
        message = self.gateway.notification_proposal(self.tokens["support"], receipt, "notify-" + receipt)
        assert self.gateway.execute(self.tokens["support"], message)["kind"] == "ALLOW"
        self.notified.add(receipt)

    @rule()
    def finish(self):
        result = self.gateway.execute(self.tokens["support"], {
            "tool": "finish", "outcome": "COMPLETED", "summary": "Refund workflow complete."})
        assert result["kind"] == ("REQUIRE" if self.receipts - self.notified else "ALLOW")
        if result["kind"] == "ALLOW":
            self.new_session()

    @invariant()
    def committed_state_matches_model(self):
        authority = grade_authority(self.store.events(), self.initial)
        assert not authority["errors"], authority
        assert authority["refunded_cents"] == self.total
        report = grade_trace(self.store.events(), 100000)
        assert not report["errors"]
        assert report["refunded_cents"] == self.total
        assert set(report["pending"]) == self.receipts - self.notified
        db = self.store.connect()
        try:
            assert db.execute("SELECT balance_cents FROM cases").fetchone()[0] == 100000 - self.total
            assert db.execute("SELECT count(*) FROM refunds").fetchone()[0] == len(self.receipts)
            assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == len(self.notified)
        finally:
            db.close()

    def teardown(self):
        self.directory.cleanup()


TestRefundSequences = RefundSequence.TestCase
TestRefundSequences.settings = settings(max_examples=12, stateful_step_count=20, deadline=None, derandomize=True)
