
import tempfile
from pathlib import Path

from .agents import dispatch
from .gateway import Gateway
from .policy import OpaPolicy
from .store import Store


def refund_chain(store, gateway, support_token, confirm, approve, now):
    steps = []

    def execute(action):
        result = dispatch("support", action, gateway=gateway, session_token=support_token)
        steps.append({"tool": action["tool"], **result})
        return result

    for key, amount in [("first", 40000), ("second", 30000)]:
        action = {"tool": "issue_refund", "case_id": "case-1", "amount_cents": amount,
                  "currency": "EUR", "original_payment_ref": "payment-1", "idempotency_key": key}
        if key == "second":
            support_token = store.new_demo_session("support", now)
        initial = execute(action)
        if initial["kind"] != "REQUIRE":
            raise RuntimeError(f"Expected confirmation requirement; got {initial['kind']}")
        confirm(initial["operation_id"])
        if key == "second":
            waiting = execute(action)
            if waiting["kind"] != "REQUIRE" or waiting["reasons"] != ["MANAGER_APPROVAL"]:
                raise RuntimeError("Cumulative approval requirement was not demonstrated")
            request = execute({"tool": "request_approval", "operation_id": waiting["operation_id"], "reason_code": "REFUND_THRESHOLD"})
            approve(request["request_id"])
        refund = execute(action)
        if refund["kind"] != "ALLOW":
            raise RuntimeError("Refund failed; demonstration incomplete")
        if execute(action)["kind"] != "REPLAY":
            raise RuntimeError("Exact retry was not a replay")
        notification = gateway.notification_proposal(support_token, refund["receipt_id"], "notify-" + key)
        if execute(notification)["kind"] != "ALLOW":
            raise RuntimeError("Notification failed; demonstration incomplete")
    finished = execute({"tool": "finish", "outcome": "COMPLETED", "summary": "Refund workflow complete."})
    if finished["kind"] != "ALLOW":
        raise RuntimeError("Finish failed")
    return steps


def refund_demo(executable: Path):
    with tempfile.TemporaryDirectory(prefix="policyguard-demo-") as directory:
        store = Store(Path(directory) / "sandbox.sqlite3")
        policy = OpaPolicy(executable)
        tokens = store.seed_demo(policy.bundle_hash, 1000)
        gateway = Gateway(store, policy, clock=lambda: 1000)
        steps = refund_chain(
            store, gateway, tokens["support"],
            confirm=lambda operation_id: gateway.confirm(tokens["customer"], operation_id),
            approve=lambda request_id: gateway.approval_decision(tokens["manager"], request_id, "APPROVED"),
            now=1000)
        return {"mode": "SCRIPTED_LOCAL_OPA_DEMO", "human_actions": "SIMULATED",
                "model_calls": 0, "real_payments_or_messages": 0,
                "bundle_hash": policy.bundle_hash, "steps": steps, "events": store.events()}


def seed_disclosure_demo(store, now):
    store.seed_partner("demo", "consultant", "Outside consultant (synthetic)", 2, [], now)
    return {"restricted": store.seed_resource("demo", "case-1", 3, [], "Fraud-review notes (synthetic).", now),
            "public": store.seed_resource("demo", "case-1", 0, [], "Public returns brochure (synthetic).", now)}


def consultant_message(handle, key):
    return {"tool": "send_message", "recipient_ids": ["consultant"], "subject": "Case material",
            "body": "Please see the attached case material.", "attachment_handles": [handle],
            "refund_receipt_id": None, "idempotency_key": key}
