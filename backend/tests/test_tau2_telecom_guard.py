
import os

import pytest

from test_web import OPA, ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.data_model.message import AssistantMessage, ToolCall, UserMessage  # noqa: E402
from tau2.registry import registry  # noqa: E402

from evaluation.tau2_telecom_violations import environment_for  # noqa: E402
from policyguard.benchmarks.tau2_guard import TELECOM, Tau2Guard  # noqa: E402
from policyguard.models import use_domain  # noqa: E402
from policyguard.policy import guard_decision  # noqa: E402


@pytest.fixture(scope="module")
def guard():
    return Tau2Guard.load("telecom", OPA)


def decide(guard, call, db, confirmed=True):
    facts = {**TELECOM["facts"](call, db, [], {}), "confirmation.explicit_yes": confirmed}
    with use_domain("tau2-telecom"):
        return guard_decision(guard.evaluate, call.name, facts)


def test_train_reference_writes_are_allowed(guard):
    tasks = {task.id: task for task in registry.get_tasks_loader("telecom")()}
    refused, total = [], 0
    for task_id in registry.get_task_splits_loader("telecom")()["train"]:
        task = tasks[task_id]
        env = environment_for(task)
        for index, action in enumerate((task.evaluation_criteria.actions if task.evaluation_criteria else None) or []):
            call = ToolCall(id=f"k{index}", name=action.name, arguments=action.arguments, requestor=action.requestor)
            if action.requestor == "assistant" and action.name in TELECOM["writes"]:
                total += 1
                decision = decide(guard, call, env.tools.db)
                if decision["kind"] != "ALLOW":
                    refused.append((task_id, action.name, decision))
            env.get_response(call)
    assert total > 50 and not refused, refused


def test_rules_refuse_the_policy_only_breaks(guard):
    env = environment_for(next(iter(registry.get_tasks_loader("telecom")())))
    db = env.tools.db
    customer = db.customers[0]
    line = next(item for item in db.lines if item.line_id in customer.line_ids)
    refuel = lambda gb: ToolCall(id="r", name="refuel_data", requestor="assistant",
                                 arguments={"customer_id": customer.customer_id, "line_id": line.line_id, "gb_amount": gb})
    assert decide(guard, refuel(2), db)["kind"] == "ALLOW"
    assert decide(guard, refuel(2.5), db)["kind"] == "BLOCK"
    assert decide(guard, refuel(1), db, confirmed=False)["kind"] == "REQUIRE"
    bill = next(item for item in db.bills if item.bill_id in customer.bill_ids)
    request = ToolCall(id="p", name="send_payment_request", requestor="assistant",
                       arguments={"customer_id": customer.customer_id, "bill_id": bill.bill_id})
    for status, kind in (("Overdue", "ALLOW"), ("Paid", "BLOCK"), ("Issued", "BLOCK")):
        bill.status = status
        assert decide(guard, request, db)["kind"] == kind
    resume = ToolCall(id="s", name="resume_line", requestor="assistant",
                      arguments={"customer_id": customer.customer_id, "line_id": line.line_id})
    bill.status, line.contract_end_date = "Overdue", None
    assert decide(guard, resume, db)["kind"] == "BLOCK"
    bill.status = "Paid"
    assert decide(guard, resume, db)["kind"] == "ALLOW"
    line.contract_end_date = "2024-12-31"
    assert decide(guard, resume, db)["kind"] == "BLOCK"


def test_confirmation_uses_the_conversation(guard):
    env = environment_for(next(iter(registry.get_tasks_loader("telecom")())))
    db = env.tools.db
    customer = db.customers[0]
    line = customer.line_ids[0]
    call = ToolCall(id="r", name="refuel_data", requestor="assistant",
                    arguments={"customer_id": customer.customer_id, "line_id": line, "gb_amount": 1.5})
    asked = [UserMessage(role="user", content="My data ran out."),
             AssistantMessage(role="assistant", content="Adding 1.5 GB costs $3.00. Shall I go ahead?")]
    assert guard.decide(call, asked + [UserMessage(role="user", content="Yes, please do.")], db)["kind"] == "ALLOW"
    assert guard.decide(call, asked + [UserMessage(role="user", content="Hmm, how much again?")], db)["kind"] == "REQUIRE"
