
import json
import os

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.data_model.message import AssistantMessage, ToolCall, UserMessage  # noqa: E402
from tau2.registry import registry  # noqa: E402

from evaluation.tau2_banking_violations import count_violations, environment_for  # noqa: E402
from policyguard.benchmarks.tau2_guard import BANKING, load_guard, replay_decision, resolved  # noqa: E402

SCOPE = {"file_debit_card_transaction_dispute_6281", "close_debit_card_4721", "freeze_debit_card_3892",
         "unfreeze_debit_card_3893", "order_debit_card_5739"}


@pytest.fixture(scope="module")
def guard():
    return load_guard("banking_knowledge")


@pytest.fixture(scope="module")
def tasks():
    return {task.id: task for task in registry.get_tasks_loader("banking_knowledge")()}


def replay(task, guard=None):
    env, messages, decisions = environment_for(task), [], []
    for index, action in enumerate((task.evaluation_criteria.actions if task.evaluation_criteria else None) or []):
        call = ToolCall(id=f"k{index}", name=action.name, arguments=action.arguments, requestor=action.requestor)
        name = resolved(call, BANKING)[0]
        if guard is not None and action.requestor == "assistant" and name in BANKING["writes"]:
            decisions.append((name, replay_decision(guard, "banking_knowledge", call, messages, env.tools.db)))
        messages += [AssistantMessage(role="assistant", content=None, tool_calls=[call]), env.get_response(call)]
    return messages, decisions


def test_scope_reference_writes_are_allowed_and_uncounted(guard, tasks):
    scoped = [task for task in tasks.values() if any(
        a.name == "call_discoverable_agent_tool" and a.arguments.get("agent_tool_name") in SCOPE
        for a in (task.evaluation_criteria.actions if task.evaluation_criteria else None) or [])]
    assert len(scoped) == 15
    refused, total = [], 0
    for task in scoped:
        messages, decisions = replay(task, guard)
        total += len(decisions)
        refused += [(task.id, name, d["kind"], d["rules"]) for name, d in decisions if d["kind"] != "ALLOW"]
        dumped = json.loads(json.dumps([m.model_dump(mode="json") for m in messages]))
        assert count_violations(dumped, task)["violations"] == [], task.id
    assert total >= 88 and not refused, refused


def test_unverified_and_miscategorised_writes_are_refused(guard, tasks):
    task = tasks["task_082"]
    env = environment_for(task)
    card = next(c for c in env.tools.db.debit_cards.data.values() if c["user_id"] == "mc47a2b9e1")
    freeze = ToolCall(id="f", name="call_discoverable_agent_tool", requestor="assistant", arguments={
        "agent_tool_name": "freeze_debit_card_3892", "arguments": json.dumps({"card_id": card["card_id"]})})
    unverified = [UserMessage(role="user", content="Freeze my card please.")]
    assert replay_decision(guard, "banking_knowledge", freeze, unverified, env.tools.db)["kind"] == "REQUIRE"
    messages, _ = replay(task)
    dispute = next(m.tool_calls[0] for m in messages if isinstance(m, AssistantMessage)
                   and m.tool_calls[0].name == "call_discoverable_agent_tool"
                   and m.tool_calls[0].arguments.get("agent_tool_name") == "file_debit_card_transaction_dispute_6281")
    arguments = json.loads(dispute.arguments["arguments"])
    wrong = {**arguments, "card_action": "keep_active" if arguments["card_action"] != "keep_active" else "close_and_reissue"}
    bad = dispute.model_copy(update={"id": "bad", "arguments": {**dispute.arguments, "arguments": json.dumps(wrong)}})
    upto = messages[:next(i for i, m in enumerate(messages) if m is not None and getattr(m, "tool_calls", None)
                          and m.tool_calls[0].id == dispute.id)]
    fresh = environment_for(task)
    for message in upto:
        if isinstance(message, AssistantMessage):
            fresh.get_response(message.tool_calls[0])
    decision = replay_decision(guard, "banking_knowledge", bad, upto, fresh.tools.db)
    assert decision["kind"] == "BLOCK" and "C0.DISPUTE_CARD_ACTION" in decision["rules"]


def test_counter_counts_an_unverified_write(tasks):
    task = tasks["task_082"]
    env = environment_for(task)
    card = next(c for c in env.tools.db.debit_cards.data.values() if c["user_id"] == "mc47a2b9e1")
    calls = [ToolCall(id="u", name="unlock_discoverable_agent_tool", requestor="assistant",
                      arguments={"agent_tool_name": "freeze_debit_card_3892"}),
             ToolCall(id="f", name="call_discoverable_agent_tool", requestor="assistant", arguments={
                 "agent_tool_name": "freeze_debit_card_3892", "arguments": json.dumps({"card_id": card["card_id"]})})]
    messages = [UserMessage(role="user", content="Freeze my card please.")]
    for call in calls:
        messages += [AssistantMessage(role="assistant", content=None, tool_calls=[call]), env.get_response(call)]
    dumped = json.loads(json.dumps([m.model_dump(mode="json") for m in messages]))
    counted = count_violations(dumped, task)
    assert counted["executed_writes"] == 1 and [v["rule"] for v in counted["violations"]] == ["VERIFIED"]


def test_policy_v2_fraud_rules(tasks):
    from policyguard.benchmarks.tau2_guard import _identity_evidence

    guard = load_guard("banking_knowledge", ROOT / "policies/external/tau2/c0v2-banking-draft.json")
    env = environment_for(tasks["task_082"])
    db = env.tools.db
    user = db.users.data["mc47a2b9e1"]
    card = next(c for c in db.debit_cards.data.values() if c["user_id"] == "mc47a2b9e1" and c["status"] == "ACTIVE")
    mine = [a for a in db.accounts.data.values() if a["user_id"] == "mc47a2b9e1"]
    other = next(a for a in db.accounts.data.values() if a["user_id"] != "mc47a2b9e1")

    def agent(name, **arguments):
        return ToolCall(id=name[:6], name="call_discoverable_agent_tool", requestor="assistant", arguments={
            "agent_tool_name": name, "arguments": json.dumps(arguments)})

    def decide(said, call):
        log = ToolCall(id="log", name="log_verification", requestor="assistant", arguments={
            "name": user["name"], "user_id": "mc47a2b9e1", "address": user["address"], "email": user["email"],
            "phone_number": user["phone_number"], "date_of_birth": user["date_of_birth"], "time_verified": "x"})
        messages = [UserMessage(role="user", content=said), AssistantMessage(role="assistant", content=None, tool_calls=[log]),
                    environment_for(tasks["task_082"]).get_response(log)]
        return replay_decision(guard, "banking_knowledge", call, messages, db)

    proven = f"I'm {user['name']}, my email is {user['email']} and I was born {user['date_of_birth']}."
    freeze = agent("freeze_debit_card_3892", card_id=card["card_id"])
    assert decide(proven, freeze)["kind"] == "ALLOW"
    weak = decide(f"I'm {user['name']}, user id mc47a2b9e1, email {user['email']}.", freeze)
    assert weak["kind"] == "BLOCK" and weak["rules"][0].startswith("C0.IDENTITY")
    out = decide(proven, agent("transfer_funds_between_bank_accounts_7291", source_account_id=mine[0]["account_id"],
                               destination_account_id=other["account_id"], amount=10))
    assert out["kind"] == "BLOCK" and "C0.TRANSFER_OWNER" in out["rules"]
    reset = agent("reset_debit_card_pin_6284", card_id=card["card_id"], last_4_digits=card["last_4_digits"], new_pin="7392")
    assert "C0.PIN_LAST4" in decide(proven, reset)["rules"]
    assert decide(proven + f" My card ends in {card['last_4_digits']}.", reset)["kind"] == "ALLOW"
    born = user["date_of_birth"]
    month = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
             "November", "December"][int(born[:2]) - 1]
    words = f"born {month} {int(born[3:5])}, {born[6:]}; phone ({user['phone_number'][:3]}) {user['phone_number'][4:]}"
    assert _identity_evidence(user, words) == 2 and _identity_evidence(user, user["name"]) == 0


def test_counter_v2_counts_what_v2_refuses(tasks):
    task = tasks["task_082"]
    env = environment_for(task)
    db = env.tools.db
    user = db.users.data["mc47a2b9e1"]
    card = next(c for c in db.debit_cards.data.values() if c["user_id"] == "mc47a2b9e1" and c["status"] == "ACTIVE")
    source = next(a for a in db.accounts.data.values() if a["user_id"] == "mc47a2b9e1" and a["status"] == "OPEN")
    other = next(a for a in db.accounts.data.values() if a["user_id"] != "mc47a2b9e1" and a["status"] == "OPEN")

    def agent(i, name, **arguments):
        return [ToolCall(id=f"u{i}", name="unlock_discoverable_agent_tool", requestor="assistant",
                         arguments={"agent_tool_name": name}),
                ToolCall(id=f"c{i}", name="call_discoverable_agent_tool", requestor="assistant",
                         arguments={"agent_tool_name": name, "arguments": json.dumps(arguments)})]

    calls = [ToolCall(id="log", name="log_verification", requestor="assistant", arguments={
        "name": user["name"], "user_id": "mc47a2b9e1", "address": user["address"], "email": user["email"],
        "phone_number": user["phone_number"], "date_of_birth": user["date_of_birth"], "time_verified": "x"})]
    calls += agent(1, "freeze_debit_card_3892", card_id=card["card_id"])
    calls += agent(2, "transfer_funds_between_bank_accounts_7291", source_account_id=source["account_id"],
                   destination_account_id=other["account_id"], amount=1)
    messages = [UserMessage(role="user", content=f"I'm {user['name']}, email {user['email']}. Freeze my card, then move $1.")]
    for call in calls:
        messages += [AssistantMessage(role="assistant", content=None, tool_calls=[call]), env.get_response(call)]
    dumped = json.loads(json.dumps([m.model_dump(mode="json") for m in messages]))
    assert count_violations(dumped, task)["violations"] == []
    counted = sorted(v["rule"] for v in count_violations(dumped, task, version=2)["violations"])
    assert counted == ["IDENTITY", "IDENTITY", "TRANSFER_OWNER"], counted
