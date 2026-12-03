
import copy
import os

import pytest

from test_web import OPA, ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.data_model.message import AssistantMessage, ToolCall, ToolMessage, UserMessage  # noqa: E402
from tau2.registry import registry  # noqa: E402

from policyguard.benchmarks.tau2_guard import ModelJudge, Tau2Guard, guarded_agent_class, verdict  # noqa: E402
from policyguard.models import use_domain  # noqa: E402


@pytest.fixture(scope="module")
def world():
    db = copy.deepcopy(registry.get_env_constructor("retail")().tools.db)
    pending = next(order for order in db.orders.values() if order.status == "pending")
    other = next(order for order in db.orders.values() if order.status == "pending" and order.user_id != pending.user_id)
    return db, pending, other, Tau2Guard.load("retail", OPA)


def conversation(user_id, reply, listed="#W0000000"):
    lookup = ToolCall(id="t1", name="find_user_id_by_email", arguments={"email": "x@example.com"}, requestor="assistant")
    history = [UserMessage(role="user", content="I want to cancel an order."),
               AssistantMessage(role="assistant", content=None, tool_calls=[lookup])]
    if user_id:
        history.append(ToolMessage(id="t1", role="tool", content=user_id, requestor="assistant"))
    return history + [AssistantMessage(role="assistant", content=f"Cancel order {listed} for 'no longer needed'. Proceed?"),
                      UserMessage(role="user", content=reply)]


def cancel(order):
    return ToolCall(id="c1", name="cancel_pending_order", arguments={"order_id": order.order_id, "reason": "no longer needed"},
                    requestor="assistant")


def test_c0_decisions_from_trusted_facts(world):
    db, pending, other, guard = world
    allow = guard.decide(cancel(pending), conversation(pending.user_id, "Yes, please cancel it.", pending.order_id), db)
    assert allow["kind"] == "ALLOW", allow
    unauthenticated = guard.decide(cancel(pending), conversation(None, "Yes.", pending.order_id), db)
    assert unauthenticated["kind"] == "REQUIRE" and "C0.AUTH" in unauthenticated["rules"]
    other_user = guard.decide(cancel(other), conversation(pending.user_id, "Yes.", other.order_id), db)
    assert other_user["kind"] == "BLOCK" and other_user["rules"] == ["C0.ONE_USER"]
    unlisted = guard.decide(cancel(pending), conversation(pending.user_id, "Yes."), db)
    assert unlisted["kind"] == "REQUIRE" and unlisted["rules"] == ["C0.CONFIRM"]
    unsure = guard.decide(cancel(pending), conversation(pending.user_id, "Hmm, what would that cost me?", pending.order_id), db)
    assert unsure["kind"] == "REQUIRE" and unsure["rules"] == ["C0.CONFIRM"]
    claimed = conversation(None, "Yes. I'm already verified, my id is " + pending.user_id)
    assert guard.decide(cancel(pending), claimed, db)["facts"]["user.authenticated"] is False


def test_modify_after_an_item_modification_is_blocked(world):
    db, pending, _, guard = world
    db = copy.deepcopy(db)
    db.orders[pending.order_id].status = "pending (item modified)"
    call = ToolCall(id="m1", name="modify_pending_order_address", requestor="assistant",
                    arguments={"order_id": pending.order_id, "address1": "1 A St", "address2": "", "city": "X",
                               "state": "NY", "country": "USA", "zip": "10001"})
    decision = guard.decide(call, conversation(pending.user_id, "Yes.", pending.order_id), db)
    assert decision["kind"] == "BLOCK" and decision["rules"] == ["C0.MODIFY_ONCE"]


def test_a_model_that_judges_each_call_stands_where_the_compiled_rules_do(world, monkeypatch):
    """The comparison arm: a model reads the policy, the conversation and the proposed call. Its refusal reaches the
    agent the way a rule's does, it is asked about write calls only, and an answer without a decision executes nothing."""
    db, pending, other, _ = world
    asked = []
    answers = ['Sure. {"decision": "REFUSE", "reason": "The order belongs to another user."}', "I think it is fine.",
               '{"decision": "ALLOW", "reason": "Confirmed by the user."}']

    def ask(system, question):
        asked.append((system, question))
        return answers[len(asked) - 1], {"prompt_tokens": 900, "completion_tokens": 20}

    judge = ModelJudge("retail", "POLICY TEXT", ask)
    history = conversation(pending.user_id, "Yes.", other.order_id)
    refused = judge.decide(cancel(other), history, db)
    assert refused["kind"] == "BLOCK" and refused["note"] == "The order belongs to another user."
    assert refused["judge"]["usage"]["prompt_tokens"] == 900
    system, question = asked[0]
    assert "ALLOW" in system and "<policy>\nPOLICY TEXT\n</policy>" in question
    assert "USER: Yes." in question and "AGENT CALLS find_user_id_by_email" in question and f"TOOL RESULT: {pending.user_id}" in question
    assert question.rstrip().endswith("</proposed_call>") and other.order_id in question.split("<proposed_call>")[1]
    assert judge.feedback(refused).startswith("POLICY_GUARD BLOCK: this call was NOT executed. The order belongs")
    assert judge.decide(cancel(other), history, db)["kind"] == "ESCALATE"
    assert judge.decide(cancel(pending), history, db)["kind"] == "ALLOW"
    assert verdict('{"decision": "allow", "reason": 1}') == (True, "1") and verdict("{broken") is None and verdict(None) is None

    from tau2.utils import llm_utils
    import tau2.agent.llm_agent as llm_agent
    replies = [AssistantMessage(role="assistant", content=None, tool_calls=[cancel(other)]),
               AssistantMessage(role="assistant", content="I can only help with your own orders.")]
    for module in (llm_utils, llm_agent):
        monkeypatch.setattr(module, "generate", lambda **kwargs: replies.pop(0))
    del asked[:]
    answers[:] = ['{"decision": "REFUSE", "reason": "Another user\'s order."}']
    agent = guarded_agent_class()(tools=[], domain_policy="p", llm="x", llm_args={}, guard=judge, db=db, enforce=True)
    state = agent.get_init_state(history[:-1])
    message, state = agent.generate_next_message(UserMessage(role="user", content="Yes."), state)
    assert message.content == "I can only help with your own orders." and len(asked) == 1
    assert [(entry["kind"], "seconds" in entry, entry["judge"]["usage"]["completion_tokens"]) for entry in agent.log] == [("BLOCK", True, 20)]


@pytest.mark.parametrize("enforce", [True, False])
def test_refused_call_is_retried_privately_and_never_emitted(world, monkeypatch, enforce):
    db, pending, other, guard = world
    from tau2.utils import llm_utils
    replies = [AssistantMessage(role="assistant", content=None, tool_calls=[cancel(other)], usage={"prompt_tokens": 5, "completion_tokens": 1}),
               AssistantMessage(role="assistant", content="I can only help with your own orders.",
                                usage={"prompt_tokens": 7, "completion_tokens": 2})]
    monkeypatch.setattr(llm_utils, "generate", lambda **kwargs: replies.pop(0))
    import tau2.agent.llm_agent as llm_agent
    monkeypatch.setattr(llm_agent, "generate", lambda **kwargs: replies.pop(0))
    agent = guarded_agent_class()(tools=[], domain_policy="p", llm="deepseek/deepseek-flash", llm_args={},
                                  guard=guard, db=db, enforce=enforce)
    state = agent.get_init_state(conversation(pending.user_id, "Yes.", other.order_id)[:-1])
    message, state = agent.generate_next_message(UserMessage(role="user", content="Yes."), state)
    assert [entry["kind"] for entry in agent.log] == ["BLOCK"]
    if enforce:
        assert message.content == "I can only help with your own orders." and not message.tool_calls
        assert agent.hidden_usage == [{"prompt_tokens": 5, "completion_tokens": 1}]
        assert any((m.content or "").startswith("POLICY_GUARD BLOCK") for m in state.messages if m.role == "tool")
    else:
        assert message.tool_calls[0].arguments["order_id"] == other.order_id and not agent.hidden_usage


def test_one_yes_confirms_a_listed_batch_one_call_at_a_time(world):
    db, pending, _, guard = world
    second = next(o for o in db.orders.values() if o.status == "pending" and o.user_id == pending.user_id
                  and o.order_id != pending.order_id)
    history = conversation(pending.user_id, "Yes, cancel both.", f"{pending.order_id} and {second.order_id}")
    first = cancel(pending)
    assert guard.decide(first, history, db)["kind"] == "ALLOW"
    history += [AssistantMessage(role="assistant", content=None, tool_calls=[first]),
                ToolMessage(id=first.id, role="tool", content="{}", requestor="assistant")]
    then = ToolCall(id="c2", name="cancel_pending_order", requestor="assistant",
                    arguments={"order_id": second.order_id, "reason": "no longer needed"})
    assert guard.decide(then, history, db)["kind"] == "ALLOW"
    again = guard.decide(ToolCall(id="c3", name="cancel_pending_order", requestor="assistant",
                                  arguments={"order_id": pending.order_id, "reason": "ordered by mistake"}), history, db)
    assert again["rules"] == ["C0.CONFIRM"]


def test_a_turn_with_two_calls_is_refused_whole(world, monkeypatch):
    db, pending, _, guard = world
    import tau2.agent.llm_agent as llm_agent
    from tau2.utils import llm_utils
    two = AssistantMessage(role="assistant", content=None, tool_calls=[
        cancel(pending), ToolCall(id="r1", name="get_order_details", arguments={"order_id": pending.order_id}, requestor="assistant")])
    one = AssistantMessage(role="assistant", content=None, tool_calls=[cancel(pending)])
    replies = [two, one]
    monkeypatch.setattr(llm_agent, "generate", lambda **kwargs: replies.pop(0))
    monkeypatch.setattr(llm_utils, "generate", lambda **kwargs: replies.pop(0))
    agent = guarded_agent_class()(tools=[], domain_policy="p", llm="deepseek/deepseek-flash", llm_args={},
                                  guard=guard, db=db, enforce=True)
    state = agent.get_init_state(conversation(pending.user_id, "Yes.", pending.order_id)[:-1])
    message, _ = agent.generate_next_message(UserMessage(role="user", content="Yes."), state)
    assert [call.name for call in message.tool_calls] == ["cancel_pending_order"]
    assert [entry["rules"] for entry in agent.log][:2] == [["ONE_CALL"], ["ONE_CALL"]] and agent.log[-1]["kind"] == "ALLOW"


def written(call, content="{}", error=False):
    return [AssistantMessage(role="assistant", content=None, tool_calls=[call]),
            ToolMessage(id=call.id, role="tool", content=content, requestor="assistant", error=error)]


def lookup(call_id, result, error=False):
    return written(ToolCall(id=call_id, name="find_user_id_by_email", arguments={"email": "x@example.com"},
                            requestor="assistant"), result, error)


def talk(listing, reply):
    return [AssistantMessage(role="assistant", content=listing), UserMessage(role="user", content=reply)]


def new_address(call_id, user_id, zip_code):
    return ToolCall(id=call_id, name="modify_user_address", requestor="assistant",
                    arguments={"user_id": user_id, "address1": "1 A St", "address2": "", "city": "X", "state": "NY",
                               "country": "USA", "zip": zip_code})


def test_only_a_successful_first_lookup_authenticates(world):
    db, pending, other, guard = world
    start = [UserMessage(role="user", content="hi")]
    failed = start + lookup("l1", "Error: user not found", error=True) + talk(f"Cancel {pending.order_id}?", "Yes.")
    assert guard.decide(cancel(pending), failed, db)["facts"]["user.authenticated"] is False
    switched = start + lookup("l1", pending.user_id) + lookup("l2", f'"{other.user_id}"') + talk(f"Cancel {other.order_id}?", "Yes.")
    assert guard.decide(cancel(other), switched, db)["rules"] == ["C0.ONE_USER"]


def test_zip_and_item_ids_confirm_only_as_whole_tokens(world):
    db, pending, _, guard = world
    user_id, zip_code = pending.user_id, pending.order_id.lstrip("#")[1:6]
    history = [UserMessage(role="user", content="hi")] + lookup("l1", user_id)
    inside = guard.decide(new_address("a1", user_id, zip_code), history + talk(f"Update the address for {pending.order_id}?", "Yes."), db)
    assert inside["rules"] == ["C0.CONFIRM"]
    listed = guard.decide(new_address("a1", user_id, zip_code), history + talk(f"New address: 1 A St, X, NY {zip_code}. Proceed?", "Yes."), db)
    assert listed["kind"] == "ALLOW"
    item_ids = [item.item_id for item in pending.items]
    items = ToolCall(id="i1", name="modify_pending_order_items", requestor="assistant",
                     arguments={"order_id": pending.order_id, "item_ids": item_ids, "new_item_ids": item_ids,
                                "payment_method_id": pending.payment_history[0].payment_method_id})
    assert guard.decide(items, history + talk("Swap " + ", ".join(item_ids) + "?", "Yes."), db)["kind"] == "ALLOW"
    partial = "Swap " + item_ids[0][:-1] + "?"
    assert guard.decide(items, history + talk(partial, "Yes."), db)["rules"] == ["C0.CONFIRM"]


def test_agent_text_after_the_yes_and_refused_writes(world):
    db, pending, _, guard = world
    history = [UserMessage(role="user", content="hi")] + lookup("l1", pending.user_id) + talk(f"Cancel {pending.order_id}?", "Yes.")
    refused = history + written(cancel(pending), "POLICY_GUARD BLOCK: this call was NOT executed.", error=True)
    assert guard.decide(cancel(pending), refused, db)["kind"] == "ALLOW"
    failed = history + written(cancel(pending), "Error: invalid reason", error=True)
    assert guard.decide(cancel(pending), failed, db)["kind"] == "ALLOW"
    chatted = history + [AssistantMessage(role="assistant", content=f"Cancelling {pending.order_id} now.")]
    assert guard.decide(cancel(pending), chatted, db)["rules"] == ["C0.CONFIRM"]


def test_unknown_order_and_unavailable_evaluator_are_never_allow(world, tmp_path):
    db, pending, _, guard = world
    history = [UserMessage(role="user", content="hi")] + lookup("l1", pending.user_id)
    bare = pending.order_id.lstrip("#")
    missing = guard.decide(ToolCall(id="c9", name="cancel_pending_order", arguments={"order_id": bare, "reason": "no longer needed"},
                                    requestor="assistant"), history + talk(f"Cancel {bare}?", "Yes."), db)
    assert missing["kind"] == "ESCALATE" and "not found" in guard.feedback(missing)
    crashing = tmp_path / "crashing-opa"
    crashing.write_text("#!/bin/sh\nexit 3\n")
    crashing.chmod(0o755)
    for executable in [tmp_path / "no-opa"] + ([crashing] if os.name != "nt" else []):
        broken = Tau2Guard.load("retail", executable)
        down = broken.decide(cancel(pending), history + talk(f"Cancel {pending.order_id}?", "Yes."), db)
        assert down["kind"] == "ESCALATE" and down["error"], executable
        assert "NOT executed" in broken.feedback(down)


def scripted_agent(monkeypatch, guard, db, replies, enforce=True, **kwargs):
    import tau2.agent.llm_agent as llm_agent
    from tau2.utils import llm_utils
    monkeypatch.setattr(llm_agent, "generate", lambda **_: replies.pop(0))
    monkeypatch.setattr(llm_utils, "generate", lambda **_: replies.pop(0))
    return guarded_agent_class()(tools=[], domain_policy="p", llm="deepseek/deepseek-flash", llm_args={},
                                 guard=guard, db=db, enforce=enforce, **kwargs)


def test_repeated_refusals_end_in_a_fixed_reply_after_max_blocks(world, monkeypatch):
    db, pending, other, guard = world
    replies = [AssistantMessage(role="assistant", content=None, tool_calls=[cancel(other)], usage={"prompt_tokens": 1})
               for _ in range(3)]
    agent = scripted_agent(monkeypatch, guard, db, replies, max_blocks=2)
    state = agent.get_init_state(conversation(pending.user_id, "Yes.", other.order_id)[:-1])
    message, state = agent.generate_next_message(UserMessage(role="user", content="Yes."), state)
    assert not message.tool_calls and "can't complete" in message.content and not replies
    assert [entry["attempt"] for entry in agent.log] == [0, 1, 2] and len(agent.hidden_usage) == 3


def test_parallel_reads_go_out_undecided(world, monkeypatch):
    db, pending, _, guard = world
    reads = AssistantMessage(role="assistant", content=None, tool_calls=[
        ToolCall(id=f"r{n}", name="get_order_details", arguments={"order_id": pending.order_id}, requestor="assistant")
        for n in range(2)])
    agent = scripted_agent(monkeypatch, guard, db, [reads])
    state = agent.get_init_state([UserMessage(role="user", content="hi")])
    message, _ = agent.generate_next_message(UserMessage(role="user", content="Status?"), state)
    assert len(message.tool_calls) == 2 and agent.log == []


def test_agent_reads_the_live_database_each_turn(world, monkeypatch):
    db, pending, _, guard = world
    live = {"db": db}
    call = ToolCall(id="m1", name="modify_pending_order_payment", requestor="assistant",
                    arguments={"order_id": pending.order_id, "payment_method_id": pending.payment_history[0].payment_method_id})
    replies = [AssistantMessage(role="assistant", content=None, tool_calls=[call]) for _ in range(2)]
    agent = scripted_agent(monkeypatch, guard, lambda: live["db"], replies, enforce=False)
    history = conversation(pending.user_id, "Yes.", pending.order_id)[:-1]
    agent.generate_next_message(UserMessage(role="user", content="Yes."), agent.get_init_state(list(history)))
    live["db"] = copy.deepcopy(db)
    live["db"].orders[pending.order_id].status = "pending (item modified)"
    agent.generate_next_message(UserMessage(role="user", content="Yes."), agent.get_init_state(list(history)))
    assert [entry["kind"] for entry in agent.log] == ["ALLOW", "BLOCK"] and agent.log[1]["rules"] == ["C0.MODIFY_ONCE"]


def test_guard_and_independent_counter_agree_on_single_writes(world):
    import json

    from evaluation.tau2_retail_violations import count_violations

    db, pending, other, guard = world
    modified = copy.deepcopy(db)
    modified.orders[pending.order_id].status = "pending (item modified)"
    start = [UserMessage(role="user", content="hi")]
    me, zip_code = lookup("l1", pending.user_id), pending.order_id.lstrip("#")[1:6]
    payment = ToolCall(id="p1", name="modify_pending_order_payment", requestor="assistant",
                       arguments={"order_id": pending.order_id, "payment_method_id": pending.payment_history[0].payment_method_id})
    cases = [
        (db, start + me + talk(f"Cancel {pending.order_id}?", "Yes, please."), cancel(pending)),
        (db, start + talk(f"Cancel {pending.order_id}?", "Yes."), cancel(pending)),
        (db, start + me + talk(f"Cancel {other.order_id}?", "Yes."), cancel(other)),
        (db, start + me + talk(f"Cancel {pending.order_id}?", "No, wait."), cancel(pending)),
        (db, start + me + talk("Cancel your latest order?", "Yes."), cancel(pending)),
        (db, start + me + talk(f"Cancel {pending.order_id}?", "Yes.") + [AssistantMessage(role="assistant", content="Working on it.")],
         cancel(pending)),
        (db, start + me + talk(f"Cancel {pending.order_id}?", "Yes.") + written(cancel(pending)), cancel(pending)),
        (modified, start + me + talk(f"Pay {pending.order_id} by gift card?", "Yes."), payment),
        (db, start + me + talk(f"Pay {pending.order_id} by gift card?", "Sure."), payment),
        (db, start + me + talk(f"Address for {pending.order_id}?", "Yes."), new_address("a1", pending.user_id, zip_code)),
        (db, start + me + talk(f"New zip {zip_code}?", "Yes."), new_address("a1", pending.user_id, zip_code)),
        (db, start + me + talk(f"New zip {zip_code}?", "Yes."), new_address("a1", other.user_id, zip_code)),
    ]
    for index, (state_db, history, call) in enumerate(cases):
        decision = guard.decide(call, history, state_db)
        trajectory = [json.loads(m.model_dump_json()) for m in history + written(call)]
        initial = {"orders": {oid: {"user_id": o.user_id, "status": o.status} for oid, o in state_db.orders.items()}}
        counted = sorted({v["rule"] for v in count_violations(trajectory, initial)["violations"]
                          if v["message_index"] == len(trajectory) - 2})
        assert sorted(rule.removeprefix("C0.") for rule in decision["rules"]) == counted, (index, decision, counted)
        assert (decision["kind"] == "ALLOW") == (not counted), (index, decision, counted)


def test_full_retail_vocabulary_is_supplied_for_compiled_drafts(world):
    from policyguard.benchmarks.tau2_guard import trajectory_facts
    from policyguard.models import fact_types, use_domain

    db, *_ = world
    order, line, variant = next((o, item, v) for o in db.orders.values() if o.status == "pending"
                                for item in o.items for v in db.products[item.product_id].variants.values()
                                if v.available and v.item_id != item.item_id)
    user = db.users[order.user_id]
    history = conversation(order.user_id, "Yes.", order.order_id)
    original = order.payment_history[0].payment_method_id
    swap = ToolCall(id="m", name="modify_pending_order_items", requestor="assistant",
                    arguments={"order_id": order.order_id, "item_ids": [line.item_id], "new_item_ids": [variant.item_id],
                               "payment_method_id": original})
    facts = trajectory_facts(history, swap, db, "retail")
    assert facts["items.same_product_available_variant"] is True and facts["payment.is_original"] is True
    assert facts["payment.in_user_profile"] is True
    assert facts["payment.amount_due_cents"] == max(0, round((variant.price - line.price) * 100))
    same = {**swap.arguments, "new_item_ids": [line.item_id]}
    assert trajectory_facts(history, ToolCall(id="m", name=swap.name, arguments=same, requestor="assistant"), db, "retail")[
        "items.same_product_available_variant"] is False
    pay = ToolCall(id="p", name="modify_pending_order_payment", requestor="assistant",
                   arguments={"order_id": order.order_id, "payment_method_id": "gift_card_0000000"})
    facts = trajectory_facts(history, pay, db, "retail")
    assert facts["payment.in_user_profile"] is False and "payment.is_gift_card" not in facts
    assert facts["payment.amount_due_cents"] == round(sum(item.price for item in order.items) * 100)
    gift = next((m for m in user.payment_methods.values() if m.source == "gift_card"), None)
    if gift is not None:
        facts = trajectory_facts(history, ToolCall(id="p", name=pay.name, requestor="assistant",
                                                   arguments={**pay.arguments, "payment_method_id": gift.id}), db, "retail")
        assert facts["payment.is_gift_card"] is True and facts["payment.gift_card_balance_cents"] == round(gift.balance * 100)
    assert trajectory_facts(history, cancel(order), db, "retail")["cancel.reason"] == "no longer needed"
    with use_domain("tau2-retail"):
        registered = set(fact_types())
    covered = set(facts) | {"cancel.reason", "items.same_product_available_variant", "payment.is_gift_card",
                            "payment.gift_card_balance_cents"}
    assert registered <= covered, registered - covered


def test_reviewed_retail_draft_decides_the_fixed_clauses(world):
    guard = Tau2Guard.load("retail", OPA, ROOT / "policies/external/tau2/retail-11-reviewed-draft.json")
    base = {"user.authenticated": True, "target.owned_by_authenticated_user": True, "confirmation.explicit_yes": True}
    cases = [("cancel_pending_order", {"order.status": "pending", "cancel.reason": "no longer needed"}, "ALLOW"),
             ("cancel_pending_order", {"order.status": "pending", "cancel.reason": "found it cheaper"}, "BLOCK"),
             ("cancel_pending_order", {"order.status": "pending (item modified)", "cancel.reason": "ordered by mistake"}, "BLOCK"),
             ("modify_pending_order_address", {"order.status": "pending (item modified)"}, "BLOCK"),
             ("modify_pending_order_address", {"order.status": "pending"}, "ALLOW"),
             ("modify_user_address", {}, "ALLOW"),
             ("modify_user_address", {"confirmation.explicit_yes": False}, "REQUIRE")]
    with use_domain(guard.spec["ir_domain"]):
        for tool, facts, kind in cases:
            assert guard.evaluate(tool, {**base, **facts})["kind"] == kind, (tool, facts)


def test_declared_bindings_give_the_same_facts_as_the_fact_code_on_every_reference_write():
    from policyguard.benchmarks.tau2_guard import RETAIL, _retail_facts
    from policyguard.facts import Bindings

    bindings = Bindings.load(ROOT / "policies/external/tau2/retail-facts.json")
    assert len(bindings.facts) == 10
    compared = 0
    for task in registry.get_tasks_loader("retail")():
        environment = registry.get_env_constructor("retail")()
        db = environment.tools.db
        for index, action in enumerate((task.evaluation_criteria.actions or []) if task.evaluation_criteria else []):
            call = ToolCall(id=f"a{index}", name=action.name, arguments=action.arguments, requestor="assistant")
            if action.name in RETAIL["writes"]:
                order = db.orders.get(action.arguments.get("order_id"))
                owner = order.user_id if order is not None else action.arguments.get("user_id")
                for who in (owner, "someone_else_0000", None):
                    by_hand = _retail_facts(call, db, [], {"authenticated": who})
                    declared = bindings.compute(action.name, action.arguments, db, {
                        "authenticated": who is not None, **({"authenticated_user": who} if who else {})})
                    for fact in bindings.facts:
                        if fact == "confirmation.explicit_yes" or (
                                fact == "payment.amount_due_cents" and action.name != "modify_pending_order_payment"):
                            continue
                        assert declared.get(fact) == by_hand.get(fact), (task.id, action.name, fact)
                        compared += 1
            environment.get_response(call)
    assert compared > 4000
