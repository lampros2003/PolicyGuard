import asyncio
import json

import pytest

pytest.importorskip("langchain_core")
prebuilt = pytest.importorskip("langgraph.prebuilt")

from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402

from policyguard.adapters.langchain import policy_middleware, tool_node_wrappers  # noqa: E402
from policyguard.conversation import Conversation  # noqa: E402

from test_adapters import CARDS, STATE, bank_guard, spied  # noqa: E402


@pytest.fixture
def guard(tmp_path):
    return bank_guard(tmp_path)

ran = []


@tool
def freeze_card(account_id: str) -> str:
    """Freeze an account's card."""
    if account_id == "broken":
        raise ValueError("the card service is down")
    ran.append(account_id)
    return f"froze {account_id}"


@tool
def get_balance(account_id: str) -> int:
    """Read an account's balance."""
    return 42


@tool
def get_cards() -> str:
    """List the cards."""
    return json.dumps(CARDS)


CALLS = [("freeze_card", {"account_id": "a1"}), ("freeze_card", {"account_id": "b1"}),
         ("get_balance", {"account_id": "a1"}), ("freeze_card", {"account_id": "broken"})]


def asking(calls):
    return AIMessage(content="", tool_calls=[{"name": name, "args": arguments, "id": f"c{n}", "type": "tool_call"}
                                             for n, (name, arguments) in enumerate(calls)])


def graph(node):
    """A graph whose one node is the tool node, as LangGraph runs it."""
    from langgraph.graph import START, MessagesState, StateGraph
    built = StateGraph(MessagesState)
    built.add_node("tools", node)
    built.add_edge(START, "tools")
    return built.compile()


@pytest.fixture
def broken_account():
    STATE["accounts"]["broken"] = {"owner": "ana"}
    yield
    del STATE["accounts"]["broken"]


@pytest.mark.parametrize("run", ["invoke", "ainvoke"])
def test_a_tool_node_runs_the_allowed_calls_and_answers_the_others_with_the_feedback(guard, broken_account, run):
    told, ran[:] = spied(guard), []
    node = prebuilt.ToolNode([freeze_card, get_balance], handle_tool_errors=True, **tool_node_wrappers(
        guard, state=STATE, session=Conversation({"requester_id": "ana"}), passing=["get_balance"]))
    state, app = {"messages": [asking(CALLS)]}, graph(node)
    answered = app.invoke(state) if run == "invoke" else asyncio.run(app.ainvoke(state))
    messages = {message.tool_call_id: message for message in answered["messages"][1:]}
    assert messages["c0"].content == "froze a1" and messages["c2"].content == "42" and ran == ["a1"]
    assert messages["c1"].status == "error" and messages["c1"].content.startswith("POLICY_GUARD BLOCK")
    assert messages["c3"].status == "error" and "card service is down" in messages["c3"].content
    assert sorted(told) == [("dropped", "freeze_card"), ("ran", "freeze_card")]


def test_a_tool_that_raises_through_the_node_is_reported_dropped_and_the_exception_goes_on(guard, broken_account):
    told = spied(guard)
    node = prebuilt.ToolNode([freeze_card], **tool_node_wrappers(guard, state=STATE, session={"requester_id": "ana"}))
    with pytest.raises(ValueError, match="card service is down"):
        graph(node).invoke({"messages": [asking(CALLS[3:])]})
    assert told == [("dropped", "freeze_card")]


def test_the_session_can_be_found_per_request_for_one_conversation_per_thread(guard):
    conversations = {"t1": Conversation({"requester_id": "ana"}), "t2": Conversation({"requester_id": "bo"})}
    node = prebuilt.ToolNode([freeze_card], **tool_node_wrappers(
        guard, state=STATE, session=lambda request: conversations[request.runtime.config["configurable"]["thread_id"]]))
    for thread, allowed in (("t1", True), ("t2", False)):
        answered = graph(node).invoke({"messages": [asking(CALLS[:1])]}, {"configurable": {"thread_id": thread}})
        assert (answered["messages"][-1].status != "error") == allowed


def test_what_a_call_returned_goes_to_the_conversation(guard):
    conversation = Conversation({"requester_id": "ana"})
    node = prebuilt.ToolNode([get_cards, freeze_card], **tool_node_wrappers(guard, state=STATE, session=conversation,
                                                                            passing=["get_cards"]))
    graph(node).invoke({"messages": [asking([("get_cards", {})])]})
    assert conversation.records == {"card_4419201": {"brand": "visa", "last_four": "6791"}}


def test_an_agent_made_with_create_agent_and_the_middleware_runs_offline_and_is_gated(guard):
    agents = pytest.importorskip("langchain.agents")
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel

    class Scripted(GenericFakeChatModel):
        def bind_tools(self, tools, **options):
            return self

    told, ran[:] = spied(guard), []
    model = Scripted(messages=iter([asking(CALLS[:2]), AIMessage(content="done")]))
    agent = agents.create_agent(model, [freeze_card, get_balance], middleware=[
        policy_middleware(guard, state=STATE, session=Conversation({"requester_id": "ana"}))])
    result = agent.invoke({"messages": [{"role": "user", "content": "freeze a1 and b1"}]})
    answers = [message for message in result["messages"] if isinstance(message, ToolMessage)]
    assert [message.status for message in answers] == ["success", "error"] and ran == ["a1"]
    assert answers[1].content.startswith("POLICY_GUARD BLOCK") and result["messages"][-1].content == "done"
    assert told == [("ran", "freeze_card")]
