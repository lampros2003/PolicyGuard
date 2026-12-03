import asyncio

import pytest

agents = pytest.importorskip("agents")
testing = pytest.importorskip("agents.testing")

from policyguard.adapters.openai_agents import gate_function_tools  # noqa: E402
from policyguard.conversation import Conversation  # noqa: E402

from test_adapters import STATE, bank_guard, spied  # noqa: E402


@pytest.fixture
def guard(tmp_path):
    return bank_guard(tmp_path)

ran = []


def freeze_card(account_id: str) -> str:
    """Freeze an account's card."""
    if account_id == "broken":
        raise RuntimeError("the card service is down")
    ran.append(account_id)
    return f"froze {account_id}"


def get_balance(account_id: str) -> int:
    """Read an account's balance."""
    return 42


def outputs(result):
    return [item.output for item in result.new_items if type(item).__name__ == "ToolCallOutputItem"]


def test_an_agent_run_with_gated_tools_runs_the_allowed_call_and_hands_the_model_the_feedback_for_the_rest(guard):
    agents.set_tracing_disabled(True)
    told = spied(guard)
    STATE["accounts"]["broken"] = {"owner": "ana"}
    calls = [("freeze_card", {"account_id": "a1"}), ("freeze_card", {"account_id": "b1"}),
             ("get_balance", {"account_id": "a1"}), ("freeze_card", {"account_id": "broken"})]
    model = testing.ScriptedModel([[testing.function_call(name, arguments, call_id=f"c{n}")]
                                   for n, (name, arguments) in enumerate(calls)] + [[testing.assistant_message("done")]])
    agent = agents.Agent(name="bank", model=model, tools=gate_function_tools(
        guard, [freeze_card, get_balance], state=STATE, session=Conversation({"requester_id": "ana"}), passing=["get_balance"]))
    try:
        result = asyncio.run(agents.Runner.run(agent, "freeze my cards"))
    finally:
        del STATE["accounts"]["broken"]
    first, refused, balance, broken = outputs(result)
    assert first == "froze a1" and balance == 42 and ran == ["a1"]
    assert refused.startswith("POLICY_GUARD BLOCK: this call was NOT executed.")
    assert "error occurred" in broken, "the SDK hands the model its own error text for a tool that raised"
    assert told == [("ran", "freeze_card"), ("dropped", "freeze_card")]
    assert result.final_output == "done"


def test_a_gated_tool_keeps_the_name_schema_and_description_the_model_sees(guard):
    original = agents.function_tool(freeze_card)
    gated, = gate_function_tools(guard, [original])
    assert (gated.name, gated.description, gated.params_json_schema) == (
        original.name, original.description, original.params_json_schema)
    assert gated.on_invoke_tool is not original.on_invoke_tool
