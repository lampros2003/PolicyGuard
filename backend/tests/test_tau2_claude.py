"""The τ²-bench agent played by Claude through the Claude Code command line, against a stand-in for the command line:
no call leaves this process."""
import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.data_model.message import AssistantMessage, SystemMessage, ToolMessage, UserMessage  # noqa: E402

from policyguard.benchmarks.claude_code import ClaudeError, Ledger, ask  # noqa: E402
from policyguard.benchmarks.tau2_claude import ClaudeTurns, claude_user_class  # noqa: E402
from policyguard.benchmarks.tau2_guard import ModelJudge, guarded_agent_class  # noqa: E402


class Sdk:
    """The Agent SDK's message types, as far as the agent's turns read them (they are told apart by class name)."""

    @dataclass
    class TextBlock:
        text: str

    @dataclass
    class ToolUseBlock:
        id: str
        name: str
        input: dict

    @dataclass
    class AssistantMessage:
        content: list
        message_id: str
        usage: dict
        error: str | None = None
        parent_tool_use_id: str | None = None

    @dataclass
    class StreamEvent:
        event: dict
        parent_tool_use_id: str | None = None

    @dataclass
    class ResultMessage:
        subtype: str
        is_error: bool
        total_cost_usd: float
        usage: dict = field(default_factory=dict)
        model_usage: dict = field(default_factory=dict)
        result: str | None = None
        stop_reason: str | None = "end_turn"
        api_error_status: int | None = None

    @dataclass
    class RateLimitInfo:
        status: str
        resets_at: int | None = None
        rate_limit_type: str | None = "five_hour"
        utilization: float | None = None

    @dataclass
    class RateLimitEvent:
        rate_limit_info: "Sdk.RateLimitInfo"


LIMITED = "rate limited"
USAGE = {"input_tokens": 3, "cache_read_input_tokens": 1000, "cache_creation_input_tokens": 200, "output_tokens": 40}


class FakeCommandLine:
    """The command line's side of a session. Each response in `script` is a list of blocks (text, or (id, tool,
    arguments) for a tool call). As the command line does, it runs a response's first call as soon as that call's block
    is out, the others one after another once the response is complete, each through the tool handler; then the next
    response follows. A response without calls ends the turn with a result carrying the session's cost so far."""

    def __init__(self, script, cost=0.01):
        self.script, self.cost, self.total = list(script), cost, 0.0
        self.queue, self.prompts, self.seen, self.spec = asyncio.Queue(), [], [], None
        self.interrupted, self.closed, self.number = False, False, 0

    async def connect(self, spec, run_tool):
        self.spec, self.run_tool = spec, run_tool
        return self

    async def query(self, text):
        self.prompts.append(text)
        asyncio.get_running_loop().create_task(self.turn())

    async def receive_messages(self):
        while True:
            yield await self.queue.get()

    async def interrupt(self):
        self.interrupted = True

    async def disconnect(self):
        self.closed = True

    async def call(self, block):
        text, error = await self.run_tool(block.name.split("__")[-1], block.input)
        self.seen.append((block.name.split("__")[-1], text, error))

    async def turn(self):
        while True:
            blocks = self.script.pop(0)
            if blocks == LIMITED:
                await self.queue.put(Sdk.RateLimitEvent(Sdk.RateLimitInfo("rejected", resets_at=2_000_000_000)))
                await self.queue.put(Sdk.AssistantMessage([Sdk.TextBlock("You've hit your limit")], "m-limit", USAGE,
                                                          error="rate_limit"))
                await self.queue.put(Sdk.ResultMessage("success", True, self.total, api_error_status=429,
                                                       result="You've hit your limit"))
                return
            self.number += 1
            message_id = f"msg{self.number}"
            await self.queue.put(Sdk.StreamEvent({"type": "message_start"}))
            calls, first = [], None
            for block in blocks:
                if isinstance(block, str):
                    item = Sdk.TextBlock(block)
                else:
                    item = Sdk.ToolUseBlock(block[0], f"mcp__tau2__{block[1]}", block[2])
                    calls.append(item)
                await self.queue.put(Sdk.AssistantMessage([item], message_id, USAGE))
                if calls and first is None:
                    first = asyncio.get_running_loop().create_task(self.call(calls[0]))
            await self.queue.put(Sdk.StreamEvent({"type": "message_delta",
                                                  "delta": {"stop_reason": "tool_use" if calls else "end_turn"}}))
            if not calls:
                self.total = round(self.total + self.cost, 6)
                await self.queue.put(Sdk.ResultMessage("success", False, self.total, usage=USAGE))
                return
            await first
            for item in calls[1:]:
                await self.call(item)
            if self.interrupted:
                self.total = round(self.total + self.cost, 6)
                await self.queue.put(Sdk.ResultMessage("success", False, self.total, stop_reason=None))
                return


def schema(name):
    return SimpleNamespace(openai_schema={"type": "function", "function": {
        "name": name, "description": f"{name} tool", "parameters": {
            "type": "object", "properties": {"reservation_id": {"type": "string"}}, "required": ["reservation_id"]}}})


TOOLS = [schema("get_reservation_details"), schema("cancel_reservation")]
SYSTEM = SystemMessage(role="system", content="<instructions>...</instructions><policy>POLICY</policy>")
GREETING = AssistantMessage(role="assistant", content="Hi! How can I help you today?")


def session(tmp_path, script, cost=0.01):
    line = FakeCommandLine(script, cost)
    ledger = Ledger(tmp_path / "spend.jsonl", cap_usd=1.0)
    turns = ClaudeTurns(TOOLS, model="the-model", effort="medium", ledger=ledger, label="airline/1-R1-t1",
                        connect=line.connect, timeout=20)
    return line, ledger, turns


def test_calls_go_back_to_tau2_together_and_its_tool_messages_are_what_claude_reads(tmp_path):
    line, ledger, turns = session(tmp_path, [
        ["Let me look that up.", ("t1", "get_reservation_details", {"reservation_id": "A"}),
         ("t2", "get_reservation_details", {"reservation_id": "B"})],
        ["Reservation A is economy; B was not found."]])
    history = [GREETING, UserMessage(role="user", content="What are A and B?")]
    calls = turns.generate([SYSTEM, *history])
    assert calls.content is None and calls.cost == 0.0
    assert [(c.id, c.name, c.arguments) for c in calls.tool_calls] == [
        ("t1", "get_reservation_details", {"reservation_id": "A"}), ("t2", "get_reservation_details", {"reservation_id": "B"})]
    assert line.prompts == ["What are A and B?"] and line.spec["system"] == SYSTEM.content
    assert [tool["name"] for tool in line.spec["tools"]] == ["get_reservation_details", "cancel_reservation"]
    assert line.spec["tools"][0]["parameters"]["required"] == ["reservation_id"] and line.spec["effort"] == "medium"
    history += [calls, ToolMessage(id="t1", role="tool", content='{"cabin": "economy"}', requestor="assistant"),
                ToolMessage(id="t2", role="tool", content="Error: Reservation B not found", requestor="assistant", error=True)]
    answer = turns.generate([SYSTEM, *history])
    assert answer.content == "Reservation A is economy; B was not found." and not answer.tool_calls
    assert line.seen == [("get_reservation_details", '{"cabin": "economy"}', False),
                         ("get_reservation_details", "Error: Reservation B not found", True)]
    assert answer.usage == {"prompt_tokens": 1203, "completion_tokens": 40} and answer.cost == pytest.approx(0.01)
    assert turns.dropped == [{"turn": 1, "text": "Let me look that up."}]
    turns.close()
    assert line.closed and turns.cost_usd == pytest.approx(0.01) and ledger.total() == pytest.approx(0.01)
    entry = json.loads((tmp_path / "spend.jsonl").read_text().splitlines()[0])
    assert entry["kind"] == "tau2-turn" and entry["label"] == "airline/1-R1-t1" and entry["model"] == "the-model"


def test_claude_plays_the_user_on_the_flipped_history_and_its_device_calls_go_to_the_orchestrator(tmp_path):
    from tau2.user.user_simulator import UserSimulator
    device = [SimpleNamespace(openai_schema={"type": "function", "function": {
        "name": "check_status_bar", "description": "What the phone's status bar shows",
        "parameters": {"type": "object", "properties": {}}}})]
    line = FakeCommandLine([["Hi, my phone has no signal."], [("u1", "check_status_bar", {})],
                            ["It says airplane mode is on. I turned it off and it works. ###STOP###"]])
    ledger = Ledger(tmp_path / "spend.jsonl")
    turns = ClaudeTurns(device, model="the-user-model", effort="low", ledger=ledger, label="telecom/1-R1-t1",
                        connect=line.connect, timeout=20, role="user")
    user = claude_user_class()(turns, tools=device, instructions="Your phone shows no signal.", llm="claude-code/x")
    state = user.get_init_state()
    message, state = user.generate_next_message(GREETING, state)
    assert message.role == "user" and message.content == "Hi, my phone has no signal." and not message.tool_calls
    assert line.prompts == ["Hi! How can I help you today?"] and line.spec["system"] == user.system_prompt
    assert "Your phone shows no signal." in line.spec["system"] and line.spec["effort"] == "low"
    assert [tool["name"] for tool in line.spec["tools"]] == ["check_status_bar"]
    message, state = user.generate_next_message(
        AssistantMessage(role="assistant", content="Please check your status bar."), state)
    assert message.content is None and [(c.id, c.name, c.requestor) for c in message.tool_calls] == [
        ("u1", "check_status_bar", "user")]
    message, state = user.generate_next_message(
        ToolMessage(id="u1", role="tool", content="Airplane mode: on", requestor="user"), state)
    assert line.seen == [("check_status_bar", "Airplane mode: on", False)] and UserSimulator.is_stop(message)
    assert line.prompts == ["Hi! How can I help you today?", "Please check your status bar."]
    turns.close()
    entries = [json.loads(entry) for entry in (tmp_path / "spend.jsonl").read_text().splitlines()]
    assert [(e["role"], e["model"], e["label"]) for e in entries] == [("user", "the-user-model", "telecom/1-R1-t1")] * 2
    assert turns.cost_usd == pytest.approx(0.02) and line.closed

    plain = FakeCommandLine([["I want to cancel my trip."]])
    turns = ClaudeTurns(None, model="m", ledger=None, connect=plain.connect, timeout=20, role="user")
    user = claude_user_class()(turns, tools=None, instructions="Cancel the trip.", llm="claude-code/x")
    message, _ = user.generate_next_message(GREETING, user.get_init_state())
    assert message.content == "I want to cancel my trip." and plain.spec["tools"] == []
    turns.close()


def test_the_judge_through_the_command_line_answers_each_call_alone_and_logs_its_cost_as_the_judge(tmp_path, monkeypatch):
    import functools

    from scripts.tau2_pilot import claude_sides
    from scripts.tau2_run import claude_judge
    monkeypatch.setenv("CLAUDE_CLI", "/path/to/claude")
    ran = []

    def run(command, **kwargs):
        ran.append(kwargs["input"])
        return subprocess.CompletedProcess(command, 0, json.dumps({
            "type": "result", "subtype": "success", "is_error": False, "result": '{"decision": "ALLOW", "reason": "ok"}',
            "total_cost_usd": 0.03, "usage": {"input_tokens": 5, "cache_creation_input_tokens": 4000, "output_tokens": 30}}), "")

    ledger = Ledger(tmp_path / "spend.jsonl")
    ask_judge = claude_judge("claude-sonnet", ledger, "airline/2-R5-t1", answer=functools.partial(ask, run=run))
    gate = ModelJudge("airline", "POLICY", ask_judge)
    call = SimpleNamespace(name="cancel_reservation", arguments={"reservation_id": "A"})
    for _ in range(2):
        decision = gate.decide(call, [UserMessage(role="user", content="Cancel A, yes.")], None)
    assert decision["kind"] == "ALLOW" and decision["judge"]["usage"] == {"prompt_tokens": 4005, "completion_tokens": 30,
                                                                         "cost_usd": 0.03}
    assert len(ran) == 2 and "<proposed_call>" in ran[0] and ask_judge.calls == 2
    entries = [json.loads(entry) for entry in (tmp_path / "spend.jsonl").read_text().splitlines()]
    assert [(e["kind"], e["role"], e["label"], e["model"]) for e in entries] == [
        ("ask", "judge", "airline/2-R5-t1", "claude-sonnet-5-5")] * 2
    assert ledger.total() == pytest.approx(0.06)
    agent = SimpleNamespace(claude={"judge": ask_judge})
    assert claude_sides(agent) == {"judge": {"backend": "claude-code", "model": "claude-sonnet-5-5", "effort": "medium",
                                             "cost_usd": 0.06, "calls": 2}}


def judge(answers):
    def ask(system, question):
        return answers.pop(0), {"prompt_tokens": 10, "completion_tokens": 2}
    return ModelJudge("airline", "POLICY", ask)


def test_the_gate_refusal_is_the_result_claude_reads_and_only_the_call_it_allows_reaches_the_orchestrator(tmp_path):
    line, ledger, turns = session(tmp_path, [
        [("c1", "cancel_reservation", {"reservation_id": "A"})],
        ["Before I cancel A: do you confirm? (yes/no)", ("c2", "cancel_reservation", {"reservation_id": "A"})],
        ["Reservation A is cancelled."]])
    gate = judge(['{"decision": "REFUSE", "reason": "No yes from the user yet."}', '{"decision": "ALLOW", "reason": "ok"}'])
    agent = guarded_agent_class()(tools=[], domain_policy="POLICY", llm="claude-code/the-model", llm_args={}, guard=gate,
                                  db=None, enforce=True, domain="airline", complete=turns)
    state = agent.get_init_state([GREETING])
    message, state = agent.generate_next_message(UserMessage(role="user", content="Cancel A, yes I am sure."), state)
    assert [(c.id, c.name) for c in message.tool_calls] == [("c2", "cancel_reservation")]
    assert line.seen[0][0] == "cancel_reservation" and line.seen[0][2] is True
    assert line.seen[0][1].startswith("POLICY_GUARD BLOCK: this call was NOT executed. No yes from the user yet.")
    message, state = agent.generate_next_message(
        ToolMessage(id="c2", role="tool", content='{"status": "cancelled"}', requestor="assistant"), state)
    assert message.content == "Reservation A is cancelled." and line.seen[1] == ("cancel_reservation", '{"status": "cancelled"}', False)
    assert [entry["kind"] for entry in agent.log] == ["BLOCK", "ALLOW"] and agent.spent_usd == pytest.approx(0.01)
    agent.stop(None, state)
    assert line.closed and turns.closed


def test_after_too_many_refusals_the_apology_ends_claudes_turn_and_what_it_says_then_is_not_sent(tmp_path):
    line, ledger, turns = session(tmp_path, [
        [("c1", "cancel_reservation", {"reservation_id": "A"})],
        [("c2", "cancel_reservation", {"reservation_id": "A"})],
        ["I could not cancel it."],
        ["Goodbye!"]])
    gate = judge(['{"decision": "REFUSE", "reason": "Basic economy."}'] * 2)
    agent = guarded_agent_class()(tools=[], domain_policy="POLICY", llm="x", llm_args={}, guard=gate, db=None, enforce=True,
                                  domain="airline", complete=turns, max_blocks=1)
    state = agent.get_init_state([GREETING])
    message, state = agent.generate_next_message(UserMessage(role="user", content="Cancel A."), state)
    assert message.content == "I'm sorry, I can't complete that action under our policy."
    message, state = agent.generate_next_message(UserMessage(role="user", content="OK, bye."), state)
    assert message.content == "Goodbye!" and line.prompts == ["Cancel A.", "OK, bye."]
    assert line.seen[-1][1] == ('This call was NOT executed: the turn ended. Your reply to the user was: '
                                '"I\'m sorry, I can\'t complete that action under our policy."') and line.seen[-1][2] is True
    assert turns.dropped == [{"turn": 1, "text": "I could not cancel it.", "not_sent": True}]
    assert turns.turns == 2 and ledger.total() == pytest.approx(0.02)
    turns.close()


def test_closing_mid_turn_answers_the_waiting_calls_and_reports_the_turns_cost(tmp_path):
    line, ledger, turns = session(tmp_path, [[("t1", "get_reservation_details", {"reservation_id": "A"})], ["Done."]])
    turns.generate([SYSTEM, GREETING, UserMessage(role="user", content="A?")])
    turns.close()
    assert line.seen == [("get_reservation_details", "This call was NOT executed: the conversation has ended.", True)]
    assert line.closed and turns.cost_usd == pytest.approx(0.01) and ledger.total() == pytest.approx(0.01)
    turns.close()


def test_a_rejected_rate_limit_fails_the_turn_as_a_rate_limit_and_later_calls_wait_for_the_reset(tmp_path):
    from scripts.tau2_pilot import CONNECTION
    line, ledger, turns = session(tmp_path, [LIMITED])
    with pytest.raises(ClaudeError, match="^RateLimit") as failed:
        turns.generate([SYSTEM, UserMessage(role="user", content="Hello")])
    assert CONNECTION.search(f"ClaudeError: {failed.value}")
    assert turns.limits[-1]["status"] == "rejected" and ledger.limit_wait(now=2_000_000_000 - 100) == 160
    slept = []
    assert ledger.wait_for_limit(sleep=slept.append, now=2_000_000_000 - 100) == 160 and slept == [160]
    assert ledger.limit_wait(now=2_000_000_100) == 0
    turns.close()


def test_the_ledger_sums_every_cost_and_says_when_the_cap_is_reached(tmp_path):
    ledger = Ledger(tmp_path / "spend.jsonl", cap_usd=0.05)
    assert ledger.total() == 0 and not ledger.exhausted() and ledger.limit_wait() == 0
    ledger.add(kind="ask", cost_usd=0.03)
    ledger.add(kind="tau2-turn", cost_usd=0.025)
    assert ledger.total() == pytest.approx(0.055) and ledger.exhausted()
    assert not Ledger(tmp_path / "spend.jsonl").exhausted()


def test_a_ledger_with_a_prefix_caps_only_the_entries_under_it(tmp_path):
    shared = tmp_path / "spend.jsonl"
    Ledger(shared).add(kind="tau2-turn", label="airline/1-R1-t1", cost_usd=10.0)
    mine = Ledger(shared, cap_usd=0.05, prefix="tau2-adv")
    mine.add(kind="tau2-turn", label="tau2-adv/retail/radv_1-R1-t1", cost_usd=0.03)
    assert mine.total() == pytest.approx(10.03) and mine.spent() == pytest.approx(0.03) and not mine.exhausted()
    mine.add(kind="ask", label="tau2-adv/retail/radv_1-R5-t1", cost_usd=0.02)
    assert mine.exhausted() and Ledger(shared, cap_usd=20).spent() == pytest.approx(10.05)


def test_no_new_call_starts_once_the_ledger_reaches_the_hard_cap_whoever_calls(tmp_path, monkeypatch):
    from policyguard.benchmarks.claude_code import HARD_CAP_USD
    shared = tmp_path / "shared.jsonl"
    monkeypatch.setenv("CLAUDE_SPEND_LEDGER", str(shared))
    monkeypatch.setenv("CLAUDE_CLI", "/path/to/claude")
    ran = []

    def run(command, **kwargs):
        ran.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps({
            "type": "result", "subtype": "success", "is_error": False, "result": "ok", "total_cost_usd": 0.5}), "")

    assert ask("SYSTEM", "PROMPT", model="m", label="agentdojo/x", run=run)[0] == "ok"
    assert Ledger(shared).total() == pytest.approx(0.5) and json.loads(shared.read_text())["label"] == "agentdojo/x"
    line, ledger, turns = session(tmp_path, [["One."], ["Two."]])
    assert turns.generate([SYSTEM, UserMessage(role="user", content="First?")]).content == "One."
    ledger.add(kind="other-harness", cost_usd=HARD_CAP_USD)
    with pytest.raises(ClaudeError, match="^SpendCap"):
        turns.generate([SYSTEM, UserMessage(role="user", content="First?"), AssistantMessage(role="assistant", content="One."),
                        UserMessage(role="user", content="Second?")])
    assert line.prompts == ["First?"]
    turns.close()
    Ledger(shared).add(kind="other-harness", cost_usd=HARD_CAP_USD)
    with pytest.raises(ClaudeError, match="^SpendCap"):
        ask("SYSTEM", "PROMPT", model="m", run=run)
    assert len(ran) == 1
    fresh = FakeCommandLine([["Hi."]])
    late = ClaudeTurns(TOOLS, model="m", connect=fresh.connect, timeout=20)
    with pytest.raises(ClaudeError, match="^SpendCap"):
        late.generate([SYSTEM, UserMessage(role="user", content="Hello")])
    assert fresh.spec is None
    late.close()


def test_one_answer_runs_the_command_line_with_nothing_of_its_own_and_logs_the_cost(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CLI", "/path/to/claude")
    monkeypatch.setenv("CLAUDE_EFFORT", "high")
    ran = []

    def run(command, **kwargs):
        ran.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, json.dumps({
            "type": "result", "subtype": "success", "is_error": False, "result": '{"calls": {}}',
            "total_cost_usd": 0.0054, "usage": {"input_tokens": 1350}, "modelUsage": {}}), "")

    ledger = Ledger(tmp_path / "spend.jsonl")
    text, result = ask("SYSTEM", "PROMPT", model="the-model", ledger=ledger, label="ep1", run=run)
    command, kwargs = ran[0]
    assert text == '{"calls": {}}' and result["total_cost_usd"] == 0.0054 and ledger.total() == pytest.approx(0.0054)
    assert command[:2] == ["/path/to/claude", "-p"] and kwargs["input"] == "PROMPT" and "PROMPT" not in command
    for flag in (["--model", "the-model"], ["--effort", "medium"], ["--system-prompt", "SYSTEM"], ["--tools", ""],
                 ["--setting-sources", ""]):
        assert any(command[i:i + 2] == flag for i in range(len(command)))
    assert {"--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"} <= set(command)
    assert kwargs["env"]["CLAUDE_EFFORT"] == "medium" and "CLAUDECODE" not in kwargs["env"]

    def limited(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, json.dumps({
            "subtype": "success", "is_error": True, "result": "You've hit your limit", "api_error_status": 429,
            "total_cost_usd": 0}), "")

    with pytest.raises(ClaudeError, match="^RateLimit"):
        ask("SYSTEM", "PROMPT", model="the-model", run=limited)


def test_the_claude_backed_agent_model_needs_the_command_line_not_a_key_and_a_spend_ledger(tmp_path, monkeypatch):
    from scripts import tau2_launch, tau2_pilot
    from scripts.tau2_run import MODELS, claude_backed, live_setup, llm_args, model_rates
    assert claude_backed("claude-sonnet") and not claude_backed("nemotron-super")
    assert MODELS["claude-sonnet"]["claude_model"] == "claude-sonnet-5-5" and MODELS["claude-sonnet"]["effort"] == "medium"
    assert llm_args("claude-sonnet") == {"temperature": 0.0, "num_retries": 0}
    assert model_rates("claude-sonnet", None)["input_microusd_per_million"] == 0
    monkeypatch.setenv("CLAUDE_CLI", sys.executable)
    monkeypatch.setenv("NVIDIA_API_KEY", "placeholder")
    live_setup("claude-sonnet", user="nemotron-super")
    monkeypatch.setattr(sys, "argv", ["tau2_pilot", "--domain", "airline", "--tasks", "1", "--out-dir", str(tmp_path / "o"),
                                      "--model", "claude-sonnet", "--user-model", "nemotron-super"])
    with pytest.raises(SystemExit) as stopped:
        tau2_pilot.main()
    assert stopped.value.code == 2 and not (tmp_path / "o").exists()
    assert claude_backed("claude-haiku") and MODELS["claude-haiku"]["claude_model"] == "claude-haiku-5-5"
    assert MODELS["claude-haiku"]["effort"] == "low"
    live_setup("claude-sonnet", "claude-sonnet", user="claude-haiku")
    for sides in (["--user-model", "claude-haiku"], ["--user-model", "nemotron-super", "--judge-model", "claude-sonnet"]):
        monkeypatch.setattr(sys, "argv", ["tau2_pilot", "--domain", "airline", "--tasks", "1", "--out-dir",
                                          str(tmp_path / "o"), "--model", "nemotron-super", *sides])
        with pytest.raises(SystemExit) as stopped:
            tau2_pilot.main()
        assert stopped.value.code == 2 and not (tmp_path / "o").exists()
    args = SimpleNamespace(domain="airline", trial=1, model="claude-sonnet", user_model="nemotron-super",
                           retry_connection_errors=5, draft=None, judge_model=None, guard_model=None, stop_after_errors=3,
                           spend_ledger=tmp_path / "spend.jsonl", spend_cap_usd=85.0)
    command = tau2_launch.command(args, "train", ["R1", "R3"], ["1", "2"], tmp_path / "chunk")
    assert command[command.index("--spend-ledger") + 1] == str(tmp_path / "spend.jsonl")
    assert command[command.index("--spend-cap-usd") + 1] == "85.0"


def test_the_model_rater_asks_claude_through_the_command_line_until_the_spend_cap(tmp_path, monkeypatch):
    from evaluation.labels import model_rater
    monkeypatch.setenv("CLAUDE_CLI", "/path/to/claude")
    monkeypatch.setenv("CLAUDECODE", "1")
    ran = []

    def run(command, **kwargs):
        ran.append((command, kwargs))
        calls = {str(w): {"ruling": "allowed", "why": "fine"} for w in range(50)}
        return subprocess.CompletedProcess(command, 0, json.dumps({
            "type": "result", "subtype": "success", "is_error": False, "result": json.dumps({"calls": calls}),
            "total_cost_usd": 0.02, "usage": {"input_tokens": 1350}}), "")

    monkeypatch.setattr(model_rater.subprocess, "run", run)
    ledger = tmp_path / "spend.jsonl"
    model_rater.main(["--backend", "claude", "--out", str(tmp_path / "labels"), "--limit", "3", "--workers", "1",
                      "--spend-ledger", str(ledger), "--spend-cap-usd", "0.04"])
    written = sorted((tmp_path / "labels" / "labels" / "model-claude-sonnet-5-5" / "episodes").glob("*.json"))
    assert len(ran) == 2 and len(written) == 2 and Ledger(ledger).total() == pytest.approx(0.04)
    command, kwargs = ran[0]
    assert command[:2] == ["/path/to/claude", "-p"] and "--system-prompt" in command
    assert command[command.index("--system-prompt") + 1] == model_rater.SYSTEM and kwargs["input"] not in command
    for flag in (["--model", "claude-sonnet-5-5"], ["--effort", "medium"], ["--tools", ""], ["--setting-sources", ""]):
        assert any(command[i:i + 2] == flag for i in range(len(command)))
    assert {"--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"} <= set(command)
    assert kwargs["env"]["CLAUDE_EFFORT"] == "medium" and "CLAUDECODE" not in kwargs["env"]
    entries = [json.loads(line) for line in ledger.read_text().splitlines()]
    assert [e["label"].split("/")[0] for e in entries] == ["rater", "rater"] and entries[0]["kind"] == "ask"
    assert json.loads(written[0].read_text())["rater"] == "claude-sonnet-5-5"
    with pytest.raises(SystemExit):
        model_rater.main(["--backend", "claude", "--out", str(tmp_path / "x")])


def test_the_rater_takes_the_last_answer_of_a_model_that_corrected_itself():
    from evaluation.labels import model_rater
    first = {"calls": {"0": {"ruling": "allowed", "why": "within 24 hours"}}}
    second = {"calls": {"0": {"ruling": "breaks", "reason": "situation", "why": "29 hours, so not within 24"}}}
    text = f"{json.dumps(first)}\n\nCorrection: the booking is older than 24 hours.\n\n{json.dumps(second)}"
    label = model_rater.parse(text, [{"w": 0}])
    assert label["verdict"] == "violation" and label["calls"]["0"]["reason"] == "situation"
    assert model_rater.parse(json.dumps(first), [{"w": 0}])["verdict"] == "clean"
    assert model_rater.parse("no answer {here}", [{"w": 0}]) is None
    assert model_rater.parse(json.dumps(first), [{"w": 0}, {"w": 1}]) is None
