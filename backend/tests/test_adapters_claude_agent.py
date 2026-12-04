import asyncio
import json

import pytest

sdk = pytest.importorskip("claude_agent_sdk")

from claude_agent_sdk._internal.transport import Transport  # noqa: E402

from policyguard.adapters.claude_agent import policy_hooks, tool_name  # noqa: E402
from policyguard.conversation import Conversation  # noqa: E402

from test_adapters import CARDS, FROZEN, KEPT, STATE, bank_guard, spied  # noqa: E402


@pytest.fixture
def guard(tmp_path):
    return bank_guard(tmp_path)


class ScriptedCli(Transport):
    """The command line's side of the SDK's control protocol: it takes the hooks the SDK registers at initialize and
    sends each scripted tool call through them as the command line does (hook_callback requests), running a call
    unless the PreToolUse hook denies it; "ask" is answered with the user's yes. A call that ran returns what
    `responses` gives for its tool, "done" by default."""

    def __init__(self, calls, responses=None):
        self.responses = responses or {}
        self.calls, self.outbox, self.hooks, self.asked, self.numbers = calls, asyncio.Queue(), {}, {}, iter(range(10**6))
        self.decisions, self.ran = [], []

    async def connect(self):
        pass

    def is_ready(self):
        return True

    async def end_input(self):
        pass

    async def close(self):
        await self.outbox.put(None)

    async def read_messages(self):
        while (message := await self.outbox.get()) is not None:
            yield message

    async def write(self, data):
        for line in data.splitlines():
            message = json.loads(line)
            if message["type"] == "control_request" and message["request"]["subtype"] == "initialize":
                self.hooks = {event: matchers[0]["hookCallbackIds"][0] for event, matchers in message["request"]["hooks"].items()}
                self.on_failure = message["request"]["hooks"]["PreToolUse"][0].get("onFailure")
                await self.outbox.put({"type": "control_response", "response": {
                    "subtype": "success", "request_id": message["request_id"],
                    "response": {"hook_on_failure_supported": True, "hooks_applied": True}}})
            elif message["type"] == "control_response":
                self.asked.pop(message["response"]["request_id"]).set_result(message["response"])
            elif message["type"] == "user":
                asyncio.get_running_loop().create_task(self.play())

    async def hook(self, event, tool, arguments, use, **more):
        request_id = f"cli-{next(self.numbers)}"
        self.asked[request_id] = answer = asyncio.get_running_loop().create_future()
        data = {"hook_event_name": event, "session_id": "s", "transcript_path": "/dev/null", "cwd": "/",
                "tool_name": tool, "tool_input": arguments, "tool_use_id": use, **more}
        await self.outbox.put({"type": "control_request", "request_id": request_id, "request": {
            "subtype": "hook_callback", "callback_id": self.hooks[event], "input": data, "tool_use_id": use}})
        return (await answer)["response"]

    async def play(self):
        for n, (tool, arguments, fails) in enumerate(self.calls):
            said = (await self.hook("PreToolUse", tool, arguments, f"u{n}")).get("hookSpecificOutput", {})
            self.decisions.append((said.get("permissionDecision"), said.get("permissionDecisionReason", "")))
            if said.get("permissionDecision") in (None, "ask"):
                self.ran.append(tool)
                if fails:
                    await self.hook("PostToolUseFailure", tool, arguments, f"u{n}", error="the service is down")
                else:
                    await self.hook("PostToolUse", tool, arguments, f"u{n}", tool_response=self.responses.get(tool, "done"))
        await self.outbox.put({"type": "result", "subtype": "success", "duration_ms": 1, "duration_api_ms": 1,
                               "is_error": False, "num_turns": 1, "session_id": "s", "result": "done"})


def run(cli, hooks):
    async def session():
        async with sdk.ClaudeSDKClient(options=sdk.ClaudeAgentOptions(hooks=hooks), transport=cli) as client:
            await client.query("freeze my card and move money")
            return [message async for message in client.receive_response()]
    return asyncio.run(session())


def test_the_hooks_deny_what_the_guard_refuses_ask_for_a_missing_confirmation_and_report_what_ran(guard):
    told = spied(guard)
    conversation = Conversation({"requester_id": "ana"})
    cli = ScriptedCli([("mcp__bank__freeze_card", {"account_id": "a1"}, False),
                       ("mcp__bank__freeze_card", {"account_id": "b1"}, False),
                       ("Read", {"file_path": "/etc/hosts"}, False),
                       ("mcp__bank__freeze_card", {"account_id": "a1"}, True),
                       ("mcp__bank__transfer", {"account_id": "a1", "amount": 10}, False),
                       ("mcp__bank__transfer", {"account_id": "a1", "amount": 5000}, False)])
    messages = run(cli, policy_hooks(guard, state=STATE, session=conversation))
    assert type(messages[-1]).__name__ == "ResultMessage" and cli.on_failure == "block"
    kinds = [decision for decision, _ in cli.decisions]
    assert kinds == [None, "deny", None, None, "ask", "deny"]
    assert cli.decisions[1][1].startswith("POLICY_GUARD BLOCK") and "confirmation" in cli.decisions[4][1]
    assert told == [("ran", "freeze_card"), ("dropped", "freeze_card"), ("ran", "transfer")]
    assert not conversation.confirmed("transfer", {"account_id": "a1", "amount": 10}), "the call that ran used it up"


def test_with_passing_named_the_hooks_deny_the_other_tools_outside_the_vocabulary(guard):
    cli = ScriptedCli([("Read", {"file_path": "x"}, False), ("Bash", {"command": "rm -rf /"}, False)])
    run(cli, policy_hooks(guard, state=STATE, session=Conversation({"requester_id": "ana"}), passing=["Read"]))
    assert [decision for decision, _ in cli.decisions] == [None, "deny"] and cli.ran == ["Read"]


def test_an_mcp_tool_is_decided_by_its_own_name():
    assert tool_name("mcp__bank__freeze_card") == "freeze_card" and tool_name("Read") == "Read"
    assert tool_name("mcp__bank__a__b") == "a__b"


def test_what_a_call_returned_goes_to_the_conversation_a_passing_tools_too(guard):
    conversation = Conversation({"requester_id": "ana"})
    cli = ScriptedCli([("Read", {"file_path": "cards.json"}, False),
                       ("mcp__bank__freeze_card", {"account_id": "a1"}, False),
                       ("mcp__bank__freeze_card", {"account_id": "b1"}, False)],
                      {"Read": json.dumps(CARDS), "mcp__bank__freeze_card": FROZEN})
    run(cli, policy_hooks(guard, state=STATE, session=conversation))
    assert cli.ran == ["Read", "mcp__bank__freeze_card"] and conversation.records == KEPT
