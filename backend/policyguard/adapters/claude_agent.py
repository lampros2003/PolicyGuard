"""The gate for the Claude Agent SDK: hooks that decide every call of a tool in the policy's vocabulary.

    options = ClaudeAgentOptions(mcp_servers=..., hooks=policy_hooks(guard, state=load_db, session=conversation))

Before a call (PreToolUse) the guard decides it. A call that is not allowed is denied with the guard's feedback as the
reason the agent reads; when the user's confirmation of exactly this call is all it lacks, the SDK is told to ask the
user, and a call the user lets run counts as confirmed. After the call (PostToolUse, PostToolUseFailure) the guard is
told it ran or failed, and what a call returned (`tool_response`, a passing lookup's too) goes to the conversation
(`Conversation.returned`), so the judge of the user's yes knows which card or item each id is. Tools outside the
vocabulary are left to the SDK's own permission settings, unless `passing` names the ones to leave so and the rest are
denied. An MCP tool, `mcp__<server>__<tool>`, is decided as `<tool>`.
"""
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..guard import Guard
from .gate import Gate, gate_of


def tool_name(name: str) -> str:
    """The vocabulary's name for a tool the SDK names: an MCP tool's own name without `mcp__<server>__`."""
    return name.split("__", 2)[2] if name.startswith("mcp__") and name.count("__") >= 2 else name


def policy_hooks(guard: Guard | Gate, state: Any = None, session: Mapping[str, Any] | None = None,
                 passing: Iterable[str] | str = "all", name: Callable[[str], str] = tool_name) -> dict[str, Any]:
    """The `hooks` of `ClaudeAgentOptions`. A hook that fails blocks the call (on_failure="block")."""
    from claude_agent_sdk import HookMatcher
    gate = gate_of(guard, state, passing)
    waiting: dict[str, tuple[dict[str, Any], bool]] = {}  # tool_use_id: (decision, whether the user was asked)

    def answer(decision: str, reason: str) -> dict[str, Any]:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                       "permissionDecisionReason": reason}}

    async def before(data: Any, tool_use_id: str | None, context: Any) -> dict[str, Any]:
        tool, arguments = name(data["tool_name"]), data.get("tool_input") or {}
        if gate.passes(tool):
            return {}
        decision = await gate.decide_async(tool, arguments, session)
        identifier = tool_use_id or data.get("tool_use_id") or ""
        if decision["kind"] == "ALLOW":
            waiting[identifier] = (decision, False)
            return {}
        if gate.needs_confirmation(decision, session):
            waiting[identifier] = (decision, True)
            return answer("ask", gate.feedback(decision))
        return answer("deny", gate.feedback(decision))

    async def after(data: Any, tool_use_id: str | None, context: Any) -> dict[str, Any]:
        decision, asked = waiting.pop(tool_use_id or data.get("tool_use_id") or "", (None, False))
        failed = data.get("hook_event_name") == "PostToolUseFailure"
        if decision is None:
            if not failed:  # a call the gate let pass undecided: what it returned still says what its ids are
                gate.returned(name(str(data.get("tool_name") or "")), data.get("tool_response"), session)
            return {}
        if failed:
            if not asked:
                gate.dropped(decision)
            return {}
        if asked:  # the user let exactly this call run when the SDK asked
            confirm = getattr(session, "confirm", None)
            if callable(confirm):
                confirm(decision["tool"], decision["arguments"])
            decision = gate.decide(decision["tool"], decision["arguments"], session, wait=False)
        gate.ran(decision, session, data.get("tool_response"))
        return {}

    return {"PreToolUse": [HookMatcher(hooks=[before], on_failure="block")],
            "PostToolUse": [HookMatcher(hooks=[after])], "PostToolUseFailure": [HookMatcher(hooks=[after])]}
