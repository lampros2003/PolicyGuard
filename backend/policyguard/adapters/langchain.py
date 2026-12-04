"""The gate for LangChain and LangGraph: every tool call is decided before the tool runs.

    agent = create_agent(model, tools, middleware=[policy_middleware(guard, state=load_db, session=conversation)])
    node = ToolNode(tools, **tool_node_wrappers(guard, state=load_db, session=conversation))

A call that is not allowed does not run; the model gets an error `ToolMessage` with the guard's feedback. An allowed
call runs, and the guard is told it ran, or that it was dropped when it raised or ended in an error message. The
content of the `ToolMessage` it returned goes to the conversation (`Conversation.returned`), a passing lookup's too,
so the judge of the user's yes knows which card or item each id is; a tool that returns a `Command` gives it nothing.
`session` is the conversation, or a function of the `ToolCallRequest` that returns it (for one conversation per thread).
"""
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any

from ..guard import Guard
from .gate import Gate, gate_of


def _wrappers(guard: Guard | Gate, state: Any, session: Any, passing: Iterable[str] | str) -> tuple[Any, Any]:
    from langchain_core.messages import ToolMessage
    gate = gate_of(guard, state, passing)
    conversation_of = session if callable(session) and not isinstance(session, Mapping) else (lambda request: session)

    def refused(call: Any, decision: dict[str, Any]) -> Any:
        return None if decision["kind"] == "ALLOW" else ToolMessage(
            content=gate.feedback(decision), name=call["name"], tool_call_id=call["id"], status="error")

    def decide(request: Any) -> tuple[dict[str, Any], Any, Any]:
        call, conversation = request.tool_call, conversation_of(request)
        decision = gate.decide(call["name"], call.get("args") or {}, conversation)
        return decision, conversation, refused(call, decision)

    async def decide_async(request: Any) -> tuple[dict[str, Any], Any, Any]:
        call, conversation = request.tool_call, conversation_of(request)
        decision = await gate.decide_async(call["name"], call.get("args") or {}, conversation)
        return decision, conversation, refused(call, decision)

    def report(decision: dict[str, Any], conversation: Any, result: Any) -> Any:
        if isinstance(result, ToolMessage) and result.status == "error":
            gate.dropped(decision)
        else:
            gate.ran(decision, conversation, result.content if isinstance(result, ToolMessage) else None)
        return result

    def wrap(request: Any, execute: Callable[[Any], Any]) -> Any:
        decision, conversation, refusal = decide(request)
        if refusal is not None:
            return refusal
        try:
            result = execute(request)
        except BaseException:
            gate.dropped(decision)
            raise
        return report(decision, conversation, result)

    async def awrap(request: Any, execute: Callable[[Any], Awaitable[Any]]) -> Any:
        decision, conversation, refusal = await decide_async(request)
        if refusal is not None:
            return refusal
        try:
            result = await execute(request)
        except BaseException:
            gate.dropped(decision)
            raise
        return report(decision, conversation, result)

    return wrap, awrap


def tool_node_wrappers(guard: Guard | Gate, state: Any = None, session: Any = None,
                       passing: Iterable[str] | str = ()) -> dict[str, Any]:
    """The `wrap_tool_call` and `awrap_tool_call` arguments of LangGraph's `ToolNode`."""
    wrap, awrap = _wrappers(guard, state, session, passing)
    return {"wrap_tool_call": wrap, "awrap_tool_call": awrap}


def policy_middleware(guard: Guard | Gate, state: Any = None, session: Any = None,
                      passing: Iterable[str] | str = ()) -> Any:
    """Middleware for LangChain's `create_agent` that decides every tool call."""
    from langchain.agents.middleware import AgentMiddleware
    wrap, awrap = _wrappers(guard, state, session, passing)

    class PolicyGuardMiddleware(AgentMiddleware):
        def wrap_tool_call(self, request: Any, handler: Any) -> Any:
            return wrap(request, handler)

        async def awrap_tool_call(self, request: Any, handler: Any) -> Any:
            return await awrap(request, handler)

    return PolicyGuardMiddleware()
