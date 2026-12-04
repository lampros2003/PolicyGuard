"""The gate for the OpenAI Agents SDK: function tools whose every call is decided first.

    agent = Agent(name="helpdesk", tools=gate_function_tools(guard, [reset_password, lookup], state=load_db,
                                                             session=conversation, passing=["lookup"]))

A call that is not allowed does not run; the model gets the guard's feedback as the tool's output. An allowed call
runs as the SDK runs it, and the guard is told it ran, or that it was dropped when it failed. The tool's output goes to
the conversation (`Conversation.returned`), a passing lookup's too, so the judge of the user's yes knows which card or
item each id is.
"""
import copy
import json
from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from typing import Any

from ..guard import Guard
from .gate import Gate, gate_of

_failures: ContextVar[list[BaseException] | None] = ContextVar("policyguard_tool_failures", default=None)


def gate_function_tool(guard: Guard | Gate, tool: Any, state: Any = None, session: Mapping[str, Any] | None = None,
                       passing: Iterable[str] | str = ()) -> Any:
    """A copy of the `FunctionTool` with every call decided first; the tool itself is left as it was."""
    from agents.tool import resolve_function_tool_failure_error_function, set_function_tool_failure_error_function
    gate = gate_of(guard, state, passing)
    gated = copy.copy(tool)
    invoke = gated.on_invoke_tool

    def failed(context: Any, error: Exception) -> Any:
        """The SDK turns the tool's exception into output for the model: the call failed."""
        seen = _failures.get()
        if seen is not None:
            seen.append(error)
        formatter = resolve_function_tool_failure_error_function(tool, context)
        return formatter(context, error) if formatter is not None else None

    set_function_tool_failure_error_function(gated, failed)

    async def decided(context: Any, text: str) -> Any:
        try:
            arguments = json.loads(text) if text else {}
        except ValueError:
            arguments = None
        if not isinstance(arguments, dict):
            return await invoke(context, text)  # the SDK refuses input that is not a JSON object before the tool runs
        decision = await gate.decide_async(gated.name, arguments, session)
        if decision["kind"] != "ALLOW":
            return gate.feedback(decision)
        seen: list[BaseException] = []
        token = _failures.set(seen)
        try:
            output = await invoke(context, text)
        except BaseException:
            gate.dropped(decision)
            raise
        finally:
            _failures.reset(token)
        if seen:
            gate.dropped(decision)
        else:
            gate.ran(decision, session, output)
        return output

    gated.on_invoke_tool = decided
    return gated


def gate_function_tools(guard: Guard | Gate, tools: Iterable[Any], state: Any = None,
                        session: Mapping[str, Any] | None = None, passing: Iterable[str] | str = ()) -> list[Any]:
    """`FunctionTool`s, or plain functions made into them with `function_tool`, each with its calls decided first."""
    from agents import function_tool
    gate = gate_of(guard, state, passing)
    return [gate_function_tool(gate, tool if hasattr(tool, "on_invoke_tool") else function_tool(tool), session=session)
            for tool in tools]
