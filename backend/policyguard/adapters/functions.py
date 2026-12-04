"""The gate around plain Python tool functions, for a function-calling loop of your own.

    tools = gate_tools(guard, {"reset_password": reset_password, "lookup": lookup}, state=load_db,
                       session=conversation, passing=["lookup"])
    output = tools[call.name](**call.arguments)   # the tool's result, or the guard's feedback for the agent

A wrapped function decides every call first. An allowed call runs and the guard is told it ran (or, when it raises,
that it was dropped, and the exception goes on); for any other call the function does not run and returns the text to
hand the agent in its place. What an allowed call returns (a passing lookup's too) goes to the conversation
(`Conversation.returned`), so the judge of the user's yes knows which card or item each id is.
"""
import functools
import inspect
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..guard import Guard
from .gate import Gate, gate_of


def _arguments(function: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    try:
        return dict(inspect.signature(function).bind(*args, **kwargs).arguments)
    except (TypeError, ValueError):
        return dict(kwargs)


def gate_tool(guard: Guard | Gate, function: Callable[..., Any], name: str | None = None, state: Any = None,
              session: Mapping[str, Any] | None = None, passing: Iterable[str] | str = ()) -> Callable[..., Any]:
    """`function` with every call decided first, as the tool `name` (by default the function's name). `state` is the
    host's state or a function that returns it; `session` is the conversation (`Conversation`) the calls belong to."""
    gate, tool = gate_of(guard, state, passing), name or function.__name__

    if inspect.iscoroutinefunction(function):
        @functools.wraps(function)
        async def gated_async(*args: Any, **kwargs: Any) -> Any:
            decision = await gate.decide_async(tool, _arguments(function, args, kwargs), session)
            if decision["kind"] != "ALLOW":
                return gate.feedback(decision)
            try:
                result = await function(*args, **kwargs)
            except BaseException:
                gate.dropped(decision)
                raise
            gate.ran(decision, session, result)
            return result
        return gated_async

    @functools.wraps(function)
    def gated(*args: Any, **kwargs: Any) -> Any:
        decision = gate.decide(tool, _arguments(function, args, kwargs), session)
        if decision["kind"] != "ALLOW":
            return gate.feedback(decision)
        try:
            result = function(*args, **kwargs)
        except BaseException:
            gate.dropped(decision)
            raise
        gate.ran(decision, session, result)
        return result
    return gated


def gate_tools(guard: Guard | Gate, tools: Mapping[str, Callable[..., Any]], state: Any = None,
               session: Mapping[str, Any] | None = None, passing: Iterable[str] | str = ()) -> dict[str, Callable[..., Any]]:
    """Every function of {tool name: function} with its calls decided first; tools outside the vocabulary are blocked
    unless `passing` names them."""
    gate = gate_of(guard, state, passing)
    return {name: gate_tool(gate, function, name, session=session) for name, function in tools.items()}
