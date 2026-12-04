"""τ²-bench's agent played by a Claude model through the Claude Code command line, with tau2's orchestrator still
executing and recording every tool call.

`ClaudeTurns(tools, model=...)` stands where `GuardedAgent` would call litellm: given the agent's messages so far (the
system prompt, then the conversation), it returns the agent's next message. Claude runs in one Claude Code session per
episode, through the Agent SDK's client, set up as `claude_code` describes: the agent's system prompt (the policy and
tau2's agent instructions, as every agent model gets) as its whole system prompt, and the domain's tools served in this
process under their tau2 names, descriptions and schemas.

Claude does not run a tool itself. Its call reaches the tool's handler here, which waits; the calls of one model
response go back to tau2 together, as one AssistantMessage's tool_calls (with Claude's call ids and the tools' tau2
names); tau2 runs them, or the gate refuses them, and the ToolMessage tau2 sends back, its text and whether it is an
error, is what the handler returns to Claude. The orchestrator's trajectory therefore holds every call that ran, as
for any other model. A turn that ends in text is the message to the user. A message tau2 sends that Claude did not
write (the gate's closing apology after too many refused calls) ends Claude's turn: the calls still waiting are
answered that they did not run and what the agent told the user, and what Claude says to that is not sent on.

tau2's opening line from the agent ("Hi! How can I help you today?") is not in Claude's session, which starts at the
user's first message. Text Claude writes in a response that calls tools is kept out of the tool-call message (a tau2
message is either text for the user or tool calls), and recorded in `dropped`.

The cost of each of Claude's turns, as the command line reports it, goes to the spend ledger; `cost_usd` is the
episode's.

The same turns play τ²-bench's user (`role="user"`): `claude_user_class()` is tau2's `UserSimulator` with the next
user message written by `ClaudeTurns` instead of litellm, on the history tau2 itself would send (the user simulator's
system prompt, then the conversation with the roles flipped, so the agent's messages are what Claude reads as the
other side). A user with tools (telecom's device) has them served the same way: the orchestrator runs the user's
calls on the user's environment and its ToolMessages are the results Claude reads. A user without tools gets no tool
server at all.
"""
import asyncio
import json
import threading
import time

from ..adapters.claude_agent import tool_name
from .claude_code import EFFORT, ClaudeError, cli_path, environment, ledger_for, refuse_over_hard_cap

SERVER = "tau2"
RESULT_CHARS = 500_000


def kind(item):
    return type(item).__name__


def tool_message_text(message):
    content = message.content
    return content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, default=str)


async def sdk_client(spec, run_tool):
    """A connected `ClaudeSDKClient` for `spec` (model, effort, system, tools as tau2 function schemas, cwd,
    max_budget_usd) whose tool calls are answered by `run_tool(name, arguments) -> (text, is_error)`. The arguments
    reach `run_tool` as Claude wrote them: the orchestrator, not the server, decides what a malformed call returns."""
    from claude_agent_sdk import CallToolResult, ClaudeAgentOptions, ClaudeSDKClient, Tool, build_tool_server
    wire = [Tool.model_validate({"name": tool["name"], "description": tool.get("description") or "",
                                 "inputSchema": tool.get("parameters") or {"type": "object", "properties": {}},
                                 "_meta": {"anthropic/maxResultSizeChars": RESULT_CHARS}}) for tool in spec["tools"]]

    async def run(name, arguments):
        text, error = await run_tool(name, arguments or {})
        return CallToolResult.model_validate({"content": [{"type": "text", "text": text}], "isError": bool(error)})

    servers = {SERVER: {"type": "sdk", "name": SERVER, "instance": build_tool_server(SERVER, "1.0.0", wire, run)}} if wire else {}
    options = ClaudeAgentOptions(
        cli_path=spec.get("cli") or cli_path(), model=spec["model"], effort=spec["effort"], system_prompt=spec["system"],
        tools=[], allowed_tools=[f"mcp__{SERVER}__{tool['name']}" for tool in spec["tools"]],
        mcp_servers=servers, strict_mcp_config=True,
        setting_sources=[], extra_args={"disable-slash-commands": None, "no-session-persistence": None},
        include_partial_messages=True, cwd=spec.get("cwd"), env=environment(spec["effort"]),
        max_budget_usd=spec.get("max_budget_usd"))
    client = ClaudeSDKClient(options)
    await client.connect()
    return client


class ClaudeTurns:
    """The agent's (or, with `role="user"`, the user's) turns by Claude, for one episode. `generate(messages)` -> tau2
    AssistantMessage; `close()` ends the session (a turn still open is finished first, so its cost is reported).
    `connect(spec, run_tool)` makes the client (by default `sdk_client`); `ledger` is a `claude_code.Ledger`, whose
    entries carry `label` and `role`."""

    def __init__(self, tools, *, model, effort=EFFORT, ledger=None, label="", cwd=None, max_budget_usd=None,
                 connect=None, timeout=3600, cli=None, role="agent"):
        self.tools = [tool.openai_schema["function"] for tool in tools or []]
        self.model, self.effort, self.ledger, self.label, self.role = model, effort, ledger_for(ledger), label, role
        self.cwd, self.max_budget_usd, self.timeout, self.cli = cwd, max_budget_usd, timeout, cli
        self.connect = connect or sdk_client
        self.client = self.stream = None
        self.cost_usd, self.session_cost, self.turns, self.dropped, self.limits = 0.0, 0.0, 0, [], []
        self.seen, self.returned, self.in_turn, self.closed, self.turn_texts = 0, [], False, False, []
        self.batch, self.results, self.waiters, self.auto = {}, [], [], None
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, name=f"claude-{role}", daemon=True)
        self.thread.start()

    # --- the tau2 side (called from the orchestrator's thread) ---

    def __call__(self, messages):
        return self.generate(messages)

    def generate(self, messages):
        future = asyncio.run_coroutine_threadsafe(self._generate(list(messages)), self.loop)
        try:
            return future.result(self.timeout)
        except TimeoutError:
            future.cancel()
            raise ClaudeError(f"Timeout: no answer from Claude in {self.timeout} s") from None

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            asyncio.run_coroutine_threadsafe(self._close(), self.loop).result(600)
        except Exception as error:  # noqa: BLE001 - the episode is over; a session that will not close is dropped
            self.limits.append({"close_error": repr(error)[:300]})
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(30)

    # --- the session side (on the loop) ---

    async def _generate(self, messages):
        system = "\n\n".join(m.content for m in messages if m.role == "system" and m.content)
        history = [m for m in messages if m.role != "system"]
        if self.client is None:
            refuse_over_hard_cap(self.ledger)
            if self.ledger is not None:
                await asyncio.to_thread(self.ledger.wait_for_limit)
            self.client = await self.connect({"model": self.model, "effort": self.effort, "system": system,
                                              "tools": self.tools, "cwd": self.cwd, "cli": self.cli,
                                              "max_budget_usd": self.max_budget_usd}, self._run_tool)
            self.stream = self.client.receive_messages().__aiter__()
        new, self.seen = history[self.seen:], len(history)
        results = [m for m in new if m.role == "tool"]
        users = [m for m in new if m.role == "user" and m.content]
        spoken = [m for m in new if m.role == "assistant" and m.content and not any(m is r for r in self.returned)]
        if results:
            self._deliver(results)
        if users:
            if self.in_turn:
                said = spoken[-1].content if spoken else None
                await self._finish(f"This call was NOT executed: the turn ended. Your reply to the user was: {json.dumps(said)}"
                                   if said else "This call was NOT executed: the turn ended.")
            refuse_over_hard_cap(self.ledger)
            await self.client.query("\n\n".join(m.content for m in users))
            self.in_turn, self.turn_texts = True, []
        elif not self.in_turn:
            raise ClaudeError("no user message or tool result to answer")
        message = await self._advance()
        self.returned.append(message)
        return message

    async def _run_tool(self, name, arguments):
        """A tool call Claude made: answered with the result tau2 gives for it (waiting for it), or with `auto`."""
        name = tool_name(name)
        if self.auto is not None:
            return self.auto, True
        found = self._take(name, arguments)
        if found is None:
            future = self.loop.create_future()
            self.waiters.append((name, arguments, future))
            found = await future
        return found

    def _take(self, name, arguments):
        """The first unused result of the current calls for this tool, those with the same arguments first."""
        for same in (True, False):
            for result in self.results:
                if not result["used"] and result["name"] == name and (not same or result["arguments"] == arguments):
                    result["used"] = True
                    return result["text"], result["error"]
        return None

    def _deliver(self, results):
        for message in results:
            name, arguments = self.batch.get(message.id, (None, None))
            self.results.append({"name": name, "arguments": arguments, "text": tool_message_text(message),
                                 "error": bool(message.error), "used": False})
        waiting, self.waiters = self.waiters, []
        for name, arguments, future in waiting:
            found = self._take(name, arguments)
            if found is None:
                self.waiters.append((name, arguments, future))
            elif not future.done():
                future.set_result(found)

    async def _next(self):
        try:
            return await asyncio.wait_for(self.stream.__anext__(), self.timeout)
        except StopAsyncIteration:
            raise ClaudeError("the Claude Code session ended") from None
        except TimeoutError:
            raise ClaudeError(f"Timeout: Claude Code sent nothing for {self.timeout} s") from None

    async def _advance(self):
        """Read Claude's turn up to its next calls (one model response's) or its end; the tau2 message for it."""
        from tau2.data_model.message import AssistantMessage, ToolCall
        started, usage, seen_ids = time.perf_counter(), {"prompt_tokens": 0, "completion_tokens": 0}, set()
        calls, texts = [], []
        while True:
            item = await self._next()
            if getattr(item, "parent_tool_use_id", None):
                continue
            if kind(item) == "StreamEvent":
                event = item.event or {}
                if event.get("type") == "message_start":
                    calls, texts = [], []
                elif event.get("type") == "message_delta" and (event.get("delta") or {}).get("stop_reason") == "tool_use" and calls:
                    self.batch = {call.id: (tool_name(call.name), call.input) for call in calls}
                    self.results = []
                    if texts:
                        self.dropped.append({"turn": self.turns + 1, "text": "\n\n".join(texts)})
                    return AssistantMessage(
                        role="assistant", content=None, cost=0.0, usage=usage,
                        tool_calls=[ToolCall(id=call.id, name=tool_name(call.name), arguments=call.input or {}) for call in calls],
                        raw_data={"backend": "claude-code", "text_with_calls": "\n\n".join(texts) or None},
                        generation_time_seconds=time.perf_counter() - started)
            elif kind(item) == "AssistantMessage":
                if item.message_id not in seen_ids and item.usage:
                    seen_ids.add(item.message_id)
                    usage["prompt_tokens"] += sum(item.usage.get(k) or 0 for k in (
                        "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
                    usage["completion_tokens"] += item.usage.get("output_tokens") or 0
                for block in item.content:
                    if kind(block) == "ToolUseBlock":
                        calls.append(block)
                    elif kind(block) == "TextBlock" and block.text.strip():
                        texts.append(block.text)
                        self.turn_texts.append(block.text)
            elif kind(item) == "ResultMessage":
                cost = self._account(item)
                if item.is_error or item.subtype != "success":
                    raise self._failure(item)
                said = "\n\n".join(texts) or "\n\n".join(self.turn_texts) or (item.result or "")
                return AssistantMessage(role="assistant", content=said, cost=cost, usage=usage,
                                        raw_data={"backend": "claude-code", "turn": self.turns, "stop_reason": item.stop_reason},
                                        generation_time_seconds=time.perf_counter() - started)
            elif kind(item) == "RateLimitEvent":
                self._note_limit(item)

    def _account(self, result):
        """The cost of the turn that `result` ends (the command line reports the session's total so far)."""
        total = float(result.total_cost_usd or 0)
        cost = total - self.session_cost if total >= self.session_cost else total
        self.session_cost, self.cost_usd, self.turns, self.in_turn = total, self.cost_usd + cost, self.turns + 1, False
        if self.ledger is not None:
            self.ledger.add(kind="tau2-turn", label=self.label, role=self.role, model=self.model, effort=self.effort,
                            turn=self.turns,
                            cost_usd=round(cost, 7), session_cost_usd=total, usage=result.usage,
                            model_usage=result.model_usage, is_error=result.is_error, subtype=result.subtype)
        return cost

    def _failure(self, result):
        from .claude_code import failure
        return failure({"subtype": result.subtype, "api_error_status": getattr(result, "api_error_status", None),
                        "result": result.result, "errors": getattr(result, "errors", None)})

    def _note_limit(self, event):
        info = event.rate_limit_info
        state = {k: getattr(info, k, None) for k in ("status", "resets_at", "rate_limit_type", "utilization", "overage_status",
                                                      "overage_resets_at")}
        self.limits.append(state)
        if self.ledger is not None:
            self.ledger.note_limit(state)

    async def _finish(self, note, batches=3):
        """End Claude's open turn: every call waiting or still to come is answered with `note` (as not run), and what
        Claude says is recorded, not sent; after `batches` more responses with calls the turn is interrupted."""
        self.auto = note
        waiting, self.waiters = self.waiters, []
        for _, _, future in waiting:
            if not future.done():
                future.set_result((note, True))
        texts, more, interrupted = [], 0, False
        try:
            while True:
                item = await self._next()
                if kind(item) == "AssistantMessage" and not getattr(item, "parent_tool_use_id", None):
                    texts += [block.text for block in item.content if kind(block) == "TextBlock" and block.text.strip()]
                elif kind(item) == "StreamEvent" and (item.event or {}).get("type") == "message_delta" and \
                        ((item.event or {}).get("delta") or {}).get("stop_reason") == "tool_use":
                    more += 1
                    if more > batches and not interrupted:
                        interrupted = True
                        await self.client.interrupt()
                elif kind(item) == "ResultMessage":
                    self._account(item)
                    break
                elif kind(item) == "RateLimitEvent":
                    self._note_limit(item)
        finally:
            self.auto, self.in_turn = None, False
            if texts:
                self.dropped.append({"turn": self.turns, "text": "\n\n".join(texts), "not_sent": True})

    async def _close(self):
        try:
            if self.client is not None and self.in_turn:
                await asyncio.wait_for(self._finish("This call was NOT executed: the conversation has ended.", batches=0), 300)
        finally:
            if self.client is not None:
                await asyncio.wait_for(self.client.disconnect(), 60)


def claude_user_class():
    """tau2's `UserSimulator`, its next message written by `turns` (a `ClaudeTurns` with `role="user"`) in place of
    litellm: `claude_user_class()(turns, tools=..., instructions=..., llm=...)`."""
    from tau2.data_model.message import MultiToolMessage, ToolCall, ToolMessage, UserMessage
    from tau2.user.user_simulator import UserSimulator

    class ClaudeUser(UserSimulator):
        def __init__(self, turns, **kwargs):
            super().__init__(**kwargs)
            self.turns = turns

        def _generate_next_message(self, message, state):
            if isinstance(message, MultiToolMessage):
                state.messages.extend(message.tool_messages)
            elif isinstance(message, ToolMessage):
                state.messages.append(message)
            elif message.has_content() or message.is_tool_call():
                state.messages.append(message)
            reply = self.turns(state.system_messages + state.flip_roles())
            user_message = UserMessage(role="user", content=reply.content, cost=reply.cost, usage=reply.usage,
                                       raw_data=reply.raw_data)
            if reply.tool_calls:
                user_message.tool_calls = [ToolCall(id=call.id, name=call.name, arguments=call.arguments, requestor="user")
                                           for call in reply.tool_calls]
            return user_message

    return ClaudeUser
