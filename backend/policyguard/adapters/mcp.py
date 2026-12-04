"""The gate as an MCP proxy, and a small MCP client over stdio.

The proxy sits between an agent's MCP client and the real MCP server it starts, and speaks newline-delimited JSON-RPC
to both. Everything passes through unchanged except `tools/call`: a call of a tool in the policy's vocabulary is decided
first. An allowed call goes to the server and its result comes back; a call that is not allowed never reaches the
server, and the agent gets the guard's feedback as an error result of the tool. When the user's confirmation of exactly
this call is all it lacks and the client takes elicitation, the proxy asks the user through the client and, on a yes,
confirms the call in the conversation and decides again. Both protocol eras are spoken: with the initialize handshake
the proxy sends an `elicitation/create` request; with per-request metadata it answers with an `input_required` result
and reads the user's answer from the retried call. A call the user was asked about this way and did not confirm is
refused with feedback that says so, in place of the conversation's reason why the call is not confirmed.

What a call returned (a decided call's, and a passing lookup's) goes to the proxy's conversation
(`Conversation.returned`), so the judge of the user's yes knows which card, item or account each id is.

A call the guard holds for a person (a guard with a log) is answered with the guard's feedback, which names its queue
item. A gate that waits (`Gate(wait=...)`, `mcp-proxy --wait`) first waits that long for a person's answer, while other
calls go on, and a call approved in that time is decided again and sent to the server.
"""
import itertools
import json
import queue
import secrets
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping
from typing import IO, Any, BinaryIO

from .gate import Gate

PROTOCOL = "2025-11-25"
VERSION_META = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_META = "io.modelcontextprotocol/clientCapabilities"
CONFIRM = "policyguard_confirm"
ASKED = "The user was asked to confirm this call and did not."
STATE_PREFIX = "policyguard:"
SERVER_GONE = -32000
NEXT: Any = object()


def _parse(line: bytes) -> Any:
    def refuse(constant: str) -> None:
        raise ValueError(f"{constant} is not JSON")
    return json.loads(line, parse_constant=refuse)


def _dump(message: Any) -> bytes:
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def _key(identifier: Any) -> str:
    return json.dumps(identifier, sort_keys=True)


def _is_response(message: Any) -> bool:
    return isinstance(message, dict) and "method" not in message and ("result" in message or "error" in message)


def _takes_forms(elicitation: Any) -> bool:
    return isinstance(elicitation, dict) and ("form" in elicitation or "url" not in elicitation)


def _accepted(answer: Any) -> bool:
    return (isinstance(answer, dict) and answer.get("action") == "accept"
            and isinstance(answer.get("content"), dict) and answer["content"].get("confirm") is True)


def function_schemas(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """MCP tool descriptions as the function-calling tool schemas that vocabulary files and `draft-facts --tools` take."""
    return [{"type": "function", "function": {"name": tool["name"], "description": tool.get("description", ""),
                                              "parameters": tool.get("inputSchema") or {"type": "object"}}}
            for tool in tools]


class _Lines:
    """One end of a newline-delimited JSON-RPC stream; writes from several threads stay whole."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.stream, self.lock, self.open = stream, threading.Lock(), True

    def write(self, data: bytes) -> bool:
        with self.lock:
            if not self.open:
                return False
            try:
                self.stream.write(data)
                self.stream.flush()
                return True
            except (BrokenPipeError, OSError, ValueError):
                self.open = False
                return False

    def send(self, message: Any) -> bool:
        return self.write(_dump(message))


class McpProxy:
    def __init__(self, gate: Gate, command: list[str], client_in: BinaryIO, client_out: BinaryIO,
                 other_tools: str = "read-only", log: Callable[[str], None] | None = None) -> None:
        """`other_tools` says what happens to a call of a tool outside the vocabulary that the gate does not name
        as passing: "read-only" lets it through when the server marks the tool read-only, "block" refuses it,
        "pass" lets every one through."""
        if other_tools not in ("read-only", "block", "pass"):
            raise ValueError("other_tools is read-only, block or pass")
        if not command:
            raise ValueError("Give the command that starts the MCP server after --")
        self.gate, self.other_tools, self.client_in = gate, other_tools, client_in
        self.log = log or (lambda text: print(f"policyguard mcp-proxy: {text}", file=sys.stderr, flush=True))
        self.conversation = gate.conversation()
        self.client = _Lines(client_out)
        self.read_only: set[str] = set()
        self.elicitation: Any = None  # what the client declared in initialize
        self.protocol = PROTOCOL
        self.listing: set[str] = set()  # ids of the client's tools/list requests
        self.pending: dict[str, Any] = {}  # the ids of the client's requests the server has not answered yet
        self.forwarded: dict[str, tuple[dict[str, Any], threading.Event]] = {}
        self.passed: dict[str, str] = {}  # the ids of calls let through undecided, and their tools
        self.asked: dict[str, queue.Queue[Any]] = {}
        self.confirming: dict[str, tuple[str, Any]] = {}
        self.serial = threading.Lock()  # one decided call at a time, from its decision to its result
        self.state_lock = threading.Lock()
        self.numbers = itertools.count(1)
        self.exited: int | None = None
        self.workers: list[threading.Thread] = []
        self.closed = False  # the client closed its end
        try:
            self.server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        except OSError as exc:
            raise ValueError(f"Could not start the MCP server {command[0]!r}: {exc}") from exc
        assert self.server.stdin is not None and self.server.stdout is not None
        self.upstream = _Lines(self.server.stdin)

    # The two directions.

    def run(self) -> int:
        """Relay until the client closes its end; returns the server's exit code."""
        reader = threading.Thread(target=self._from_server, daemon=True)
        reader.start()
        for line in iter(self.client_in.readline, b""):
            if line.strip():
                self._from_client(line)
        with self.state_lock:
            self.closed, waiting = True, list(self.asked.values())
        for answer in waiting:
            answer.put(None)
        for worker in self.workers:  # calls already sent still reach the server and get their answer
            worker.join(timeout=60)
        self.upstream.open = False
        try:
            self.server.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        for stop in (self.server.terminate, self.server.kill):
            try:
                self.server.wait(timeout=5)
                break
            except subprocess.TimeoutExpired:
                stop()
        reader.join(timeout=5)
        return self.server.wait()

    def _from_client(self, line: bytes) -> None:
        try:
            message = _parse(line)
        except ValueError:
            self.client.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            return
        for one in message if isinstance(message, list) else [message]:
            self._client_message(one, line if not isinstance(message, list) else None)

    def _client_message(self, message: Any, raw: bytes | None) -> None:
        if not isinstance(message, dict):
            self._to_server(message, raw)
            return
        method = message.get("method")
        if _is_response(message):
            with self.state_lock:
                answer = self.asked.pop(_key(message.get("id")), None)
            if answer is not None:
                answer.put(message.get("result"))
                return
        elif method == "tools/call":
            if "id" not in message:
                self.log("dropped a tools/call without an id: a call is a request")
                return
            worker = threading.Thread(target=self._call, args=(message,), daemon=True)
            self.workers = [*(alive for alive in self.workers if alive.is_alive()), worker]
            worker.start()
            return
        elif method == "initialize" and isinstance(message.get("params"), dict):
            self.elicitation = (message["params"].get("capabilities") or {}).get("elicitation")
        elif method == "tools/list" and "id" in message:
            with self.state_lock:
                self.listing.add(_key(message["id"]))
        elif method == "notifications/cancelled":
            cancelled = _key((message.get("params") or {}).get("requestId"))
            with self.state_lock:
                waiting = self.forwarded.pop(cancelled, None)
                self.pending.pop(cancelled, None)
                self.passed.pop(cancelled, None)
            if waiting is not None:
                self.gate.dropped(waiting[0])
                waiting[1].set()
        self._to_server(message, raw)

    def _to_server(self, message: Any, raw: bytes | None = None) -> bool:
        request = isinstance(message, dict) and "id" in message and "method" in message
        if request:
            with self.state_lock:
                self.pending[_key(message["id"])] = message["id"]
        if self.exited is None and self.upstream.write(raw if raw is not None else _dump(message)):
            return True
        if request:
            with self.state_lock:
                unanswered = self.pending.pop(_key(message["id"]), None) is not None
            if unanswered:
                self._server_gone(message["id"])
        return False

    def _server_gone(self, identifier: Any) -> None:
        self.client.send({"jsonrpc": "2.0", "id": identifier, "error": {
            "code": SERVER_GONE, "message": f"The MCP server behind the policy gate has exited (code {self.exited})"}})

    def _from_server(self) -> None:
        for line in iter(self.server.stdout.readline, b""):  # type: ignore[union-attr]
            if not line.strip():
                continue
            try:
                message = _parse(line)
            except ValueError:
                self.log(f"dropped a line the server wrote that is not JSON: {line[:200]!r}")
                continue
            if isinstance(message, list):
                for one in message:
                    self._server_message(one, None)
            else:
                self._server_message(message, line)
        self.exited = self.server.wait()
        if self.upstream.open:  # the server stopped on its own, not because the client left
            self.log(f"the MCP server exited with code {self.exited}; requests are answered with an error")
        with self.state_lock:
            waiting, self.forwarded = list(self.forwarded.values()), {}
            unanswered, self.pending = list(self.pending.values()), {}
            self.passed = {}
        for identifier in unanswered:
            self._server_gone(identifier)
        for decision, done in waiting:
            self.gate.dropped(decision)
            done.set()

    def _server_message(self, message: Any, raw: bytes | None) -> None:
        if _is_response(message):
            key = _key(message.get("id"))
            with self.state_lock:
                self.pending.pop(key, None)
                waiting = self.forwarded.pop(key, None)
                passed = self.passed.pop(key, None)
                listed = key in self.listing
                self.listing.discard(key)
            result = message.get("result")
            if listed and isinstance(result, dict):
                for tool in result.get("tools") or ():
                    if isinstance(tool, dict) and (tool.get("annotations") or {}).get("readOnlyHint") is True:
                        self.read_only.add(str(tool.get("name")))
            if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
                self.protocol = result["protocolVersion"]
            complete = (isinstance(result, dict) and not result.get("isError")
                        and result.get("resultType", "complete") == "complete")
            if passed is not None and complete:
                self.gate.returned(passed, result, self.conversation)
            if waiting is not None:
                decision, done = waiting
                if complete:
                    self.gate.ran(decision, self.conversation, result)
                elif not (isinstance(result, dict) and result.get("resultType") == "input_required"):
                    self.gate.dropped(decision)
                self.client.write(raw if raw is not None else _dump(message))
                done.set()
                return
        self.client.write(raw if raw is not None else _dump(message))

    # One tools/call.

    def _call(self, message: dict[str, Any]) -> None:
        try:
            self._decide(message)
        except Exception as exc:  # the call is not sent; the client hears why
            self.log(f"could not decide a call: {type(exc).__name__}: {exc}")
            self.client.send({"jsonrpc": "2.0", "id": message["id"], "error": {
                "code": -32603, "message": f"The policy gate could not decide this call and did not run it: {exc}"}})

    def _decide(self, message: dict[str, Any]) -> None:
        identifier, params = message["id"], message.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(tool, str) or not isinstance(arguments, (dict, type(None))):
            self._to_server(message)  # the server answers a malformed call with its own error
            return
        assert isinstance(params, dict)
        arguments = arguments or {}
        if not self.gate.governs(tool) and (
                self.gate.passes(tool) or self.other_tools == "pass"
                or (self.other_tools == "read-only" and tool in self.read_only)):
            with self.state_lock:
                self.passed[_key(identifier)] = tool
            if not self._to_server(message):
                with self.state_lock:
                    self.passed.pop(_key(identifier), None)
            return
        meta: dict[str, Any] = params["_meta"] if isinstance(params.get("_meta"), dict) else {}
        modern = VERSION_META in meta
        with self.serial:  # one decided call at a time, from its decision to its result
            asked = False
            token = params.get("requestState")
            if isinstance(token, str) and token.startswith(STATE_PREFIX):
                asked = True
                with self.state_lock:
                    pending = self.confirming.pop(token, None)
                if pending == (tool, arguments) and _accepted((params.get("inputResponses") or {}).get(CONFIRM)):
                    self.conversation.confirm(tool, arguments)
                params = {name: value for name, value in params.items() if name not in ("requestState", "inputResponses")}
            state = self.gate.state()
            decision = self.gate.decide(tool, arguments, self.conversation, state, wait=False)
            if decision["kind"] != "ALLOW" and not asked and self.gate.needs_confirmation(decision, self.conversation, state):
                if modern and _takes_forms((meta.get(CAPABILITIES_META) or {}).get("elicitation")):
                    self._ask_in_result(identifier, decision)
                    return
                if not modern and _takes_forms(self.elicitation):
                    asked = True
                    if _accepted(self._ask(decision)):
                        self.conversation.confirm(tool, arguments)
                        decision = self.gate.decide(tool, arguments, self.conversation, self.gate.state(), wait=False)
            held = self.gate.waits(decision)
            if held is None:
                self._settle(message, params, decision, modern, asked)
                return
        # The call waits for a person outside the lock, so the agent's other calls go on meanwhile.
        if not self.gate.wait_for(held, lambda: self.closed):
            self._refuse(identifier, decision, modern, asked)
            return
        with self.serial:
            self._settle(message, params, self.gate.decide(tool, arguments, self.conversation, self.gate.state(),
                                                           wait=False), modern, asked)

    def _settle(self, message: dict[str, Any], params: dict[str, Any], decision: dict[str, Any], modern: bool,
                asked: bool) -> None:
        """Refuse the call, or send it to the server and wait for its result."""
        identifier = message["id"]
        if decision["kind"] != "ALLOW":
            self._refuse(identifier, decision, modern, asked)
            return
        done = threading.Event()
        with self.state_lock:
            self.forwarded[_key(identifier)] = (decision, done)
        # What the guard decided is exactly what the server gets: the call is sent as it was parsed.
        if self._to_server({**message, "params": params}):
            done.wait()
        else:
            with self.state_lock:
                self.forwarded.pop(_key(identifier), None)
            self.gate.dropped(decision)

    def _question(self, decision: Mapping[str, Any]) -> dict[str, Any]:
        call = json.dumps(decision["arguments"], ensure_ascii=False, sort_keys=True)
        return {"mode": "form", "message": f"The agent asks to run {decision['tool']} with {call}. "
                                           "The policy needs your confirmation of exactly this call.",
                "requestedSchema": {"type": "object", "required": ["confirm"], "properties": {"confirm": {
                    "type": "boolean", "title": f"Run {decision['tool']} with these arguments", "default": False}}}}

    def _ask(self, decision: Mapping[str, Any]) -> Any:
        """Ask the user through the client (`elicitation/create`) and wait for the answer."""
        identifier = f"policyguard-{next(self.numbers)}"
        answer: queue.Queue[Any] = queue.Queue()
        with self.state_lock:
            if self.closed:
                return None
            self.asked[_key(identifier)] = answer
        question = self._question(decision)
        if self.protocol < "2025-11-25":
            question.pop("mode")
        if not self.client.send({"jsonrpc": "2.0", "id": identifier, "method": "elicitation/create", "params": question}):
            return None
        return answer.get()

    def _ask_in_result(self, identifier: Any, decision: Mapping[str, Any]) -> None:
        token = STATE_PREFIX + secrets.token_urlsafe(16)
        with self.state_lock:
            self.confirming[token] = (decision["tool"], decision["arguments"])
        self.client.send({"jsonrpc": "2.0", "id": identifier, "result": {
            "resultType": "input_required", "requestState": token,
            "inputRequests": {CONFIRM: {"method": "elicitation/create", "params": self._question(decision)}}}})

    def _refuse(self, identifier: Any, decision: Mapping[str, Any], modern: bool, asked: bool) -> None:
        if asked and decision.get("confirmation"):  # the proxy asked the user itself, beside the conversation
            text = self.gate.feedback({**decision, "confirmation": ASKED})
        else:
            text = self.gate.feedback(decision) + (f" {ASKED}" if asked else "")
        told = {mark: decision[mark] for mark in ("held", "denied") if mark in decision}
        result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": True, "_meta": {
            "policyguard/decision": {"kind": decision["kind"], "rules": decision["rules"], **told}}}
        if modern:
            result["resultType"] = "complete"
        self.client.send({"jsonrpc": "2.0", "id": identifier, "result": result})


class McpClient:
    """A small MCP client over stdio with the initialize handshake: enough to list a server's tools, call them and
    answer the server's elicitation requests with `elicit(params) -> result`."""

    def __init__(self, command: list[str] | None, elicit: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
                 env: Mapping[str, str] | None = None, timeout: float = 60.0,
                 streams: tuple[IO[bytes], IO[bytes]] | None = None) -> None:
        """Starts `command`, or speaks over `streams` (what the server writes, what it reads) when given."""
        self.process: subprocess.Popen[bytes] | None = None
        if streams is None:
            try:
                self.process = subprocess.Popen(command or [], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                env=dict(env) if env is not None else None)
            except (OSError, IndexError) as exc:
                raise ValueError(f"Could not start the MCP server {command!r}: {exc}") from exc
            streams = (self.process.stdout, self.process.stdin)  # type: ignore[assignment]
        assert streams is not None
        self.incoming, outgoing = streams
        self.elicit, self.timeout = elicit, timeout
        self.server = _Lines(outgoing)
        self.waiting: dict[str, queue.Queue[dict[str, Any]]] = {}
        self.lock = threading.Lock()
        self.numbers = itertools.count(1)
        threading.Thread(target=self._read, daemon=True).start()

    def __enter__(self) -> "McpClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _read(self) -> None:
        for line in iter(self.incoming.readline, b""):
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if _is_response(message):
                with self.lock:
                    waiting = self.waiting.pop(_key(message.get("id")), None)
                if waiting is not None:
                    waiting.put(message)
            elif isinstance(message, dict) and "id" in message and "method" in message:
                self._answer(message)
        with self.lock:
            waiting_all, self.waiting = list(self.waiting.values()), {}
        for waiting in waiting_all:
            waiting.put({"error": {"code": SERVER_GONE, "message": "The MCP server closed its output"}})

    def _answer(self, request: dict[str, Any]) -> None:
        if request["method"] == "elicitation/create" and self.elicit is not None:
            reply: dict[str, Any] = {"result": self.elicit(request.get("params") or {})}
        elif request["method"] == "ping":
            reply = {"result": {}}
        else:
            reply = {"error": {"code": -32601, "message": f"Method not found: {request['method']}"}}
        self.server.send({"jsonrpc": "2.0", "id": request["id"], **reply})

    def request(self, method: str, params: dict[str, Any] | None = None, identifier: Any = NEXT) -> dict[str, Any]:
        """Send a request and wait for its response message (with "result" or "error")."""
        identifier = next(self.numbers) if identifier is NEXT else identifier
        waiting: queue.Queue[dict[str, Any]] = queue.Queue()
        with self.lock:
            self.waiting[_key(identifier)] = waiting
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": identifier, "method": method}
        if params is not None:
            message["params"] = params
        if not self.server.send(message):
            return {"error": {"code": SERVER_GONE, "message": "The MCP server is not running"}}
        try:
            return waiting.get(timeout=self.timeout)
        except queue.Empty:
            raise RuntimeError(f"No answer to {method} within {self.timeout} s") from None

    def result(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        answer = self.request(method, params)
        if "error" in answer:
            raise RuntimeError(f"{method} failed: {answer['error'].get('message')}")
        result: dict[str, Any] = answer["result"]
        return result

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.server.send({"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})})

    def initialize(self) -> dict[str, Any]:
        capabilities: dict[str, Any] = {"elicitation": {"form": {}}} if self.elicit is not None else {}
        result = self.result("initialize", {"protocolVersion": PROTOCOL, "capabilities": capabilities,
                                            "clientInfo": {"name": "policyguard", "version": "1"}})
        self.notify("notifications/initialized")
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        while True:
            page = self.result("tools/list", {"cursor": cursor} if cursor else {})
            tools += page.get("tools") or []
            cursor = page.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.result("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> int | None:
        with self.server.lock:
            self.server.open = False
            try:
                self.server.stream.close()
            except OSError:
                pass
        if self.process is None:
            return None
        try:
            return self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()


def server_tools(command: list[str]) -> list[dict[str, Any]]:
    """The tools of the MCP server this command starts, as function-calling tool schemas."""
    if not command:
        raise ValueError("Give the command that starts the MCP server after --")
    with McpClient(command) as client:
        client.initialize()
        return function_schemas(client.list_tools())
