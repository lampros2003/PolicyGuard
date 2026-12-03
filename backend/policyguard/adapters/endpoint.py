"""The gate as an HTTP endpoint, for agents in any language. JSON in, JSON out:

    POST /decide     {"conversation", "tool", "arguments", "state"?} -> {"decision_id", "kind", "rules", "allowed",
                     "feedback", "needs_confirmation"}; a shadow guard adds "shadow", what it would have answered; a
                     call held for a person adds "held" {"id"}, a call a person approved "approved" {"id", "by",
                     "note"} and one they denied "denied" {"id", "by", "reason"}
    POST /executed   {"decision_id"}                      the allowed call ran
    POST /dropped    {"decision_id"}                      the allowed call did not run, or failed
    POST /session    {"conversation", "facts": {...}}     facts the host established about the conversation
    POST /user-said  {"conversation", "text"}             the user's message -> {"confirmed"}
    POST /confirm    {"conversation", "tool", "arguments"} the host saw the user approve exactly this call
    GET  /queue      ?status=pending|approved|used|denied|expired|shadow|all&conversation=  -> {"items": [...]}
    GET  /queue/<id>                                      one call held for a person
    POST /queue/<id>/approve {"by", "note"?, "hours"?}    a person lets exactly that call run once
    POST /queue/<id>/deny    {"by", "reason", "hours"?}   a person refuses exactly that call, with the reason
    GET  /health

Each conversation id has its own `Conversation`, which starts with the gate's session facts and carries that id, so a
person's approval holds in the conversation the call came from. The queue routes need a guard with a log; answering an
item that was already answered is refused with status 409. A gate that waits (`Gate(wait=...)`, `--wait`) answers
/decide for a held call once a person has answered it, or when the wait is over. Requests are served on threads;
decisions and changes to conversations go through the gate's lock one at a time, so concurrent requests see each
other's effects whole, and a call waiting for a person does not hold the lock.
"""
import json
import re
import secrets
import threading
import urllib.parse
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from ..conversation import Conversation
from ..queue import HOURS, Answered, Queue
from .gate import Gate

KEPT_DECISIONS = 10_000
KEPT_CONVERSATIONS = 10_000  # the conversations used longest ago are forgotten beyond this
QUEUE_ROUTE = re.compile(r"/queue/(\d+)(?:/(approve|deny))?")
MARKS = ("held", "approved", "denied")


class GateServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256  # connections that wait while every thread is busy

    def __init__(self, gate: Gate, host: str = "127.0.0.1", port: int = 8700) -> None:
        self.gate = gate
        self.conversations: OrderedDict[str, Conversation] = OrderedDict()
        self.decisions: OrderedDict[str, tuple[dict[str, Any], Conversation]] = OrderedDict()
        self.lock = threading.Lock()
        super().__init__((host, port), _Handler)

    def conversation(self, body: dict[str, Any]) -> Conversation:
        name = body.get("conversation")
        if not isinstance(name, str) or not name:
            raise ValueError("Give the conversation id as \"conversation\": a string")
        with self.lock:
            if name not in self.conversations:
                self.conversations[name] = self.gate.conversation(name)
                while len(self.conversations) > KEPT_CONVERSATIONS:
                    self.conversations.popitem(last=False)
            self.conversations.move_to_end(name)
            return self.conversations[name]

    def handle_post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        gate = self.gate
        if route == "/decide":
            conversation = self.conversation(body)
            tool, arguments = body.get("tool"), body.get("arguments", {})
            if not isinstance(tool, str) or not isinstance(arguments, dict):
                raise ValueError("Give \"tool\" as a string and \"arguments\" as an object")

            def decided(tool: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
                with gate.lock:
                    state = body["state"] if "state" in body else gate.state()
                    decision = gate.decide(tool, arguments, conversation, state, wait=False)
                    return decision, gate.needs_confirmation(decision, conversation, state)
            decision, confirm = decided(tool, arguments)
            held = gate.waits(decision)
            if held is not None and gate.wait_for(held):  # a person answered while the call waited: decide it again
                decision, confirm = decided(tool, arguments)
            identifier = secrets.token_hex(8)
            with self.lock:
                self.decisions[identifier] = (decision, conversation)
                while len(self.decisions) > KEPT_DECISIONS:
                    self.decisions.popitem(last=False)
            allowed = decision["kind"] == "ALLOW"
            would = decision.get("shadow")  # a shadow guard lets the call run and says what it would have answered
            shadow = {} if would is None else {"shadow": {
                "kind": would["kind"], "rules": would["rules"],
                "feedback": None if would["kind"] == "ALLOW" else gate.feedback(would),
                **{mark: would[mark] for mark in MARKS if mark in would}}}
            return {"decision_id": identifier, "kind": decision["kind"], "rules": decision["rules"], "allowed": allowed,
                    "feedback": None if allowed else gate.feedback(decision), "needs_confirmation": confirm,
                    **{mark: decision[mark] for mark in MARKS if mark in decision}, **shadow}
        if route in ("/executed", "/dropped"):
            with self.lock:
                kept = self.decisions.pop(str(body.get("decision_id")), None)
            if kept is None:
                raise LookupError("No decision with this decision_id waits for a report")
            decision, conversation = kept
            if decision["kind"] != "ALLOW":
                raise ValueError("This decision did not allow the call, so the call cannot have run")
            if route == "/executed":
                gate.ran(decision, conversation)
            else:
                gate.dropped(decision)
            return {"ok": True}
        if route == "/session":
            conversation, facts = self.conversation(body), body.get("facts")
            if not isinstance(facts, dict):
                raise ValueError("Give \"facts\" as an object of fact names and values")
            with gate.lock:
                for name, value in facts.items():
                    conversation.set(name, value)
                return {"facts": dict(conversation)}
        if route == "/user-said":
            conversation, text = self.conversation(body), body.get("text")
            if not isinstance(text, str):
                raise ValueError("Give what the user said as \"text\"")
            with gate.lock:
                return {"confirmed": bool(conversation.user_said(text))}
        if route == "/confirm":
            conversation = self.conversation(body)
            tool, arguments = body.get("tool"), body.get("arguments", {})
            if not isinstance(tool, str) or not isinstance(arguments, dict):
                raise ValueError("Give \"tool\" as a string and \"arguments\" as an object")
            with gate.lock:
                conversation.confirm(tool, arguments)
            return {"ok": True}
        answering = QUEUE_ROUTE.fullmatch(route)
        if answering is not None and answering[2] is not None:
            item, hours = int(answering[1]), body.get("hours", HOURS)
            if answering[2] == "approve":
                return self.queue().approve(item, body.get("by", ""), body.get("note"), hours)
            return self.queue().deny(item, body.get("by", ""), body.get("reason", ""), hours)
        raise LookupError(f"No route {route}")

    def queue(self) -> Queue:
        if self.gate.guard.queue is None:
            raise LookupError("This gate keeps no log, so no call waits for a person: start it with --log")
        return self.gate.guard.queue

    def handle_get(self, path: str) -> dict[str, Any]:
        route, _, query = path.partition("?")
        if route == "/health":
            with self.lock:
                count = len(self.conversations)
            return {"status": "ok", "tools": sorted(self.gate.guard.tools), "conversations": count}
        if route == "/queue":
            asked = {name: values[-1] for name, values in urllib.parse.parse_qs(query).items()}
            status = asked.get("status", "pending")
            return {"items": self.queue().items(None if status == "all" else status, asked.get("conversation"))}
        shown = QUEUE_ROUTE.fullmatch(route)
        if shown is not None and shown[2] is None:
            return self.queue().get(int(shown[1]))
        raise LookupError(f"No route {route}")


class _Handler(BaseHTTPRequestHandler):
    server: GateServer

    def _answer(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._answer(200, self.server.handle_get(self.path))
        except LookupError as exc:
            self._answer(404, {"error": str(exc.args[0] if exc.args else exc)})
        except ValueError as exc:
            self._answer(400, {"error": str(exc)})
        except Exception as exc:  # the request fails, the endpoint keeps serving
            self._answer(500, {"error": f"{type(exc).__name__}: {exc}"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("The request body is a JSON object")
            self._answer(200, self.server.handle_post(self.path, body))
        except Answered as exc:
            self._answer(409, {"error": str(exc)})
        except LookupError as exc:
            self._answer(404, {"error": str(exc.args[0] if exc.args else exc)})
        except ValueError as exc:
            self._answer(400, {"error": str(exc)})
        except Exception as exc:  # the request fails, the endpoint keeps serving
            self._answer(500, {"error": f"{type(exc).__name__}: {exc}"})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass
