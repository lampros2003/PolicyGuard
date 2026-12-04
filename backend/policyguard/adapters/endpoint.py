"""The gate as an HTTP endpoint, for agents in any language. JSON in, JSON out:

    POST /decide     {"conversation", "tool", "arguments", "state"?} -> {"decision_id", "kind", "rules", "allowed",
                     "feedback", "needs_confirmation"}; a shadow guard adds "shadow", what it would have answered; a
                     call held for a person adds "held" {"id"}, a call a person approved "approved" {"id", "by",
                     "note"} and one they denied "denied" {"id", "by", "reason"}
    POST /executed   {"decision_id", "result"?}           the allowed call ran, and what it returned
    POST /dropped    {"decision_id"}                      the allowed call did not run, or failed
    POST /returned   {"conversation", "tool", "result"}   what a call the gate did not decide returned (a lookup)
    POST /session    {"conversation", "facts": {...}}     facts the host established about the conversation
    POST /agent-said {"conversation", "text"}             what the agent said to the user: a yes that answers it
                                                          confirms the call it showed ("Shall I refund $120?")
    POST /user-said  {"conversation", "text"}             the user's message -> {"confirmed"}
    POST /confirm    {"conversation", "tool", "arguments"} the host saw the user approve exactly this call
    GET  /health

and, for reviewers only, with the header `Authorization: Bearer <reviewer token>`:

    GET  /queue      ?status=pending|approved|used|denied|expired|shadow|all&conversation=  -> {"items": [...]}
    GET  /queue/<id>                                      one call held for a person
    POST /queue/<id>/approve {"by", "note"?, "hours"?}    a person lets exactly that call run once
    POST /queue/<id>/deny    {"by", "reason", "hours"?}   a person refuses exactly that call, with the reason

Each conversation id has its own `Conversation`, which starts with the gate's session facts and carries that id, so a
person's approval holds in the conversation the call came from.

The gate sees no tool results on its own: a host that sends them (`"result"` with /executed, /returned for the calls it
runs without asking, such as lookups) lets the conversation keep what each id stands for (`Conversation.returned`), so
the judge of the user's yes reads which card, item or account the agent's words describe. A host that sends none gets
the judge of the words alone.

The queue routes are the reviewers' side, and whatever can reach the gate (the agent's own HTTP tool, code it runs)
must not answer its own held calls, nor read the arguments and facts of other conversations' calls. So they answer
only a request that shows the reviewer token the server was given (compared in constant time; a wrong or missing token
gets 401 and changes nothing), and a server given no token keeps them off (403): the held calls are then read and
answered with `policyguard queue` on the log file. The routes need a guard with a log (404 without one); answering an
item already answered gets 409. A gate that waits (`Gate(wait=...)`, `--wait`) answers /decide for a held call once a
person has answered it, or when the wait is over. Requests are served on threads; decisions and changes to
conversations go through the gate's lock one at a time, so concurrent requests see each other's effects whole, and a
call waiting for a person does not hold the lock.
"""
import hmac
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
QUEUE_ROUTE = re.compile(r"/queue(?:/(\d+)(?:/(approve|deny))?)?")
MARKS = ("held", "approved", "denied")
SHORTEST_TOKEN = 16
QUEUE_OFF = ("The queue's HTTP routes are off: they serve reviewers only, who show the reviewer token, and this gate was "
             "given none. Start it with --reviewer-token-env NAME (GateServer(reviewer_token=...)), or list and answer "
             "held calls with `policyguard queue --log FILE`.")


class Refused(Exception):
    """A request the gate refuses with this HTTP status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class GateServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256  # connections that wait while every thread is busy

    def __init__(self, gate: Gate, host: str = "127.0.0.1", port: int = 8700,
                 reviewer_token: str | None = None) -> None:
        """`reviewer_token` opens the queue routes to requests that show it (`Authorization: Bearer <token>`); without
        one they are off. Give it a long random value, and keep it out of the agent's reach."""
        if reviewer_token is not None:
            reviewer_token = reviewer_token.strip() if isinstance(reviewer_token, str) else ""
            if len(reviewer_token) < SHORTEST_TOKEN:
                raise ValueError(f"The reviewer token is a text of at least {SHORTEST_TOKEN} characters; make one with "
                                 "python -c 'import secrets; print(secrets.token_urlsafe(32))'")
            if gate.guard.queue is None:
                raise ValueError("A reviewer token is for answering held calls, and only a guard with a log holds "
                                 "calls: give it a log (--log)")
        self.gate, self.reviewer_token = gate, reviewer_token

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

    def handle_post(self, route: str, body: dict[str, Any], authorization: str | None = None) -> dict[str, Any]:
        """Answer one POST; `authorization` is the request's Authorization header, which the queue routes check."""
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
                gate.ran(decision, conversation, body.get("result"))
            else:
                gate.dropped(decision)
            return {"ok": True}
        if route == "/returned":
            conversation, tool = self.conversation(body), body.get("tool")
            if not isinstance(tool, str) or "result" not in body:
                raise ValueError("Give \"tool\" as a string and what the call returned as \"result\"")
            gate.returned(tool, body["result"], conversation)
            return {"ok": True}
        if route == "/session":
            conversation, facts = self.conversation(body), body.get("facts")
            if not isinstance(facts, dict):
                raise ValueError("Give \"facts\" as an object of fact names and values")
            with gate.lock:
                for name, value in facts.items():
                    conversation.set(name, value)
                return {"facts": dict(conversation)}
        if route == "/agent-said":
            conversation, text = self.conversation(body), body.get("text")
            if not isinstance(text, str):
                raise ValueError("Give what the agent said to the user as \"text\"")
            with gate.lock:
                conversation.agent_said(text)
            return {"ok": True}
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
            queue = self.reviewer(authorization)
            item, hours = int(answering[1]), body.get("hours", HOURS)
            if answering[2] == "approve":
                return queue.approve(item, body.get("by", ""), body.get("note"), hours)
            return queue.deny(item, body.get("by", ""), body.get("reason", ""), hours)
        raise LookupError(f"No route {route}")

    def reviewer(self, authorization: str | None) -> Queue:
        """The queue, for a request that shows the reviewer token; refused otherwise."""
        if self.gate.guard.queue is None:
            raise LookupError("This gate keeps no log, so no call waits for a person: start it with --log")
        if self.reviewer_token is None:
            raise Refused(403, QUEUE_OFF)
        scheme, _, given = (authorization or "").strip().partition(" ")
        shown = given.strip().encode() if scheme.lower() == "bearer" else b""
        if not hmac.compare_digest(shown, self.reviewer_token.encode()):
            raise Refused(401, "The queue's routes serve reviewers only: send the reviewer token as "
                               "Authorization: Bearer <token>")
        return self.gate.guard.queue

    def handle_get(self, path: str, authorization: str | None = None) -> dict[str, Any]:
        """Answer one GET; `authorization` is the request's Authorization header, which the queue routes check."""
        route, _, query = path.partition("?")
        if route == "/health":
            with self.lock:
                count = len(self.conversations)
            return {"status": "ok", "tools": sorted(self.gate.guard.tools), "conversations": count}
        shown = QUEUE_ROUTE.fullmatch(route)
        if shown is not None and shown[2] is None:
            queue = self.reviewer(authorization)
            if shown[1] is not None:
                return queue.get(int(shown[1]))
            asked = {name: values[-1] for name, values in urllib.parse.parse_qs(query).items()}
            status = asked.get("status", "pending")
            return {"items": queue.items(None if status == "all" else status, asked.get("conversation"))}
        raise LookupError(f"No route {route}")


class _Handler(BaseHTTPRequestHandler):
    server: GateServer

    def _answer(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="policyguard queue"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._answer(200, self.server.handle_get(self.path, self.headers.get("Authorization")))
        except Refused as exc:
            self._answer(exc.status, {"error": str(exc)})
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
            self._answer(200, self.server.handle_post(self.path, body, self.headers.get("Authorization")))
        except Refused as exc:
            self._answer(exc.status, {"error": str(exc)})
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
