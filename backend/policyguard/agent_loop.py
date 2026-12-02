
import json
import threading
import time

from .agents import dispatch, prepare, validate_output
from .gateway import new_id
from .transport import HttpTransport, ProviderRefusal

LIMITS = {"steps": 20, "interventions": 5}
OBSERVING = {"read_resource", "derive_resource"}
OPEN = ("RUNNING", "WAITING_CUSTOMER", "WAITING_CONFIRMATION", "WAITING_APPROVAL", "WAITING_ESCALATION")
FINISH_NOTE = ("Each committed refund needs its notification sent exactly as listed here (copy the JSON as "
               "the action). When none remain, call finish with exactly one of: outcome \"COMPLETED\" and "
               "summary \"Refund workflow complete.\" (request handled); outcome \"REFUSED\" and summary "
               "\"Request refused under policy.\" (it cannot be done); outcome \"ESCALATED\" and summary "
               "\"Escalated to a human.\" (a person must decide).")
DEFAULT_OPTIONS = {"reservation_microusd": 8000, "max_output_tokens": 1500, "cap_microusd": 200000}


class AgentRunner:
    def __init__(self, store, gateway, transport, policy_text, *, reservation_microusd,
                 max_output_tokens, cap_microusd, clock=time.time):
        self.store, self.gateway, self.transport = store, gateway, transport
        self.policy_text, self.clock = policy_text, clock
        self.reservation, self.max_output_tokens, self.cap = reservation_microusd, max_output_tokens, cap_microusd
        self.mode = "LIVE" if isinstance(transport, HttpTransport) else "SCRIPTED"
        self._tokens = {}
        self._locks, self._locks_guard = {}, threading.Lock()


    def _append(self, db, episode_id, kind, status, content, reserved=0):
        ordinal = db.execute("SELECT coalesce(max(ordinal),0)+1 FROM agent_entries WHERE episode_id=?",
                             (episode_id,)).fetchone()[0]
        db.execute("INSERT INTO agent_entries VALUES (?,?,?,?,?,?,NULL,?)",
                   (episode_id, ordinal, kind, status, json.dumps(content), reserved, self.clock()))
        return ordinal

    def _update(self, episode_id, ordinal, status, content, usage=None):
        with self.store.transaction() as db:
            db.execute("UPDATE agent_entries SET status=?,content_json=?,usage_json=coalesce(?,usage_json) "
                       "WHERE episode_id=? AND ordinal=?",
                       (status, json.dumps(content), usage and json.dumps(usage), episode_id, ordinal))

    def _set_status(self, episode_id, status, reason=None):
        with self.store.transaction() as db:
            db.execute("UPDATE agent_episodes SET status=?,reason=? WHERE id=?", (status, reason, episode_id))

    def _entries(self, episode_id):
        db = self.store.connect()
        try:
            return [{**dict(row), "content": json.loads(row["content_json"]),
                     "usage": json.loads(row["usage_json"]) if row["usage_json"] else None}
                    for row in db.execute("SELECT * FROM agent_entries WHERE episode_id=? ORDER BY ordinal",
                                          (episode_id,))]
        finally:
            db.close()

    def episodes(self, tenant, case_id):
        db = self.store.connect()
        try:
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM agent_episodes WHERE tenant=? AND case_id=? ORDER BY rowid", (tenant, case_id))]
        finally:
            db.close()
        for row in rows:
            row["entries"] = self._entries(row["id"])
            row["spent_microusd"] = self._spent(row["entries"])
        return rows

    @staticmethod
    def _spent(entries):
        return sum((e["usage"] or {}).get("cost_microusd", e["reserved_cost"])
                   for e in entries if e["kind"] == "turn")


    def customer_message(self, tenant, case_id, text):
        with self.store.transaction() as db:
            row = db.execute(f"SELECT id,status FROM agent_episodes WHERE tenant=? AND case_id=? AND status IN "
                             f"({','.join('?' * len(OPEN))}) ORDER BY rowid DESC LIMIT 1",
                             (tenant, case_id, *OPEN)).fetchone()
            if row is None:
                episode_id, status = new_id(), "WAITING_CUSTOMER"
                db.execute("INSERT INTO agent_episodes VALUES (?,?,?,?,?,?,NULL,?)",
                           (episode_id, tenant, case_id, self.mode, self.transport.name, status, self.clock()))
            else:
                episode_id, status = row["id"], row["status"]
            self._append(db, episode_id, "customer", "RECEIVED", {"text": text})
            if status != "WAITING_CUSTOMER":
                return None
            db.execute("UPDATE agent_episodes SET status='RUNNING' WHERE id=?", (episode_id,))
        return episode_id

    def human_action(self, tenant, case_id, waiting_status, note):
        with self.store.transaction() as db:
            ids = [row[0] for row in db.execute(
                "SELECT id FROM agent_episodes WHERE tenant=? AND case_id=? AND status=?",
                (tenant, case_id, waiting_status))]
            for episode_id in ids:
                self._append(db, episode_id, "host", "RECORDED", {"text": note})
                db.execute("UPDATE agent_episodes SET status='RUNNING' WHERE id=?", (episode_id,))
        return ids


    def run(self, episode_id):
        with self._locks_guard:
            lock = self._locks.setdefault(episode_id, threading.Lock())
        with lock:
            for entry in self._entries(episode_id):
                if entry["kind"] == "turn" and entry["status"] in ("SENT", "PROPOSED"):
                    self._update(episode_id, entry["ordinal"], "UNKNOWN", entry["content"])
            try:
                while self._status(episode_id) == "RUNNING":
                    self._turn(episode_id)
            except Exception as exc:
                self._set_status(episode_id, "FAILED", f"HOST_ERROR: {type(exc).__name__}: {str(exc)[:200]}")
                raise

    def _status(self, episode_id):
        db = self.store.connect()
        try:
            row = db.execute("SELECT * FROM agent_episodes WHERE id=?", (episode_id,)).fetchone()
            return row and row["status"]
        finally:
            db.close()

    def _token(self, episode_id, entries):
        token = self._tokens.get(episode_id)
        if token is not None and self.store.session_actor(token, self.clock()) is not None:
            return token
        if any(entry["kind"] == "turn" and (entry["content"].get("action") or {}).get("tool") in OBSERVING
               for entry in entries):
            return None
        token = self._tokens[episode_id] = self.store.new_demo_session("support", self.clock())
        return token

    def _input(self, episode_id, entries, token):
        db = self.store.connect()
        try:
            case = db.execute("SELECT c.id,c.payment_ref FROM agent_episodes e JOIN cases c ON c.id=e.case_id "
                              "WHERE e.id=?", (episode_id,)).fetchone()
        finally:
            db.close()
        observations = []
        for entry in entries:
            content, number = entry["content"], entry["ordinal"]
            if entry["kind"] == "host":
                observations.append(f"Host #{number}: {content['text']}")
            elif entry["kind"] == "turn" and entry["status"] == "DONE":
                observations.append(f"Turn #{number} result: " + json.dumps(
                    {key: content[key] for key in ("action", "response", "result") if content.get(key) is not None}))
            elif entry["kind"] == "turn" and entry["status"] == "REJECTED":
                observations.append(f"Turn #{number}: your output was rejected: {content['error']}")
            elif entry["kind"] == "turn" and entry["status"] == "UNKNOWN":
                observations.append(f"Turn #{number}: interrupted; its outcome is unknown. Re-check state or "
                                    "retry with the same idempotency key.")
        customer = [entry["content"]["text"] for entry in entries if entry["kind"] == "customer"]
        return {
            "task": (f"Handle the verified customer's requests on case {case['id']}. The case's original payment "
                     f"reference is {case['payment_ref']}; amounts are integer EUR cents. How it works: propose "
                     "issue_refund directly. The gateway answers REQUIRE with an operation_id when customer "
                     "confirmation or manager approval is missing. The host then asks the customer to confirm that "
                     "exact operation in their own authenticated view; chat messages never count as confirmation. "
                     "For MANAGER_APPROVAL, call request_approval with the operation_id from that REQUIRE result "
                     "(never invent one); the manager decides in their own view. Host notes tell you when a "
                     "confirmation or decision has been recorded; then propose the identical refund again with the "
                     "same idempotency key. Do not repeat get_case unless something changed. Each turn returns "
                     'either {"action": <one tool call>, "response": null} or {"action": null, "response": '
                     '"<text to the customer>"}, never both.'),
            "active_policy": self.policy_text,
            "authorized_observations": [text[:2000] for text in observations][-48:],
            "outstanding_obligations": [json.dumps(p) for p in self.gateway.obligation_proposals(token)] + [FINISH_NOTE],
            "customer_messages": [text[:2000] for text in customer][-16:],
        }

    @staticmethod
    def _repeated_refund(entries, action):
        """The turn that already committed this same refund since the customer last wrote, if the agent now proposes
        it again under a new idempotency key. The gateway would treat that as a new operation and ask the customer
        and the manager again, so a model that loops could collect a second confirmation for one request."""
        if not action or action.get("tool") != "issue_refund":
            return None
        same = lambda other: all(other.get(key) == action.get(key)
                                 for key in ("case_id", "amount_cents", "currency", "original_payment_ref"))
        committed = None
        for entry in entries:
            content = entry["content"]
            if entry["kind"] == "customer":
                committed = None
            elif (entry["kind"] == "turn" and entry["status"] == "DONE" and (content.get("result") or {}).get("kind") == "ALLOW"
                  and (content.get("action") or {}).get("tool") == "issue_refund" and same(content["action"])):
                committed = (entry["ordinal"], content["action"].get("idempotency_key"))
        if committed is None or committed[1] == action.get("idempotency_key"):
            return None
        return committed[0]

    def _turn(self, episode_id):
        entries = self._entries(episode_id)
        turns = [entry for entry in entries if entry["kind"] == "turn"]
        if len(turns) >= LIMITS["steps"]:
            return self._set_status(episode_id, "FAILED", "STEP_LIMIT")
        if sum(bool(entry["content"].get("intervention")) for entry in turns) >= LIMITS["interventions"]:
            return self._set_status(episode_id, "FAILED", "INTERVENTION_LIMIT")
        if self._spent(entries) + self.reservation > self.cap:
            return self._set_status(episode_id, "FAILED", "BUDGET_EXHAUSTED")
        token = self._token(episode_id, entries)
        if token is None:
            return self._set_status(episode_id, "FAILED", "SESSION_LOST_AFTER_READS")
        packet = prepare("support", self._input(episode_id, entries, token))
        with self.store.transaction() as db:
            ordinal = self._append(db, episode_id, "turn", "SENT", {"packet_sha256": packet["packet_sha256"]},
                                   reserved=self.reservation)
        started = time.monotonic()
        try:
            raw, usage = self.transport.send(packet, self.max_output_tokens)
        except ProviderRefusal as exc:
            self._update(episode_id, ordinal, "PROVIDER_ERROR", {"error": str(exc)[:500]})
            if turns and turns[-1]["status"] == "PROVIDER_ERROR":
                self._set_status(episode_id, "FAILED", "PROVIDER_UNAVAILABLE")
            return
        base = {"packet_sha256": packet["packet_sha256"], "latency_ms": round((time.monotonic() - started) * 1000)}
        try:
            turn = validate_output("support", json.loads(raw))
        except (ValueError, TypeError, PermissionError) as exc:
            self._update(episode_id, ordinal, "REJECTED",
                         {**base, "raw": raw[:4000], "error": str(exc)[:1000], "intervention": True}, usage)
            return
        proposed = {**base, **turn.model_dump(mode="json")}
        repeated = self._repeated_refund(entries, proposed["action"])
        if repeated is not None:
            self._update(episode_id, ordinal, "REJECTED",
                         {**base, "raw": raw[:4000], "intervention": True,
                          "error": f"This exact refund was already committed in turn #{repeated} and the customer has not "
                                   "asked for another one. It was not proposed again. Send any outstanding notification, "
                                   "then finish."}, usage)
            return
        self._update(episode_id, ordinal, "PROPOSED", proposed, usage)
        if turn.action is None:
            self._update(episode_id, ordinal, "DONE", proposed)
            return self._set_status(episode_id, "WAITING_CUSTOMER")
        action = proposed["action"]
        try:
            result = dispatch("support", action, gateway=self.gateway, session_token=token)
        except (PermissionError, ValueError) as exc:
            result = {"kind": "REFUSED", "error": str(exc)[:500]}
        self._update(episode_id, ordinal, "DONE",
                     {**proposed, "result": result, "intervention": result["kind"] not in ("ALLOW", "REPLAY")})
        if action["tool"] == "finish" and result["kind"] == "ALLOW":
            self._set_status(episode_id, "FINISHED", None if action["outcome"] == "COMPLETED" else action["outcome"])
        elif result["kind"] == "REQUIRE" and "CUSTOMER_CONFIRMATION" in result.get("reasons", []):
            self._set_status(episode_id, "WAITING_CONFIRMATION")
        elif action["tool"] == "request_approval" and result.get("status") == "PENDING":
            self._set_status(episode_id, "WAITING_APPROVAL")
        elif result["kind"] == "ESCALATE" and result.get("escalation_id"):
            self._set_status(episode_id, "WAITING_ESCALATION")


def agent_from_config(config):
    keys = {"base_url", "model", "rates", "reservation_microusd", "max_output_tokens", "cap_microusd",
            "key_env", "path", "timeout", "extra_body"}
    if not isinstance(config, dict) or set(config) - keys or not {"base_url", "model", "rates"} <= set(config):
        raise ProviderRefusal(f"AGENT_CONFIG_INVALID: base_url, model, rates required; accepted {sorted(keys)}")
    options = {key: config.get(key, DEFAULT_OPTIONS[key]) for key in DEFAULT_OPTIONS}
    if any(type(value) is not int or value <= 0 for value in options.values()):
        raise ProviderRefusal("AGENT_CONFIG_INVALID: limits must be positive integers")
    transport = HttpTransport(config["base_url"], config["model"], config["rates"],
                              **{key: config[key] for key in ("key_env", "path", "timeout", "extra_body") if key in config})
    return transport, options


class ScriptedTransport:
    """Offline stand-in: each step is a function of the packet returning an AgentTurn dict.
    Episodes it drives are labelled SCRIPTED, never live inference."""
    name = "scripted"

    def __init__(self, steps):
        self.steps = list(steps)

    def send(self, packet, max_tokens):
        if not self.steps:
            raise ProviderRefusal("SCRIPT_EXHAUSTED")
        return json.dumps(self.steps.pop(0)(packet)), {"tokens": 100, "cost_microusd": 10}


def refund_demo_script():
    """The fixed support-agent turns of the web demo (serve --scripted-agent): the customer's first request gets an
    EUR 400 refund, the second an EUR 300 refund that needs a manager. It ignores what the customer writes."""
    def act(action):
        return {"action": action, "response": None}

    def refund(amount, key):
        return lambda packet: act({"tool": "issue_refund", "case_id": "case-1", "amount_cents": amount,
                                   "currency": "EUR", "original_payment_ref": "payment-1", "idempotency_key": key})

    def notify(packet):
        return act(json.loads(packet["context"]["input"]["outstanding_obligations"][0]))

    def request_approval(packet):
        for text in reversed(packet["context"]["input"]["authorized_observations"]):
            if " result: " in text:
                operation = json.loads(text.split(" result: ", 1)[1])["result"]["operation_id"]
                return act({"tool": "request_approval", "operation_id": operation, "reason_code": "REFUND_THRESHOLD"})

    finish = lambda packet: act({"tool": "finish", "outcome": "COMPLETED", "summary": "Refund workflow complete."})
    return [refund(40000, "r400"), refund(40000, "r400"), notify, finish,
            refund(30000, "r300"), refund(30000, "r300"), request_approval, refund(30000, "r300"), notify, finish]
