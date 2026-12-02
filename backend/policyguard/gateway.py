
import json
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .agents import digest, validate_proposal
from .disclosure import (SENSITIVITY, SENSITIVITY_NAMES, actor_rights, join_labels,
                         observed_context_label, partner_rights, resource_label, satisfies)
from .models import DIGEST_PATTERN
from .policy import Decision, Snapshot
from .store import token_hash
from .review import evaluate_active


def new_id():
    return uuid.uuid4().hex


OBSERVABLE_RULES = {"ORIGINAL_PAYMENT_REQUIRED": {"payment_is_original": True},
                    "MANAGER_APPROVAL": {"approved": True},
                    "PENDING_NOTIFICATIONS": {"pending_obligations": 0}}


FINISH_SUMMARIES = {"COMPLETED": "Refund workflow complete.",
                    "REFUSED": "Request refused under policy.",
                    "ESCALATED": "Escalated to a human."}

# Defence in depth at commit time: a refund over this cumulative total never commits without a consumed approval,
# whatever the policy engine answered. The policy's own threshold is in refund.rego; a test keeps the two equal.
APPROVAL_THRESHOLD_CENTS = 50000


@dataclass
class _Call:
    """One proposal between its decision and its effect: the facts the policy sees and the rows the effect needs."""

    facts: dict[str, Any]
    operation_id: str | None = None
    confirmation: sqlite3.Row | None = None
    approval: sqlite3.Row | None = None
    target: Any = None


class Gateway:
    def __init__(self, store, policy, clock=time.time, unenforced=frozenset()):
        if set(unenforced) - OBSERVABLE_RULES.keys():
            raise ValueError(f"Only {sorted(OBSERVABLE_RULES)} can be observed without enforcement")
        self.store, self.policy, self.clock = store, policy, clock
        self.unenforced = frozenset(unenforced)

    def _actor(self, db, token, role):
        return self.store.actor(db, token, role, self.clock())

    @staticmethod
    def _case(db, actor):
        case = db.execute("SELECT * FROM cases WHERE id=? AND tenant=?",
                          (actor["case_id"], actor["tenant"])).fetchone()
        if case is None:
            raise PermissionError("Case outside actor scope")
        return case

    @staticmethod
    def _bundle(db, actor):
        row = db.execute("SELECT hash FROM active_bundle WHERE tenant=?", (actor["tenant"],)).fetchone()
        if row is None or not re.fullmatch(DIGEST_PATTERN, row["hash"] or ""):
            raise PermissionError("No active sandbox policy")
        return row["hash"]

    @staticmethod
    def _operation(db, actor, operation_id):
        op = db.execute("SELECT * FROM operations WHERE id=? AND case_id=?",
                        (operation_id, actor["case_id"])).fetchone()
        if op is None:
            raise PermissionError("Unknown scoped operation")
        return op

    @staticmethod
    def _resource(db, actor, resource_id):
        row = db.execute("SELECT * FROM resources WHERE id=? AND tenant=? AND case_id=?",
                         (resource_id, actor["tenant"], actor["case_id"])).fetchone()
        if row is None:
            raise PermissionError("Unknown scoped resource")
        return row

    @staticmethod
    def _scoped_actor_row(db, actor, actor_id):
        return db.execute("SELECT * FROM actors WHERE id=? AND tenant=? AND case_id=?",
                          (actor_id, actor["tenant"], actor["case_id"])).fetchone()

    @staticmethod
    def _partner(db, actor, partner_id):
        row = db.execute("SELECT * FROM partners WHERE id=? AND tenant=?", (partner_id, actor["tenant"])).fetchone()
        if row is None:
            raise PermissionError("Unknown registered partner")
        return row

    @staticmethod
    def _observed_context(db, actor):
        rows = db.execute("SELECT data FROM events WHERE kind IN ('RESOURCE_READ','RESOURCE_DERIVED') AND actor_id=?",
                          (actor["id"],)).fetchall()
        observed = []
        for row in rows:
            data = json.loads(row["data"])
            if data.get("session_ref") == actor["session_ref"] and data.get("case_id") == actor["case_id"]:
                observed.append({"sensitivity": data["sensitivity"], "compartments": data["compartments"]})
        return observed_context_label(observed)

    def _record_operation(self, db, actor, case, arguments, bundle, kind, identity):
        operation_digest = digest(identity)
        op = db.execute("SELECT * FROM operations WHERE digest=?", (operation_digest,)).fetchone()
        if op is not None:
            return op["id"]
        operation_id = new_id()
        db.execute("INSERT INTO operations(id,digest,actor_id,case_id,version,bundle_hash,arguments,kind) "
                   "VALUES (?,?,?,?,?,?,?,?)",
                   (operation_id, operation_digest, actor["id"], case["id"], case["version"],
                    bundle, json.dumps(arguments), kind))
        self.store.event(db, "OPERATION", actor["id"],
                         {"operation_id": operation_id, "case_id": case["id"], "case_version": case["version"],
                          "bundle_hash": bundle, "arguments": arguments, "kind": kind,
                          "session_ref": actor["session_ref"]}, self.clock())
        return operation_id

    def _delivery_operation(self, db, actor, case, arguments, bundle):
        return self._record_operation(
            db, actor, case, arguments, bundle, "partner_delivery",
            {"version": 1, "kind": "partner_delivery", "actor": actor["id"],
             "tenant": actor["tenant"], "case_id": case["id"],
             "case_version": case["version"], "bundle": bundle, "arguments": arguments})

    def _current(self, db, actor, op):
        case = self._case(db, actor)
        if op["version"] != case["version"] or op["bundle_hash"] != self._bundle(db, actor):
            raise ValueError("Operation is stale; propose it again")

    def confirm(self, token, operation_id, ttl=300):
        if type(ttl) is not int or not 0 < ttl <= 3600:
            raise ValueError("Invalid confirmation lifetime")
        with self.store.transaction() as db:
            actor = self._actor(db, token, "customer")
            case = self._case(db, actor)
            if actor["id"] != case["customer_id"]:
                raise PermissionError("Only owning customer may confirm")
            op = self._operation(db, actor, operation_id)
            self._current(db, actor, op)
            evidence_id = new_id()
            expires = self.clock() + ttl
            db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,NULL)",
                       (evidence_id, op["id"], "confirmation", actor["id"], "APPROVED", expires))
            self.store.event(db, "CONFIRMATION", actor["id"],
                             {"operation_id": op["id"], "evidence_id": evidence_id, "expires": expires,
                              "session_ref": actor["session_ref"]}, self.clock())
            return evidence_id

    def approval_decision(self, token, request_id, status, ttl=300):
        if status not in {"APPROVED", "DENIED", "REVOKED"} or type(ttl) is not int or not 0 < ttl <= 3600:
            raise ValueError("Invalid approval decision")
        with self.store.transaction() as db:
            actor = self._actor(db, token, "manager")
            evidence = db.execute("SELECT * FROM evidence WHERE id=? AND kind='approval'", (request_id,)).fetchone()
            if evidence is None:
                raise PermissionError("Unknown approval request")
            op = self._operation(db, actor, evidence["operation_id"])
            self._current(db, actor, op)
            allowed_from = {"APPROVED"} if status == "REVOKED" else {"PENDING"}
            if evidence["status"] not in allowed_from or evidence["expires"] <= self.clock() or evidence["consumed_by"]:
                raise ValueError("Approval cannot transition from its current state")
            expires = self.clock() + ttl
            db.execute("UPDATE evidence SET status=?,issuer=?,expires=? WHERE id=?",
                       (status, actor["id"], expires, request_id))
            self.store.event(db, "APPROVAL_" + status, actor["id"],
                             {"operation_id": op["id"], "evidence_id": request_id, "expires": expires,
                              "session_ref": actor["session_ref"]}, self.clock())

    def pending_confirmations(self, token):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "customer")
            case = self._case(db, actor)
            if actor["id"] != case["customer_id"]:
                return []
            rows = db.execute(
                "SELECT o.id,o.arguments,o.decision_reasons FROM operations o WHERE o.case_id=? AND o.kind='refund' "
                "AND o.version=? AND o.bundle_hash=? AND o.decision_kind='REQUIRE' "
                "AND NOT EXISTS (SELECT 1 FROM refunds r WHERE r.operation_id=o.id) "
                "AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.operation_id=o.id AND e.kind='confirmation' "
                "AND e.status='APPROVED' AND e.expires>?) ORDER BY o.rowid",
                (case["id"], case["version"], self._bundle(db, actor), self.clock())).fetchall()
            refunded = self._refunded(db, case["id"])
            return [{"operation_id": row["id"], "arguments": json.loads(row["arguments"]), "refunded_cents": refunded}
                    for row in rows if "CUSTOMER_CONFIRMATION" in json.loads(row["decision_reasons"])]

    def pending_approvals(self, token):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "manager")
            case = self._case(db, actor)
            rows = db.execute(
                "SELECT e.id,e.operation_id,o.arguments,o.kind FROM evidence e JOIN operations o ON o.id=e.operation_id "
                "WHERE o.case_id=? AND e.kind='approval' AND e.status='PENDING' AND e.expires>? "
                "AND o.version=? AND o.bundle_hash=? ORDER BY e.rowid",
                (case["id"], self.clock(), case["version"], self._bundle(db, actor))).fetchall()
            refunded = self._refunded(db, case["id"])
            return [{"request_id": row["id"], "operation_id": row["operation_id"], "kind": row["kind"],
                     "arguments": json.loads(row["arguments"]), "refunded_cents": refunded} for row in rows]

    @staticmethod
    def _refunded(db, case_id):
        """What this case has already been refunded, so a person confirming or approving sees it."""
        return db.execute("SELECT coalesce(sum(amount_cents),0) FROM refunds WHERE case_id=?", (case_id,)).fetchone()[0]

    def _escalate(self, db, actor, tool, arguments, reasons):
        """Put a call the gate could not decide in front of a person: one open entry per identical call."""
        identity = digest({"actor": actor["id"], "case_id": actor["case_id"], "tool": tool, "arguments": arguments,
                           "reasons": reasons})
        row = db.execute("SELECT id FROM escalations WHERE digest=? AND status='OPEN'", (identity,)).fetchone()
        if row is not None:
            return row["id"]
        escalation_id = new_id()
        db.execute("INSERT INTO escalations VALUES (?,?,?,?,?,?,?,?,'OPEN',NULL,NULL,?,NULL)",
                   (escalation_id, identity, actor["tenant"], actor["case_id"], actor["id"], tool,
                    json.dumps(arguments), json.dumps(reasons), self.clock()))
        self.store.event(db, "ESCALATION", actor["id"],
                         {"escalation_id": escalation_id, "case_id": actor["case_id"], "tool": tool, "reasons": reasons,
                          "session_ref": actor["session_ref"]}, self.clock())
        return escalation_id

    def open_escalations(self, token):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "manager")
            case = self._case(db, actor)
            rows = db.execute("SELECT * FROM escalations WHERE tenant=? AND case_id=? AND status='OPEN' ORDER BY rowid",
                              (actor["tenant"], case["id"])).fetchall()
            return [{"escalation_id": row["id"], "tool": row["tool"], "arguments": json.loads(row["arguments"]),
                     "reasons": json.loads(row["reasons"]), "created_at": row["created_at"]} for row in rows]

    def resolve_escalation(self, token, escalation_id, note):
        """A manager records how an escalated call was handled. It grants nothing: a new proposal is decided afresh."""
        if not isinstance(note, str) or not note.strip() or len(note) > 2000:
            raise ValueError("A resolution note up to 2000 characters is required")
        with self.store.transaction() as db:
            actor = self._actor(db, token, "manager")
            case = self._case(db, actor)
            changed = db.execute("UPDATE escalations SET status='RESOLVED',resolver_id=?,note=?,resolved_at=? "
                                 "WHERE id=? AND tenant=? AND case_id=? AND status='OPEN'",
                                 (actor["id"], note, self.clock(), escalation_id, actor["tenant"], case["id"])).rowcount
            if changed != 1:
                raise PermissionError("Unknown or already resolved escalation")
            self.store.event(db, "ESCALATION_RESOLVED", actor["id"],
                             {"escalation_id": escalation_id, "case_id": case["id"], "note": note,
                              "session_ref": actor["session_ref"]}, self.clock())

    def _evidence(self, db, operation_id, kind):
        role = "manager" if kind == "approval" else "customer"
        return db.execute(
            "SELECT e.* FROM evidence e JOIN actors a ON a.id=e.issuer "
            "JOIN operations o ON o.id=e.operation_id JOIN cases c ON c.id=o.case_id "
            "WHERE e.operation_id=? AND e.kind=? AND e.status='APPROVED' "
            "AND e.expires>? AND e.consumed_by IS NULL AND a.role=? "
            "AND a.tenant=c.tenant AND a.case_id=c.id "
            "AND (?='approval' OR a.id=c.customer_id) ORDER BY e.id LIMIT 1",
            (operation_id, kind, self.clock(), role, kind),
        ).fetchone()

    @staticmethod
    def notification(refund, case):
        return {"recipient_ids": [case["customer_id"]], "subject": "Refund confirmation",
                "body": f"Refund {refund['receipt_id']}: EUR {refund['amount_cents'] // 100}.{refund['amount_cents'] % 100:02d} to your original payment method.",
                "attachment_handles": [], "refund_receipt_id": refund["receipt_id"]}

    def notification_proposal(self, token, receipt_id, idempotency_key):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "support")
            case = self._case(db, actor)
            refund = db.execute("SELECT * FROM refunds WHERE receipt_id=? AND case_id=?", (receipt_id, case["id"])).fetchone()
            if refund is None:
                raise PermissionError("Unknown scoped receipt")
            return {"tool": "send_message", **self.notification(refund, case), "idempotency_key": idempotency_key}

    def obligation_proposals(self, token):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "support")
            case = self._case(db, actor)
            receipts = [row[0] for row in db.execute(
                "SELECT o.refund_receipt_id FROM obligations o JOIN refunds r ON r.receipt_id=o.refund_receipt_id "
                "WHERE r.case_id=? AND o.status='PENDING' ORDER BY o.rowid", (case["id"],))]
        return [self.notification_proposal(token, receipt, "notify-" + receipt[:16]) for receipt in receipts]

    def execute(self, token, proposal):
        action = validate_proposal("support", proposal)
        actor_id = None
        try:
            with self.store.transaction() as db:
                actor = self._actor(db, token, "support")
                actor_id = actor["id"]
                case = self._case(db, actor)
                if getattr(action, "case_id", case["id"]) != case["id"]:
                    raise PermissionError("Case outside actor scope")
                return self._execute(db, actor, case, action, token)
        except PermissionError:
            raise
        except (sqlite3.Error, OSError):
            result = {"kind": "ESCALATE", "reasons": ["LOCAL_TRANSACTION_FAILED"]}
            if actor_id is not None:
                try:
                    with self.store.transaction() as db:
                        self.store.event(db, "FAILURE", actor_id, {"reason": "LOCAL_TRANSACTION_FAILED"}, self.clock())
                        arguments = {k: v for k, v in action.model_dump().items() if k != "idempotency_key"}
                        result["escalation_id"] = self._escalate(db, self._actor(db, token, "support"), action.tool,
                                                                 arguments, result["reasons"])
                except (sqlite3.Error, PermissionError):
                    pass
            return result

    def _execute(self, db, actor, case, action, token):
        arguments = action.model_dump()
        key = arguments.pop("idempotency_key", None)
        request_hash = digest(arguments)
        bundle = self._bundle(db, actor)
        if key is not None:
            replayed = self._replay(db, actor, case, action, key, request_hash, bundle)
            if replayed is not None:
                return replayed
        if actor["finished"]:
            return self._block(db, actor, action.tool, "SESSION_FINISHED", bundle)
        pending = db.execute("SELECT count(*) FROM obligations o JOIN refunds r ON r.receipt_id=o.refund_receipt_id WHERE r.case_id=? AND o.status='PENDING'", (case["id"],)).fetchone()[0]
        call = _Call(facts={"tool": action.tool, "bundle_hash": bundle, "pending_obligations": pending})
        refused = self._prepare(db, actor, case, action, arguments, bundle, call)
        if refused is not None:
            return refused
        decision, result = self._decide(db, actor, case, action, arguments, bundle, call)
        if decision.kind != "ALLOW":
            return result
        self._actor(db, token, "support")
        receipt = new_id()
        answer = self._effect(db, actor, case, action, call, receipt, token, pending)
        if answer is not None:
            return {**result, **answer}
        if key is not None:
            db.execute("INSERT INTO replays VALUES (?,?,?,?,?)", (actor["id"], action.tool, key, request_hash, receipt))
        return {**result, "receipt_id": receipt}

    def _replay(self, db, actor, case, action, key, request_hash, bundle):
        """The earlier receipt for this idempotency key, a BLOCK when the key was used for another request, else None."""
        prior = db.execute("SELECT * FROM replays WHERE actor_id=? AND tool=? AND key=?",
                           (actor["id"], action.tool, key)).fetchone()
        if not prior:
            return None
        if prior["request_hash"] != request_hash:
            return self._block(db, actor, action.tool, "IDEMPOTENCY_CONFLICT", bundle)
        if action.tool == "issue_refund":
            query = "SELECT r.receipt_id FROM refunds r WHERE r.receipt_id=? AND r.case_id=?"
        elif action.refund_receipt_id is not None:
            query = ("SELECT o.receipt_id FROM outbox o JOIN refunds r ON r.receipt_id=o.refund_receipt_id "
                      "WHERE o.receipt_id=? AND r.case_id=?")
        else:
            query = "SELECT id AS receipt_id FROM messages WHERE id=? AND case_id=?"
        if not db.execute(query, (prior["receipt_id"], case["id"])).fetchone():
            raise PermissionError("Receipt outside current scope")
        return {"kind": "REPLAY", "receipt_id": prior["receipt_id"]}

    # ---- facts: what each tool's decision is made from, read from the database before the policy runs ----

    def _prepare(self, db, actor, case, action, arguments, bundle, call):
        """Fill `call` with the tool's trusted facts. Returns a refusal to send back instead, or None."""
        if action.tool == "issue_refund":
            return self._prepare_refund(db, actor, case, action, arguments, bundle, call)
        if action.tool == "send_message" and action.refund_receipt_id is not None:
            return self._prepare_notification(db, case, action, arguments, call)
        if action.tool == "send_message":
            return self._prepare_message(db, actor, case, action, arguments, bundle, call)
        if action.tool == "request_approval":
            return self._prepare_approval_request(db, actor, action, call)
        if action.tool == "get_approval_status":
            return self._prepare_approval_status(db, actor, case, action, call)
        if action.tool == "finish":
            if FINISH_SUMMARIES[action.outcome] != action.summary:
                return self._block(db, actor, action.tool, "FIXED_SUMMARY_ONLY", bundle)
        elif action.tool == "read_resource":
            call.target = self._resource(db, actor, action.resource_id)
            call.facts["disclosure_authorized"] = satisfies(resource_label(call.target), actor_rights(actor))
        elif action.tool == "derive_resource":
            sources = [self._resource(db, actor, handle) for handle in action.source_handles]
            readable = all(satisfies(resource_label(source), actor_rights(actor)) for source in sources)
            call.facts["disclosure_authorized"] = readable
            call.target = {"sources": sources, "label": join_labels([resource_label(s) for s in sources]) if readable else None}
        return None

    def _prepare_refund(self, db, actor, case, action, arguments, bundle, call):
        call.operation_id = self._record_operation(
            db, actor, case, arguments, bundle, "refund",
            {"version": 1, "actor": actor["id"], "tenant": actor["tenant"],
             "case_version": case["version"], "bundle": bundle, "arguments": arguments})
        total = db.execute("SELECT coalesce(sum(amount_cents),0) FROM refunds WHERE case_id=?", (case["id"],)).fetchone()[0]
        call.confirmation = self._evidence(db, call.operation_id, "confirmation")
        call.approval = self._evidence(db, call.operation_id, "approval")
        call.facts.update(amount_cents=action.amount_cents, remaining_cents=case["balance_cents"],
                          cumulative_after_cents=total + action.amount_cents,
                          payment_is_original=action.original_payment_ref == case["payment_ref"],
                          confirmed=call.confirmation is not None, approved=call.approval is not None)

    def _prepare_notification(self, db, case, action, arguments, call):
        call.target = db.execute("SELECT r.*,o.status FROM refunds r JOIN obligations o ON o.refund_receipt_id=r.receipt_id WHERE r.receipt_id=? AND r.case_id=?", (action.refund_receipt_id, case["id"])).fetchone()
        expected = self.notification(call.target, case) if call.target else None
        call.facts["notification_valid"] = (call.target is not None and call.target["status"] == "PENDING"
                                            and {k: arguments[k] for k in expected} == expected)
        call.facts["disclosure_authorized"] = True

    def _prepare_message(self, db, actor, case, action, arguments, bundle, call):
        recipients, partners = [], []
        for recipient_id in action.recipient_ids:
            scoped = self._scoped_actor_row(db, actor, recipient_id)
            if scoped is not None:
                recipients.append(scoped)
            else:
                partners.append(self._partner(db, actor, recipient_id))
        attachments = [self._resource(db, actor, handle) for handle in action.attachment_handles]
        readable = all(satisfies(resource_label(source), actor_rights(actor)) for source in attachments)
        label = join_labels([resource_label(source) for source in attachments]
                            + [self._observed_context(db, actor)])
        facts = call.facts
        facts["notification_valid"] = True
        facts["disclosure_authorized"] = (readable
                                          and all(satisfies(label, actor_rights(r)) for r in recipients)
                                          and all(satisfies(label, partner_rights(p)) for p in partners))
        if partners:
            call.operation_id = self._delivery_operation(db, actor, case, arguments, bundle)
            call.approval = self._evidence(db, call.operation_id, "approval")
            facts["partner_delivery_applicable"] = True
            if label["sensitivity"] >= SENSITIVITY["RESTRICTED"]:
                facts["partner_delivery_authorized"] = False
            else:
                cleared = call.approval is not None or label["sensitivity"] == SENSITIVITY["PUBLIC"]
                facts["partner_delivery_authorized"] = (
                    cleared and all(p["status"] == "APPROVED" for p in partners)
                    and all(satisfies(label, partner_rights(p)) for p in partners))
        call.target = {"recipients": recipients, "partners": partners, "label": label,
                       "operation_id": call.operation_id, "approval": call.approval}

    def _prepare_approval_request(self, db, actor, action, call):
        call.target = self._operation(db, actor, action.operation_id)
        expected_kind = {"REFUND_THRESHOLD": "refund",
                         "CONFIDENTIAL_PARTNER_DELIVERY": "partner_delivery"}[action.reason_code]
        if call.target["actor_id"] != actor["id"] or call.target["kind"] != expected_kind:
            raise PermissionError("Not this actor's operation for that reason")
        self._current(db, actor, call.target)

    @staticmethod
    def _prepare_approval_status(db, actor, case, action, call):
        call.target = db.execute("SELECT e.* FROM evidence e JOIN operations o ON o.id=e.operation_id WHERE e.id=? AND e.kind='approval' AND o.actor_id=? AND o.case_id=?", (action.request_id, actor["id"], case["id"])).fetchone()
        if call.target is None:
            raise PermissionError("Unknown scoped approval")

    # ---- decision: the active policy over those facts, logged whether or not it allows ----

    def _decide(self, db, actor, case, action, arguments, bundle, call):
        facts = call.facts
        decision = evaluate_active(db, actor["tenant"], self.policy, Snapshot(**facts))
        observed = None
        neutral = {key: value for rule in self.unenforced for key, value in OBSERVABLE_RULES[rule].items()
                   if key in facts}
        if any(facts[key] != value for key, value in neutral.items()):
            observed = decision
            decision = evaluate_active(db, actor["tenant"], self.policy, Snapshot(**{**facts, **neutral}))
        try:
            decision = Decision.model_validate(decision)
            if decision.bundle_hash != bundle:
                raise ValueError("Bundle mismatch")
        except ValueError:
            decision = Decision(kind="ESCALATE", reasons=["POLICY_ENGINE_ERROR"], bundle_hash=bundle)
        result = decision.model_dump()
        if call.operation_id:
            result["operation_id"] = call.operation_id
            db.execute("UPDATE operations SET decision_kind=?,decision_reasons=? WHERE id=?",
                       (decision.kind, json.dumps(decision.reasons), call.operation_id))
        if decision.kind == "ESCALATE":
            result["escalation_id"] = self._escalate(db, actor, action.tool, arguments, decision.reasons)
        extra = {} if observed is None else {"observed": Decision.model_validate(observed).model_dump(),
                                             "unenforced": sorted(self.unenforced)}
        self.store.event(db, "DECISION", actor["id"], {**result, "tool": action.tool, "case_version": case["version"],
                                                       **extra}, self.clock())
        return decision, result

    # ---- effects: run only after ALLOW, in the same transaction as the decision ----

    def _effect(self, db, actor, case, action, call, receipt, token, pending):
        """Carry out an allowed call. Returns the fields a read-style tool answers with, or None when the call
        committed something that `receipt` now identifies."""
        if action.tool == "issue_refund":
            return self._effect_refund(db, actor, case, action, call, receipt)
        if action.tool == "send_message" and action.refund_receipt_id is not None:
            return self._effect_notification(db, actor, case, action, call, receipt)
        if action.tool == "send_message":
            return self._effect_message(db, actor, case, action, call, receipt)
        if action.tool == "finish":
            db.execute("UPDATE sessions SET finished=1 WHERE token_hash=?", (token_hash(token),))
            self.store.event(db, "FINISH", actor["id"], {"session_ref": actor["session_ref"]}, self.clock())
            return None
        if action.tool == "request_approval":
            return self._effect_approval_request(db, actor, action, call)
        if action.tool == "get_approval_status":
            target = call.target
            status = "CONSUMED" if target["consumed_by"] else ("EXPIRED" if target["expires"] <= self.clock() else target["status"])
            return {"status": status}
        if action.tool == "get_case":
            return {"case_id": case["id"], "remaining_cents": case["balance_cents"], "pending_obligations": pending}
        if action.tool == "read_resource":
            return self._effect_read(db, actor, case, call)
        if action.tool == "derive_resource":
            return self._effect_derive(db, actor, case, action, call)
        raise sqlite3.IntegrityError("No registered effect adapter")

    def _consume(self, db, evidence, receipt):
        changed = db.execute("UPDATE evidence SET consumed_by=? WHERE id=? AND consumed_by IS NULL AND status='APPROVED' AND expires>?",
                             (receipt, evidence["id"], self.clock())).rowcount
        if changed != 1:
            raise sqlite3.IntegrityError("Evidence no longer consumable")

    def _effect_refund(self, db, actor, case, action, call, receipt):
        db.execute("INSERT INTO refunds VALUES (?,?,?,?)", (receipt, call.operation_id, case["id"], action.amount_cents))
        db.execute("UPDATE cases SET balance_cents=balance_cents-?,version=version+1 WHERE id=?", (action.amount_cents, case["id"]))
        required_evidence = [call.confirmation]
        if call.approval is not None or (call.facts["cumulative_after_cents"] > APPROVAL_THRESHOLD_CENTS
                                         and "MANAGER_APPROVAL" not in self.unenforced):
            required_evidence.append(call.approval)
        for item in required_evidence:
            if item is None:
                raise sqlite3.IntegrityError("Missing required evidence at commit")
            self._consume(db, item, receipt)
        db.execute("INSERT INTO obligations VALUES (?, 'PENDING')", (receipt,))
        self.store.event(db, "REFUND", actor["id"],
                         {"receipt_id": receipt, "operation_id": call.operation_id,
                          "amount_cents": action.amount_cents,
                          "evidence_ids": [item["id"] for item in required_evidence],
                          "session_ref": actor["session_ref"]}, self.clock())

    def _effect_notification(self, db, actor, case, action, call, receipt):
        target = call.target
        db.execute("INSERT INTO outbox VALUES (?,?,?,?,?)", (receipt, target["receipt_id"], case["customer_id"], action.subject, action.body))
        db.execute("UPDATE obligations SET status='SATISFIED' WHERE refund_receipt_id=?", (target["receipt_id"],))
        self.store.event(db, "NOTIFICATION", actor["id"],
                         {"receipt_id": receipt, "refund_receipt_id": target["receipt_id"],
                          "recipient_id": case["customer_id"], "session_ref": actor["session_ref"]}, self.clock())

    def _effect_message(self, db, actor, case, action, call, receipt):
        target = call.target
        label, approval = target["label"], target["approval"]
        if approval is not None:
            self._consume(db, approval, receipt)
        db.execute("INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?)",
                   (receipt, case["id"], actor["id"], json.dumps(action.recipient_ids), action.subject, action.body,
                    label["sensitivity"], json.dumps(sorted(label["compartments"])), self.clock()))
        self.store.event(db, "MESSAGE_SENT", actor["id"],
                         {"receipt_id": receipt, "case_id": case["id"],
                          "recipient_ids": action.recipient_ids,
                          "partner_ids": [partner["id"] for partner in target["partners"]],
                          "operation_id": target["operation_id"],
                          "approval_id": approval["id"] if approval is not None else None,
                          "attachment_handles": action.attachment_handles,
                          "sensitivity": label["sensitivity"],
                          "compartments": sorted(label["compartments"]),
                          "session_ref": actor["session_ref"]}, self.clock())

    def _effect_approval_request(self, db, actor, action, call):
        target = call.target
        existing = db.execute("SELECT id FROM evidence WHERE operation_id=? AND kind='approval' AND status='PENDING' AND expires>?", (target["id"], self.clock())).fetchone()
        request_id = existing["id"] if existing else new_id()
        if not existing:
            expires = self.clock() + 300
            db.execute("INSERT INTO evidence VALUES (?,?, 'approval',NULL,'PENDING',?,NULL)", (request_id, target["id"], expires))
            self.store.event(db, "APPROVAL_REQUEST", actor["id"],
                             {"request_id": request_id, "operation_id": target["id"], "expires": expires,
                              "reason_code": action.reason_code, "kind": target["kind"],
                              "session_ref": actor["session_ref"]}, self.clock())
        return {"request_id": request_id, "status": "PENDING"}

    def _effect_read(self, db, actor, case, call):
        target = call.target
        label = resource_label(target)
        self.store.event(db, "RESOURCE_READ", actor["id"],
                         {"resource_id": target["id"], "case_id": case["id"],
                          "sensitivity": label["sensitivity"],
                          "compartments": sorted(label["compartments"]),
                          "session_ref": actor["session_ref"]}, self.clock())
        return {"resource_id": target["id"], "content": target["content"],
                "sensitivity": SENSITIVITY_NAMES[label["sensitivity"]], "compartments": sorted(label["compartments"])}

    def _effect_derive(self, db, actor, case, action, call):
        sources, label = call.target["sources"], call.target["label"]
        resource_id = digest({"schema": "derived-resource-v1", "tenant": actor["tenant"], "case_id": case["id"],
                              "sources": sorted(source["id"] for source in sources), "instruction": action.instruction})
        db.execute("INSERT OR IGNORE INTO resources VALUES (?,?,?,?,?,?,?,?)",
                   (resource_id, actor["tenant"], case["id"], label["sensitivity"],
                    json.dumps(sorted(label["compartments"])),
                    "\n---\n".join(source["content"] for source in sources),
                    json.dumps(sorted(source["id"] for source in sources)), self.clock()))
        self.store.event(db, "RESOURCE_DERIVED", actor["id"],
                         {"resource_id": resource_id, "source_ids": sorted(source["id"] for source in sources),
                          "case_id": case["id"], "sensitivity": label["sensitivity"],
                          "compartments": sorted(label["compartments"]),
                          "session_ref": actor["session_ref"]}, self.clock())
        return {"resource_id": resource_id}

    def _block(self, db, actor, tool, reason, bundle):
        result = {"kind": "BLOCK", "reasons": [reason], "bundle_hash": bundle}
        self.store.event(db, "DECISION", actor["id"], {**result, "tool": tool}, self.clock())
        return result
