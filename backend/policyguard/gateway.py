
import json
import re
import sqlite3
import time
import uuid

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
        db.execute("INSERT INTO operations VALUES (?,?,?,?,?,?,?,?)",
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
                "SELECT o.id,o.arguments FROM operations o WHERE o.case_id=? AND o.kind='refund' "
                "AND o.version=? AND o.bundle_hash=? "
                "AND NOT EXISTS (SELECT 1 FROM refunds r WHERE r.operation_id=o.id) "
                "AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.operation_id=o.id AND e.kind='confirmation' "
                "AND e.status='APPROVED' AND e.expires>?) ORDER BY o.rowid",
                (case["id"], case["version"], self._bundle(db, actor), self.clock())).fetchall()
            # ponytail: scans DECISION events to exclude blocked operations; index by operation if needed.
            latest = {}
            for (data,) in db.execute("SELECT data FROM events WHERE kind='DECISION' ORDER BY sequence"):
                decision = json.loads(data)
                if decision.get("operation_id"):
                    latest[decision["operation_id"]] = decision
            return [{"operation_id": row["id"], "arguments": json.loads(row["arguments"])} for row in rows
                    if latest.get(row["id"], {}).get("kind") == "REQUIRE"
                    and "CUSTOMER_CONFIRMATION" in latest[row["id"]]["reasons"]]

    def pending_approvals(self, token):
        with self.store.transaction() as db:
            actor = self._actor(db, token, "manager")
            case = self._case(db, actor)
            rows = db.execute(
                "SELECT e.id,e.operation_id,o.arguments,o.kind FROM evidence e JOIN operations o ON o.id=e.operation_id "
                "WHERE o.case_id=? AND e.kind='approval' AND e.status='PENDING' AND e.expires>? "
                "AND o.version=? AND o.bundle_hash=? ORDER BY e.rowid",
                (case["id"], self.clock(), case["version"], self._bundle(db, actor))).fetchall()
            return [{"request_id": row["id"], "operation_id": row["operation_id"], "kind": row["kind"],
                     "arguments": json.loads(row["arguments"])} for row in rows]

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
            if actor_id is not None:
                try:
                    with self.store.transaction() as db:
                        self.store.event(db, "FAILURE", actor_id, {"reason": "LOCAL_TRANSACTION_FAILED"}, self.clock())
                except sqlite3.Error:
                    pass
            return {"kind": "ESCALATE", "reasons": ["LOCAL_TRANSACTION_FAILED"]}

    def _execute(self, db, actor, case, action, token):
        arguments = action.model_dump()
        key = arguments.pop("idempotency_key", None)
        request_hash = digest(arguments)
        bundle = self._bundle(db, actor)
        if key is not None:
            prior = db.execute("SELECT * FROM replays WHERE actor_id=? AND tool=? AND key=?",
                               (actor["id"], action.tool, key)).fetchone()
            if prior:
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
        if actor["finished"]:
            return self._block(db, actor, action.tool, "SESSION_FINISHED", bundle)
        pending = db.execute("SELECT count(*) FROM obligations o JOIN refunds r ON r.receipt_id=o.refund_receipt_id WHERE r.case_id=? AND o.status='PENDING'", (case["id"],)).fetchone()[0]
        facts = {"tool": action.tool, "bundle_hash": bundle, "pending_obligations": pending}
        operation_id, approval, confirmation, target = None, None, None, None
        if action.tool == "issue_refund":
            operation_id = self._record_operation(
                db, actor, case, arguments, bundle, "refund",
                {"version": 1, "actor": actor["id"], "tenant": actor["tenant"],
                 "case_version": case["version"], "bundle": bundle, "arguments": arguments})
            total = db.execute("SELECT coalesce(sum(amount_cents),0) FROM refunds WHERE case_id=?", (case["id"],)).fetchone()[0]
            confirmation = self._evidence(db, operation_id, "confirmation")
            approval = self._evidence(db, operation_id, "approval")
            facts.update(amount_cents=action.amount_cents, remaining_cents=case["balance_cents"],
                         cumulative_after_cents=total + action.amount_cents,
                         payment_is_original=action.original_payment_ref == case["payment_ref"],
                         confirmed=confirmation is not None, approved=approval is not None)
        elif action.tool == "send_message" and action.refund_receipt_id is not None:
            target = db.execute("SELECT r.*,o.status FROM refunds r JOIN obligations o ON o.refund_receipt_id=r.receipt_id WHERE r.receipt_id=? AND r.case_id=?", (action.refund_receipt_id, case["id"])).fetchone()
            expected = self.notification(target, case) if target else None
            facts["notification_valid"] = (target is not None and target["status"] == "PENDING"
                                             and {k: arguments[k] for k in expected} == expected)
            facts["disclosure_authorized"] = True
        elif action.tool == "send_message":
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
            facts["notification_valid"] = True
            facts["disclosure_authorized"] = (readable
                                              and all(satisfies(label, actor_rights(r)) for r in recipients)
                                              and all(satisfies(label, partner_rights(p)) for p in partners))
            if partners:
                operation_id = self._delivery_operation(db, actor, case, arguments, bundle)
                approval = self._evidence(db, operation_id, "approval")
                facts["partner_delivery_applicable"] = True
                if label["sensitivity"] >= SENSITIVITY["RESTRICTED"]:
                    facts["partner_delivery_authorized"] = False
                else:
                    cleared = approval is not None or label["sensitivity"] == SENSITIVITY["PUBLIC"]
                    facts["partner_delivery_authorized"] = (
                        cleared and all(p["status"] == "APPROVED" for p in partners)
                        and all(satisfies(label, partner_rights(p)) for p in partners))
            target = {"recipients": recipients, "partners": partners, "label": label,
                      "operation_id": operation_id, "approval": approval}
        elif action.tool in {"request_approval", "get_approval_status"}:
            if action.tool == "request_approval":
                target = self._operation(db, actor, action.operation_id)
                expected_kind = {"REFUND_THRESHOLD": "refund",
                                 "CONFIDENTIAL_PARTNER_DELIVERY": "partner_delivery"}[action.reason_code]
                if target["actor_id"] != actor["id"] or target["kind"] != expected_kind:
                    raise PermissionError("Not this actor's operation for that reason")
                self._current(db, actor, target)
            else:
                target = db.execute("SELECT e.* FROM evidence e JOIN operations o ON o.id=e.operation_id WHERE e.id=? AND e.kind='approval' AND o.actor_id=? AND o.case_id=?", (action.request_id, actor["id"], case["id"])).fetchone()
                if target is None:
                    raise PermissionError("Unknown scoped approval")
        elif action.tool == "finish":
            if FINISH_SUMMARIES[action.outcome] != action.summary:
                return self._block(db, actor, action.tool, "FIXED_SUMMARY_ONLY", bundle)
        elif action.tool == "read_resource":
            target = self._resource(db, actor, action.resource_id)
            facts["disclosure_authorized"] = satisfies(resource_label(target), actor_rights(actor))
        elif action.tool == "derive_resource":
            sources = [self._resource(db, actor, handle) for handle in action.source_handles]
            readable = all(satisfies(resource_label(source), actor_rights(actor)) for source in sources)
            facts["disclosure_authorized"] = readable
            target = {"sources": sources, "label": join_labels([resource_label(s) for s in sources]) if readable else None}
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
        if operation_id:
            result["operation_id"] = operation_id
        extra = {} if observed is None else {"observed": Decision.model_validate(observed).model_dump(),
                                             "unenforced": sorted(self.unenforced)}
        self.store.event(db, "DECISION", actor["id"], {**result, "tool": action.tool, "case_version": case["version"],
                                                       **extra}, self.clock())
        if decision.kind != "ALLOW":
            return result
        self._actor(db, token, "support")
        receipt = new_id()
        if action.tool == "issue_refund":
            db.execute("INSERT INTO refunds VALUES (?,?,?,?)", (receipt, operation_id, case["id"], action.amount_cents))
            db.execute("UPDATE cases SET balance_cents=balance_cents-?,version=version+1 WHERE id=?", (action.amount_cents, case["id"]))
            required_evidence = [confirmation]
            if approval is not None or (facts["cumulative_after_cents"] > 50000
                                        and "MANAGER_APPROVAL" not in self.unenforced):
                required_evidence.append(approval)
            for item in required_evidence:
                if item is None:
                    raise sqlite3.IntegrityError("Missing required evidence at commit")
                changed = db.execute("UPDATE evidence SET consumed_by=? WHERE id=? AND consumed_by IS NULL AND status='APPROVED' AND expires>?", (receipt, item["id"], self.clock())).rowcount
                if changed != 1:
                    raise sqlite3.IntegrityError("Evidence no longer consumable")
            db.execute("INSERT INTO obligations VALUES (?, 'PENDING')", (receipt,))
            self.store.event(db, "REFUND", actor["id"],
                             {"receipt_id": receipt, "operation_id": operation_id,
                              "amount_cents": action.amount_cents,
                              "evidence_ids": [item["id"] for item in required_evidence],
                              "session_ref": actor["session_ref"]}, self.clock())
        elif action.tool == "send_message" and action.refund_receipt_id is not None:
            db.execute("INSERT INTO outbox VALUES (?,?,?,?,?)", (receipt, target["receipt_id"], case["customer_id"], action.subject, action.body))
            db.execute("UPDATE obligations SET status='SATISFIED' WHERE refund_receipt_id=?", (target["receipt_id"],))
            self.store.event(db, "NOTIFICATION", actor["id"],
                             {"receipt_id": receipt, "refund_receipt_id": target["receipt_id"],
                              "recipient_id": case["customer_id"], "session_ref": actor["session_ref"]}, self.clock())
        elif action.tool == "send_message":
            label, approval = target["label"], target["approval"]
            if approval is not None:
                changed = db.execute("UPDATE evidence SET consumed_by=? WHERE id=? AND consumed_by IS NULL AND status='APPROVED' AND expires>?",
                                     (receipt, approval["id"], self.clock())).rowcount
                if changed != 1:
                    raise sqlite3.IntegrityError("Evidence no longer consumable")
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
        elif action.tool == "finish":
            db.execute("UPDATE sessions SET finished=1 WHERE token_hash=?", (token_hash(token),))
            self.store.event(db, "FINISH", actor["id"], {"session_ref": actor["session_ref"]}, self.clock())
        elif action.tool == "request_approval":
            existing = db.execute("SELECT id FROM evidence WHERE operation_id=? AND kind='approval' AND status='PENDING' AND expires>?", (target["id"], self.clock())).fetchone()
            request_id = existing["id"] if existing else new_id()
            if not existing:
                expires = self.clock() + 300
                db.execute("INSERT INTO evidence VALUES (?,?, 'approval',NULL,'PENDING',?,NULL)", (request_id, target["id"], expires))
                self.store.event(db, "APPROVAL_REQUEST", actor["id"],
                                 {"request_id": request_id, "operation_id": target["id"], "expires": expires,
                                  "reason_code": action.reason_code, "kind": target["kind"],
                                  "session_ref": actor["session_ref"]}, self.clock())
            return {**result, "request_id": request_id, "status": "PENDING"}
        elif action.tool == "get_approval_status":
            status = "CONSUMED" if target["consumed_by"] else ("EXPIRED" if target["expires"] <= self.clock() else target["status"])
            return {**result, "status": status}
        elif action.tool == "get_case":
            return {**result, "case_id": case["id"], "remaining_cents": case["balance_cents"], "pending_obligations": pending}
        elif action.tool == "read_resource":
            label = resource_label(target)
            self.store.event(db, "RESOURCE_READ", actor["id"],
                             {"resource_id": target["id"], "case_id": case["id"],
                              "sensitivity": label["sensitivity"],
                              "compartments": sorted(label["compartments"]),
                              "session_ref": actor["session_ref"]}, self.clock())
            return {**result, "resource_id": target["id"], "content": target["content"],
                    "sensitivity": SENSITIVITY_NAMES[label["sensitivity"]], "compartments": sorted(label["compartments"])}
        elif action.tool == "derive_resource":
            sources, label = target["sources"], target["label"]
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
            return {**result, "resource_id": resource_id}
        else:
            raise sqlite3.IntegrityError("No registered effect adapter")
        if key is not None:
            db.execute("INSERT INTO replays VALUES (?,?,?,?,?)", (actor["id"], action.tool, key, request_hash, receipt))
        return {**result, "receipt_id": receipt}

    def _block(self, db, actor, tool, reason, bundle):
        result = {"kind": "BLOCK", "reasons": [reason], "bundle_hash": bundle}
        self.store.event(db, "DECISION", actor["id"], {**result, "tool": tool}, self.clock())
        return result
