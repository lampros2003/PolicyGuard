
import json
import time

from .agents import digest
from .lowering import evaluate_lowered, lower
from .models import Compare, Exists, Fact, Junction, Negation, PolicyDraft, SourceDocument
from .reference import evaluate_reference
from .policy import ENGINE_ERRORS, Decision, OpaPolicy, Snapshot, fired_rules


CONTRACT = "policyguard-restrictive-overlay-v3"

TOOL_FACTS = {
    "issue_refund": {"refund.cumulative_after_cents", "refund.remaining_cents", "action.amount_cents",
                      "payment.is_original", "approval.valid_for_operation",
                      "confirmation.valid_for_operation", "obligations.pending_count"},
    "read_resource": {"disclosure.authorized"},
    "derive_resource": {"disclosure.authorized"},
    "send_message": {"disclosure.authorized", "partner_delivery.applicable",
                     "partner_delivery.authorized"},
    "finish": {"obligations.pending_count"},
}


def _referenced_facts(expression):
    if isinstance(expression, Compare):
        for side in (expression.left, expression.right):
            if isinstance(side, Fact):
                yield side.fact
    elif isinstance(expression, Exists):
        yield expression.operand.fact
    elif isinstance(expression, Junction):
        for child in expression.operands:
            yield from _referenced_facts(child)
    elif isinstance(expression, Negation):
        yield from _referenced_facts(expression.operand)


def artifact_from_row(row):
    source = SourceDocument.model_validate_json(row["source_json"])
    draft = PolicyDraft.model_validate_json(row["draft_json"])
    artifact = lower(draft, source)
    if artifact["rego"] != row["rego"] or digest({"tenant": row["tenant"], **artifact}) != row["id"]:
        raise ValueError("Draft artifact mismatch; stage a new version")
    return source, draft


def compatible(draft):
    if not draft.rules:
        raise ValueError("Runtime overlay requires at least one rule")
    for rule in draft.rules:
        if not rule.tools or set(rule.tools) - TOOL_FACTS.keys():
            raise ValueError("Runtime overlay supports only the registered evidence/obligation tool set")
        allowed = set.intersection(*(TOOL_FACTS[tool] for tool in rule.tools))
        used = set(_referenced_facts(rule.when))
        if rule.requirement is not None:
            used |= set(_referenced_facts(rule.requirement))
        if used - allowed:
            raise ValueError("Rule references a fact incompatible with its declared tools")


def _ir_facts(tool, snapshot):
    if tool == "issue_refund":
        return {"refund.cumulative_after_cents": snapshot.cumulative_after_cents,
                "refund.remaining_cents": snapshot.remaining_cents,
                "action.amount_cents": snapshot.amount_cents,
                "payment.is_original": snapshot.payment_is_original,
                "approval.valid_for_operation": snapshot.approved,
                "confirmation.valid_for_operation": snapshot.confirmed,
                "obligations.pending_count": snapshot.pending_obligations}
    if tool in {"read_resource", "derive_resource"}:
        return {"disclosure.authorized": snapshot.disclosure_authorized}
    if tool == "send_message":
        return {"disclosure.authorized": snapshot.disclosure_authorized,
                "partner_delivery.applicable": snapshot.partner_delivery_applicable,
                "partner_delivery.authorized": snapshot.partner_delivery_authorized}
    if tool == "finish":
        return {"obligations.pending_count": snapshot.pending_obligations}
    return {}


def evaluate_active(db, tenant, policy, snapshot):
    binding = db.execute("SELECT * FROM runtime_bundles WHERE hash=?", (snapshot.bundle_hash,)).fetchone()
    if binding is None:
        return policy.evaluate(snapshot)
    try:
        identity = {key: binding[key] for key in ("draft_id", "floor_hash", "check_hash", "contract")}
        if (digest(identity) != snapshot.bundle_hash or binding["contract"] != CONTRACT
                or binding["floor_hash"] != policy.bundle_hash):
            raise ValueError("Runtime contract mismatch")
        row = db.execute("SELECT * FROM policy_drafts WHERE id=? AND tenant=?",
                         (binding["draft_id"], tenant)).fetchone()
        if (row is None or row["status"] != "REVIEWED" or row["check_hash"] != binding["check_hash"]
                or digest(json.loads(row["check_json"])) != binding["check_hash"]):
            raise ValueError("Active review is unavailable or revoked")
        source, draft = artifact_from_row(row)
        compatible(draft)
        floor = policy.evaluate(snapshot.model_copy(update={"bundle_hash": policy.bundle_hash}))
        floor = Decision.model_validate(floor)
        if floor.bundle_hash != policy.bundle_hash:
            raise ValueError("Floor decision mismatch")
        covered = {tool for rule in draft.rules for tool in rule.tools}
        if floor.kind != "ALLOW" or snapshot.tool not in covered:
            return floor.model_copy(update={"bundle_hash": snapshot.bundle_hash})
        facts = _ir_facts(snapshot.tool, snapshot)
        result = evaluate_lowered(draft, source, snapshot.tool, facts, policy.executable, policy.timeout)
        fired = [f"RULE:{rule_id}" for rule_id in fired_rules(result)]
        return Decision(kind=result["kind"], reasons=["REVIEWED_OVERLAY", *fired], bundle_hash=snapshot.bundle_hash)
    except ENGINE_ERRORS:
        return Decision(kind="ESCALATE", reasons=["ACTIVE_POLICY_UNAVAILABLE"], bundle_hash=snapshot.bundle_hash)


class DraftReview:
    def __init__(self, store, executable, clock=time.time):
        self.store, self.executable, self.clock = store, executable, clock

    def _load(self, db, token, identifier):
        actor = self.store.actor(db, token, "policy_admin", self.clock())
        row = db.execute("SELECT * FROM policy_drafts WHERE id=? AND tenant=?",
                         (identifier, actor["tenant"])).fetchone()
        if row is None:
            raise PermissionError("Unknown draft in administrator scope")
        source, draft = artifact_from_row(row)
        return actor, row, source, draft

    def stage(self, token, draft, source):
        with self.store.transaction() as db:
            actor = self.store.actor(db, token, "policy_admin", self.clock())
            artifact = lower(draft, source)
            identifier = digest({"tenant": actor["tenant"], **artifact})
            db.execute("INSERT OR IGNORE INTO policy_drafts(id,tenant,source_json,draft_json,rego,status) VALUES (?,?,?,?,?,'DRAFT')",
                       (identifier, actor["tenant"], source.model_dump_json(), draft.model_dump_json(), artifact["rego"]))
            self.store.event(db, "DRAFT_STAGED", actor["id"],
                             {"draft_id": identifier, "session_ref": actor["session_ref"]}, self.clock())
            return identifier

    def check(self, token, identifier, cases):
        if not isinstance(cases, list) or not 1 <= len(cases) <= 64:
            raise ValueError("Provide 1-64 explicit development cases")
        cases = json.loads(json.dumps(cases, allow_nan=False))
        if len(json.dumps(cases)) > 100000:
            raise ValueError("Check input exceeds 100 KB")
        with self.store.transaction() as db:
            _, row, source, draft = self._load(db, token, identifier)
            if row["status"] not in {"DRAFT", "CHECKED"}:
                raise ValueError("Only unreviewed drafts can be checked")
            before = (row["status"], row["check_hash"])
        results = []
        for case in cases:
            if not isinstance(case, dict) or set(case) != {"tool", "facts"}:
                raise ValueError("Each case needs only tool and facts")
            if not isinstance(case["tool"], str):
                raise ValueError("Case tool must be a string")
            actual = evaluate_lowered(draft, source, case["tool"], case["facts"], self.executable)
            expected = evaluate_reference(draft, source, case["tool"], case["facts"])
            if {key: actual[key] for key in ("kind", "rules")} != expected:
                raise ValueError("IR/OPA mismatch; review blocked")
            results.append({"input": case, "decision": actual})
        report = {"kind": "PARITY_ONLY", "draft_id": identifier, "cases": results,
                  "semantic_gold": False}
        report_hash = digest(report)
        with self.store.transaction() as db:
            actor, row, _, _ = self._load(db, token, identifier)
            if (row["status"], row["check_hash"]) != before:
                raise ValueError("Draft review state changed during checking")
            db.execute("UPDATE policy_drafts SET status='CHECKED',check_json=?,check_hash=? WHERE id=?",
                       (json.dumps(report, sort_keys=True), report_hash, identifier))
            self.store.event(db, "DRAFT_CHECKED", actor["id"],
                             {"draft_id": identifier, "check_hash": report_hash,
                              "session_ref": actor["session_ref"]}, self.clock())
        return report_hash

    def review(self, token, identifier, check_hash, rationale):
        if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 2000:
            raise ValueError("A nonempty review rationale up to 2000 characters is required")
        with self.store.transaction() as db:
            actor, row, _, _ = self._load(db, token, identifier)
            if (row["status"] != "CHECKED" or row["check_hash"] != check_hash
                    or digest(json.loads(row["check_json"])) != check_hash):
                raise ValueError("Review must bind the exact checked artifact/report")
            db.execute("UPDATE policy_drafts SET status='REVIEWED',reviewer_id=?,reviewed_at=?,rationale=? WHERE id=?",
                       (actor["id"], self.clock(), rationale, identifier))
            self.store.event(db, "DRAFT_REVIEWED", actor["id"],
                             {"draft_id": identifier, "check_hash": check_hash, "rationale": rationale,
                              "session_ref": actor["session_ref"]}, self.clock())

    def activate(self, token, identifier, check_hash, expected_active):
        floor = OpaPolicy(self.executable)
        if floor.evaluate(Snapshot(tool="get_case", bundle_hash=floor.bundle_hash)).kind != "ALLOW":
            raise ValueError("Runtime OPA preflight failed")
        with self.store.transaction() as db:
            actor, row, _, draft = self._load(db, token, identifier)
            compatible(draft)
            if (row["status"] != "REVIEWED" or row["check_hash"] != check_hash
                    or digest(json.loads(row["check_json"])) != check_hash):
                raise ValueError("Activation requires the exact reviewed report")
            identity = {"draft_id": identifier, "floor_hash": floor.bundle_hash,
                        "check_hash": check_hash, "contract": CONTRACT}
            bundle = digest(identity)
            db.execute("INSERT OR IGNORE INTO runtime_bundles VALUES (?,?,?,?,?)",
                       (bundle, identifier, floor.bundle_hash, check_hash, CONTRACT))
            changed = db.execute("UPDATE active_bundle SET hash=? WHERE tenant=? AND hash=?",
                                 (bundle, actor["tenant"], expected_active)).rowcount
            if changed != 1:
                raise ValueError("Active policy changed; inspect before activating")
            self.store.event(db, "POLICY_ACTIVATED", actor["id"],
                             {**identity, "bundle_hash": bundle, "previous_hash": expected_active,
                              "session_ref": actor["session_ref"]}, self.clock())
            return bundle

    def revoke(self, token, identifier):
        with self.store.transaction() as db:
            actor = self.store.actor(db, token, "policy_admin", self.clock())
            row = db.execute("SELECT * FROM policy_drafts WHERE id=? AND tenant=?",
                             (identifier, actor["tenant"])).fetchone()
            if row is None:
                raise PermissionError("Unknown draft in administrator scope")
            if row["status"] == "REVOKED":
                return
            db.execute("UPDATE policy_drafts SET status='REVOKED' WHERE id=?", (identifier,))
            self.store.event(db, "DRAFT_REVOKED", actor["id"],
                             {"draft_id": identifier, "session_ref": actor["session_ref"]}, self.clock())

    def listing(self, token):
        with self.store.transaction() as db:
            actor = self.store.actor(db, token, "policy_admin", self.clock())
            active = db.execute("SELECT a.hash,b.draft_id FROM active_bundle a LEFT JOIN runtime_bundles b "
                                "ON b.hash=a.hash WHERE a.tenant=?", (actor["tenant"],)).fetchone()
            drafts = [dict(row) for row in db.execute(
                "SELECT id,status,check_hash,check_json,draft_json,source_json,reviewer_id,rationale "
                "FROM policy_drafts WHERE tenant=? ORDER BY rowid DESC", (actor["tenant"],))]
            bundles = {row[0]: row[1] for row in db.execute(
                "SELECT b.hash,b.draft_id FROM runtime_bundles b JOIN policy_drafts d ON d.id=b.draft_id "
                "WHERE d.tenant=?", (actor["tenant"],))}
        return {"active_hash": active and active["hash"], "active_draft": active and active["draft_id"],
                "drafts": drafts, "bundles": bundles}

    def inspect(self, token, identifier):
        with self.store.transaction() as db:
            _, row, _, _ = self._load(db, token, identifier)
            active = db.execute("SELECT b.hash FROM runtime_bundles b JOIN active_bundle a ON a.hash=b.hash "
                                "WHERE b.draft_id=? AND a.tenant=?", (identifier, row["tenant"])).fetchone()
            return {"draft_id": identifier, "status": row["status"], "check_hash": row["check_hash"],
                    "reviewer_id": row["reviewer_id"], "rationale": row["rationale"],
                    "activated": active is not None and row["status"] == "REVIEWED",
                    "active_pointer": active["hash"] if active else None}
