
import hashlib
import json
import secrets
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from .disclosure import default_sensitivity, validated_label


SCHEMA = """
CREATE TABLE IF NOT EXISTS actors (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, role TEXT NOT NULL, case_id TEXT NOT NULL,
 max_sensitivity INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES actors(id),
 expires REAL NOT NULL, finished INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS cases (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, customer_id TEXT NOT NULL REFERENCES actors(id),
 payment_ref TEXT NOT NULL, balance_cents INTEGER NOT NULL CHECK(balance_cents >= 0),
 version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS active_bundle (tenant TEXT PRIMARY KEY, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_drafts (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, source_json TEXT NOT NULL,
 draft_json TEXT NOT NULL, rego TEXT NOT NULL, status TEXT NOT NULL,
 check_json TEXT, check_hash TEXT, reviewer_id TEXT REFERENCES actors(id),
 reviewed_at REAL, rationale TEXT);
CREATE TABLE IF NOT EXISTS runtime_bundles (
 hash TEXT PRIMARY KEY, draft_id TEXT NOT NULL REFERENCES policy_drafts(id),
 floor_hash TEXT NOT NULL, check_hash TEXT NOT NULL, contract TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operations (
 id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(id),
 case_id TEXT NOT NULL REFERENCES cases(id), version INTEGER NOT NULL,
 bundle_hash TEXT NOT NULL, arguments TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'refund' CHECK(kind IN ('refund','partner_delivery')),
 decision_kind TEXT, decision_reasons TEXT);
CREATE TABLE IF NOT EXISTS evidence (
 id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id),
 kind TEXT NOT NULL CHECK(kind IN ('confirmation','approval')),
 issuer TEXT REFERENCES actors(id), status TEXT NOT NULL,
 expires REAL NOT NULL, consumed_by TEXT);
CREATE TABLE IF NOT EXISTS refunds (
 receipt_id TEXT PRIMARY KEY, operation_id TEXT UNIQUE NOT NULL REFERENCES operations(id),
 case_id TEXT NOT NULL REFERENCES cases(id), amount_cents INTEGER NOT NULL CHECK(amount_cents > 0));
CREATE TABLE IF NOT EXISTS obligations (
 refund_receipt_id TEXT PRIMARY KEY REFERENCES refunds(receipt_id),
 status TEXT NOT NULL CHECK(status IN ('PENDING','SATISFIED')));
CREATE TABLE IF NOT EXISTS outbox (
 receipt_id TEXT PRIMARY KEY, refund_receipt_id TEXT UNIQUE NOT NULL REFERENCES refunds(receipt_id),
 recipient_id TEXT NOT NULL REFERENCES actors(id), subject TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS replays (
 actor_id TEXT NOT NULL REFERENCES actors(id), tool TEXT NOT NULL, key TEXT NOT NULL,
 request_hash TEXT NOT NULL, receipt_id TEXT NOT NULL,
 PRIMARY KEY(actor_id, tool, key));
CREATE TABLE IF NOT EXISTS events (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, actor_id TEXT NOT NULL,
 data TEXT NOT NULL, observed_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), sender_id TEXT NOT NULL REFERENCES actors(id),
 recipient_ids_json TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, sensitivity INTEGER NOT NULL,
 compartments_json TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS resources (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, case_id TEXT NOT NULL, sensitivity INTEGER NOT NULL,
 compartments_json TEXT NOT NULL, content TEXT NOT NULL, provenance_json TEXT NOT NULL,
 created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS partners (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('APPROVED','SUSPENDED','REVOKED')),
 max_sensitivity INTEGER NOT NULL, compartments_json TEXT NOT NULL,
 created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS escalations (
 id TEXT PRIMARY KEY, digest TEXT NOT NULL, tenant TEXT NOT NULL, case_id TEXT NOT NULL REFERENCES cases(id),
 actor_id TEXT NOT NULL REFERENCES actors(id), tool TEXT NOT NULL, arguments TEXT NOT NULL, reasons TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('OPEN','RESOLVED')), resolver_id TEXT REFERENCES actors(id), note TEXT,
 created_at REAL NOT NULL, resolved_at REAL);
CREATE TABLE IF NOT EXISTS authoring_runs (
 id TEXT PRIMARY KEY, manifest_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authoring_attempts (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES authoring_runs(id),
 ordinal INTEGER NOT NULL, agent TEXT NOT NULL, packet_json TEXT NOT NULL,
 reserved_tokens INTEGER NOT NULL, reserved_cost INTEGER NOT NULL,
 status TEXT NOT NULL, raw_output TEXT, output_hash TEXT, artifact_json TEXT,
 usage_json TEXT, error TEXT, regression_json TEXT, telemetry_json TEXT, UNIQUE(run_id,ordinal));
CREATE TABLE IF NOT EXISTS agent_episodes (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, case_id TEXT NOT NULL, mode TEXT NOT NULL,
 provider TEXT NOT NULL, status TEXT NOT NULL, reason TEXT, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS agent_entries (
 episode_id TEXT NOT NULL REFERENCES agent_episodes(id), ordinal INTEGER NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('customer','host','turn')), status TEXT NOT NULL,
 content_json TEXT NOT NULL, reserved_cost INTEGER NOT NULL DEFAULT 0, usage_json TEXT,
 created_at REAL NOT NULL, PRIMARY KEY(episode_id, ordinal));
"""


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: Path):
        self.path = path
        with closing(self.connect()) as db:
            db.executescript(SCHEMA)
            # ponytail: additive column migration; a fresh table already has it via SCHEMA.
            for column in ("regression_json", "telemetry_json"):
                try:
                    db.execute(f"ALTER TABLE authoring_attempts ADD COLUMN {column} TEXT")
                except sqlite3.OperationalError:
                    pass
            try:
                db.execute("ALTER TABLE actors ADD COLUMN max_sensitivity INTEGER NOT NULL DEFAULT 1")
            except sqlite3.OperationalError:
                pass
            added = set()
            for column in ("kind TEXT NOT NULL DEFAULT 'refund'", "decision_kind TEXT", "decision_reasons TEXT"):
                try:
                    db.execute(f"ALTER TABLE operations ADD COLUMN {column}")
                    added.add(column.split()[0])
                except sqlite3.OperationalError:
                    pass
            if "decision_kind" in added:
                # A database from before these columns: recover each operation's latest decision from the audit log,
                # so confirmations that were pending stay pending.
                db.execute("BEGIN IMMEDIATE")
                for (data,) in db.execute("SELECT data FROM events WHERE kind='DECISION' ORDER BY sequence").fetchall():
                    decision = json.loads(data)
                    if decision.get("operation_id"):
                        db.execute("UPDATE operations SET decision_kind=?,decision_reasons=? WHERE id=?",
                                   (decision["kind"], json.dumps(decision.get("reasons", [])), decision["operation_id"]))
                db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @contextmanager
    def transaction(self):
        db = self.connect()
        try:
            # ponytail: SQLite serializes all writers; shard/migrate if throughput requires it.
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def seed_demo(self, bundle_hash: str, now: float) -> dict[str, str]:
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM actors").fetchone():
                raise ValueError("Demo seed requires an empty database")
            for actor, role, tenant, case in [
                ("support", "support", "demo", "case-1"),
                ("manager", "manager", "demo", "case-1"),
                ("customer", "customer", "demo", "case-1"),
                ("admin", "policy_admin", "demo", "case-1"),
                ("outsider", "support", "other", "case-other"),
            ]:
                db.execute("INSERT INTO actors VALUES (?,?,?,?,?)",
                           (actor, tenant, role, case, default_sensitivity(role)))
            db.execute("INSERT INTO cases VALUES (?,?,?,?,?,0)",
                       ("case-1", "demo", "customer", "payment-1", 100000))
            db.execute("INSERT INTO active_bundle VALUES (?,?)", ("demo", bundle_hash))
            tokens = {actor: self._session(db, actor, now) for actor in ["support", "manager", "customer", "admin", "outsider"]}
        return tokens

    @staticmethod
    def _session(db, actor_id, now):
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(token_hash,actor_id,expires) VALUES (?,?,?)",
                   (token_hash(token), actor_id, now + 3600))
        Store.event(db, "SESSION_ISSUED", actor_id,
                    {"session_ref": token_hash(token), "expires": now + 3600}, now)
        return token

    def new_demo_session(self, actor_id, now):
        with self.transaction() as db:
            return self._session(db, actor_id, now)

    def revoke_demo_session(self, token, now):
        with self.transaction() as db:
            row = db.execute("SELECT actor_id FROM sessions WHERE token_hash=?", (token_hash(token),)).fetchone()
            if row is None:
                raise ValueError("Unknown session")
            db.execute("UPDATE sessions SET expires=min(expires,?) WHERE token_hash=?", (now, token_hash(token)))
            self.event(db, "SESSION_REVOKED", row["actor_id"], {"session_ref": token_hash(token)}, now)

    def set_demo_role(self, actor_id, role, now):
        if role not in {"support", "customer", "manager", "policy_admin"}:
            raise ValueError("Unknown role")
        with self.transaction() as db:
            row = db.execute("SELECT role FROM actors WHERE id=?", (actor_id,)).fetchone()
            if row is None:
                raise ValueError("Unknown actor")
            db.execute("UPDATE actors SET role=?,max_sensitivity=? WHERE id=?",
                       (role, default_sensitivity(role), actor_id))
            self.event(db, "ROLE_CHANGED", actor_id, {"previous_role": row["role"], "role": role}, now)

    def set_demo_membership(self, actor_id, tenant, case_id, now):
        with self.transaction() as db:
            actor = db.execute("SELECT tenant,case_id FROM actors WHERE id=?", (actor_id,)).fetchone()
            case = db.execute("SELECT id FROM cases WHERE id=? AND tenant=?", (case_id, tenant)).fetchone()
            if actor is None or case is None:
                raise ValueError("Unknown actor or tenant-scoped destination")
            db.execute("UPDATE actors SET tenant=?,case_id=? WHERE id=?", (tenant, case_id, actor_id))
            self.event(db, "MEMBERSHIP_CHANGED", actor_id,
                       {"previous_tenant": actor["tenant"], "previous_case_id": actor["case_id"],
                        "tenant": tenant, "case_id": case_id}, now)

    def create_demo_case(self, tenant, case_id, customer_id, payment_ref, balance_cents, now):
        if type(balance_cents) is not int or balance_cents < 0:
            raise ValueError("Invalid initial balance")
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is not None:
                raise ValueError("Case already exists")
            if db.execute("SELECT 1 FROM actors WHERE id=? AND tenant=?", (customer_id, tenant)).fetchone() is None:
                raise ValueError("Unknown tenant-scoped customer actor")
            db.execute("INSERT INTO cases VALUES (?,?,?,?,?,0)",
                       (case_id, tenant, customer_id, payment_ref, balance_cents))
            self.event(db, "CASE_CREATED", customer_id,
                       {"case_id": case_id, "tenant": tenant, "customer_id": customer_id,
                        "payment_ref": payment_ref, "balance_cents": balance_cents}, now)

    def set_demo_case_owner(self, case_id, tenant, new_customer_id, now):
        with self.transaction() as db:
            case = db.execute("SELECT * FROM cases WHERE id=? AND tenant=?", (case_id, tenant)).fetchone()
            new_customer = db.execute("SELECT 1 FROM actors WHERE id=? AND tenant=?",
                                      (new_customer_id, tenant)).fetchone()
            if case is None or new_customer is None:
                raise ValueError("Unknown tenant-scoped case or customer actor")
            version = case["version"] + 1
            db.execute("UPDATE cases SET customer_id=?,version=? WHERE id=?", (new_customer_id, version, case_id))
            self.event(db, "CASE_OWNERSHIP_CHANGED", new_customer_id,
                       {"case_id": case_id, "tenant": tenant, "previous_customer_id": case["customer_id"],
                        "customer_id": new_customer_id, "case_version": version}, now)

    def seed_resource(self, tenant, case_id, sensitivity, compartments, content, now):
        label, tags = validated_label(sensitivity, compartments, what="resource label")
        resource_id = secrets.token_hex(16)
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM cases WHERE id=? AND tenant=?", (case_id, tenant)).fetchone() is None:
                raise ValueError("Unknown tenant-scoped case")
            db.execute("INSERT INTO resources VALUES (?,?,?,?,?,?,?,?)",
                       (resource_id, tenant, case_id, label, json.dumps(tags),
                        content, json.dumps([]), now))
        return resource_id

    def seed_partner(self, tenant, partner_id, name, sensitivity, compartments, now):
        if not name:
            raise ValueError("Invalid partner registration")
        label, tags = validated_label(sensitivity, compartments, what="partner registration")
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM partners WHERE id=?", (partner_id,)).fetchone() is not None:
                raise ValueError("Partner already registered")
            db.execute("INSERT INTO partners VALUES (?,?,?,'APPROVED',?,?,?,?)",
                       (partner_id, tenant, name, label, json.dumps(tags), now, now))
            self.event(db, "PARTNER_REGISTERED", partner_id,
                       {"partner_id": partner_id, "tenant": tenant, "name": name,
                        "sensitivity": sensitivity, "compartments": sorted(compartments)}, now)

    def set_demo_partner_status(self, partner_id, status, now):
        if status not in {"APPROVED", "SUSPENDED", "REVOKED"}:
            raise ValueError("Invalid partner status")
        with self.transaction() as db:
            partner = db.execute("SELECT * FROM partners WHERE id=?", (partner_id,)).fetchone()
            if partner is None:
                raise ValueError("Unknown partner")
            db.execute("UPDATE partners SET status=?,updated_at=? WHERE id=?", (status, now, partner_id))
            self.event(db, "PARTNER_STATUS_CHANGED", partner_id,
                       {"partner_id": partner_id, "previous_status": partner["status"], "status": status,
                        "tenant": partner["tenant"], "sensitivity": partner["max_sensitivity"],
                        "compartments": sorted(json.loads(partner["compartments_json"]))}, now)

    @staticmethod
    def actor(db, token, role, now):
        actor = db.execute(
            "SELECT a.*,s.finished,s.token_hash AS session_ref FROM sessions s JOIN actors a ON a.id=s.actor_id "
            "WHERE s.token_hash=? AND s.expires>?", (token_hash(token), now),
        ).fetchone()
        if actor is None or actor["role"] != role:
            raise PermissionError("Invalid session or role")
        return actor

    def session_actor(self, token, now):
        db = self.connect()
        try:
            return db.execute(
                "SELECT a.* FROM sessions s JOIN actors a ON a.id=s.actor_id "
                "WHERE s.token_hash=? AND s.expires>?", (token_hash(token), now)).fetchone()
        finally:
            db.close()

    @staticmethod
    def event(db, kind, actor, data, now):
        db.execute("INSERT INTO events(kind,actor_id,data,observed_at) VALUES (?,?,?,?)",
                   (kind, actor, json.dumps(data, sort_keys=True), now))

    def timeline(self, tenant, kinds):
        db = self.connect()
        try:
            rows = db.execute("SELECT e.* FROM events e JOIN actors a ON a.id=e.actor_id WHERE a.tenant=? "
                              "ORDER BY e.sequence", (tenant,)).fetchall()
            return [{**dict(row), "data": {k: v for k, v in json.loads(row["data"]).items() if k != "session_ref"}}
                    for row in rows if kinds is None or row["kind"] in kinds]
        finally:
            db.close()

    def inbox(self, actor_id):
        db = self.connect()
        try:
            return [dict(row) for row in db.execute(
                "SELECT receipt_id,subject,body FROM outbox WHERE recipient_id=? ORDER BY rowid", (actor_id,))]
        finally:
            db.close()

    def events(self):
        db = self.connect()
        try:
            return [{**dict(row), "data": json.loads(row["data"])}
                    for row in db.execute("SELECT * FROM events ORDER BY sequence")]
        finally:
            db.close()
