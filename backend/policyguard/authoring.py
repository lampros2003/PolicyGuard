
import hashlib
import json
import uuid
from types import SimpleNamespace
from typing import Any, Annotated, Literal

from pydantic import Field, field_validator

from .agents import digest, load_agents, merge_patch, prepare, prepare_authoring, validate_draft, validate_output
from .analysis import (DRAFT_DEFECTS, WORTH_ANOTHER_TRY, alternatives, analyse, ask_steps, defects, feedback,
                       quarantine, refusal_kinds, shortfalls, tighten)
from .followup import REWRITE, clause_packet, take, to_ask
from .incremental import packet as increment_packet, pinned
from .models import DOMAINS, ChallengeSet, PolicyDraft, RepairInput, SourceDocument, StrictModel, fact_types, use_domain
from .reference import checked_draft
from .store import Store
from .witnesses import (challenge_summary, combination_witnesses, declared_challenge_cases, disagreement_delta,
                        extension_witnesses, generate_witnesses, new_false_permits, run_challenge_cases, run_witnesses)


class Increment(StrictModel):
    """What a compile of the changed passages of a policy keeps (`incremental.plan`): the draft payload of the clauses
    and rules kept, the passages compiled again and the clauses they replace."""
    kept: dict[str, Any]
    passages: list[list[int]]
    before: list[dict[str, Any]]


class RunConfig(StrictModel):
    source: SourceDocument
    model: Annotated[str, Field(min_length=1, max_length=128)]
    max_calls: Annotated[int, Field(ge=1, le=4)]
    max_tokens: Annotated[int, Field(ge=1, le=10**9)]
    max_cost_microusd: Annotated[int, Field(ge=0, le=10**12)]
    treatment: Literal["UNSPECIFIED", "C2_SELF_REVIEW", "C3_CHALLENGE", "C4_KNOWN_GOOD"] = "UNSPECIFIED"
    domain: Annotated[str, Field(min_length=1, max_length=128)] = "refund"
    increment: Increment | None = None

    @field_validator("domain")
    @classmethod
    def registered(cls, value: str) -> str:
        if value not in DOMAINS:
            raise ValueError(f"Unknown policy domain: {value}")
        return value


class Usage(StrictModel):
    tokens: Annotated[int, Field(ge=0, le=10**9)]
    cost_microusd: Annotated[int, Field(ge=0, le=10**12)]


def manifest(config):
    specs = load_agents()
    with use_domain(config.domain):
        packets = {name: prepare_authoring(name, config.source)["packet_sha256"]
                   for name in ("challenger", "compiler")}
    return {"version": "offline-authoring-v1",
            "config": config.model_dump(mode="json", exclude={"increment"} if config.increment is None else None),
            "repair_input_schema": RepairInput.model_json_schema(),
            "agents": {name: specs[name].model_dump() for name in ("challenger", "compiler", "repair")},
            "source_packets": packets}


def _by_tool(regressions):
    tools = sorted({row["witness"]["tool"] for row in regressions})
    return {tool: sum(row["witness"]["tool"] == tool for row in regressions) for tool in tools}


def draft_checker(source):
    """The host's check of a whole draft of `source` outside a run, as `AuthoringRuns.checker` gives it for a run: the
    payload in, the draft as it would be recorded out, or ValueError. Call the result inside `use_domain(...)`."""
    return lambda payload: AuthoringRuns._validated(SimpleNamespace(source=source), "compiler", payload, "final")


def _pinned(config, agent, payload):
    """A compiler or repair answer as the whole draft it amounts to, for a compile of changed passages only."""
    increment = getattr(config, "increment", None)
    if increment is None or agent not in {"compiler", "repair"}:
        return payload
    return pinned(payload, increment.kept, increment.passages, config.source)


def _kept(config):
    """The ids of the clauses a compile of changed passages keeps as they are."""
    increment = getattr(config, "increment", None)
    return {clause["clause_id"] for clause in increment.kept["clauses"]} if increment is not None else set()


def _about(finding, kept, draft):
    """Whether a finding of static analysis is about a kept clause or one of its rules."""
    return bool(kept) and (finding.subject in kept or any(
        rule.rule_id == finding.subject and rule.clause_id in kept for rule in draft.rules))


class AuthoringRuns:
    def __init__(self, path):
        self.store = Store(path)

    def create(self, payload):
        config = RunConfig.model_validate(payload)
        saved = manifest(config)
        identifier = digest(saved)
        with self.store.transaction() as db:
            db.execute("INSERT OR IGNORE INTO authoring_runs VALUES (?,?)", (identifier, json.dumps(saved)))
        return identifier

    @staticmethod
    def _load(db, identifier, require_current=True):
        row = db.execute("SELECT * FROM authoring_runs WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ValueError("Unknown authoring run")
        saved = json.loads(row["manifest_json"])
        config = RunConfig.model_validate(saved["config"])
        if digest(saved) != identifier:
            raise ValueError("Run fingerprint changed; cannot resume")
        if require_current and manifest(config) != saved:
            raise ValueError("Run fingerprint changed; cannot resume")
        attempts = db.execute("SELECT * FROM authoring_attempts WHERE run_id=? ORDER BY ordinal", (identifier,)).fetchall()
        return config, attempts

    def reserve(self, identifier, agent, reservation, findings=None):
        envelope = Usage.model_validate(reservation)
        if envelope.tokens == 0 or agent not in {"challenger", "compiler", "repair"}:
            raise ValueError("Authoring agent and positive token reservation required")
        with self.store.transaction() as db:
            config, attempts = self._load(db, identifier)
            if any(row["status"] not in {"CONTRACT_VALID", "NOT_ASKED"} for row in attempts):
                raise ValueError("Pending or failed attempt: resume it or leave run unresolved")
            expected = "challenger" if not attempts else "compiler" if len(attempts) == 1 else "repair"
            if agent != expected:
                raise ValueError("Persist source-first challenges before compiler, then bounded repairs")
            if sum(row["agent"] == agent for row in attempts) >= load_agents()[agent].max_calls:
                raise ValueError("Agent attempt cap exhausted")
            if (len(attempts) >= config.max_calls
                    or sum(row["reserved_tokens"] for row in attempts) + envelope.tokens > config.max_tokens
                    or sum(row["reserved_cost"] for row in attempts) + envelope.cost_microusd > config.max_cost_microusd):
                raise ValueError("Run budget exhausted")
            with use_domain(config.domain):
                packet = self._packet(config, attempts, agent, findings)
            call = uuid.uuid4().hex
            db.execute("INSERT INTO authoring_attempts(id,run_id,ordinal,agent,packet_json,reserved_tokens,reserved_cost,status) "
                       "VALUES (?,?,?,?,?,?,?,'PENDING')",
                       (call, identifier, len(attempts) + 1, agent, json.dumps(packet), envelope.tokens, envelope.cost_microusd))
        return {"attempt_id": call, "packet": packet}

    def unchallenged(self, identifier):
        """Records that this run asks no challenger, so that it goes straight to the compiler: its draft is checked
        against other compiles of the same policy instead (`compile_policy` with several samples). No model is
        called and nothing is reserved; the attempt is stored as NOT_ASKED."""
        with self.store.transaction() as db:
            _, attempts = self._load(db, identifier)
            if attempts:
                raise ValueError("Only a run with no attempt yet can go without a challenger")
            db.execute("INSERT INTO authoring_attempts(id,run_id,ordinal,agent,packet_json,reserved_tokens,reserved_cost,"
                       "status,usage_json) VALUES (?,?,1,'challenger',?,0,0,'NOT_ASKED',?)",
                       (uuid.uuid4().hex, identifier, json.dumps({"not_asked": "several compiles check each other"}),
                        json.dumps({"tokens": 0, "cost_microusd": 0})))

    def contract_error(self, identifier, agent, raw_output):
        """Why this output would be sent back for another try, or None."""
        return self.review(identifier, agent, raw_output)["error"]

    def merged(self, identifier, previous, answer):
        """The text of the draft `previous` (parsed) with the model's patch `answer` (text) applied, under the run's
        vocabulary; the answer itself when it is not a patch."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        try:
            with use_domain(config.domain):
                return json.dumps(merge_patch(previous, json.loads(answer)), ensure_ascii=False, separators=(",", ":"))
        except (ValueError, RecursionError, TypeError, KeyError, AttributeError):
            return answer

    def follow_up(self, identifier, raw_output, questions=None):
        """The draft a compiler answer amounts to once the host has checked it, and its clauses worth a call of their
        own: clause id to what static analysis found wrong with its rules (nothing for an open clause), open clauses
        first. `questions` are the caller's own for clauses of the draft, clause id to question. (None, {}) when the
        answer is not a draft that could be recorded."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        with use_domain(config.domain):
            try:
                artifact = self._validated(config, "compiler", json.loads(raw_output), "final")
            except (ValueError, RecursionError):
                return None, {}
            asked = to_ask(artifact, config.source, questions=questions)
            return artifact.model_dump(mode="json"), {clause_id: wrong for clause_id, wrong in asked.items()
                                                      if clause_id not in _kept(config)}

    def clause_packet(self, identifier, base, clause_id, wrong=None, previous=None, problems=None):
        """What the model is sent to write, or with `wrong` to correct, the rules of one clause of the draft `base`."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        with use_domain(config.domain):
            clause = next(clause for clause in base["clauses"] if clause["clause_id"] == clause_id)
            return clause_packet(config.source, base, clause, wrong, previous, problems)

    def take_clause(self, identifier, base, clause_id, answer, readings=(), compiles=0):
        """`base` with the model's answer for one clause taken, as `followup.take` describes: (draft, outcome,
        problem), the draft None when the answer is not taken. `readings` are the rules other compiles of the policy
        wrote for the sentence, out of `compiles` compiles in all."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        with use_domain(config.domain):
            return take(config.source, base, clause_id, answer,
                        lambda payload: self._validated(config, "compiler", payload, "final"),
                        readings=readings, compiles=compiles)

    def checker(self, identifier):
        """The host's check of a whole compiler draft for this run: the payload in, the draft as it would be recorded
        out, or ValueError. Call the result inside `use_domain(...)` for the run's domain."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        return lambda payload: self._validated(config, "compiler", payload, "final")

    def review(self, identifier, agent, raw_output, later=0):
        """How an output stands before it is recorded. `error` is what to send back while tries remain: contract
        problems, and for a draft what static analysis shows. `acceptable` says whether it could be recorded as it
        is, and `shortfall` counts what is wrong with it, to keep the best of several answers.

        `later` is how many clauses of a draft get a call of their own afterwards. When that covers every clause
        left open and every clause whose rules are faulted, those are no reason to send the whole draft back."""
        with self.store.transaction() as db:
            config, _ = self._load(db, identifier)
        try:
            payload = _pinned(config, agent, json.loads(raw_output))
        except (ValueError, RecursionError) as exc:
            return {"error": f"Not JSON: {exc}"[:8000], "acceptable": False, "shortfall": None}
        with use_domain(config.domain):
            try:
                self._validated(config, agent, payload, "feedback", later)
                return {"error": None, "acceptable": True, "shortfall": 0}
            except (ValueError, RecursionError) as exc:
                error = str(exc)[:8000]
            try:
                artifact = validate_output(agent, payload, config.source)
                self._validated(config, agent, payload, "strict")
            except (ValueError, RecursionError):
                return {"error": error, "acceptable": False, "shortfall": None}
            found = ([finding for finding in shortfalls(analyse(artifact, config.source))
                      if not _about(finding, _kept(config), artifact)] if agent in {"compiler", "repair"} else [])
            return {"error": error, "acceptable": True, "shortfall": len(found)}

    @staticmethod
    def _validated(config, agent, payload, mode="final", later=0):
        """The validated artifact. For a draft, every refusal first gets the kind its cause calls for
        (`refusal_kinds`), each step of a procedure that no rule compiles is held open as a clause of its own
        (`ask_steps`), and static analysis runs too: in "feedback" mode every defect and every
        unresolved clause is an error to send back, except what up to `later` calls for single clauses will take up
        (see `review`); in "strict" mode a draft that enforces or allows nothing, or left most of the policy unread,
        is refused and defective rules are quarantined; in "final" mode defective rules are quarantined.

        For a compile of the changed passages of a policy (`config.increment`) the answer is first made a whole draft
        with the clauses and rules kept (`incremental.pinned`), and every check runs on that whole draft; only what is
        wrong with the passages' own clauses is sent back, and only those are asked about again."""
        payload = _pinned(config, agent, payload)
        artifact = validate_output(agent, payload, config.source)
        if agent == "repair" and not (artifact.change_rationale or "").strip():
            raise ValueError("Repair requires a change rationale")
        if agent in {"compiler", "repair"}:
            artifact = ask_steps(refusal_kinds(alternatives(artifact)), config.source)
            checked_draft(artifact, config.source)
            everything = analyse(artifact, config.source)
            tightened = tighten(artifact, everything, config.source)
            if tightened is not artifact:
                artifact = refusal_kinds(tightened)
                checked_draft(artifact, config.source)
                everything = analyse(artifact, config.source)
            found = defects(everything)
            if mode == "feedback":
                refused = [finding for finding in shortfalls(everything) if not _about(finding, _kept(config), artifact)]
                asked = {clause_id: wrong for clause_id, wrong in to_ask(artifact, config.source, everything).items()
                         if clause_id not in _kept(config)} if later else {}
                if asked and len(asked) <= later:
                    owner = {rule.rule_id: rule.clause_id for rule in artifact.rules}
                    refused = [finding for finding in refused
                               if not (finding.code in WORTH_ANOTHER_TRY and finding.subject in asked
                                       or finding.code in REWRITE and owner.get(finding.subject) in asked
                                       or finding.code == "all-tools-quarantined")]  # the open clauses, once more
            else:
                refused = [finding for finding in found if mode == "strict" and finding.code in DRAFT_DEFECTS]
            if refused:
                unread = [finding for finding in everything
                          if finding.code in {"sentence-not-covered", "restriction-dismissed"}][:16]
                raise ValueError(f"{len(refused)} problem(s) found by static analysis, fix all: "
                                 + " || ".join(feedback([*refused, *(unread if mode == "feedback" else [])])))
            if found:
                artifact = quarantine(artifact, found)
                validate_draft(artifact, config.source)
                checked_draft(artifact, config.source)
        return artifact

    @staticmethod
    def _packet(config, attempts, agent, findings):
        if agent == "repair":
            if not findings:
                raise ValueError("Repair requires explicit development findings")
            return prepare(agent, {"source": config.source.model_dump(mode="json"),
                                   "draft": json.loads(attempts[-1]["artifact_json"]),
                                   "development_findings": findings, "attempt": len(attempts) - 1})
        if findings is not None:
            raise ValueError("Source-only agents cannot receive findings/candidate context")
        if agent == "compiler" and config.increment is not None:
            return increment_packet(prepare_authoring(agent, config.source), config.increment.kept,
                                    config.increment.passages, config.increment.before, config.source)
        return prepare_authoring(agent, config.source)

    @staticmethod
    def _extension_report(source, compiled, draft):
        witnesses = extension_witnesses(compiled, draft, fact_types())
        if witnesses is None:
            return {"coverage": "EXCEEDED", "witness_count": None, "new_false_permit_count": 0,
                    "relaxed_tools": {}, "regressions": []}
        regressions = new_false_permits(run_witnesses(compiled, source, witnesses),
                                        run_witnesses(draft, source, witnesses))
        return {"coverage": "FULL", "witness_count": len(witnesses), "new_false_permit_count": len(regressions),
                "relaxed_tools": _by_tool(regressions), "regressions": regressions}

    @staticmethod
    def _regression_report(source, attempts, agent, draft):
        compiler_row = attempts[1]
        if agent == "compiler":
            asked = attempts[0]["artifact_json"]  # None for a run that asked no challenger
            hypotheses = ChallengeSet.model_validate_json(asked).hypotheses if asked else []
            witnesses = generate_witnesses(draft, hypotheses, fact_types())
            combinations = combination_witnesses(draft, fact_types())
            combination_coverage = "EXCEEDED" if combinations is None else "FULL"
            combination_kinds = ([row["kind"] for row in run_witnesses(draft, source, combinations)]
                                 if combinations is not None else None)
            combination_regressions, extension = [], None
            cases = declared_challenge_cases(hypotheses)
            baseline, baseline_findings = None, None
            coverage = "FULL" if cases else "NO_DECLARED_CASES"
        else:
            baseline_report = json.loads(compiler_row["regression_json"])
            witnesses, baseline = baseline_report["witnesses"], baseline_report["results"]
            if not witnesses:
                raise ValueError("Repair gate has no witnesses to check; baseline coverage is empty")
            combination_coverage = baseline_report.get("combination_coverage", "BASELINE_PREDATES_COMBINATIONS")
            combination_kinds, combination_regressions, extension = None, [], None
            if combination_coverage == "FULL":
                combination_kinds = baseline_report["combination_kinds"]
                compiled = PolicyDraft.model_validate_json(compiler_row["artifact_json"])
                combinations = combination_witnesses(compiled, fact_types())
                if combinations is None or len(combinations) != len(combination_kinds):
                    raise ValueError("Regenerated combination set does not match the persisted baseline")
                combination_regressions = new_false_permits(
                    [{"witness": witness, "kind": kind} for witness, kind in zip(combinations, combination_kinds)],
                    run_witnesses(draft, source, combinations))
                extension = AuthoringRuns._extension_report(source, compiled, draft)
            cases = baseline_report.get("challenge_cases")
            baseline_findings = baseline_report.get("challenge_findings")
            coverage = (("FULL" if cases else "NO_DECLARED_CASES") if cases is not None
                        else "BASELINE_PREDATES_CHALLENGE_CASES")
            cases, baseline_findings = cases or [], baseline_findings or []
        results = run_witnesses(draft, source, witnesses)
        regressions = ((new_false_permits(baseline, results) if baseline is not None else []) + combination_regressions
                       + (extension.pop("regressions") if extension else []))
        findings = run_challenge_cases(draft, source, cases)
        return {"quarantined_clauses": validate_draft(draft, source), "analysis": feedback(analyse(draft, source)),
                "witnesses": witnesses, "witness_count": len(witnesses), "results": results,
                "combination_coverage": combination_coverage, "combination_kinds": combination_kinds,
                "combination_new_false_permit_count": len(combination_regressions), "extension": extension,
                "new_false_permit_count": len(regressions), "new_false_permits": regressions[:100],
                "relaxed_tools": _by_tool(regressions),
                "challenge_cases": cases, "challenge_findings": findings,
                "challenge_summary": {**challenge_summary(findings), "coverage": coverage},
                "disagreement_delta": (disagreement_delta(baseline_findings, findings)
                                       if agent == "repair" else {"new": [], "resolved": []})}

    def complete(self, identifier, attempt_id, raw_output, usage, telemetry=None, strict=False):
        """Record an attempt's output. `strict` (used for live model output) also refuses a draft that static
        analysis shows to be empty or to have left most of the policy unread, instead of calling it valid."""
        if not isinstance(raw_output, str):
            raise ValueError("Raw output must be text")
        with self.store.transaction() as db:
            config, attempts = self._load(db, identifier)
            row = next((row for row in attempts if row["id"] == attempt_id), None)
            if row is None or row["status"] != "PENDING":
                raise ValueError("Only an existing pending attempt can complete")
            artifact, parsed_usage, error, regression, hold = None, None, None, None, None
            raw_bytes = raw_output.encode("utf-8")
            try:
                parsed_usage = Usage.model_validate(usage)
                if parsed_usage.tokens > row["reserved_tokens"] or parsed_usage.cost_microusd > row["reserved_cost"]:
                    raise ValueError("Reported usage exceeds reservation; run unresolved")
                if len(raw_bytes) > 1_000_000:
                    raise ValueError("Output exceeds 1 MB; only its hash is retained")
                with use_domain(config.domain):
                    artifact = self._validated(config, row["agent"], json.loads(raw_output), "strict" if strict else "final")
                    if row["agent"] in {"compiler", "repair"}:
                        regression = self._regression_report(config.source, attempts, row["agent"], artifact)
                if regression is not None and row["agent"] == "repair":
                    extension = regression["extension"] or {}
                    if regression["new_false_permit_count"]:
                        total, beyond = regression["new_false_permit_count"], extension.get("new_false_permit_count", 0)
                        where = ("against the persisted regression set" if not beyond else
                                 f"({total - beyond} against the persisted regression set, {beyond} on inputs only "
                                 "the repair distinguishes)")
                        hold = (f"Repair introduces {total} new false permit(s) {where} "
                                f"{regression['relaxed_tools']}; held for human review")
                    elif regression["combination_coverage"] != "FULL":
                        hold = (f"Repair gate lacks full combination coverage ({regression['combination_coverage']}); "
                                "it cannot rule out a multi-fact relaxation; held for human review")
                    elif extension.get("coverage") != "FULL":
                        hold = ("Repair gate lacks full coverage of the tools, facts and constants the repair adds; "
                                "it cannot rule out a relaxation there; held for human review")
            except (ValueError, RecursionError) as exc:
                error = str(exc)[:2000]
            status = "FAILED" if error else "NEEDS_REVIEW" if hold else "CONTRACT_VALID"
            error = error or hold
            db.execute("UPDATE authoring_attempts SET status=?,raw_output=?,output_hash=?,artifact_json=?,usage_json=?,error=?,regression_json=?,telemetry_json=? WHERE id=?",
                       (status, raw_output if len(raw_bytes) <= 1_000_000 else None,
                        hashlib.sha256(raw_bytes).hexdigest(), artifact.model_dump_json() if artifact else None,
                        parsed_usage.model_dump_json() if parsed_usage else None, error,
                        json.dumps(regression) if regression is not None else None,
                        json.dumps(telemetry) if telemetry is not None else None, attempt_id))
        return {"status": status, "error": error, "activated": False}

    def interrupt(self, identifier, attempt_id, telemetry=None):
        with self.store.transaction() as db:
            self._load(db, identifier)
            changed = db.execute("UPDATE authoring_attempts SET status='INTERRUPTED',error='Outcome unknown; reservation retained', "
                                 "telemetry_json=coalesce(?,telemetry_json) WHERE run_id=? AND id=? AND status='PENDING'",
                                 (json.dumps(telemetry) if telemetry is not None else None, identifier, attempt_id)).rowcount
            if changed != 1:
                raise ValueError("Only a pending attempt can be interrupted")

    def inspect(self, identifier):
        with self.store.transaction() as db:
            config, rows = self._load(db, identifier, require_current=False)
            stored = db.execute("SELECT manifest_json FROM authoring_runs WHERE id=?", (identifier,)).fetchone()
            matches = manifest(config) == json.loads(stored["manifest_json"])
            attempts = [dict(row) for row in rows]
        status = ("UNRESOLVED" if any(row["status"] in {"FAILED", "INTERRUPTED"} for row in rows) else
                  "PENDING" if any(row["status"] == "PENDING" for row in rows) else
                  "NEEDS_REVIEW" if any(row["status"] == "NEEDS_REVIEW" for row in rows) else
                  "CONTRACT_VALID_ONLY" if len(rows) >= 2 else "OPEN")
        dispatched = sum(1 for row in rows if row["telemetry_json"] is not None)
        return {"run_id": identifier,
                "mode": "LIVE_DISPATCHED" if dispatched else "OFFLINE_SUPPLIED_OUTPUTS", "status": status,
                "config": config.model_dump(mode="json"), "attempts": attempts,
                "reserved_tokens": sum(row["reserved_tokens"] for row in rows),
                "reserved_cost_microusd": sum(row["reserved_cost"] for row in rows),
                "model_calls": dispatched, "activated": False, "fingerprint_matches": matches}
