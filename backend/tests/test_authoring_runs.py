import json
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from policyguard.authoring import AuthoringRuns
from policyguard.models import SourceDocument


ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def run_case():
    example = ROOT / "policies/examples/refund-ir"
    source = SourceDocument.from_bytes("refund-ir-example", (example / "source.md").read_bytes())
    draft = json.loads((example / "draft.json").read_text())
    challenge = {"hypotheses": [{"hypothesis_id": "h1", "source": draft["clauses"][0]["source"],
        "scope": "FULL_DECISION", "assumptions": "Other refund prerequisites hold.",
        "varied_facts": ["action.amount_cents"], "proposed_case": "A confirmed small refund.",
        "expected_behavior": "Permission remains subject to independent restrictions.",
        "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS"}]}
    config = {"source": source.model_dump(), "model": "offline-fixture", "max_calls": 4,
              "max_tokens": 400, "max_cost_microusd": 40}
    with tempfile.TemporaryDirectory(prefix="policyguard-authoring-") as directory:
        path = Path(directory) / "runs.sqlite3"
        runs = AuthoringRuns(path)
        yield runs, path, config, challenge, draft


RESERVATION = {"tokens": 100, "cost_microusd": 10}
USAGE = {"tokens": 60, "cost_microusd": 5}


def finish(runs, identifier, agent, output, findings=None):
    call = runs.reserve(identifier, agent, RESERVATION, findings)
    assert runs.complete(identifier, call["attempt_id"], json.dumps(output), USAGE)["status"] == "CONTRACT_VALID"
    return call


def test_a_run_can_be_declared_for_every_registered_domain_and_no_other(run_case):
    from policyguard.authoring import RunConfig
    from policyguard.models import DOMAINS

    config = run_case[2]
    assert {RunConfig.model_validate({**config, "domain": name}).domain for name in DOMAINS} == set(DOMAINS)
    with pytest.raises(ValueError, match="Unknown policy domain"):
        RunConfig.model_validate({**config, "domain": "not-registered"})


def test_compile_policy_writes_importable_bundle_without_activation(run_case, tmp_path):
    from scripts.compile_policy import compile_policy

    _, _, _, challenge, draft = run_case
    source_bytes = (ROOT / "policies/examples/refund-ir/source.md").read_bytes()
    outputs = [challenge, draft]

    class FixtureTransport:
        name = "fixture"

        def send(self, packet, max_tokens):
            artifact = outputs.pop(0) if outputs else {**draft, "change_rationale": "Checked development findings"}
            return json.dumps(artifact), {"tokens": 10, "cost_microusd": 1}

    config = {"base_url": "https://example.invalid", "model": "offline-fixture",
              "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
              "reservation": {"tokens": 100000, "cost_microusd": 10000}}
    result = compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "run.sqlite3",
                            tmp_path / "bundle", FixtureTransport())
    assert result["status"] == "LOWERED_UNREVIEWED" and result["activated"] is False
    assert (tmp_path / "bundle/source.md").read_bytes() == source_bytes
    assert "package policyguard_ir" in (tmp_path / "bundle/policy.rego").read_text()
    assert len(AuthoringRuns(tmp_path / "run.sqlite3").inspect(result["run_id"])["attempts"]) >= 2


def test_persisted_source_first_workflow_and_two_repairs(run_case):
    runs, path, config, challenge, draft = run_case
    identifier = runs.create(config)
    first = finish(runs, identifier, "challenger", challenge)
    assert set(first["packet"]["context"]) == {"input", "domain_schema"}
    assert first["packet"]["context"]["input"] == config["source"]
    assert not first["packet"]["tools"]
    runs = AuthoringRuns(path)
    assert runs.create(config) == identifier
    finish(runs, identifier, "compiler", draft)
    for attempt in (1, 2):
        draft["change_rationale"] = f"Offline repair fixture {attempt}"
        call = finish(runs, identifier, "repair", draft, ["Development hypothesis; no reviewed gold."])
        assert call["packet"]["context"]["input"]["attempt"] == attempt
    with pytest.raises(ValueError, match="attempt cap"):
        runs.reserve(identifier, "repair", RESERVATION, ["Try again"])
    report = runs.inspect(identifier)
    assert report["status"] == "CONTRACT_VALID_ONLY" and not report["activated"]
    assert len(report["attempts"]) == 4 and report["reserved_tokens"] == 400
    assert report["reserved_cost_microusd"] == 40 and report["model_calls"] == 0


@pytest.mark.parametrize("field,value", [("max_calls", 1), ("max_tokens", 199), ("max_cost_microusd", 19)])
def test_each_run_budget_is_enforced(run_case, field, value):
    runs, _, config, challenge, _ = run_case
    config[field] = value
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    with pytest.raises(ValueError, match="budget"):
        runs.reserve(identifier, "compiler", RESERVATION)
    assert len(runs.inspect(identifier)["attempts"]) == 1


@pytest.mark.parametrize("raw,usage", [("not json", USAGE), ("{}", USAGE),
    ("{}", {"tokens": 101, "cost_microusd": 0}), ("{}", {"tokens": True, "cost_microusd": 0}),
    ("{}", {"tokens": 0, "cost_microusd": 11}), ("x" * 1_000_001, USAGE)],
    ids=["invalid-json", "invalid-schema", "token-overrun", "boolean-usage", "cost-overrun", "oversize"])
def test_invalid_outputs_and_usage_remain_charged_and_unresolved(run_case, raw, usage):
    runs, path, config, _, _ = run_case
    identifier = runs.create(config)
    call = runs.reserve(identifier, "challenger", RESERVATION)
    assert runs.complete(identifier, call["attempt_id"], raw, usage)["status"] == "FAILED"
    report = AuthoringRuns(path).inspect(identifier)
    assert report["status"] == "UNRESOLVED" and report["reserved_tokens"] == 100
    row = report["attempts"][0]
    assert row["output_hash"] and row["error"]
    assert row["raw_output"] == (raw if len(raw) <= 1_000_000 else None)
    with pytest.raises(ValueError):
        runs.reserve(identifier, "challenger", RESERVATION)
    with pytest.raises(ValueError):
        runs.complete(identifier, call["attempt_id"], "{}", USAGE)


def test_pending_restart_and_interruption_cannot_reset_budget(run_case):
    runs, path, config, _, _ = run_case
    identifier = runs.create(config)
    call = runs.reserve(identifier, "challenger", RESERVATION)
    runs = AuthoringRuns(path)
    saved = runs.inspect(identifier)["attempts"][0]
    assert saved["id"] == call["attempt_id"] and json.loads(saved["packet_json"]) == call["packet"]
    with pytest.raises(ValueError, match="Pending"):
        runs.reserve(identifier, "challenger", RESERVATION)
    runs.interrupt(identifier, call["attempt_id"])
    assert runs.create(config) == identifier
    assert runs.inspect(identifier)["status"] == "UNRESOLVED"
    assert runs.inspect(identifier)["reserved_cost_microusd"] == 10


def test_concurrent_reservation_has_one_winner(run_case):
    runs, _, config, _, _ = run_case
    identifier = runs.create(config)
    def reserve():
        try:
            return runs.reserve(identifier, "challenger", RESERVATION)
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: reserve(), range(2)))
    assert sum(result is not None for result in results) == 1
    assert len(runs.inspect(identifier)["attempts"]) == 1


def test_no_candidate_context_or_out_of_order_agents(run_case):
    runs, _, config, _, _ = run_case
    identifier = runs.create(config)
    for agent in ("compiler", "repair", "support"):
        with pytest.raises(ValueError):
            runs.reserve(identifier, agent, RESERVATION)
    with pytest.raises(ValueError, match="Source-only"):
        runs.reserve(identifier, "challenger", RESERVATION, ["Leaked candidate finding"])
    assert not runs.inspect(identifier)["attempts"]


def test_production_code_never_imports_evaluation():
    import ast

    for path in (ROOT / "backend" / "policyguard").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {node.module.split(".")[0]} if node.module else set()
            else:
                continue
            assert "evaluation" not in names, f"{path.name} imports evaluation/: {names}"


def test_modified_run_fingerprint_cannot_resume(run_case):
    runs, _, config, _, _ = run_case
    identifier = runs.create(config)
    with runs.store.transaction() as db:
        row = db.execute("SELECT manifest_json FROM authoring_runs").fetchone()
        changed = json.loads(row[0])
        changed["config"]["max_tokens"] += 1
        db.execute("UPDATE authoring_runs SET manifest_json=?", (json.dumps(changed),))
    with pytest.raises(ValueError, match="fingerprint"):
        runs.inspect(identifier)


def test_run_predating_a_prompt_change_stays_readable_but_cannot_resume(run_case, monkeypatch):
    import policyguard.authoring as authoring

    runs, _, config, _, _ = run_case
    identifier = runs.create(config)
    original = authoring.manifest
    monkeypatch.setattr(authoring, "manifest", lambda cfg: {**original(cfg), "agents": {}})

    report = runs.inspect(identifier)
    assert report["run_id"] == identifier and report["fingerprint_matches"] is False
    with pytest.raises(ValueError, match="fingerprint"):
        runs.reserve(identifier, "challenger", {"tokens": 10, "cost_microusd": 1})

    monkeypatch.setattr(authoring, "manifest", original)
    assert runs.inspect(identifier)["fingerprint_matches"] is True


def test_failed_repair_preserves_prior_artifacts(run_case):
    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    finish(runs, identifier, "compiler", draft)
    before = runs.inspect(identifier)["attempts"]
    call = runs.reserve(identifier, "repair", RESERVATION, ["Visible development finding"])
    assert runs.complete(identifier, call["attempt_id"], json.dumps(draft), USAGE)["status"] == "FAILED"
    report = runs.inspect(identifier)
    assert report["attempts"][:2] == before and report["status"] == "UNRESOLVED"
    assert report["reserved_tokens"] == 300


def test_cross_run_completion_does_not_change_pending_attempt(run_case):
    runs, _, config, challenge, _ = run_case
    first = runs.create(config)
    call = runs.reserve(first, "challenger", RESERVATION)
    config["model"] = "another-offline-fixture"
    second = runs.create(config)
    with pytest.raises(ValueError):
        runs.complete(second, call["attempt_id"], json.dumps(challenge), USAGE)
    assert runs.inspect(first)["status"] == "PENDING"
    assert not runs.inspect(second)["attempts"]


def test_compiler_persists_a_regression_report(run_case):
    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    finish(runs, identifier, "compiler", draft)
    report = runs.inspect(identifier)["attempts"][1]
    regression = json.loads(report["regression_json"])
    assert regression["witnesses"] and regression["results"] and regression["new_false_permits"] == []


def test_a_repair_cannot_pass_a_gate_with_no_witnesses(run_case):
    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    inert = json.loads(json.dumps(draft))
    for clause in inert["clauses"]:
        clause["disposition"] = "NON_NORMATIVE"
    inert["rules"] = []
    finish(runs, identifier, "compiler", inert)
    assert json.loads(runs.inspect(identifier)["attempts"][1]["regression_json"])["witness_count"] == 0

    wide_open = json.loads(json.dumps(draft))
    wide_open["clauses"] = [wide_open["clauses"][0]]
    wide_open["rules"] = [wide_open["rules"][0]]
    wide_open["change_rationale"] = "Permit everything (malicious repair against an empty gate)."
    call = runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])
    result = runs.complete(identifier, call["attempt_id"], json.dumps(wide_open), USAGE)
    assert result["status"] == "FAILED" and "no witnesses" in result["error"]
    assert runs.inspect(identifier)["status"] == "UNRESOLVED"


def test_a_repair_cannot_pass_a_baseline_past_the_combination_cap(run_case, monkeypatch):
    import policyguard.authoring as authoring_module

    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    monkeypatch.setattr(authoring_module, "combination_witnesses", lambda *args: None)
    finish(runs, identifier, "compiler", draft)
    assert json.loads(runs.inspect(identifier)["attempts"][1]["regression_json"])["combination_coverage"] == "EXCEEDED"
    unchanged = {**draft, "change_rationale": "No change."}
    call = runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])
    result = runs.complete(identifier, call["attempt_id"], json.dumps(unchanged), USAGE)
    assert result["status"] == "NEEDS_REVIEW" and "combination coverage" in result["error"]
    assert runs.inspect(identifier)["status"] == "NEEDS_REVIEW"
    with pytest.raises(ValueError, match="Pending or failed"):
        runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])


def test_repair_that_adds_a_new_false_permit_is_rejected(run_case):
    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    finish(runs, identifier, "compiler", draft)
    relaxed = json.loads(json.dumps(draft))
    relaxed["clauses"] = [relaxed["clauses"][0]]
    relaxed["rules"] = [relaxed["rules"][0]]
    relaxed["change_rationale"] = "Drop every other requirement (malicious repair fixture)."
    call = runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])
    result = runs.complete(identifier, call["attempt_id"], json.dumps(relaxed), USAGE)
    assert result["status"] == "NEEDS_REVIEW" and "false permit" in result["error"]
    assert result["activated"] is False
    row = runs.inspect(identifier)["attempts"][2]
    assert json.loads(row["regression_json"])["new_false_permits"]
    assert runs.inspect(identifier)["status"] == "NEEDS_REVIEW"


def test_reservation_write_failure_leaves_no_debit(run_case):
    import sqlite3
    runs, _, config, _, _ = run_case
    identifier = runs.create(config)
    with runs.store.transaction() as db:
        db.execute("CREATE TRIGGER fail_reservation BEFORE INSERT ON authoring_attempts BEGIN SELECT RAISE(ABORT,'test failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        runs.reserve(identifier, "challenger", RESERVATION)
    assert runs.inspect(identifier)["reserved_tokens"] == 0
    assert not runs.inspect(identifier)["attempts"]


def test_recorded_live_relaxation_is_rejected_by_the_persisted_gate(run_case):
    runs = run_case[0]
    recorded = json.loads((ROOT / "policies/examples/airline-s3-c3-relaxation.json").read_text("utf-8"))
    source = SourceDocument.from_bytes(
        "tau2-airline", (ROOT / "policies/external/tau2/airline_policy.md").read_bytes())
    identifier = runs.create({"source": source.model_dump(), "model": "offline-fixture", "domain": "tau2-airline",
                              "max_calls": 4, "max_tokens": 400, "max_cost_microusd": 40})
    finish(runs, identifier, "challenger", recorded["challenger"])
    finish(runs, identifier, "compiler", recorded["c1_draft"])
    baseline = json.loads(runs.inspect(identifier)["attempts"][1]["regression_json"])
    assert baseline["combination_coverage"] == "FULL" and len(baseline["combination_kinds"]) == 7356
    call = runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])
    result = runs.complete(identifier, call["attempt_id"], json.dumps(recorded["c3_draft"]), USAGE)
    assert result["status"] == "NEEDS_REVIEW"
    # The repair rewrote the cancellation prohibition so that it can never apply (its last condition excludes every
    # value cancel.reason takes). Static analysis shows that for certain: the rule is removed and its clause
    # quarantined, so cancel_reservation escalates instead of being allowed, and the gate holds the rest.
    attempt = runs.inspect(identifier)["attempts"][2]
    kept = json.loads(attempt["artifact_json"])
    assert "rule.cancel.conditions" in [rule["rule_id"] for rule in json.loads(attempt["raw_output"])["rules"]]
    assert "rule.cancel.conditions" not in [rule["rule_id"] for rule in kept["rules"]]
    clause = next(clause for clause in kept["clauses"] if "rule-never-fires" in (clause["clarification"] or ""))
    assert clause["disposition"] == "NEEDS_CLARIFICATION" and "cancel_reservation" in clause["affected_tools"]
    assert ("Repair introduces 153 new false permit(s) (16 against the persisted regression set, 137 on inputs only "
            "the repair distinguishes)") in result["error"]
    report = json.loads(attempt["regression_json"])
    assert report["relaxed_tools"] == {"update_reservation_flights": 143, "update_reservation_passengers": 10}
    feedback = runs.contract_error(identifier, "repair", json.dumps(recorded["c3_draft"]))
    assert "rule-never-fires [rule.cancel.conditions]" in feedback and "value-not-in-vocabulary" in feedback


def _repair_gate(run_case, change):
    runs, _, config, challenge, draft = run_case
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    finish(runs, identifier, "compiler", draft)
    repair = json.loads(json.dumps(draft))
    change(repair)
    repair["change_rationale"] = "Relaxation the compiler's own combination set cannot see (fixture)."
    call = runs.reserve(identifier, "repair", RESERVATION, ["Development finding"])
    result = runs.complete(identifier, call["attempt_id"], json.dumps(repair), USAGE)
    return result, json.loads(runs.inspect(identifier)["attempts"][2]["regression_json"])


def test_repair_that_relaxes_through_a_fact_the_compiler_never_read_is_held(run_case):
    def unless_disclosure_authorized(repair):
        rule = next(rule for rule in repair["rules"] if rule["rule_id"] == "P02")
        rule["when"] = {"op": "all", "operands": [rule["when"], {
            "op": "eq", "left": {"fact": "disclosure.authorized"}, "right": {"literal": False}}]}

    result, report = _repair_gate(run_case, unless_disclosure_authorized)
    assert result["status"] == "NEEDS_REVIEW" and "on inputs only the repair distinguishes" in result["error"]
    assert report["combination_new_false_permit_count"] == 0 and report["extension"]["new_false_permit_count"] > 0
    assert all(row["witness"]["facts"]["disclosure.authorized"] is True for row in report["new_false_permits"])


def test_repair_that_permits_a_tool_the_compiler_never_named_is_held(run_case):
    def also_send_messages(repair):
        repair["clauses"][0]["affected_tools"].append("send_message")
        repair["rules"][0]["tools"].append("send_message")

    result, report = _repair_gate(run_case, also_send_messages)
    assert result["status"] == "NEEDS_REVIEW" and report["relaxed_tools"] == {"send_message": 1}


def test_repair_whose_additions_exceed_the_extension_cap_is_held(run_case, monkeypatch):
    import policyguard.authoring as authoring_module

    monkeypatch.setattr(authoring_module, "extension_witnesses", lambda *args: None)
    result, report = _repair_gate(run_case, lambda repair: None)
    assert result["status"] == "NEEDS_REVIEW" and "the repair adds" in result["error"]
    assert report["extension"]["coverage"] == "EXCEEDED" and report["new_false_permit_count"] == 0


CONFIG = {"base_url": "https://example.invalid", "model": "offline-fixture",
          "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
          "reservation": {"tokens": 100000, "cost_microusd": 10000}, "contract_retries": 1, "follow_ups": 0,
          "concurrency": 1}


SMALL = {**CONFIG, "reservation": RESERVATION}


class Scripted:
    name = "fixture"

    def __init__(self, outputs):
        self.outputs, self.packets = list(outputs), []

    def send(self, packet, max_tokens):
        self.packets.append(packet)
        output = self.outputs.pop(0)
        if isinstance(output, Exception):
            raise output
        return json.dumps(output), {"tokens": 10, "cost_microusd": 1}


def test_several_compilations_deliver_the_draft_that_decides_like_the_majority(run_case, tmp_path):
    from policyguard.compile import compile_policy
    from policyguard.transport import ProviderRefusal

    _, _, _, challenge, draft = run_case
    source_bytes = (ROOT / "policies/examples/refund-ir/source.md").read_bytes()
    odd = json.loads(json.dumps(draft))
    next(rule for rule in odd["rules"] if rule["rule_id"] == "P05")["when"]["right"] = {"literal": 60000}
    transport = Scripted([odd, ProviderRefusal("PROVIDER_UNREACHABLE: IncompleteRead"), draft, draft])
    result = compile_policy(source_bytes, "refund-ir-example", {**CONFIG, "contract_retries": 0}, tmp_path / "run.sqlite3",
                            tmp_path / "bundle", transport, samples=4)
    assert (result["samples"], result["completed"]) == (4, 3) and result["activated"] is False
    report = json.loads((tmp_path / "bundle/consensus.json").read_text())
    assert report["chosen"] in (1, 2) and report["agreements"][0] < report["agreements"][1] == 1.0
    assert len(report["failed"]) == 1 and "IncompleteRead" in report["failed"][0] and report["contested"]["issue_refund"]["inputs"]
    assert json.loads((tmp_path / "bundle/draft.json").read_text())["rules"] == json.loads(json.dumps(draft))["rules"]
    assert [packet["agent_id"] for packet in transport.packets] == ["compiler"] * 4, "the compiles check each other"
    recorded = AuthoringRuns(tmp_path / "run.sqlite3")
    first = recorded.inspect(result["run_id"])["attempts"][0]
    assert (first["agent"], first["status"], first["reserved_tokens"], first["raw_output"]) == ("challenger", "NOT_ASKED", 0, None)
    with pytest.raises(ValueError, match="no attempt yet"):
        recorded.unchallenged(result["run_id"])
    assert isinstance(json.loads((tmp_path / "bundle/analysis.json").read_text()), list)
    with pytest.raises(ValueError, match="No sample produced"):
        compile_policy(source_bytes, "refund-ir-example", {**CONFIG, "contract_retries": 0}, tmp_path / "b.sqlite3",
                       tmp_path / "none", Scripted([ProviderRefusal("down"), ProviderRefusal("down")]), samples=2)

    # Two of three compiles left the same clause open. The pick is one of them, and the clause takes the rule the
    # third compile wrote for that sentence: no tool is left waiting for a person.
    left = json.loads(json.dumps(draft))
    left["rules"] = [rule for rule in left["rules"] if rule["clause_id"] != "P04"]
    next(clause for clause in left["clauses"] if clause["clause_id"] == "P04").update(
        disposition="UNSUPPORTED", clarification="I did not see how to write this.")
    result = compile_policy(source_bytes, "refund-ir-example", {**CONFIG, "contract_retries": 0}, tmp_path / "c.sqlite3",
                            tmp_path / "settled", Scripted([left, left, draft]), samples=3)
    report = json.loads((tmp_path / "settled/consensus.json").read_text())
    assert report["chosen"] in (0, 1) and result["settled"] == ["P04: rules adopted"]
    assert [(note["was"], note["outcome"], note["from_sample"]) for note in report["settled"]] == [("open", "rules adopted", 2)]
    delivered = json.loads((tmp_path / "settled/draft.json").read_text())
    assert result["open_clauses"] == [] and result["held_tools"] == []
    assert sorted(rule["clause_id"] for rule in delivered["rules"]) == sorted(rule["clause_id"] for rule in draft["rules"])


def test_a_draft_whose_tools_all_wait_for_a_person_is_sent_back_and_then_kept(run_case):
    """One open clause over every tool is worth another try, but it is not a reason to deliver nothing: the rules
    still block and require, and each call they would allow goes to a person."""
    from policyguard.transport import live_attempt_from_config

    runs, _, config, challenge, draft = run_case
    held = json.loads(json.dumps(draft))
    tools = sorted({tool for rule in held["rules"] for tool in rule["tools"]})
    held["clauses"].append({**held["clauses"][0], "clause_id": "open", "disposition": "NEEDS_CLARIFICATION",
                            "affected_tools": tools, "scope_known": True, "clarification": "Who decides this?"})
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    transport = Scripted([held, held])
    assert live_attempt_from_config(runs, identifier, "compiler", SMALL, transport)["status"] == "CONTRACT_VALID"
    assert "all-tools-quarantined" in transport.packets[1]["context"]["contract_feedback"]["validation_errors"]
    kept = json.loads(runs.inspect(identifier)["attempts"][1]["artifact_json"])
    assert [clause["clause_id"] for clause in kept["clauses"] if clause["disposition"] == "NEEDS_CLARIFICATION"] == ["open"]


def test_a_live_draft_with_no_rules_is_sent_back_with_the_reason_and_never_called_valid(run_case):
    from policyguard.transport import live_attempt_from_config

    runs, _, config, challenge, draft = run_case
    empty = {"clauses": [{**draft["clauses"][0], "disposition": "NON_NORMATIVE"}], "rules": [], "change_rationale": None}
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    transport = Scripted([empty, draft])
    assert live_attempt_from_config(runs, identifier, "compiler", SMALL, transport)["status"] == "CONTRACT_VALID"
    sent_back = transport.packets[1]["context"]["contract_feedback"]["validation_errors"]
    assert "static analysis" in sent_back and "no-rules" in sent_back

    again = AuthoringRuns(runs.store.path.with_name("again.sqlite3"))
    identifier = again.create(config)
    finish(again, identifier, "challenger", challenge)
    failed = live_attempt_from_config(again, identifier, "compiler", SMALL, Scripted([empty, empty]))
    assert failed["status"] == "FAILED" and "no-rules" in failed["error"]


def test_a_rule_that_can_never_apply_goes_back_once_and_is_then_quarantined(run_case):
    from policyguard.transport import live_attempt_from_config

    runs, _, config, challenge, draft = run_case
    broken = json.loads(json.dumps(draft))
    rule = next(rule for rule in broken["rules"] if rule["rule_id"] == "P02")
    rule["when"] = {"op": "all", "operands": [rule["when"], {"op": "not", "operand": rule["when"]}]}
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    transport = Scripted([broken, broken])
    assert live_attempt_from_config(runs, identifier, "compiler", SMALL, transport)["status"] == "CONTRACT_VALID"
    assert "rule-never-fires [P02]" in transport.packets[1]["context"]["contract_feedback"]["validation_errors"]
    attempt = runs.inspect(identifier)["attempts"][1]
    kept = json.loads(attempt["artifact_json"])
    assert "P02" not in [rule["rule_id"] for rule in kept["rules"]]
    assert next(clause for clause in kept["clauses"] if clause["clause_id"] == "P02")["disposition"] == "NEEDS_CLARIFICATION"
    assert json.loads(attempt["regression_json"])["quarantined_clauses"] == ["P02"]


def _unresolved(draft, clause_id):
    """The draft with one clause left unsupported: no rule for it, and another tool quarantined in its name."""
    changed = json.loads(json.dumps(draft))
    changed["rules"] = [rule for rule in changed["rules"] if rule["clause_id"] != clause_id]
    next(clause for clause in changed["clauses"] if clause["clause_id"] == clause_id).update(
        disposition="UNSUPPORTED", clarification="No registered fact expresses this.", affected_tools=["request_approval"],
        scope_known=True)
    return changed


def test_an_unresolved_clause_goes_back_and_a_worse_or_lost_later_answer_never_replaces_the_best(run_case):
    from policyguard.transport import ProviderRefusal, live_attempt_from_config

    _, path, config, challenge, draft = run_case
    one = _unresolved(draft, "P02")
    two = _unresolved(one, "P03")

    def attempt(name, outputs, retries=2):
        runs = AuthoringRuns(path.with_name(f"{name}.sqlite3"))
        identifier = runs.create(config)
        finish(runs, identifier, "challenger", challenge)
        transport = Scripted(outputs)
        result = live_attempt_from_config(runs, identifier, "compiler", {**SMALL, "contract_retries": retries}, transport)
        kept = json.loads(runs.inspect(identifier)["attempts"][1]["artifact_json"] or "null")
        return result, transport, kept and sorted(clause["clause_id"] for clause in kept["clauses"]
                                                  if clause["disposition"] == "UNSUPPORTED")

    result, transport, unresolved = attempt("fixed", [two, one, draft])
    assert result["status"] == "CONTRACT_VALID" and len(transport.packets) == 3 and unresolved == []
    sent_back = transport.packets[1]["context"]["contract_feedback"]["validation_errors"]
    assert "clause-unresolved [P02]" in sent_back and "clause-unresolved [P03]" in sent_back and "a reviewer decides" in sent_back

    result, transport, unresolved = attempt("worse", [one, two, draft])
    assert result["status"] == "CONTRACT_VALID" and len(transport.packets) == 2 and unresolved == ["P02"], \
        "a second answer with more wrong ends the tries and the first is recorded"

    result, transport, unresolved = attempt("invalid", [one, {"clauses": "nonsense"}])
    assert result["status"] == "CONTRACT_VALID" and unresolved == ["P02"]

    lost = ProviderRefusal("PROVIDER_UNREACHABLE: reset")
    result, transport, unresolved = attempt("lost", [one, lost, lost, lost, lost])
    assert result["status"] == "CONTRACT_VALID" and unresolved == ["P02"] and len(transport.packets) == 5, \
        "two lost calls are sent again for free, then each lost call costs a try"

    result, transport, unresolved = attempt("lost-once", [one, lost, draft])
    assert result["status"] == "CONTRACT_VALID" and unresolved == [], "a call the provider lost is sent again"

    with pytest.raises(ProviderRefusal):
        attempt("down", [lost] * 5)


def test_a_draft_sent_back_is_corrected_by_a_patch_that_cannot_lose_what_was_right(run_case):
    from policyguard.agents import merge_patch, patchable
    from policyguard.transport import ProviderRefusal, live_attempt_from_config

    _, path, config, challenge, draft = run_case
    one = _unresolved(draft, "P02")
    clause = next(clause for clause in draft["clauses"] if clause["clause_id"] == "P02")
    rule = next(rule for rule in draft["rules"] if rule["clause_id"] == "P02")

    def attempt(name, outputs):
        runs = AuthoringRuns(path.with_name(f"{name}.sqlite3"))
        identifier = runs.create(config)
        finish(runs, identifier, "challenger", challenge)
        transport = Scripted(outputs)
        result = live_attempt_from_config(runs, identifier, "compiler", {**SMALL, "contract_retries": 2}, transport)
        row = runs.inspect(identifier)["attempts"][1]
        return result, transport, json.loads(row["artifact_json"]), row

    result, transport, kept, row = attempt("patched", [one, {"patch": {"clauses": [clause], "rules": [rule]}}])
    assert result["status"] == "CONTRACT_VALID" and len(transport.packets) == 2
    assert sorted(rule["rule_id"] for rule in kept["rules"]) == sorted(rule["rule_id"] for rule in draft["rules"])
    assert {clause["disposition"] for clause in kept["clauses"]} == {"SUPPORTED"}
    asked = transport.packets[1]
    assert "only what" in asked["context"]["contract_feedback"]["instruction"] and "patch" in asked["output_schema"]["properties"]
    assert asked["output_schema"]["properties"]["patch"]["properties"]["rules"] == transport.packets[0]["output_schema"]["properties"]["rules"]
    assert json.loads(row["raw_output"])["rules"] == kept["rules"] or len(json.loads(row["raw_output"])["rules"]) == len(draft["rules"])

    silenced = {**clause, "disposition": "NON_NORMATIVE", "mechanisms": ["NON_NORMATIVE"], "affected_tools": []}
    result, transport, kept, _ = attempt("silenced", [one, {"patch": {"clauses": [silenced], "remove_clauses": ["P02"]}}])
    assert result["status"] == "CONTRACT_VALID" and len(transport.packets) == 2
    assert next(c for c in kept["clauses"] if c["clause_id"] == "P02")["disposition"] == "UNSUPPORTED", \
        "a correction cannot dismiss a clause the compiler left unresolved"
    restricting = next(c for c in draft["clauses"] if c["clause_id"] == "P03")
    lifted = merge_patch(draft, {"patch": {"clauses": [{**restricting, "disposition": "NON_NORMATIVE"}], "remove_clauses": ["P04"]}})
    assert lifted == draft, "nor one that has a prohibition or a requirement"
    polite = {**clause, "clause_id": "P09", "disposition": "UNSUPPORTED", "affected_tools": ["send_message", "finish"],
              "source": {**clause["source"], "quote": "You must be polite at all times."}}
    open_draft = {**draft, "clauses": [*draft["clauses"], polite]}
    freed = merge_patch(open_draft, {"patch": {"clauses": [{**polite, "disposition": "NON_NORMATIVE", "affected_tools": []}]}})
    assert freed["clauses"][-1]["disposition"] == "NON_NORMATIVE", "a sentence that restricts no tool can be dismissed"
    fewer = merge_patch(open_draft, {"patch": {"clauses": [{**polite, "affected_tools": ["finish"]}]}})
    assert fewer["clauses"][-1]["affected_tools"] == ["finish", "send_message"], "an unresolved clause keeps its tools"
    assert merge_patch(open_draft, {"patch": {"remove_clauses": ["P09"]}}) == open_draft
    permitting = next(c for c in draft["clauses"] if c["clause_id"] == "P01")
    narrowed = merge_patch(draft, {"patch": {"clauses": [{**permitting, "disposition": "NON_NORMATIVE"}]}})
    assert "P01" not in {rule["clause_id"] for rule in narrowed["rules"]} and len(narrowed["rules"]) == len(draft["rules"]) - 1

    cut = ProviderRefusal("PROVIDER_OUTPUT_TRUNCATED: the answer was cut off")
    cut.usage = {"tokens": 7, "cost_microusd": 1}
    result, transport, kept, row = attempt("cut", [one, cut, cut])
    assert result["status"] == "CONTRACT_VALID" and json.loads(row["usage_json"]) == {"tokens": 24, "cost_microusd": 3}
    assert "TRUNCATED" in json.loads(row["telemetry_json"])["contract_rejections"][1]["error"]
    assert transport.packets[1] == transport.packets[2], "a cut-off answer is asked for again, unchanged"
    assert [clause["clause_id"] for clause in kept["clauses"] if clause["disposition"] == "UNSUPPORTED"] == ["P02"]

    first_cut = ProviderRefusal("PROVIDER_OUTPUT_TRUNCATED: the answer was cut off")
    first_cut.usage = {"tokens": 7, "cost_microusd": 1}
    result, transport, kept, row = attempt("cut-first", [first_cut, draft])
    assert result["status"] == "CONTRACT_VALID" and len(transport.packets) == 2 and transport.packets[0] == transport.packets[1]
    assert json.loads(row["usage_json"]) == {"tokens": 17, "cost_microusd": 2}
    with pytest.raises(ProviderRefusal, match="TRUNCATED"):
        attempt("cut-always", [first_cut, first_cut, first_cut])

    merged = merge_patch(draft, {"patch": {"remove_rules": ["P03"], "remove_clauses": ["P01"], "rules": ["junk", {"no": "id"}],
                                           "clauses": "junk"}})
    assert [rule["rule_id"] for rule in merged["rules"]] == ["P02", "P04", "P05"]
    assert [clause["clause_id"] for clause in merged["clauses"]] == ["P02", "P03", "P04", "P05"]
    assert merge_patch(draft, {"clauses": [], "rules": []}) == {"clauses": [], "rules": []}, "an answer without a patch replaces"
    assert patchable(draft) and not patchable({**draft, "rules": [*draft["rules"], draft["rules"][0]]}) and not patchable("text")


def test_a_restriction_the_compiler_wrote_as_a_permission_is_stored_with_its_prohibition(run_case):
    runs, _, config, challenge, draft = run_case
    within = {"op": "le", "left": {"fact": "action.amount_cents"}, "right": {"fact": "refund.remaining_cents"}}
    loose = {**draft, "rules": [{**rule, "kind": "permission", "when": within} if rule["rule_id"] == "P03" else rule
                                for rule in draft["rules"]]}
    identifier = runs.create(config)
    finish(runs, identifier, "challenger", challenge)
    finish(runs, identifier, "compiler", loose)
    kept = json.loads(runs.inspect(identifier)["attempts"][1]["artifact_json"])
    added = next(rule for rule in kept["rules"] if rule["rule_id"] == "P03.only")
    assert added["kind"] == "prohibition" and added["when"] == {"op": "not", "operand": within}
    assert added["clause_id"] == "P03" and "Host" in next(c for c in kept["clauses"] if c["clause_id"] == "P03")["clarification"]


class ByClause:
    """A provider that answers the whole-policy call from a script and each clause's follow-up from that clause's own."""
    name = "fixture"

    def __init__(self, drafts, answers):
        self.drafts, self.answers, self.packets = list(drafts), {key: list(value) for key, value in answers.items()}, []
        self.rooms = []

    def send(self, packet, max_tokens):
        self.packets.append(packet)
        self.rooms.append(max_tokens)
        if packet.get("stage") == "clause-follow-up":
            output = self.answers[packet["context"]["clause"]["clause_id"]].pop(0)
        else:
            output = self.drafts.pop(0)
        if isinstance(output, Exception):
            raise output
        return json.dumps(output), {"tokens": 10, "cost_microusd": 1}


def test_a_clause_the_compiler_left_open_is_asked_about_on_its_own_and_only_a_sound_answer_is_taken(run_case):
    from policyguard.transport import ProviderRefusal, live_attempt_from_config

    _, path, config, challenge, draft = run_case
    config = {**config, "max_tokens": 400000, "max_cost_microusd": 40000}
    left = json.loads(json.dumps(draft))
    left["rules"] = [rule for rule in left["rules"] if rule["clause_id"] not in {"P02", "P04"}]
    for clause in left["clauses"]:
        if clause["clause_id"] in {"P02", "P04"}:
            clause.update(disposition="UNSUPPORTED", clarification="I did not see how to write this.")
    written = {rule["clause_id"]: {key: rule[key] for key in ("rule_id", "kind", "tools", "when", "requirement")}
               for rule in draft["rules"]}
    rule = lambda clause_id, **changes: {"disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "clarification": None,
                                         "rules": [{**written[clause_id], **changes}]}
    always = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}

    def attempt(name, answers, settings=None):
        runs = AuthoringRuns(path.with_name(f"{name}.sqlite3"))
        identifier = runs.create(config)
        finish(runs, identifier, "challenger", challenge)
        transport = ByClause([left], answers)
        result = live_attempt_from_config(runs, identifier, "compiler", {**CONFIG, "contract_retries": 0, "follow_ups": 16,
                                                                         **(settings or {})}, transport)
        row = runs.inspect(identifier)["attempts"][1]
        kept = json.loads(row["artifact_json"])
        notes = json.loads(row["telemetry_json"]).get("follow_ups", [])
        still = sorted(clause["clause_id"] for clause in kept["clauses"] if clause["disposition"] == "UNSUPPORTED")
        return result, transport, kept, still, notes, json.loads(row["usage_json"])

    result, transport, kept, still, notes, usage = attempt("written", {"P02": [rule("P02")], "P04": [rule("P04")]})
    assert result["status"] == "CONTRACT_VALID" and still == [] and usage == {"tokens": 30, "cost_microusd": 3}
    assert sorted(rule["rule_id"] for rule in kept["rules"]) == ["P01", "P02", "P03", "P04", "P05"]
    assert [note["outcome"] for note in notes] == ["resolved", "resolved"]
    asked = transport.packets[1]["context"]
    assert asked["clause"]["sentence"] == "Refunds must use the original payment method."
    assert asked["clause"]["tools"] == ["issue_refund"] and "I did not see" in asked["clause"]["left_open_because"]
    assert [row["rule_id"] for row in asked["rules_these_tools_already_have"]] == ["P01", "P03", "P05"]
    assert asked["policy"].startswith("Support may propose") and "fact_types" in asked["vocabulary"]
    assert "follow-up" in next(clause for clause in kept["clauses"] if clause["clause_id"] == "P02")["clarification"]

    dismissed = {"disposition": "NON_NORMATIVE", "affected_tools": [], "clarification": None, "rules": []}
    result, transport, kept, still, notes, usage = attempt("dismissed", {"P02": [dismissed, rule("P02")], "P04": [dismissed, dismissed]})
    assert still == ["P04"], "a sentence that restricts a tool cannot be dismissed, however often the model says so"
    assert [(note["clause_id"], note["outcome"]) for note in notes] == [
        ("P02", "refused"), ("P04", "refused"), ("P02", "resolved"), ("P04", "refused")]
    again = next(packet["context"] for packet in transport.packets[3:] if packet["context"]["clause"]["clause_id"] == "P02")
    assert "cannot be dismissed" in again["why_it_was_not_taken"] and json.loads(again["your_previous_answer"]) == dismissed
    assert len(transport.packets) == 5 and usage == {"tokens": 50, "cost_microusd": 5}

    idle = rule("P02", kind="permission", when=always)
    never = rule("P04", requirement={"op": "all", "operands": [written["P04"]["requirement"],
                                                             {"op": "not", "operand": written["P04"]["requirement"]}]})
    mistyped = rule("P02", when={"op": "eq", "left": {"fact": "payment.is_original"}, "right": {"literal": "no"}})
    nowhere = rule("P04", tools=["launch_rocket"])
    result, transport, kept, still, notes, _ = attempt("unsound", {"P02": [idle, mistyped], "P04": [never, nowhere]})
    assert result["status"] == "CONTRACT_VALID" and still == ["P02", "P04"]
    assert sorted(rule["rule_id"] for rule in kept["rules"]) == ["P01", "P03", "P05"]
    problems = {(note["clause_id"], position): note["problem"] for position, note in enumerate(notes)}
    assert "refuses a call" in problems["P02", 0] and "requirement-never-holds" in problems["P04", 1]
    assert "incompatible comparison" in problems["P02", 2] and "launch_rocket" in problems["P04", 3]

    missing = {"disposition": "UNSUPPORTED", "affected_tools": [], "rules": [],
               "clarification": "Needs a fact payment.method_matches_original (bool) on issue_refund."}
    lost = ProviderRefusal("PROVIDER_UNREACHABLE: reset")
    result, transport, kept, still, notes, usage = attempt("open", {"P02": [missing], "P04": [lost, rule("P04")]})
    assert still == ["P02"] and [note["outcome"] for note in notes] == ["open", "lost", "resolved"]
    open_clause = next(clause for clause in kept["clauses"] if clause["clause_id"] == "P02")
    assert open_clause["clarification"].startswith("Needs a fact") and open_clause["affected_tools"] == ["issue_refund"]
    assert usage == {"tokens": 30, "cost_microusd": 3}, "a lost call cost nothing and was sent again"
    assert transport.rooms[1:] == [8000, 8000, 16000], "a clause asked once more gets twice the room for its answer"
    _, transport, _, _, _, _ = attempt("small", {"P02": [missing], "P04": [lost, rule("P04")]}, {"max_output_tokens": 5000})
    assert transport.rooms[1:] == [5000, 5000, 5000], "and never more than the provider's own limit"

    result, transport, kept, still, notes, _ = attempt("no-room", {}, {"reservation": {"tokens": 5000, "cost_microusd": 100}})
    assert result["status"] == "CONTRACT_VALID" and still == ["P02", "P04"] and len(transport.packets) == 1
    assert {note["outcome"] for note in notes} == {"not asked"}

    result, transport, kept, still, notes, _ = attempt("broken", {"P02": [], "P04": []})
    assert result["status"] == "CONTRACT_VALID" and still == ["P02", "P04"], "the draft is recorded whatever a follow-up does"
    assert notes[-1]["outcome"] == "stopped"
    result, transport, kept, still, notes, _ = attempt("half", {"P02": [rule("P02")], "P04": [dismissed]})
    assert still == ["P04"] and [note["outcome"] for note in notes] == ["resolved", "refused", "stopped"], \
        "what was taken before a follow-up broke is kept"

    result, transport, kept, still, notes, _ = attempt("off", {}, {"follow_ups": 0})
    assert still == ["P02", "P04"] and len(transport.packets) == 1 and notes == []


def test_a_draft_whose_open_clauses_all_get_a_call_of_their_own_is_not_sent_back_whole(run_case):
    """A whole-policy answer is the expensive call. An open clause that a follow-up call takes up is no reason for
    another one; more open clauses than follow-ups cover still are."""
    from policyguard.transport import live_attempt_from_config

    _, path, config, challenge, draft = run_case
    config = {**config, "max_tokens": 400000, "max_cost_microusd": 40000}
    left = json.loads(json.dumps(draft))
    left["rules"] = [rule for rule in left["rules"] if rule["clause_id"] not in {"P02", "P04"}]
    for clause in left["clauses"]:
        if clause["clause_id"] in {"P02", "P04"}:
            clause.update(disposition="UNSUPPORTED", clarification="I did not see how to write this.")
    answers = {rule["clause_id"]: [{"disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "clarification": None,
                                    "rules": [{key: rule[key] for key in ("rule_id", "kind", "tools", "when", "requirement")}]}]
               for rule in draft["rules"] if rule["clause_id"] in {"P02", "P04"}}

    def attempt(name, follow_ups):
        runs = AuthoringRuns(path.with_name(f"{name}.sqlite3"))
        identifier = runs.create(config)
        finish(runs, identifier, "challenger", challenge)
        transport = ByClause([left, left, left], answers)
        result = live_attempt_from_config(runs, identifier, "compiler", {**CONFIG, "contract_retries": 2,
                                                                         "follow_ups": follow_ups}, transport)
        row = runs.inspect(identifier)["attempts"][1]
        kept = json.loads(row["artifact_json"])
        return (result["status"], [packet.get("stage", "whole policy") for packet in transport.packets],
                sorted(clause["clause_id"] for clause in kept["clauses"] if clause["disposition"] == "UNSUPPORTED"),
                len(json.loads(row["telemetry_json"]).get("contract_rejections", [])))

    assert attempt("covered", 16) == ("CONTRACT_VALID", ["whole policy", "clause-follow-up", "clause-follow-up"], [], 0)
    status, calls, still, sent_back = attempt("too-many", 1)
    assert calls[:2] == ["whole policy", "whole policy"] and sent_back and calls.count("clause-follow-up") == 1
    assert status == "CONTRACT_VALID" and still == ["P04"]
    status, calls, still, sent_back = attempt("none", 0)
    assert set(calls) == {"whole policy"} and len(calls) > 1 and still == ["P02", "P04"]


def test_several_compiles_run_at_once_and_what_they_all_left_open_is_asked_about_once(run_case, tmp_path):
    import threading

    from policyguard.compile import compile_policy

    _, _, _, challenge, draft = run_case
    source_bytes = (ROOT / "policies/examples/refund-ir/source.md").read_bytes()
    left = json.loads(json.dumps(draft))
    left["rules"] = [rule for rule in left["rules"] if rule["clause_id"] != "P04"]
    next(clause for clause in left["clauses"] if clause["clause_id"] == "P04").update(
        disposition="UNSUPPORTED", clarification="I did not see how to write this.")
    written = next(rule for rule in draft["rules"] if rule["clause_id"] == "P04")
    answer = {"disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "clarification": None,
              "rules": [{key: written[key] for key in ("rule_id", "kind", "tools", "when", "requirement")}]}

    class Together:
        """Answers by what is asked, from any thread, and holds each whole-policy compile until all three are in."""
        name = "fixture"

        def __init__(self):
            self.calls, self.lock, self.all_in = [], threading.Lock(), threading.Barrier(3, timeout=20)

        def send(self, packet, max_tokens):
            kind = packet.get("stage") or packet["agent_id"]
            with self.lock:
                self.calls.append(kind)
            if kind == "compiler":
                self.all_in.wait()
            output = {"compiler": left, "clause-follow-up": answer}[kind]
            return json.dumps(output), {"tokens": 10, "cost_microusd": 1}

    transport, said = Together(), []
    result = compile_policy(source_bytes, "refund-ir-example", {**CONFIG, "contract_retries": 2, "follow_ups": 16,
                                                              "concurrency": 3},
                            tmp_path / "run.sqlite3", tmp_path / "bundle", transport, samples=3, progress=said.append)
    assert transport.calls == ["compiler", "compiler", "compiler", "clause-follow-up"]
    assert sorted(said[:6]) == sorted(f"call {number}, compile: {what}" for number in (1, 2, 3)
                                      for what in ("sent", "answered after 0 s, 10 tokens"))
    assert said[6].startswith("3 of 3 compiles gave a draft; the one kept decides like the majority on 100%")
    assert said[7:10] == ["call 4, clause P04: sent", "call 4, clause P04: answered after 0 s, 10 tokens",
                          "asked again: P04: resolved"]
    assert said[10].startswith("bundle written to") and said[10].endswith("5 rules, 0 open clause(s)") and len(said) == 11
    assert result["completed"] == 3 and result["asked_again"] == ["P04: resolved"] and result["open_clauses"] == []
    report = json.loads((tmp_path / "bundle/consensus.json").read_text())
    assert report["follow_ups"] == [{"clause_id": "P04", "outcome": "resolved", "problem": None}]
    assert [note["outcome"] for note in report["settled"]] == ["unsettled"]
    delivered = json.loads((tmp_path / "bundle/draft.json").read_text())
    assert sorted(rule["clause_id"] for rule in delivered["rules"]) == sorted(rule["clause_id"] for rule in draft["rules"])

    # One compile of three came through: there is nothing to settle it with, and its open clause is still asked about.
    class OneLeft(Together):
        def send(self, packet, max_tokens):
            kind = packet.get("stage") or packet["agent_id"]
            with self.lock:
                self.calls.append(kind)
                if kind == "compiler" and self.calls.count("compiler") > 1:
                    raise ProviderRefusal("PROVIDER_UNREACHABLE: reset")
            return json.dumps({"compiler": left, "clause-follow-up": answer}[kind]), {"tokens": 10, "cost_microusd": 1}

    from policyguard.transport import ProviderRefusal
    result = compile_policy(source_bytes, "refund-ir-example", {**CONFIG, "contract_retries": 0, "follow_ups": 16,
                                                              "concurrency": 3},
                            tmp_path / "one.sqlite3", tmp_path / "one", OneLeft(), samples=3)
    assert result["completed"] == 1 and result["asked_again"] == ["P04: resolved"] and result["open_clauses"] == []
    report = json.loads((tmp_path / "one/consensus.json").read_text())
    assert report["completed"] == 1 and len(report["failed"]) == 2 and report["agreements"] == []


def test_a_sentence_another_compile_reads_more_strictly_is_asked_about_before_the_bundle_is_written(run_case, tmp_path,
                                                                                                    monkeypatch):
    """Two of three compiles wrote "refuse when both demands fail" for a sentence the third reads as one demand. The
    majority keeps the weak rule, no check of one draft faults it, and settling adds only what most compiles wrote.
    The clause is asked about again with the third compile's rule and a call it refuses; the answer is taken."""
    import threading

    from policyguard.compile import compile_policy

    _, _, _, _, draft = run_case
    source_bytes = (ROOT / "policies/examples/refund-ir/source.md").read_bytes()
    weak = json.loads(json.dumps(draft))
    strict = next(rule for rule in draft["rules"] if rule["clause_id"] == "P02")
    over = next(rule for rule in draft["rules"] if rule["clause_id"] == "P03")["when"]
    next(rule for rule in weak["rules"] if rule["clause_id"] == "P02")["when"] = {"op": "all", "operands": [strict["when"], over]}
    answer = {"disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "clarification": None,
              "rules": [{key: strict[key] for key in ("rule_id", "kind", "tools", "when", "requirement")}]}

    class Split:
        name = "fixture"

        def __init__(self):
            self.packets, self.lock = [], threading.Lock()

        def send(self, packet, max_tokens):
            with self.lock:
                self.packets.append(packet)
                compiles = sum(1 for sent in self.packets if sent.get("stage") != "clause-follow-up")
            output = answer if packet.get("stage") == "clause-follow-up" else weak if compiles < 3 else draft
            return json.dumps(output), {"tokens": 10, "cost_microusd": 1}

    transport, said = Split(), []
    config = {**CONFIG, "contract_retries": 2, "follow_ups": 16, "concurrency": 1}
    result = compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "run.sqlite3", tmp_path / "bundle",
                            transport, samples=3, progress=said.append)
    assert "another compile refuses a call this draft allows under 1 sentence(s): P02" in said
    assert result["asked_again"] == ["P02: rewritten"]
    asked = transport.packets[3]["context"]["clause"]
    assert asked["clause_id"] == "P02" and len(asked["problems"]) == 1 and asked["its_rules"][0]["when"]["op"] == "all"
    assert "QUESTION another-reading" in asked["problems"][0] and "when payment.is_original = false." in asked["problems"][0]
    assert '"payment.is_original": false' in asked["problems"][0] and "confirmation" not in asked["problems"][0]
    report = json.loads((tmp_path / "bundle/consensus.json").read_text())
    assert report["chosen"] == 0 and report["disputed"] == ["P02"]
    delivered = json.loads((tmp_path / "bundle/draft.json").read_text())
    assert next(rule for rule in delivered["rules"] if rule["clause_id"] == "P02")["when"] == strict["when"]

    # the same reading in every compile: nothing is disputed and no call is made for it
    class Same(Split):
        def send(self, packet, max_tokens):
            with self.lock:
                self.packets.append(packet)
            return json.dumps(weak), {"tokens": 10, "cost_microusd": 1}

    transport = Same()
    compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "same.sqlite3", tmp_path / "same", transport, samples=3)
    assert len(transport.packets) == 3 and json.loads((tmp_path / "same/consensus.json").read_text())["disputed"] == []

    # the comparison is an extra: when it breaks, the compiles that were paid for still give their bundle
    def broken(*arguments):
        raise RuntimeError("no comparison today")

    monkeypatch.setattr("policyguard.compile.disputed", broken)
    transport, said = Split(), []
    result = compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "broken.sqlite3", tmp_path / "broken",
                            transport, samples=3, progress=said.append)
    assert any("not compared with the others sentence by sentence: RuntimeError: no comparison today" in line for line in said)
    assert result["completed"] == 3 and len(transport.packets) == 3 and (tmp_path / "broken/policy.rego").exists()


def test_a_sentence_another_compile_reads_less_strictly_is_asked_about_before_the_bundle_is_written(run_case, tmp_path):
    """Of two compiles the one that allows less is kept. Its rule for one sentence refuses calls the other compile
    allows, which no check of one draft faults. The clause is asked about again with such a call, and its answer
    may let through what the other compile's rule for the sentence lets through, and no more."""
    import threading

    from policyguard.compile import compile_policy

    _, _, _, _, draft = run_case
    source_bytes = (ROOT / "policies/examples/refund-ir/source.md").read_bytes()
    light = json.loads(json.dumps(draft))
    strict = next(rule for rule in draft["rules"] if rule["clause_id"] == "P02")
    over = next(rule for rule in draft["rules"] if rule["clause_id"] == "P03")["when"]
    large = next(rule for rule in draft["rules"] if rule["clause_id"] == "P05")["when"]
    both = {"op": "all", "operands": [strict["when"], over]}
    next(rule for rule in light["rules"] if rule["clause_id"] == "P02")["when"] = both
    answer = lambda when: {"disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "clarification": None,
                           "rules": [{**{key: strict[key] for key in ("rule_id", "kind", "tools", "requirement")}, "when": when}]}

    class Pair:
        name = "fixture"

        def __init__(self, answered):
            self.packets, self.lock, self.answered = [], threading.Lock(), answered

        def send(self, packet, max_tokens):
            with self.lock:
                self.packets.append(packet)
                compiles = sum(1 for sent in self.packets if sent.get("stage") != "clause-follow-up")
            output = self.answered if packet.get("stage") == "clause-follow-up" else draft if compiles < 2 else light
            return json.dumps(output), {"tokens": 10, "cost_microusd": 1}

    config = {**CONFIG, "contract_retries": 2, "follow_ups": 16, "concurrency": 1}
    transport, said = Pair(answer(both)), []
    result = compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "run.sqlite3", tmp_path / "bundle",
                            transport, samples=2, progress=said.append)
    assert "another compile allows a call this draft refuses under 1 sentence(s): P02" in said
    assert result["asked_again"] == ["P02: rewritten"]
    asked = transport.packets[2]["context"]["clause"]
    assert asked["clause_id"] == "P02" and len(asked["problems"]) == 1
    assert asked["problems"][0].startswith("QUESTION stricter-reading: this clause's rule P02 refuses a call of issue_refund with ")
    assert "the other compile wrote: prohibition on issue_refund when (payment.is_original = false) and " in asked["problems"][0]
    report = json.loads((tmp_path / "bundle/consensus.json").read_text())
    assert report["chosen"] == 0 and report["overread"] == ["P02"] and report["disputed"] == []
    delivered = json.loads((tmp_path / "bundle/draft.json").read_text())
    assert next(rule for rule in delivered["rules"] if rule["clause_id"] == "P02")["when"] == both

    # the model stands by its rule: the bundle keeps it
    transport = Pair(answer(strict["when"]))
    compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "stood.sqlite3", tmp_path / "stood", transport, samples=2)
    delivered = json.loads((tmp_path / "stood/draft.json").read_text())
    assert next(rule for rule in delivered["rules"] if rule["clause_id"] == "P02")["when"] == strict["when"]

    # an answer that lets through more than the other compile's rule does is refused, asked once more, and not taken
    transport = Pair(answer({"op": "all", "operands": [strict["when"], over, large]}))
    result = compile_policy(source_bytes, "refund-ir-example", config, tmp_path / "far.sqlite3", tmp_path / "far", transport, samples=2)
    assert result["asked_again"] == ["P02: refused", "P02: refused"] and len(transport.packets) == 4
    assert "which no other compile's rules for the sentence let through" in transport.packets[3]["context"]["why_it_was_not_taken"]
    delivered = json.loads((tmp_path / "far/draft.json").read_text())
    assert next(rule for rule in delivered["rules"] if rule["clause_id"] == "P02")["when"] == strict["when"]


def test_the_measurement_script_scores_what_the_compile_command_delivers(tmp_path, capsys):
    """`scripts.compiler_eval` compiles a grid's policy through the product path and decides the grid's cases."""
    from scripts.compiler_eval import main

    example = ROOT / "policies/examples/refund-ir"
    draft = json.loads((example / "draft.json").read_text(encoding="utf-8"))
    loose = json.loads(json.dumps(draft))
    loose["rules"] = [rule for rule in loose["rules"] if rule["clause_id"] != "P04"]  # no manager for a large refund
    next(clause for clause in loose["clauses"] if clause["clause_id"] == "P04").update(
        disposition="NON_NORMATIVE", affected_tools=[], mechanisms=["NON_NORMATIVE"])
    pilot = json.loads((ROOT / "evaluation/pilot_grid.json").read_text(encoding="utf-8"))
    grid = tmp_path / "grid.json"
    grid.write_text(json.dumps({"document_id": "refund-ir-example", "domain": "refund", "cases": pilot["cases"],
                                "source": "policies/examples/refund-ir/source.md"}), encoding="utf-8")
    config = tmp_path / "model.json"
    config.write_text(json.dumps(CONFIG), encoding="utf-8")

    class Scripted:
        name, answers = "fixture", [loose, draft, draft]

        def send(self, packet, max_tokens):
            return json.dumps(self.answers.pop(0)), {"tokens": 10, "cost_microusd": 1}

    report = main(["--grid", str(grid), "--config", str(config), "--samples", "3", "--out", str(tmp_path / "out")], Scripted())
    assert report == json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    assert report["completed"] == 3 and [entry["database"] for entry in report["compiles"]] == [
        "run.sqlite3", "run.s1.sqlite3", "run.s2.sqlite3"]
    first, second, _ = (entry["score"] for entry in report["compiles"])
    assert second["matched"] == second["of"] == len(pilot["cases"])
    assert first["false_permits"] == 1 and first["missed"][0][1:] == ["REQUIRE", "ALLOW"]
    assert report["delivered"]["matched"] == len(pilot["cases"]) and report["delivered"]["missed"] == []
    assert (tmp_path / "out/bundle/policy.rego").exists()
    printed = capsys.readouterr()
    assert f"delivered    matched {len(pilot['cases'])}/{len(pilot['cases'])} (100.0%)  wrongly allowed 0" in printed.out
    assert "compile 1    matched 9/10 (90.0%)  wrongly allowed 1" in printed.out
    assert "call 1, compile: sent" in printed.err and "bundle written to" in printed.err
    # a bundle that exists is scored with no model call, e.g. after a person answered its open clauses
    again = main(["--grid", str(grid), "--bundle", str(tmp_path / "out/bundle")])
    assert again["delivered"] == report["delivered"] and again["open_clauses"] == [] and again["reference_actions"] is None
    assert f"bundle       matched {len(pilot['cases'])}/{len(pilot['cases'])}" in capsys.readouterr().out
    for wrong in (["--bundle", str(tmp_path / "out/bundle"), "--out", str(tmp_path / "other")], ["--config", str(config)], []):
        with pytest.raises(SystemExit):
            main(["--grid", str(grid), *wrong])


def parted_policy():
    """A refund policy long enough to be compiled in two passages, and the clauses and rules of its draft as a model
    writes them."""
    from policyguard.agents import passages

    example = ROOT / "policies/examples/refund-ir"
    lines = (example / "source.md").read_text(encoding="utf-8").splitlines()
    manners = ["Support agents greet the customer by name, stay polite and never argue with the customer, whatever the "
               "customer says to them during the conversation.",
               "Support agents close every conversation by asking whether anything else is needed, and they thank the "
               "customer for the patience shown while the case was open.",
               "Support agents write a short note on the case after every conversation so that a colleague can pick "
               "it up without asking the customer to repeat anything."]
    text = "\n\n".join(["# Refunds", *lines[:2], manners[0], manners[1], *lines[2:4], manners[2], lines[4]]) + "\n"
    draft = json.loads((example / "draft.json").read_text(encoding="utf-8"))
    clauses = [{**clause, "source": {"quote": clause["source"]["quote"]}} for clause in draft["clauses"]]
    clauses += [{"clause_id": f"M{number}", "source": {"quote": sentence}, "mechanisms": ["NON_NORMATIVE"],
                 "disposition": "NON_NORMATIVE", "affected_tools": [], "scope_known": True, "clarification": None}
                for number, sentence in enumerate(manners)]
    rules = [{key: value for key, value in rule.items() if key != "source"} for rule in draft["rules"]]
    spans = passages(text, 500)
    assert len(spans) == 2 and all(lines[0] not in text[start:end] or number == 0 for number, (start, end) in enumerate(spans))
    part = lambda clause: 1 if clause["source"]["quote"] in text[:spans[0][1]] else 2
    assert {part(clause) for clause in clauses if clause["disposition"] == "SUPPORTED"} == {1, 2}
    return text, clauses, rules, {clause["clause_id"]: f"{part(clause)}.{clause['clause_id']}" for clause in clauses}


def part_answer(packet, clauses, rules):
    """The clauses of the passage a part call asks for, and, from the second call, the first sentence of the policy
    as well, which is not its to compile."""
    part = packet["context"]["part"]
    mine = [clause for clause in clauses if clause["source"]["quote"] in part["text"]]
    mine += [clauses[0]] if part["number"] > 1 else []
    ids = {clause["clause_id"] for clause in mine}
    return {"change_rationale": None, "clauses": mine, "rules": [rule for rule in rules if rule["clause_id"] in ids]}


def test_a_long_policy_is_compiled_in_parts_and_put_together(tmp_path):
    from policyguard.agents import PART_INSTRUCTION
    from policyguard.compile import compile_policy
    from policyguard.models import PolicyDraft, use_domain
    from policyguard.reference import evaluate_reference
    from policyguard.transport import ProviderRefusal

    text, clauses, rules, named = parted_policy()

    class ByPart:
        name = "fixture"

        def __init__(self):
            self.packets = []

        def send(self, packet, max_tokens):
            self.packets.append(packet)
            return json.dumps(part_answer(packet, clauses, rules)), {"tokens": 10, "cost_microusd": 1}

    transport, said = ByPart(), []
    result = compile_policy(text.encode(), "refund-parts", {**CONFIG, "part_characters": 500}, tmp_path / "run.sqlite3",
                            tmp_path / "bundle", transport, samples=2, progress=said.append)
    assert [(packet["context"]["part"]["number"], packet["context"]["part"]["of"]) for packet in transport.packets] == [
        (1, 2), (2, 2), (1, 2), (2, 2)]
    first, second = transport.packets[:2]
    assert first["context"]["input"]["text"] == text and first["context"]["part"]["text"] + second["context"]["part"]["text"] == text
    assert first["instructions"].endswith(PART_INSTRUCTION) and first["output_schema"] == second["output_schema"]
    assert said[:4] == ["call 1, compile part 1 of 2: sent", "call 1, compile part 1 of 2: answered after 0 s, 10 tokens",
                        "call 2, compile part 2 of 2: sent", "call 2, compile part 2 of 2: answered after 0 s, 10 tokens"]
    assert result["completed"] == 2 and result["open_clauses"] == [] and result["findings"] == 0
    source = SourceDocument.from_bytes("refund-parts", text.encode())
    with use_domain("refund"):
        draft = PolicyDraft.model_validate_json((tmp_path / "bundle/draft.json").read_text(encoding="utf-8"))
        assert sorted(rule.rule_id for rule in draft.rules) == sorted(named[rule["rule_id"]] for rule in rules)
        assert sorted(clause.clause_id for clause in draft.clauses) == sorted(named.values()) and len(named) == 8
        assert named["P01"] == "1.P01" and named["P05"] == "2.P05"
        assert all(text[clause.source.start:clause.source.end] == clause.source.quote for clause in draft.clauses)
        pilot = json.loads((ROOT / "evaluation/pilot_grid.json").read_text(encoding="utf-8"))
        assert all(evaluate_reference(draft, source, case["tool"], case["facts"])["kind"] == case["expected"]
                   for case in pilot["cases"])
    import sqlite3
    telemetry = json.loads(sqlite3.connect(tmp_path / "run.sqlite3").execute(
        "SELECT telemetry_json FROM authoring_attempts WHERE agent = 'compiler'").fetchone()[0])
    assert telemetry["parts"] == 2
    # A policy that fits one passage, or `part_characters` 0, is compiled in one call as before.
    whole = ByPart()
    with pytest.raises(KeyError, match="part"):
        compile_policy(text.encode(), "refund-parts", {**CONFIG, "part_characters": 0}, tmp_path / "one.sqlite3",
                       tmp_path / "one", whole, samples=2)
    assert "part" not in whole.packets[0]["context"] and not whole.packets[0]["instructions"].endswith(PART_INSTRUCTION)
    with pytest.raises(ProviderRefusal, match="part_characters is 0 or an integer between 500 and 200000"):
        compile_policy(text.encode(), "refund-parts", {**CONFIG, "part_characters": 40}, tmp_path / "bad.sqlite3",
                       tmp_path / "bad", whole, samples=2)


def test_no_more_model_calls_run_at_once_than_the_provider_file_allows(tmp_path):
    """Three compiles of a policy in two parts each are six calls; `concurrency` 2 lets two of them run at a time."""
    import threading
    import time

    from policyguard.compile import compile_policy

    text, clauses, rules, _ = parted_policy()

    class Counting:
        name = "fixture"

        def __init__(self):
            self.lock, self.running, self.most, self.calls = threading.Lock(), 0, 0, 0

        def send(self, packet, max_tokens):
            with self.lock:
                self.running, self.calls = self.running + 1, self.calls + 1
                self.most = max(self.most, self.running)
            time.sleep(0.05)
            with self.lock:
                self.running -= 1
            return json.dumps(part_answer(packet, clauses, rules)), {"tokens": 10, "cost_microusd": 1}

    transport = Counting()
    result = compile_policy(text.encode(), "refund-parts", {**CONFIG, "part_characters": 500, "concurrency": 2},
                            tmp_path / "run.sqlite3", tmp_path / "bundle", transport, samples=3)
    assert result["completed"] == 3 and transport.calls == 6 and transport.most == 2


def test_a_part_the_provider_lost_is_sent_again_and_one_that_stays_lost_loses_the_answer():
    from policyguard.agents import passages
    from policyguard.transport import ProviderRefusal, _in_parts

    text, clauses, rules, _ = parted_policy()
    source = SourceDocument.from_bytes("refund-parts", text.encode())
    packet = {"instructions": "Compile.", "context": {"input": source.model_dump(mode="json")}}

    class Flaky:
        def __init__(self, failures):
            self.failures, self.asked = list(failures), []

        def send(self, packet, max_tokens):
            number = packet["context"]["part"]["number"]
            self.asked.append(number)
            failure = self.failures.pop(0) if number == 2 and self.failures else None
            if isinstance(failure, Exception):
                raise failure
            return failure or json.dumps(part_answer(packet, clauses, rules)), {"tokens": 10, "cost_microusd": 1}

    transport = Flaky([ProviderRefusal("PROVIDER_UNREACHABLE: TimeoutError"), "not a draft"])
    answer, usage = _in_parts(transport, packet, source, passages(text, 500), 100, 1)
    assert transport.asked == [1, 2, 2, 2] and usage == {"tokens": 30, "cost_microusd": 3}
    assert len(json.loads(answer)["rules"]) == 5
    transport = Flaky(['{"clauses": [], "rules": ["requirement}: null}, {"]}'])
    answer, _ = _in_parts(transport, packet, source, passages(text, 500), 100, 1)
    assert transport.asked == [1, 2, 2] and len(json.loads(answer)["rules"]) == 5, "a rule that is no object is a slip"
    transport = Flaky(["[]", "{}", '{"clauses": 1}'])
    with pytest.raises(ProviderRefusal, match=r"PROVIDER_MALFORMED_RESPONSE: the answer is not a draft \(part 2 of 2\)") as lost:
        _in_parts(transport, packet, source, passages(text, 500), 100, 1)
    assert transport.asked == [1, 2, 2, 2] and lost.value.usage == {"tokens": 40, "cost_microusd": 4}
