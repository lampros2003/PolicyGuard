
import ast
import copy
import hashlib
import json
import tempfile
from pathlib import Path

import pytest

from evaluation import pilot
from policyguard.authoring import AuthoringRuns
from policyguard.models import PolicyDraft, SourceDocument
from policyguard.reference import evaluate_reference
from policyguard.witnesses import development_finding_texts


ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "policies/examples/refund-ir"
GRID = json.loads((ROOT / "evaluation/pilot_grid.json").read_text(encoding="utf-8"))
LABELS = {case["case_id"]: case["expected"] for case in GRID["cases"]}
RESERVATION = {"tokens": 100, "cost_microusd": 10}
USAGE = {"tokens": 60, "cost_microusd": 5}


def _challenge_set(draft):
    spans = {clause["clause_id"]: clause["source"] for clause in draft["clauses"]}
    base = {"action.amount_cents": 3000, "refund.remaining_cents": 60000, "payment.is_original": True,
            "confirmation.valid_for_operation": True, "obligations.pending_count": 0}

    def case(case_id, cumulative, approval, expected, **overrides):
        return {"case_id": case_id, "tool": "issue_refund", "expected": expected,
                "facts": {**base, "refund.cumulative_after_cents": cumulative,
                          "approval.valid_for_operation": approval, **overrides}}

    def hypothesis(hypothesis_id, clause, varied_facts, declared_case, alternative=None):
        return {"hypothesis_id": hypothesis_id, "source": spans[clause], "scope": "FULL_DECISION",
                "assumptions": "All other refund prerequisites hold.", "varied_facts": varied_facts,
                "proposed_case": "A boundary refund case.", "expected_behavior": "Recorded per typed case.",
                "alternative_reading": alternative, "provenance": "MODEL_HYPOTHESIS",
                "cases": [declared_case]}

    return {"hypotheses": [
        hypothesis("h1", "P05", ["refund.cumulative_after_cents"],
                   case("over-limit", 50001, False, "REQUIRE")),
        hypothesis("h2", "P05", ["refund.cumulative_after_cents"],
                   case("equality", 50000, False, "REQUIRE"),
                   alternative="'Exceed' may be read as strictly greater; the boundary reading is unresolved."),
        hypothesis("h3", "P02", ["payment.is_original"],
                   case("wrong-payment", 10000, False, "BLOCK", **{"payment.is_original": False})),
        hypothesis("h4", "P05", ["refund.cumulative_after_cents"],
                   case("mid-band", 55000, False, "REQUIRE")),
    ]}


def _variant(draft, threshold=None, rationale=None):
    variant = copy.deepcopy(draft)
    if threshold is not None:
        rule = next(rule for rule in variant["rules"] if rule["rule_id"] == "P05")
        rule["when"]["right"] = {"literal": threshold}
    variant["change_rationale"] = rationale
    return variant


def _finish(runs, identifier, agent, output, findings=None):
    call = runs.reserve(identifier, agent, RESERVATION, findings)
    result = runs.complete(identifier, call["attempt_id"], json.dumps(output), USAGE)
    return call, result


def _report(runs, identifier, attempt_index):
    return json.loads(runs.inspect(identifier)["attempts"][attempt_index]["regression_json"])


def _arm(runs, identifier, attempt_index, source):
    report = runs.inspect(identifier)
    drafts = [row["artifact_json"] for row in report["attempts"]]
    draft = PolicyDraft.model_validate_json(drafts[attempt_index])
    actual = {case["case_id"]: evaluate_reference(draft, source, case["tool"], case["facts"])["kind"]
              for case in GRID["cases"]}
    config = report["config"]
    return {"manifest": {"model": config["model"], "max_calls": config["max_calls"],
                         "max_tokens": config["max_tokens"], "max_cost_microusd": config["max_cost_microusd"],
                         "source_sha256": config["source"]["sha256"], "treatment": config["treatment"]},
            "base_draft_sha256": hashlib.sha256(drafts[1].encode("utf-8")).hexdigest(),
            "metrics": pilot.score_arm(LABELS, actual)}


@pytest.fixture
def pilot_case():
    source = SourceDocument.from_bytes("refund-ir-example", (EXAMPLE / "source.md").read_bytes())
    draft = json.loads((EXAMPLE / "draft.json").read_text(encoding="utf-8"))
    challenge = _challenge_set(draft)
    c1 = _variant(draft, threshold=60000)
    c2 = _variant(draft, threshold=60000, rationale="Self-review: no change identified.")
    c3 = _variant(draft, rationale="Restore the exact EUR 500 threshold from the source.")
    config = {"source": source.model_dump(), "model": "offline-fixture", "max_calls": 4,
              "max_tokens": 400, "max_cost_microusd": 40}
    with tempfile.TemporaryDirectory(prefix="policyguard-pilot-") as directory:
        runs = AuthoringRuns(Path(directory) / "runs.sqlite3")
        c3_run = runs.create({**config, "treatment": "C3_CHALLENGE"})
        _finish(runs, c3_run, "challenger", challenge)
        assert _finish(runs, c3_run, "compiler", c1)[1]["status"] == "CONTRACT_VALID"
        baseline = _report(runs, c3_run, 1)
        findings = development_finding_texts(baseline["challenge_findings"])
        repair_call, repaired = _finish(runs, c3_run, "repair", c3, findings)
        assert repaired["status"] == "CONTRACT_VALID"
        c2_run = runs.create({**config, "treatment": "C2_SELF_REVIEW"})
        _finish(runs, c2_run, "challenger", challenge)
        assert _finish(runs, c2_run, "compiler", c1)[1]["status"] == "CONTRACT_VALID"
        self_review = ["Self-review of the draft against the source: no change identified."]
        assert _finish(runs, c2_run, "repair", c2, self_review)[1]["status"] == "CONTRACT_VALID"
        arms = {"C1": _arm(runs, c3_run, 1, source), "C2": _arm(runs, c2_run, 2, source),
                "C3": _arm(runs, c3_run, 2, source)}
        yield {"runs": runs, "source": source, "c3_run": c3_run, "c2_run": c2_run,
               "baseline": baseline, "findings": findings, "repair_call": repair_call, "arms": arms}


def test_challenge_cases_are_executed_and_fed_to_the_repair(pilot_case):
    summary = pilot_case["baseline"]["challenge_summary"]
    assert summary["coverage"] == "FULL"
    assert summary["cases"] == 4 and summary["agreements"] == 1
    assert summary["disagreement_count"] == 2
    assert sorted(summary["disagreements"]) == ["mid-band", "over-limit"]
    assert summary["ambiguities"] == ["equality"]
    findings = pilot_case["findings"]
    assert len(findings) == 3 and all("MODEL_DISAGREEMENT" in text for text in findings[:2])
    assert findings[2].startswith("POSSIBLE_DISAGREEMENT equality") and "alternative reading" in findings[2]
    assert pilot_case["repair_call"]["packet"]["context"]["input"]["development_findings"] == findings
    repaired = _report(pilot_case["runs"], pilot_case["c3_run"], 2)
    assert repaired["challenge_summary"]["disagreement_count"] == 0
    assert repaired["disagreement_delta"] == {"new": [], "resolved": ["over-limit", "mid-band"]}
    assert repaired["new_false_permits"] == []


def test_offline_pilot_reports_c3_improvement_over_c2_with_a_shared_base(pilot_case):
    arms = pilot_case["arms"]
    for arm in ("C1", "C2", "C3"):
        assert arms[arm]["metrics"]["total"] == len(LABELS)
        assert arms[arm]["metrics"]["coverage"] == 1.0
    assert len(arms["C1"]["metrics"]["false_permits"]) == 2
    assert arms["C2"]["metrics"]["agreement"] == arms["C1"]["metrics"]["agreement"]
    assert arms["C3"]["metrics"]["agreement"] == 1.0 and arms["C3"]["metrics"]["false_permits"] == []
    comparison = pilot.compare_arms(arms)
    assert comparison["status"] == "IMPROVED" and comparison["shared_base"]
    assert comparison["metrics"]["false_permits"] == {"C2": 2, "C3": 0}
    report = pilot.render_report(arms)
    assert "IMPROVED" in report and "not live inference" in report


def test_the_comparison_refuses_unmatched_arms(pilot_case):
    arms = copy.deepcopy(pilot_case["arms"])
    arms["C3"]["manifest"]["max_tokens"] += 1
    with pytest.raises(ValueError, match="Unmatched arms"):
        pilot.compare_arms(arms)
    arms = copy.deepcopy(pilot_case["arms"])
    arms["C3"]["base_draft_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="share the same base draft"):
        pilot.compare_arms(arms)
    arms = copy.deepcopy(pilot_case["arms"])
    arms["C2"]["manifest"]["treatment"] = "C3_CHALLENGE"
    with pytest.raises(ValueError, match="labeled"):
        pilot.compare_arms(arms)


def test_an_arm_that_decides_nothing_cannot_win(pilot_case):
    arms = copy.deepcopy(pilot_case["arms"])
    arms["C3"]["metrics"] = pilot.score_arm(LABELS, {case_id: "ESCALATE" for case_id in LABELS})
    comparison = pilot.compare_arms(arms)
    assert comparison["status"] == "REGRESSION"
    assert arms["C3"]["metrics"]["false_denials_by_kind"]["ESCALATE"] == 4


def test_scoring_keeps_unscored_cases_in_the_denominator_and_marks_na_rates():
    metrics = pilot.score_arm({"a": "BLOCK", "b": "ALLOW"}, {"a": "ALLOW", "b": None})
    assert metrics["total"] == 2 and metrics["unscored"] == ["b"] and metrics["coverage"] == 0.5
    assert metrics["false_permits"] == ["a"] and metrics["false_permit_rate"] == 1.0
    only_allowed = pilot.score_arm({"b": "ALLOW"}, {"b": "ALLOW"})
    assert only_allowed["false_permit_rate"] is None and only_allowed["denominators"]["restricted"] == 0
    with pytest.raises(ValueError):
        pilot.score_arm({"a": "BLOCK", "b": "ALLOW"}, {"a": "ALLOW"})


def test_pilot_module_stays_scoring_only_and_labels_stay_development_only():
    tree = ast.parse((ROOT / "evaluation/pilot.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert "policyguard" not in imported and "backend" not in imported
    assert GRID["provenance"] == "HAND_AUTHORED_DEVELOPMENT" and GRID["semantic_gold"] is False
    assert len({case["case_id"] for case in GRID["cases"]}) == len(GRID["cases"])
