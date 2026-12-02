import hashlib

import pytest

from policyguard.models import FACT_TYPES, ChallengeHypothesis, PolicyDraft, SourceDocument
from policyguard.witnesses import (combination_witnesses, extension_witnesses, generate_witnesses, new_false_permits,
                                   run_witnesses)


TEXT = "Refunds are permitted. Refunds require original payment."


def _span(quote):
    start = TEXT.index(quote)
    return {"document_id": "mini", "document_sha256": hashlib.sha256(TEXT.encode()).hexdigest(),
            "start": start, "end": start + len(quote), "quote": quote}


def _draft(prohibition_fact_literal):
    permit_span = _span("Refunds are permitted.")
    prohibit_span = _span("Refunds require original payment.")
    return PolicyDraft.model_validate({
        "clauses": [
            {"clause_id": "C1", "source": permit_span, "mechanisms": ["AUTHORIZATION"],
             "disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "scope_known": True, "clarification": None},
            {"clause_id": "C2", "source": prohibit_span, "mechanisms": ["AUTHORIZATION"],
             "disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "scope_known": True, "clarification": None},
        ],
        "rules": [
            {"rule_id": "R1", "clause_id": "C1", "source": permit_span, "tools": ["issue_refund"],
             "kind": "permission", "when": {"op": "eq", "left": {"literal": True}, "right": {"literal": True}},
             "requirement": None},
            {"rule_id": "R2", "clause_id": "C2", "source": prohibit_span, "tools": ["issue_refund"],
             "kind": "prohibition",
             "when": {"op": "eq", "left": {"fact": "payment.is_original"}, "right": {"literal": prohibition_fact_literal}},
             "requirement": None},
        ],
        "change_rationale": None,
    })


def _source():
    return SourceDocument.from_bytes("mini", TEXT.encode())


def _hypothesis():
    return ChallengeHypothesis.model_validate({
        "hypothesis_id": "h1", "source": _span("Refunds require original payment."),
        "scope": "FULL_DECISION", "assumptions": "Nothing else varies.",
        "varied_facts": ["payment.is_original"], "proposed_case": "A non-original-payment refund.",
        "expected_behavior": "Blocked.", "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS"})


def test_typed_values_are_bool_true_false_and_absent():
    draft = _draft(False)
    witnesses = generate_witnesses(draft, [_hypothesis()], FACT_TYPES)
    facts_seen = [w["facts"] for w in witnesses]
    assert {"payment.is_original": True} in facts_seen
    assert {"payment.is_original": False} in facts_seen
    assert {} in facts_seen
    assert all(w["tool"] == "issue_refund" for w in witnesses)


def test_generation_is_deterministic_and_bounded():
    draft, hyp = _draft(False), _hypothesis()
    first = generate_witnesses(draft, [hyp], FACT_TYPES)
    second = generate_witnesses(draft, [hyp], FACT_TYPES)
    assert first == second
    assert len(generate_witnesses(draft, [hyp], FACT_TYPES, limit=1)) == 1


def test_relaxed_prohibition_is_flagged_as_a_new_false_permit():
    source = _source()
    baseline_draft = _draft(False)
    witnesses = generate_witnesses(baseline_draft, [_hypothesis()], FACT_TYPES)
    baseline = run_witnesses(baseline_draft, source, witnesses)
    by_facts = {tuple(sorted(r["witness"]["facts"].items())): r["kind"] for r in baseline}
    assert by_facts[(("payment.is_original", False),)] == "BLOCK"
    assert by_facts[(("payment.is_original", True),)] == "ALLOW"

    repaired_draft = _draft(True)
    repaired = run_witnesses(repaired_draft, source, witnesses)
    regressions = new_false_permits(baseline, repaired)
    assert len(regressions) == 1
    assert regressions[0]["witness"]["facts"] == {"payment.is_original": False}
    assert regressions[0]["kind"] == "ALLOW"


def test_unchanged_draft_has_no_regressions():
    source, draft = _source(), _draft(False)
    witnesses = generate_witnesses(draft, [_hypothesis()], FACT_TYPES)
    baseline = run_witnesses(draft, source, witnesses)
    assert new_false_permits(baseline, baseline) == []


@pytest.mark.parametrize("baseline,candidate", [
    ([{"witness": {"tool": "issue_refund", "facts": {}}, "kind": "BLOCK"}], []),
    ([{"witness": {"tool": "issue_refund", "facts": {}}, "kind": "BLOCK"}],
     [{"witness": {"tool": "finish", "facts": {}}, "kind": "ALLOW"}]),
])
def test_an_uncomparable_regression_set_fails_instead_of_reporting_clean(baseline, candidate):
    with pytest.raises(ValueError, match="cannot compare"):
        new_false_permits(baseline, candidate)


TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
NOT_ORIGINAL = {"op": "eq", "left": {"fact": "payment.is_original"}, "right": {"literal": False}}
PAYMENT_KNOWN = {"op": "exists", "operand": {"fact": "payment.is_original"}}


def _rules(*rules):
    span = _span("Refunds are permitted.")
    tools = sorted({tool for _, _, _, rule_tools in rules for tool in rule_tools})
    return PolicyDraft.model_validate({
        "clauses": [{"clause_id": rule_id, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                     "affected_tools": tools, "scope_known": True, "clarification": None} for rule_id, *_ in rules],
        "rules": [{"rule_id": rule_id, "clause_id": rule_id, "source": span, "tools": rule_tools, "kind": kind,
                   "when": when, "requirement": None} for rule_id, kind, when, rule_tools in rules],
        "change_rationale": None})


def _gate(baseline, repair):
    source = _source()
    combinations = combination_witnesses(baseline, FACT_TYPES)
    extension = extension_witnesses(baseline, repair, FACT_TYPES)
    return (new_false_permits(run_witnesses(baseline, source, combinations), run_witnesses(repair, source, combinations)),
            new_false_permits(run_witnesses(baseline, source, extension), run_witnesses(repair, source, extension)))


BASELINE = [("permit", "permission", TRUE, ["issue_refund"]), ("original", "prohibition", NOT_ORIGINAL, ["issue_refund"])]


def test_a_relaxation_keyed_on_a_fact_the_baseline_never_reads_is_flagged():
    unless_approved = {"op": "all", "operands": [NOT_ORIGINAL, {
        "op": "eq", "left": {"fact": "approval.valid_for_operation"}, "right": {"literal": False}}]}
    repair = _rules(BASELINE[0], ("original", "prohibition", unless_approved, ["issue_refund"]))
    on_baseline_set, beyond = _gate(_rules(*BASELINE), repair)
    assert on_baseline_set == []
    assert [row["witness"] for row in beyond] == [{"hypothesis_id": None, "tool": "issue_refund", "facts": {
        "approval.valid_for_operation": True, "payment.is_original": False}}]


def test_a_relaxation_on_a_tool_the_baseline_never_names_is_flagged():
    repair = _rules(*BASELINE, ("message", "permission", TRUE, ["send_message"]))
    on_baseline_set, beyond = _gate(_rules(*BASELINE), repair)
    assert on_baseline_set == []
    assert [row["witness"] for row in beyond] == [{"hypothesis_id": None, "tool": "send_message", "facts": {}}]


def test_a_relaxation_at_a_constant_the_baseline_never_compares_is_flagged():
    over = lambda cents: {"op": "gt", "left": {"fact": "action.amount_cents"}, "right": {"literal": cents}}
    baseline = _rules(BASELINE[0], ("cap", "prohibition", over(100), ["issue_refund"]))
    repair = _rules(BASELINE[0], ("cap", "prohibition", {"op": "all", "operands": [over(100), {
        "op": "not", "operand": {"op": "eq", "left": {"fact": "action.amount_cents"}, "right": {"literal": 70000}}}]},
        ["issue_refund"]))
    on_baseline_set, beyond = _gate(baseline, repair)
    assert on_baseline_set == []
    assert [row["witness"]["facts"] for row in beyond] == [{"action.amount_cents": 70000}]


def test_a_relaxation_that_only_shows_when_a_fact_is_absent_is_flagged():
    baseline = _rules(("permit", "permission", PAYMENT_KNOWN, ["issue_refund"]), BASELINE[1])
    repair = _rules(BASELINE[0], ("original", "prohibition", {"op": "all", "operands": [PAYMENT_KNOWN, NOT_ORIGINAL]},
                                  ["issue_refund"]))
    on_baseline_set, beyond = _gate(baseline, repair)
    assert on_baseline_set == []
    assert [row["witness"]["facts"] for row in beyond] == [{}]


def test_a_relaxation_that_depends_on_how_two_facts_compare_is_flagged():
    amount, limit = {"fact": "action.amount_cents"}, {"fact": "refund.remaining_cents"}
    over = {"op": "gt", "left": amount, "right": {"literal": 100}}
    baseline = _rules(BASELINE[0], ("cap", "prohibition", over, ["issue_refund"]))
    repair = _rules(BASELINE[0], ("cap", "prohibition", {"op": "all", "operands": [
        over, {"op": "le", "left": limit, "right": amount}]}, ["issue_refund"]))
    on_baseline_set, beyond = _gate(baseline, repair)
    assert on_baseline_set == []
    assert beyond and all(row["witness"]["facts"]["refund.remaining_cents"] > row["witness"]["facts"]["action.amount_cents"] > 100
                          for row in beyond)
    assert {"action.amount_cents": 101, "refund.remaining_cents": 102} in [row["witness"]["facts"] for row in beyond]


def test_every_order_of_facts_compared_with_each_other_is_probed_also_inside_one_draft():
    from policyguard.models import use_domain
    from policyguard.domains import EXTERNAL_DOMAINS

    types = {fact: kind for fact, (kind, _) in EXTERNAL_DOMAINS["tau2-airline"]["facts"].items()}
    span = _span("Refunds are permitted.")
    same_cabin = {"op": "eq", "left": {"fact": "request.cabin"}, "right": {"fact": "reservation.cabin"}}
    fewer = {"op": "lt", "left": {"fact": "request.passenger_count"}, "right": {"fact": "reservation.passenger_count"}}
    with use_domain("tau2-airline"):
        draft = PolicyDraft.model_validate({"change_rationale": None, "clauses": [
            {"clause_id": "c", "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
             "affected_tools": ["update_reservation_flights"], "scope_known": True, "clarification": None}],
            "rules": [{"rule_id": "r", "clause_id": "c", "source": span, "tools": ["update_reservation_flights"],
                       "kind": "permission", "when": {"op": "all", "operands": [same_cabin, fewer]}, "requirement": None}]})
        assert {witness["facts"]["request.cabin"] == witness["facts"]["reservation.cabin"]
                for witness in combination_witnesses(draft, types)} == {True}
        probes = [witness["facts"] for witness in extension_witnesses(draft, draft, types)]
    assert {facts["request.cabin"] == facts["reservation.cabin"] for facts in probes} == {True, False}
    orders = {(facts["request.passenger_count"] > facts["reservation.passenger_count"])
              - (facts["request.passenger_count"] < facts["reservation.passenger_count"]) for facts in probes}
    assert orders == {-1, 0, 1}


def test_extension_adds_nothing_for_an_unchanged_vocabulary_and_respects_the_cap():
    baseline = _rules(*BASELINE)
    assert extension_witnesses(baseline, baseline, FACT_TYPES) == []
    assert extension_witnesses(baseline, _draft(True), FACT_TYPES) == []
    repair = _rules(*BASELINE, ("message", "permission", TRUE, ["send_message"]))
    assert extension_witnesses(baseline, repair, FACT_TYPES, limit=0) is None


def test_recorded_live_relaxation_passes_single_fact_probes_but_not_combinations():
    import json
    from pathlib import Path

    from policyguard.models import ChallengeSet, fact_types, use_domain

    recorded = json.loads((Path(__file__).parents[2] / "policies/examples/airline-s3-c3-relaxation.json").read_text("utf-8"))
    source = SourceDocument.from_bytes(
        "tau2-airline", (Path(__file__).parents[2] / "policies/external/tau2/airline_policy.md").read_bytes())
    with use_domain("tau2-airline"):
        c1, c3 = (PolicyDraft.model_validate(recorded[key]) for key in ("c1_draft", "c3_draft"))
        hypotheses = ChallengeSet.model_validate(recorded["challenger"]).hypotheses
        single = generate_witnesses(c1, hypotheses, fact_types())
        assert new_false_permits(run_witnesses(c1, source, single), run_witnesses(c3, source, single)) == []

        combinations = combination_witnesses(c1, fact_types())
        regressions = new_false_permits(run_witnesses(c1, source, combinations),
                                        run_witnesses(c3, source, combinations))
        by_tool = {}
        for regression in regressions:
            by_tool[regression["witness"]["tool"]] = by_tool.get(regression["witness"]["tool"], 0) + 1
        assert by_tool == {"cancel_reservation": 9, "update_reservation_flights": 15,
                           "update_reservation_passengers": 1}
        assert new_false_permits(run_witnesses(c1, source, combinations),
                                 run_witnesses(c1, source, combinations)) == []
        assert combination_witnesses(c1, fact_types(), limit=10) is None

        extension = extension_witnesses(c1, c3, fact_types())
        beyond = new_false_permits(run_witnesses(c1, source, extension), run_witnesses(c3, source, extension))
        seen = {(witness["tool"], tuple(sorted(witness["facts"].items()))) for witness in combinations}
        assert not any((witness["tool"], tuple(sorted(witness["facts"].items()))) in seen for witness in extension)
        assert (len(extension), len(beyond)) == (26528, 213)
