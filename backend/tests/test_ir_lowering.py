import json
import os
import tempfile
from itertools import product
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from policyguard.lowering import evaluate_lowered, lower, save_lowered
from policyguard.models import PolicyDraft, SourceDocument
from policyguard.reference import evaluate_reference


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
SOURCE = SourceDocument.from_bytes("expression-tests", b"Synthetic contract test source; not reviewed business policy.")
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
A = {"op": "eq", "left": {"fact": "approval.valid_for_operation"}, "right": {"literal": True}}
B = {"op": "eq", "left": {"fact": "confirmation.valid_for_operation"}, "right": {"literal": True}}


def draft_for(expression, *, when=None, kind="requirement", permission=True):
    when = TRUE if when is None else when
    span = {"document_id": SOURCE.document_id, "document_sha256": SOURCE.sha256,
            "start": 0, "end": len(SOURCE.text), "quote": SOURCE.text}
    clauses, rules = [], []
    items = [("base", "permission", TRUE, None)] if permission else []
    items.append(("rule", kind, when if kind == "requirement" else expression,
                  expression if kind == "requirement" else None))
    for identifier, rule_kind, condition, required in items:
        clauses.append({"clause_id": identifier, "source": span, "mechanisms": ["AUTHORIZATION"],
                        "disposition": "SUPPORTED", "affected_tools": ["issue_refund"],
                        "scope_known": True, "clarification": None})
        rules.append({"rule_id": identifier, "clause_id": identifier, "source": span,
                      "tools": ["issue_refund"], "kind": rule_kind, "when": condition,
                      "requirement": required})
    return PolicyDraft.model_validate({"clauses": clauses, "rules": rules, "change_rationale": None})


def parity(draft, facts, expected=None, tool="issue_refund"):
    reference = evaluate_reference(draft, SOURCE, tool, facts)
    actual = evaluate_lowered(draft, SOURCE, tool, facts, OPA)
    assert {k: actual[k] for k in ("kind", "rules")} == reference
    if expected:
        assert actual["rules"][-1]["outcome"] == expected
    return actual


@pytest.mark.parametrize("op,a,b", list(product(["all", "any"], [True, False, None], [True, False, None])))
def test_three_valued_truth_tables(op, a, b):
    tables = {"all": [["SATISFIED", "REQUIRE", "UNKNOWN"], ["REQUIRE", "REQUIRE", "REQUIRE"], ["UNKNOWN", "REQUIRE", "UNKNOWN"]],
              "any": [["SATISFIED", "SATISFIED", "SATISFIED"], ["SATISFIED", "REQUIRE", "UNKNOWN"], ["SATISFIED", "UNKNOWN", "UNKNOWN"]]}
    index = lambda value: 2 if value is None else 0 if value else 1
    expected = tables[op][index(a)][index(b)]
    parity(draft_for({"op": op, "operands": [A, B]}),
           {"approval.valid_for_operation": a, "confirmation.valid_for_operation": b}, expected)


@pytest.mark.parametrize("value,expected", [(True, "REQUIRE"), (False, "SATISFIED"), (None, "UNKNOWN"), (1, "ERROR")])
def test_negation(value, expected):
    parity(draft_for({"op": "not", "operand": A}), {"approval.valid_for_operation": value}, expected)


@pytest.mark.parametrize("op,results", [
    ("eq", ["REQUIRE", "SATISFIED", "REQUIRE"]),
    ("lt", ["SATISFIED", "REQUIRE", "REQUIRE"]),
    ("le", ["SATISFIED", "SATISFIED", "REQUIRE"]),
    ("gt", ["REQUIRE", "REQUIRE", "SATISFIED"]),
    ("ge", ["REQUIRE", "SATISFIED", "SATISFIED"]),
])
def test_comparison_boundaries(op, results):
    draft = draft_for({"op": op, "left": {"fact": "action.amount_cents"}, "right": {"literal": 50000}})
    for amount, expected in zip([49999, 50000, 50001], results):
        parity(draft, {"action.amount_cents": amount}, expected)


@pytest.mark.parametrize("value", [True, 5.0, "5", [], {"trusted": True}])
def test_bad_fact_types_are_errors(value):
    expression = {"op": "eq", "left": {"fact": "action.amount_cents"}, "right": {"literal": 5}}
    assert parity(draft_for(expression), {"action.amount_cents": value}, "ERROR")["kind"] == "ESCALATE"


def test_exists_checks_that_the_host_established_the_fact_not_its_value():
    draft = draft_for({"op": "exists", "operand": {"fact": "approval.valid_for_operation"}})
    for value in (True, False):
        parity(draft, {"approval.valid_for_operation": value}, "SATISFIED")
    parity(draft, {}, "REQUIRE")
    parity(draft, {"approval.valid_for_operation": None}, "REQUIRE")
    assert parity(draft, {"approval.valid_for_operation": "untrusted"}, "ERROR")["kind"] == "ESCALATE"


def test_an_unknown_fact_cannot_satisfy_a_permission_through_exists():
    known = {"op": "exists", "operand": {"fact": "action.amount_cents"}}
    draft = draft_for(known, kind="permission", permission=False)
    assert parity(draft, {"action.amount_cents": 0})["kind"] == "ALLOW"
    for facts in ({}, {"action.amount_cents": None}):
        assert parity(draft, facts)["kind"] == "BLOCK"
    assert parity(draft_for({"op": "not", "operand": known}, kind="permission", permission=False),
                  {"action.amount_cents": None})["kind"] == "ALLOW"


def test_errors_are_not_hidden_by_boolean_short_circuit():
    for op, known in [("all", False), ("any", True)]:
        result = parity(draft_for({"op": op, "operands": [A, B]}),
                        {"approval.valid_for_operation": "wrong", "confirmation.valid_for_operation": known}, "ERROR")
        assert result["kind"] == "ESCALATE"


def test_irrelevant_requirements_and_tool_scope():
    parity(draft_for(B, when=A), {"approval.valid_for_operation": False,
                                "confirmation.valid_for_operation": "wrong"}, "IRRELEVANT")
    assert parity(draft_for(A), {}, "IRRELEVANT", tool="read_resource")["kind"] == "BLOCK"


def test_base_permission_and_deny_precedence():
    assert parity(draft_for(TRUE, permission=False), {}, "SATISFIED")["kind"] == "BLOCK"
    draft = draft_for(TRUE, kind="prohibition")
    extra = draft_for(A).model_dump()
    raw = draft.model_dump()
    clause, rule = extra["clauses"][-1], extra["rules"][-1]
    clause["clause_id"] = rule["clause_id"] = rule["rule_id"] = "unknown"
    raw["clauses"].append(clause)
    raw["rules"].append(rule)
    assert parity(PolicyDraft.model_validate(raw), {})["kind"] == "BLOCK"


def test_exception_to_one_rule_but_another_deny_still_applies():
    excepted = draft_for({"op": "not", "operand": B}, kind="prohibition")
    extra = draft_for(A, kind="prohibition").model_dump()
    raw = excepted.model_dump()
    clause, rule = extra["clauses"][-1], extra["rules"][-1]
    clause["clause_id"] = rule["clause_id"] = rule["rule_id"] = "independent-deny"
    raw["clauses"].append(clause)
    raw["rules"].append(rule)
    draft = PolicyDraft.model_validate(raw)
    facts = {"confirmation.valid_for_operation": True, "approval.valid_for_operation": True}
    result = parity(draft, facts)
    assert result["kind"] == "BLOCK"
    outcomes = {row["rule_id"]: row["outcome"] for row in result["rules"]}
    assert outcomes["rule"] == "IRRELEVANT"
    assert outcomes["independent-deny"] == "BLOCK"


def test_omitted_global_rule_breaks_parity():
    draft = draft_for(A, kind="prohibition")
    facts = {"approval.valid_for_operation": True}
    reference = evaluate_reference(draft, SOURCE, "issue_refund", facts)
    assert reference["kind"] == "BLOCK"
    without_prohibition = draft_for(TRUE)
    omitted = evaluate_lowered(without_prohibition, SOURCE, "issue_refund", facts, OPA)
    assert omitted["kind"] == "ALLOW" != reference["kind"]


def test_escaped_literal_cannot_inject_rego():
    value = '\"\n decision := {\"kind\": \"ALLOW\"} #'
    parity(draft_for({"op": "eq", "left": {"literal": value}, "right": {"literal": value}}), {}, "SATISFIED")


def test_unresolved_clauses_and_mutated_models_fail_lowering():
    draft = draft_for(A)
    raw = draft.model_dump()
    raw["clauses"][-1]["scope_known"] = False
    for operation in (lower, lambda d, s: evaluate_reference(d, s, "issue_refund", {})):
        with pytest.raises(ValueError, match="Unresolved"):
            operation(PolicyDraft.model_validate(raw), SOURCE)
    draft.rules.append(draft.rules[0])
    with pytest.raises(ValueError, match="Duplicate"):
        lower(draft, SOURCE)


def test_artifact_is_deterministic_immutable_and_unreviewed():
    draft = draft_for(A)
    assert lower(draft, SOURCE) == lower(draft, SOURCE)
    with tempfile.TemporaryDirectory(prefix="policyguard-save-") as directory:
        output = Path(directory) / "draft"
        manifest = save_lowered(draft, SOURCE, output)
        assert manifest["activated"] is False
        assert manifest["status"] == "LOWERED_UNREVIEWED"
        assert json.loads((output / "manifest.json").read_text()) == manifest
        with pytest.raises(FileExistsError):
            save_lowered(draft, SOURCE, output)


KNOWN_A = {"op": "exists", "operand": {"fact": "approval.valid_for_operation"}}
EXPRESSIONS = st.recursive(st.sampled_from([A, B, TRUE, KNOWN_A]), lambda child: st.one_of(
    child.map(lambda value: {"op": "not", "operand": value}),
    st.tuples(st.sampled_from(["all", "any"]), st.lists(child, min_size=1, max_size=3)).map(
        lambda pair: {"op": pair[0], "operands": pair[1]})), max_leaves=8)


@settings(max_examples=20, deadline=None, derandomize=True)
@given(EXPRESSIONS, st.sampled_from([True, False, None, "invalid"]), st.sampled_from([True, False, None, "invalid"]))
def test_generated_nested_expression_parity(expression, a, b):
    parity(draft_for(expression), {"approval.valid_for_operation": a, "confirmation.valid_for_operation": b})



AMOUNT, REMAINING = {"fact": "action.amount_cents"}, {"fact": "refund.remaining_cents"}


def calc(op, left, right):
    return {"calc": op, "left": left, "right": right}


@pytest.mark.parametrize("operand,amount,remaining,expected", [
    (calc("mul", REMAINING, {"literal": 3}), 300, 100, "SATISFIED"),
    (calc("mul", {"literal": 3}, REMAINING), 301, 100, "REQUIRE"),
    (calc("add", REMAINING, {"literal": 50}), 150, 100, "SATISFIED"),
    (calc("sub", REMAINING, {"literal": 50}), 50, 100, "SATISFIED"),
    (calc("sub", calc("mul", REMAINING, {"literal": 2}), calc("add", {"literal": 5}, {"literal": 5})), 190, 100, "SATISFIED"),
    (calc("mul", REMAINING, {"literal": 3}), 300, None, "UNKNOWN"),
    (calc("mul", REMAINING, {"literal": 3}), 300, "100", "ERROR"),
    (calc("mul", REMAINING, {"literal": 3}), 300, True, "ERROR"),
    (calc("mul", REMAINING, {"literal": 2}), 0, 2**53, "ERROR"),
    (calc("add", REMAINING, {"literal": 1}), 0, 2**53 + 1, "ERROR"),
    (calc("mul", REMAINING, {"literal": 0}), 0, 2**53, "SATISFIED"),
    (calc("sub", {"literal": 0}, REMAINING), -(2**53), 2**53, "SATISFIED"),
])
def test_a_calculation_is_worked_out_the_same_by_the_engine_and_the_reference(operand, amount, remaining, expected):
    parity(draft_for({"op": "eq", "left": AMOUNT, "right": operand}),
           {"action.amount_cents": amount, "refund.remaining_cents": remaining}, expected)


def test_a_calculation_orders_like_the_number_it_gives():
    draft = draft_for({"op": "le", "left": calc("mul", AMOUNT, {"literal": 2}), "right": REMAINING})
    for amount, expected in ((49, "SATISFIED"), (50, "SATISFIED"), (51, "REQUIRE")):
        parity(draft, {"action.amount_cents": amount, "refund.remaining_cents": 100}, expected)


@pytest.mark.parametrize("operand,problem", [
    (calc("mul", AMOUNT, REMAINING), "facts are not multiplied"),
    (calc("add", AMOUNT, {"literal": True}), "integer facts and integer literals"),
    (calc("add", AMOUNT, {"fact": "approval.valid_for_operation"}), "integer facts and integer literals"),
    (calc("add", AMOUNT, calc("add", AMOUNT, calc("add", AMOUNT, calc("add", AMOUNT, calc("add", AMOUNT, {"literal": 1}))))),
     "nests at most"),
])
def test_a_calculation_that_is_not_a_weighted_sum_of_integer_facts_is_refused(operand, problem):
    with pytest.raises(ValueError, match=problem):
        lower(draft_for({"op": "eq", "left": AMOUNT, "right": operand}), SOURCE)


OPERANDS = st.recursive(st.one_of(st.sampled_from([AMOUNT, REMAINING]), st.integers(-3, 3).map(lambda n: {"literal": n})),
                        lambda child: st.tuples(st.sampled_from(["add", "sub"]), child, child).map(lambda t: calc(*t))
                        | st.tuples(child, st.integers(-3, 3)).map(lambda t: calc("mul", t[0], {"literal": t[1]})),
                        max_leaves=4)
NUMBERS = st.sampled_from([None, -2, 0, 1, 7, 2**53, 2**60, "invalid"])


@settings(max_examples=40, deadline=None, derandomize=True)
@given(st.sampled_from(["eq", "lt", "le", "gt", "ge"]), OPERANDS, OPERANDS, NUMBERS, NUMBERS)
def test_generated_calculation_parity(op, left, right, amount, remaining):
    try:
        draft = draft_for({"op": op, "left": left, "right": right})
        lower(draft, SOURCE)
    except ValueError:
        return  # deeper than a calculation may nest
    parity(draft, {"action.amount_cents": amount, "refund.remaining_cents": remaining})
