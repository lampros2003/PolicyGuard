
import json
import operator
from collections.abc import Mapping
from typing import Any, TypedDict

from .agents import validate_draft
from .models import (CALC_LIMIT, Calc, Compare, Constant, Exists, Expression, Junction, Negation, Operand,
                     PolicyDraft, SourceDocument, StrictModel, fact_types)

Facts = Mapping[str, object]
"""Trusted facts for one decision: registered name to value, with None (or no entry) for an unknown one."""


class RuleOutcome(TypedDict):
    rule_id: str
    outcome: str


class ReferenceDecision(TypedDict):
    kind: str
    rules: list[RuleOutcome]


def fact_state(value: object, kind: str) -> str:
    """How the engine holds one fact of type `kind`: 'UNKNOWN' (None), 'KNOWN', or 'ERROR' for a value of another type
    or text that is not valid Unicode (a lone surrogate), which the policy engine cannot hold as it is."""
    if value is None:
        return "UNKNOWN"
    if type(value).__name__ != kind:
        return "ERROR"
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return "ERROR"
    return "KNOWN"


def checked_draft(draft: PolicyDraft, source: SourceDocument) -> tuple[PolicyDraft, set[str]]:
    """The re-validated draft and the tools its unresolved clauses hold: no call of a held tool is allowed until a
    person resolves the clause. A clause that does not say which tools it holds refuses the whole draft."""
    draft = PolicyDraft.model_validate(draft.model_dump(mode="json"))
    unresolved = validate_draft(draft, source)
    clauses = {clause.clause_id: clause for clause in draft.clauses}
    quarantined: set[str] = set()
    for clause_id in unresolved:
        clause = clauses[clause_id]
        if not clause.scope_known or not clause.affected_tools:
            raise ValueError(f"Unresolved clause scope/disposition: {', '.join(unresolved)}. An unresolved clause "
                             "needs scope_known true and non-empty affected_tools, or the whole draft is refused")
        quarantined.update(clause.affected_tools)
    return draft, quarantined


def expression_value(expression: Expression, facts: Facts) -> str:
    """Three-valued truth of one condition: 'TRUE', 'FALSE', 'UNKNOWN' or 'ERROR'."""

    def operand(item: Operand) -> tuple[str, Any]:
        if isinstance(item, Constant):
            return "KNOWN", item.literal
        if isinstance(item, Calc):
            a, left = operand(item.left)
            b, right = operand(item.right)
            if "ERROR" in (a, b):
                return "ERROR", None
            if "UNKNOWN" in (a, b):
                return "UNKNOWN", None
            if type(left) is not int or type(right) is not int or max(abs(left), abs(right)) > CALC_LIMIT:
                return "ERROR", None
            value = {"add": operator.add, "sub": operator.sub, "mul": operator.mul}[item.calc](left, right)
            return ("KNOWN", value) if abs(value) <= CALC_LIMIT else ("ERROR", None)
        value = facts.get(item.fact)
        state = fact_state(value, fact_types()[item.fact])
        return state, value if state == "KNOWN" else None

    if isinstance(expression, Exists):
        return {"KNOWN": "TRUE", "UNKNOWN": "FALSE", "ERROR": "ERROR"}[operand(expression.operand)[0]]
    if isinstance(expression, Compare):
        a, left = operand(expression.left)
        b, right = operand(expression.right)
        if "ERROR" in (a, b):
            return "ERROR"
        if "UNKNOWN" in (a, b):
            return "UNKNOWN"
        comparison: Any = {"eq": operator.eq, "lt": operator.lt, "le": operator.le,
                           "gt": operator.gt, "ge": operator.ge}[expression.op]
        return "TRUE" if comparison(left, right) else "FALSE"
    if isinstance(expression, Negation):
        return {"TRUE": "FALSE", "FALSE": "TRUE", "UNKNOWN": "UNKNOWN", "ERROR": "ERROR"}[
            expression_value(expression.operand, facts)]
    if isinstance(expression, Junction):
        values = [expression_value(child, facts) for child in expression.operands]
        if "ERROR" in values:
            return "ERROR"
        decisive = "FALSE" if expression.op == "all" else "TRUE"
        if decisive in values:
            return decisive
        if "UNKNOWN" in values:
            return "UNKNOWN"
        return "TRUE" if expression.op == "all" else "FALSE"
    raise ValueError("Unsupported expression")


def evaluate_reference(draft: PolicyDraft, source: SourceDocument, tool: str, facts: Facts) -> ReferenceDecision:
    return decide(*checked_draft(draft, source), tool, facts)


def decide(draft: PolicyDraft, quarantined: set[str], tool: str, facts: Facts) -> ReferenceDecision:
    """Decide one tool call with the same rule outcomes and combination order as ir_template.rego.

    For a held tool, what the rules settle stands: a prohibition that applies still blocks and a missing
    prerequisite is still required. A call the rules would allow, or that only the unresolved clause could permit,
    goes to a person."""
    if not isinstance(facts, dict) or set(facts) - fact_types().keys():
        raise ValueError("Facts must use the registered flat vocabulary")
    rows: list[RuleOutcome] = []
    for rule in draft.rules:
        outcome = "IRRELEVANT"
        if tool in rule.tools:
            when = expression_value(rule.when, facts)
            if (when == "UNKNOWN" and rule.requirement is not None
                    and expression_value(rule.requirement, facts) == "TRUE"):
                outcome = "SATISFIED"  # whether or not it applies, what it asks for already holds
            elif when in {"ERROR", "UNKNOWN"}:
                outcome = when
            elif when == "TRUE":
                if rule.kind == "permission":
                    outcome = "PERMIT"
                elif rule.kind == "prohibition":
                    outcome = "BLOCK"
                else:
                    assert rule.requirement is not None  # RuleIR.kind_contract
                    required = expression_value(rule.requirement, facts)
                    outcome = {"TRUE": "SATISFIED", "FALSE": "REQUIRE",
                               "UNKNOWN": "UNKNOWN", "ERROR": "ERROR"}[required]
        rows.append({"rule_id": rule.rule_id, "outcome": outcome})
    outcomes = {row["outcome"] for row in rows}
    held = tool in quarantined
    if "BLOCK" in outcomes:
        kind = "BLOCK"
    elif outcomes & {"UNKNOWN", "ERROR"}:
        kind = "ESCALATE"
    elif "PERMIT" not in outcomes:
        kind = "ESCALATE" if held else "BLOCK"
    elif "REQUIRE" in outcomes:
        kind = "REQUIRE"
    else:
        kind = "ESCALATE" if held else "ALLOW"
    return {"kind": kind, "rules": rows}


SYMBOLS = {"eq": "=", "lt": "<", "le": "≤", "gt": ">", "ge": "≥"}
CALC_SYMBOLS = {"add": "+", "sub": "−", "mul": "×"}


def describe(expression: StrictModel | dict[str, Any] | None) -> str:
    """A condition as one readable line for the review screens."""
    if expression is None:
        return "—"
    if not isinstance(expression, dict):
        expression = expression.model_dump(mode="json")
    op = expression["op"]
    if expression == {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}:
        return "always"
    if op in SYMBOLS:
        def side(operand: dict[str, Any], inner: bool = False) -> str:
            if "calc" in operand:
                text = f"{side(operand['left'], True)} {CALC_SYMBOLS[operand['calc']]} {side(operand['right'], True)}"
                return f"({text})" if inner else text
            return str(operand["fact"]) if "fact" in operand else json.dumps(operand["literal"])
        return f"{side(expression['left'])} {SYMBOLS[op]} {side(expression['right'])}"
    if op == "exists":
        return f"{expression['operand']['fact']} is known"
    if op == "not":
        return f"not ({describe(expression['operand'])})"
    return f" {op.replace('all', 'and').replace('any', 'or')} ".join(f"({describe(child)})" for child in expression["operands"])
