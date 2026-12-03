
import itertools
import json
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .models import (Calc, ChallengeHypothesis, Compare, Constant, Exists, Expression, Fact, Junction, Negation,
                     PolicyDraft, SourceDocument, linear, operand_facts)
from .reference import checked_draft, decide, evaluate_reference

Witness = dict[str, Any]
"""One probe input: {"hypothesis_id": str | None, "tool": str, "facts": {name: value}}."""
Result = dict[str, Any]
"""{"witness": Witness, "kind": decision kind}"""

MAX_WITNESSES = 40
MAX_COMBINATIONS = 200_000


def _constants(draft: PolicyDraft, fact_name: str, kind: type = int) -> set[Any]:
    found: set[Any] = set()

    def walk(node: Expression) -> None:
        if isinstance(node, Compare):
            sides = (node.left, node.right)
            if any(isinstance(side, Fact) and side.fact == fact_name for side in sides):
                for side in sides:
                    if isinstance(side, Constant) and type(side.literal) is kind:
                        found.add(side.literal)
        elif isinstance(node, Junction):
            for child in node.operands:
                walk(child)
        elif isinstance(node, Negation):
            walk(node.operand)

    for rule in draft.rules:
        walk(rule.when)
        if rule.requirement is not None:
            walk(rule.requirement)
    return found


def _rule_facts(draft: PolicyDraft, tool: str) -> list[str]:
    found: set[str] = set()

    def walk(node: Expression) -> None:
        if isinstance(node, Compare):
            found.update(fact for side in (node.left, node.right) for fact in operand_facts(side))
        elif isinstance(node, Exists):
            found.add(node.operand.fact)
        elif isinstance(node, Junction):
            for child in node.operands:
                walk(child)
        elif isinstance(node, Negation):
            walk(node.operand)

    for rule in draft.rules:
        if tool in rule.tools:
            walk(rule.when)
            if rule.requirement is not None:
                walk(rule.requirement)
    return sorted(found)


def typed_values(draft: PolicyDraft, fact_name: str, fact_types: Mapping[str, str]) -> list[Any]:
    """Boundary values for one fact: both booleans, each named string and one unnamed, each compared integer ±1; then None."""
    if fact_types[fact_name] == "bool":
        return [True, False, None]
    if fact_types[fact_name] == "str":
        return sorted(_constants(draft, fact_name, str)) + ["unlisted-value", None]
    values = {0}
    for threshold in _constants(draft, fact_name) or {0}:
        values.update((threshold - 1, threshold, threshold + 1))
    return sorted(values) + [None]


def generate_witnesses(draft: PolicyDraft, hypotheses: Iterable[ChallengeHypothesis], fact_types: Mapping[str, str],
                       limit: int = MAX_WITNESSES) -> list[Witness]:
    tools = sorted({tool for rule in draft.rules for tool in rule.tools})
    ordered: list[Witness] = []
    seen: set[str] = set()
    for hypothesis in hypotheses:
        for fact_name in hypothesis.varied_facts:
            if fact_name not in fact_types:
                continue
            for value in typed_values(draft, fact_name, fact_types):
                facts = {} if value is None else {fact_name: value}
                for tool in tools:
                    witness = {"hypothesis_id": hypothesis.hypothesis_id, "tool": tool, "facts": facts}
                    key = json.dumps(witness, sort_keys=True)
                    if key not in seen:
                        seen.add(key)
                        ordered.append(witness)
    return ordered[:limit]


def combination_witnesses(draft: PolicyDraft, fact_types: Mapping[str, str],
                          limit: int = MAX_COMBINATIONS) -> list[Witness] | None:
    """Per tool, every combination of the boundary values of the facts its rules read; None above `limit`."""
    witnesses: list[Witness] = []
    for tool in sorted({tool for rule in draft.rules for tool in rule.tools}):
        names = _rule_facts(draft, tool)
        values = [[value for value in typed_values(draft, name, fact_types) if value is not None]
                  for name in names]
        for combination in itertools.product(*values):
            if len(witnesses) >= limit:
                return None
            witnesses.append({"hypothesis_id": None, "tool": tool, "facts": dict(zip(names, combination))})
    return witnesses


def _exists_facts(draft: PolicyDraft) -> set[str]:
    found: set[str] = set()

    def walk(node: Expression) -> None:
        if isinstance(node, Exists):
            found.add(node.operand.fact)
        elif isinstance(node, Junction):
            for child in node.operands:
                walk(child)
        elif isinstance(node, Negation):
            walk(node.operand)

    for rule in draft.rules:
        walk(rule.when)
        if rule.requirement is not None:
            walk(rule.requirement)
    return found


def _linked_facts(drafts: Sequence[PolicyDraft]) -> dict[str, frozenset[str]]:
    """Facts that some rule compares with each other, each mapped to its whole group (transitively)."""
    group: dict[str, set[str]] = {}

    def walk(node: Expression) -> None:
        if isinstance(node, Compare):
            if isinstance(node.left, Fact) and isinstance(node.right, Fact):
                merged = group.get(node.left.fact, {node.left.fact}) | group.get(node.right.fact, {node.right.fact})
                for fact in merged:
                    group[fact] = merged
        elif isinstance(node, Junction):
            for child in node.operands:
                walk(child)
        elif isinstance(node, Negation):
            walk(node.operand)

    for draft in drafts:
        for rule in draft.rules:
            walk(rule.when)
            if rule.requirement is not None:
                walk(rule.requirement)
    return {fact: frozenset(members) for fact, members in group.items()}


def _linked_values(drafts: Sequence[PolicyDraft], members: frozenset[str], kind: str) -> set[Any]:
    """Values that realise every ordering among facts compared with each other, around every boundary of the group.

    A comparison between two facts depends on their order, not on either one's own thresholds, so each fact of a
    group of n takes every constant of the group (and 0) with n values on each side: enough room for all n facts to
    be distinct inside any region. Strings get the group's named values and two unnamed ones, to be equal or not.
    """
    if kind == "int":
        constants = {0} | {value for draft in drafts for fact in members for value in _constants(draft, fact)}
        return {constant + offset for constant in constants for offset in range(-len(members), len(members) + 1)}
    if kind == "str":
        named = {value for draft in drafts for fact in members for value in _constants(draft, fact, str)}
        return named | {"unlisted-value", "other-unlisted-value"}
    return set()


MAX_CALCULATED = 400
"""Combinations of the other facts' values a calculation is worked out for, per fact of the comparison."""

Line = tuple[dict[str, int], int, bool]
"""A comparison with a calculation as `weights · facts + constant` against 0, and whether it asks for equality."""


def _calculations(drafts: Sequence[PolicyDraft], tool: str) -> list[Line]:
    """Every comparison with a calculation in a rule for the tool."""
    found: list[Line] = []

    def walk(node: Expression) -> None:
        if isinstance(node, Compare):
            if isinstance(node.left, Calc) or isinstance(node.right, Calc):
                left, right = linear(node.left), linear(node.right)
                if left is not None and right is not None:
                    weights = {fact: left[0].get(fact, 0) - right[0].get(fact, 0) for fact in {*left[0], *right[0]}}
                    line = ({fact: weight for fact, weight in weights.items() if weight}, left[1] - right[1], node.op == "eq")
                    if line[0] and line not in found:
                        found.append(line)
        elif isinstance(node, Junction):
            for child in node.operands:
                walk(child)
        elif isinstance(node, Negation):
            walk(node.operand)

    for draft in drafts:
        for rule in draft.rules:
            if tool in rule.tools:
                walk(rule.when)
                if rule.requirement is not None:
                    walk(rule.requirement)
    return found


def _calculated_values(lines: Sequence[Line], values: Mapping[str, set[Any]]) -> dict[str, set[int]]:
    """Per fact of a comparison with a calculation: the value at which the two sides meet, for every combination of
    the values the comparison's other facts take, and for an ordering the whole numbers on either side of it. So for
    `amount = 100 × count` the plan holds the right amount for each of its counts (the right amount for one count is
    a wrong one for the others), and for `amount ≤ 100 × count` also one less and one more."""
    found: dict[str, set[int]] = {}
    for weights, constant, exact in lines:
        for fact, weight in weights.items():
            others = sorted(set(weights) - {fact})
            choices = [sorted(values.get(other, {0}), key=lambda value: (abs(value), value)) for other in others]
            for combination in itertools.islice(itertools.product(*choices), MAX_CALCULATED):
                rest = constant + sum(weights[other] * value for other, value in zip(others, combination))
                meet, beside = divmod(-rest, weight)
                if exact:
                    met = set() if beside else {meet}
                else:
                    met = {meet, meet + 1} if beside else {meet - 1, meet, meet + 1}
                found.setdefault(fact, set()).update(met)
    return found


def joint_plan(drafts: Sequence[PolicyDraft], fact_types: Mapping[str, str]) -> list[tuple[str, list[str], list[list[Any]]]]:
    """Per tool of any of the drafts: the facts any of them reads for it and, per fact, every value needed to tell
    the drafts apart: each draft's own boundary values, the values that order facts compared with each other in
    every way, the values at which a calculation meets what it is compared with, and "absent" (None) for a fact some
    draft tests with `exists`, the only operator that is definite on an unknown fact."""
    absent = set().union(*(_exists_facts(draft) for draft in drafts))
    linked = _linked_facts(drafts)
    plan = []
    for tool in sorted({tool for draft in drafts for rule in draft.rules for tool in rule.tools}):
        names = sorted({name for draft in drafts for name in _rule_facts(draft, tool)})
        own = {name: {value for draft in drafts for value in typed_values(draft, name, fact_types) if value is not None}
               | (_linked_values(drafts, linked[name], fact_types[name]) if name in linked else set()) for name in names}
        met = _calculated_values(_calculations(drafts, tool), own)
        values = [sorted(own[name] | met.get(name, set())) + ([None] if name in absent else []) for name in names]
        plan.append((tool, names, values))
    return plan


def extension_witnesses(baseline: PolicyDraft, candidate: PolicyDraft, fact_types: Mapping[str, str],
                        limit: int = MAX_COMBINATIONS) -> list[Witness] | None:
    """Inputs that only the pair (baseline, candidate) distinguishes and `combination_witnesses(baseline)` omits.

    The baseline's own combination set is built from the tools, facts and constants the baseline mentions, so a
    repair that keys a new permission on a fact, a constant or a tool the baseline never names is invisible to it,
    and so is one that depends on how two facts compare. This is the rest of the product over both drafts
    (`joint_plan`). Returns None when that exceeds `limit`.
    """
    base_tools = {tool for rule in baseline.rules for tool in rule.tools}
    plans: list[tuple[str, list[str], list[list[Any]], list[set[Any]], bool]] = []
    total = 0
    for tool, names, values in joint_plan((baseline, candidate), fact_types):
        base_names = _rule_facts(baseline, tool) if tool in base_tools else None
        base_values = [{value for value in typed_values(baseline, name, fact_types) if value is not None}
                       for name in names]
        covered = names == base_names
        size = 1
        for options in values:
            size *= len(options)
        already = 1
        for known in base_values:
            already *= len(known)
        total += size - (already if covered else 0)
        if total > limit:
            return None
        plans.append((tool, names, values, base_values, covered))
    witnesses: list[Witness] = []
    for tool, names, values, base_values, covered in plans:
        for combination in itertools.product(*values):
            if covered and all(value in known for value, known in zip(combination, base_values)):
                continue
            witnesses.append({"hypothesis_id": None, "tool": tool,
                              "facts": {name: value for name, value in zip(names, combination) if value is not None}})
    return witnesses


def run_witnesses(draft: PolicyDraft, source: SourceDocument, witnesses: Iterable[Witness]) -> list[Result]:
    checked, quarantined = checked_draft(draft, source)
    return [{"witness": witness, "kind": decide(checked, quarantined, witness["tool"], witness["facts"])["kind"]}
            for witness in witnesses]


def new_false_permits(baseline_results: Sequence[Result], new_results: Sequence[Result]) -> list[Result]:
    """Results the candidate ALLOWs where the baseline did not; the two sets must be over the same witnesses."""
    if len(baseline_results) != len(new_results):
        raise ValueError(f"Regression sets differ in size ({len(baseline_results)} baseline, "
                         f"{len(new_results)} candidate); the gate cannot compare them")
    regressions = []
    for baseline, new in zip(baseline_results, new_results):
        if baseline["witness"] != new["witness"]:
            raise ValueError("Regression sets are misaligned; the gate cannot compare them")
        if baseline["kind"] != "ALLOW" and new["kind"] == "ALLOW":
            regressions.append(new)
    return regressions


def declared_challenge_cases(hypotheses: Iterable[ChallengeHypothesis]) -> list[dict[str, Any]]:
    cases = []
    for hypothesis in hypotheses:
        for case in hypothesis.cases or []:
            cases.append({"hypothesis_id": hypothesis.hypothesis_id, "case_id": case.case_id,
                          "tool": case.tool, "facts": dict(case.facts), "expected": case.expected,
                          "alternative_reading": hypothesis.alternative_reading is not None})
    return cases


def run_challenge_cases(draft: PolicyDraft, source: SourceDocument,
                        cases: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for case in cases:
        kind = evaluate_reference(draft, source, case["tool"], case["facts"])["kind"]
        if kind == case["expected"]:
            status = "NO_MISMATCH_FOUND"
        elif case["alternative_reading"]:
            status = "UNRESOLVED_AMBIGUITY"
        else:
            status = "MODEL_DISAGREEMENT"
        findings.append({**case, "kind": kind, "status": status})
    return findings


def challenge_summary(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return {"cases": len(findings),
            "agreements": sum(finding["status"] == "NO_MISMATCH_FOUND" for finding in findings),
            "disagreement_count": sum(finding["status"] == "MODEL_DISAGREEMENT" for finding in findings),
            "disagreements": [finding["case_id"] for finding in findings
                              if finding["status"] == "MODEL_DISAGREEMENT"],
            "ambiguities": [finding["case_id"] for finding in findings
                            if finding["status"] == "UNRESOLVED_AMBIGUITY"]}


def development_finding_texts(findings: Iterable[Mapping[str, Any]], limit: int = 64) -> list[str]:
    definite = [f"MODEL_DISAGREEMENT {finding['case_id']} ({finding['tool']}): hypothesis "
                f"{finding['hypothesis_id']} expected {finding['expected']}, candidate decided "
                f"{finding['kind']}" for finding in findings if finding["status"] == "MODEL_DISAGREEMENT"]
    possible = [f"POSSIBLE_DISAGREEMENT {finding['case_id']} ({finding['tool']}): hypothesis "
                f"{finding['hypothesis_id']} expected {finding['expected']}, candidate decided "
                f"{finding['kind']}; the hypothesis records an alternative reading, so change the draft "
                f"only if the source text supports this expectation" for finding in findings
                if finding["status"] == "UNRESOLVED_AMBIGUITY"]
    return (definite + possible)[:limit]


def disagreement_delta(baseline_findings: Sequence[Mapping[str, Any]],
                       findings: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    if len(baseline_findings) != len(findings):
        raise ValueError(f"Challenge finding sets differ in size ({len(baseline_findings)} baseline, "
                         f"{len(findings)} candidate); the comparison cannot be made")
    new, resolved = [], []
    for baseline, finding in zip(baseline_findings, findings):
        if (baseline["hypothesis_id"], baseline["case_id"]) != (finding["hypothesis_id"], finding["case_id"]):
            raise ValueError("Challenge findings are misaligned; the comparison cannot be made")
        was = baseline["status"] == "MODEL_DISAGREEMENT"
        now = finding["status"] == "MODEL_DISAGREEMENT"
        if now and not was:
            new.append(finding["case_id"])
        elif was and not now:
            resolved.append(finding["case_id"])
    return {"new": new, "resolved": resolved}
