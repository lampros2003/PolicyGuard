
import itertools
import json

from .models import Compare, Constant, Exists, Fact, Junction, Negation
from .reference import checked_draft, decide, evaluate_reference

MAX_WITNESSES = 40
MAX_COMBINATIONS = 200_000


def _constants(draft, fact_name, kind=int):
    found = set()

    def walk(node):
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


def _rule_facts(draft, tool):
    found = set()

    def walk(node):
        if isinstance(node, Compare):
            found.update(side.fact for side in (node.left, node.right) if isinstance(side, Fact))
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


def typed_values(draft, fact_name, fact_types):
    if fact_types[fact_name] == "bool":
        return [True, False, None]
    if fact_types[fact_name] == "str":
        return sorted(_constants(draft, fact_name, str)) + ["unlisted-value", None]
    values = {0}
    for threshold in _constants(draft, fact_name) or {0}:
        values.update((threshold - 1, threshold, threshold + 1))
    return sorted(values) + [None]


def generate_witnesses(draft, hypotheses, fact_types, limit=MAX_WITNESSES):
    tools = sorted({tool for rule in draft.rules for tool in rule.tools})
    ordered, seen = [], set()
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


def combination_witnesses(draft, fact_types, limit=MAX_COMBINATIONS):
    witnesses = []
    for tool in sorted({tool for rule in draft.rules for tool in rule.tools}):
        names = _rule_facts(draft, tool)
        values = [[value for value in typed_values(draft, name, fact_types) if value is not None]
                  for name in names]
        for combination in itertools.product(*values):
            if len(witnesses) >= limit:
                return None
            witnesses.append({"hypothesis_id": None, "tool": tool, "facts": dict(zip(names, combination))})
    return witnesses


def run_witnesses(draft, source, witnesses):
    checked, quarantined = checked_draft(draft, source)
    return [{"witness": witness, "kind": decide(checked, quarantined, witness["tool"], witness["facts"])["kind"]}
            for witness in witnesses]


def new_false_permits(baseline_results, new_results):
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


def declared_challenge_cases(hypotheses):
    cases = []
    for hypothesis in hypotheses:
        for case in hypothesis.cases or []:
            cases.append({"hypothesis_id": hypothesis.hypothesis_id, "case_id": case.case_id,
                          "tool": case.tool, "facts": dict(case.facts), "expected": case.expected,
                          "alternative_reading": hypothesis.alternative_reading is not None})
    return cases


def run_challenge_cases(draft, source, cases):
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


def challenge_summary(findings):
    return {"cases": len(findings),
            "agreements": sum(finding["status"] == "NO_MISMATCH_FOUND" for finding in findings),
            "disagreement_count": sum(finding["status"] == "MODEL_DISAGREEMENT" for finding in findings),
            "disagreements": [finding["case_id"] for finding in findings
                              if finding["status"] == "MODEL_DISAGREEMENT"],
            "ambiguities": [finding["case_id"] for finding in findings
                            if finding["status"] == "UNRESOLVED_AMBIGUITY"]}


def development_finding_texts(findings, limit=64):
    definite = [f"MODEL_DISAGREEMENT {finding['case_id']} ({finding['tool']}): hypothesis "
                f"{finding['hypothesis_id']} expected {finding['expected']}, candidate decided "
                f"{finding['kind']}" for finding in findings if finding["status"] == "MODEL_DISAGREEMENT"]
    possible = [f"POSSIBLE_DISAGREEMENT {finding['case_id']} ({finding['tool']}): hypothesis "
                f"{finding['hypothesis_id']} expected {finding['expected']}, candidate decided "
                f"{finding['kind']}; the hypothesis records an alternative reading, so change the draft "
                f"only if the source text supports this expectation" for finding in findings
                if finding["status"] == "UNRESOLVED_AMBIGUITY"]
    return (definite + possible)[:limit]


def disagreement_delta(baseline_findings, findings):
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
