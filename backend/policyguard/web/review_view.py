
import json
from functools import lru_cache

from ..models import PolicyDraft, SourceDocument, fact_types, load_recorded_draft, use_domain
from ..paths import POLICIES
from ..policy import fired_rules
from ..reference import checked_draft, decide, evaluate_reference
from ..review import TOOL_FACTS
from ..witnesses import combination_witnesses, extension_witnesses, new_false_permits, run_witnesses

PLANTED = POLICIES / "supportops/v1/planted-p04-draft.json"
REPAIR_EXAMPLE = POLICIES / "examples/airline-s3-c3-relaxation.json"
AIRLINE_SOURCE = POLICIES / "external/tau2/airline_policy.md"
ORDERING = ("lt", "le", "gt", "ge")
BASELINE = {"payment.is_original": True, "confirmation.valid_for_operation": True,
            "approval.valid_for_operation": False, "action.amount_cents": 10000,
            "refund.remaining_cents": 100000, "refund.cumulative_after_cents": 10000,
            "obligations.pending_count": 0, "disclosure.authorized": True,
            "partner_delivery.applicable": False, "partner_delivery.authorized": False}


def planted():
    draft, source, recorded = load_recorded_draft(PLANTED, PLANTED.parent / "policy.md")
    return draft, source, recorded["provenance"]


def _comparisons(expression):
    if expression is None:
        return
    if expression["op"] in ORDERING and "fact" in expression["left"] and type(expression["right"].get("literal")) is int:
        yield expression
    children = [expression["operand"]] if expression["op"] == "not" else expression.get("operands", [])
    for child in children:
        yield from _comparisons(child)


def thresholds(draft):
    rows = []
    for rule in draft.model_dump(mode="json")["rules"]:
        for index, node in enumerate([*_comparisons(rule["when"]), *_comparisons(rule["requirement"])]):
            rows.append((rule["rule_id"], index, node["left"]["fact"], node["op"], node["right"]["literal"]))
    return rows


def edit_thresholds(draft, changes):
    payload = draft.model_dump(mode="json")
    for rule in payload["rules"]:
        for index, node in enumerate([*_comparisons(rule["when"]), *_comparisons(rule["requirement"])]):
            if (rule["rule_id"], index) in changes:
                op, literal = changes[(rule["rule_id"], index)]
                if op not in ORDERING or type(literal) is not int:
                    raise ValueError("Thresholds take an ordering operator and an integer")
                node["op"], node["right"] = op, {"literal": literal}
    return PolicyDraft.model_validate(payload)


def boundary_witnesses(draft, source):
    tools = sorted({tool for rule in draft.rules for tool in rule.tools})
    cases = [(tool, "baseline", {}) for tool in tools]
    for rule_id, _, fact, _, literal in thresholds(draft):
        cases += [(tool, rule_id, {fact: value}) for tool in tools if fact in TOOL_FACTS[tool]
                  for value in (literal - 1, literal, literal + 1)]
    rows = []
    for tool, rule_id, change in cases[:64]:
        facts = {fact: BASELINE[fact] for fact in TOOL_FACTS[tool]}
        facts.update(change)
        decision = evaluate_reference(draft, source, tool, facts)
        rows.append({"tool": tool, "probe": rule_id, "changed": change, "facts": facts, "kind": decision["kind"],
                     "rules": fired_rules(decision)})
    return rows


def check_cases(draft, source):
    return [{"tool": row["tool"], "facts": row["facts"]} for row in boundary_witnesses(draft, source)]


@lru_cache(maxsize=1)
def held_repair_report():
    recorded = json.loads(REPAIR_EXAMPLE.read_text(encoding="utf-8"))
    source = SourceDocument.from_bytes("tau2-airline", AIRLINE_SOURCE.read_bytes())
    with use_domain("tau2-airline"):
        c1, c3 = (PolicyDraft.model_validate(recorded[key]) for key in ("c1_draft", "c3_draft"))
        combinations = combination_witnesses(c1, fact_types())
        regressions = new_false_permits(run_witnesses(c1, source, combinations), run_witnesses(c3, source, combinations))
        extension = extension_witnesses(c1, c3, fact_types()) or []
        beyond = new_false_permits(run_witnesses(c1, source, extension), run_witnesses(c3, source, extension))
        before = checked_draft(c1, source)
        groups = {}
        for regression in regressions + beyond:
            witness = regression["witness"]
            stopped = tuple(fired_rules(decide(*before, witness["tool"], witness["facts"])))
            group = groups.setdefault((witness["tool"], stopped), [])
            group.append(witness["facts"])
    old = {rule.rule_id: rule for rule in c1.rules}
    new = {rule.rule_id: rule for rule in c3.rules}
    diff = []
    for rule_id in sorted(old.keys() | new.keys()):
        a, b = old.get(rule_id), new.get(rule_id)
        if a is None or b is None or a.model_dump(mode="json") != b.model_dump(mode="json"):
            rule = b or a
            diff.append({"rule_id": rule_id, "change": "added" if a is None else "removed" if b is None else "changed",
                         "quote": rule.source.quote,
                         "before": a and a.model_dump(mode="json", include={"kind", "tools", "when", "requirement"}),
                         "after": b and b.model_dump(mode="json", include={"kind", "tools", "when", "requirement"})})
    changes = {row["rule_id"]: row["change"] for row in diff}
    return {"provenance": recorded["provenance"], "combinations": len(combinations),
            "new_permits": len(regressions), "extension_inputs": len(extension), "extension_permits": len(beyond),
            "gate": "HELD: NEEDS_REVIEW" if regressions or beyond else "PASS",
            "rationale": c3.change_rationale,
            "groups": [{"tool": tool, "count": len(examples), "examples": examples[:3],
                        "stopped_by": [{"rule_id": rule_id, "in_c3": changes.get(rule_id, "unchanged")} for rule_id in stopped]}
                       for (tool, stopped), examples in sorted(groups.items(), key=lambda item: -len(item[1]))],
            "rule_diff": diff}
