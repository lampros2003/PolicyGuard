import json

import pytest

from policyguard import register_domain
from policyguard.analysis import analyse, errors
from policyguard.consensus import consensus
from policyguard.models import PolicyDraft, SourceDocument, use_domain

TEXT = ("Clerks may ship an order only when it is paid. Orders above 500 units must never ship without a manager. "
        "A cancelled order cannot be shipped. Clerks should be friendly.")
SOURCE = SourceDocument.from_bytes("shop", TEXT.encode())
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}


@pytest.fixture(autouse=True)
def shop():
    register_domain("shop", {"order.paid": ("bool", "The order is paid."), "order.units": ("int", "Units in the order."),
                             "order.limit": ("int", "The clerk's own unit limit."),
                             "manager.present": ("bool", "A manager signed off."),
                             "order.status": ("str", "Order status.", ["open", "cancelled"])},
                    {"ship": "Ship an order.", "refund": "Refund an order."})
    with use_domain("shop"):
        yield


def compare(fact, op, value):
    return {"op": op, "left": {"fact": fact}, "right": {"literal": value}}


def draft(*rules, covered=TEXT):
    start = TEXT.index(covered)
    span = {"document_id": "shop", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(covered), "quote": covered}
    clause_ids = dict.fromkeys(rule[4] if len(rule) > 4 else rule[0] for rule in rules)
    tools = sorted({tool for rule in rules for tool in rule[3]})
    return PolicyDraft.model_validate({"change_rationale": None, "clauses": [
        {"clause_id": clause, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
         "affected_tools": tools, "scope_known": True, "clarification": None} for clause in clause_ids],
        "rules": [{"rule_id": rule[0], "clause_id": rule[4] if len(rule) > 4 else rule[0], "source": span, "tools": rule[3],
                   "kind": rule[1], "when": rule[2] if rule[1] != "requirement" else rule[2][0],
                   "requirement": rule[2][1] if rule[1] == "requirement" else None} for rule in rules]})


def codes(findings):
    return sorted((finding.severity, finding.code, finding.subject) for finding in findings
                  if finding.code != "sentence-not-covered")


GOOD = [("pay", "permission", compare("order.paid", "eq", True), ["ship"]),
        ("big", "requirement", (compare("order.units", "gt", 500), compare("manager.present", "eq", True)), ["ship"]),
        ("gone", "prohibition", compare("order.status", "eq", "cancelled"), ["ship"])]


def test_a_rule_reading_a_fact_its_tool_never_carries_is_reported_and_the_compiler_is_told_the_facts_per_tool():
    """`fact_tools` says which calls carry a fact. A rule for another tool that compares it could never be decided
    there, so it is an error with the facts that tool does carry; `exists` on it is definite and is not."""
    from policyguard.agents import domain_schema
    from policyguard.analysis import shortfalls
    from policyguard.models import carried_facts

    facts = {"order.paid": ("bool", "The order is paid."), "refund.reason": ("str", "Reason given in the refund call."),
             "ship.units": ("int", "Units in the shipping call.")}
    tools = {"ship": "Ship an order.", "refund": "Refund an order."}
    register_domain("depot", facts, tools, fact_tools={"refund.reason": ["refund"], "ship.units": ["ship"]})
    for bad in ({"refund.reason": []}, {"refund.reason": ["wire"]}, {"made.up": ["ship"]}):
        with pytest.raises(ValueError, match="fact_tools"):
            register_domain("depot-2", facts, tools, fact_tools=bad)
    source = SourceDocument.from_bytes("depot", TEXT.encode())
    with use_domain("depot"):
        assert carried_facts("ship") == {"order.paid", "ship.units"} and carried_facts("refund") == {"order.paid", "refund.reason"}
        schema = domain_schema()
        assert schema["tool_facts"] == {"ship": ["order.paid", "ship.units"], "refund": ["order.paid", "refund.reason"]}
        assert "tool_facts" in schema["tool_facts_rule"]

        def made(*rules):
            return PolicyDraft.model_validate(json.loads(draft(*rules).model_dump_json().replace('"shop"', '"depot"')))

        base = [("pay", "permission", compare("order.paid", "eq", True), ["ship", "refund"]),
                ("big", "prohibition", compare("ship.units", "gt", 500), ["ship"])]
        assert not [finding for finding in analyse(made(*base), source) if finding.code == "fact-not-carried"]
        wrong = analyse(made(*base, ("many", "prohibition", compare("ship.units", "gt", 500), ["ship", "refund"])), source)
        found = [finding for finding in wrong if finding.code == "fact-not-carried"]
        assert [(finding.severity, finding.subject) for finding in found] == [("error", "many")] and found[0] in shortfalls(wrong)
        assert "for refund it compares ship.units" in found[0].message and "order.paid, refund.reason" in found[0].message
        present = {"op": "exists", "operand": {"fact": "ship.units"}}
        assert not [finding for finding in analyse(made(*base, ("seen", "prohibition", present, ["refund"])), source)
                    if finding.code == "fact-not-carried"]
        # The tool whose only permission depends on a fact it never carries can never be allowed.
        stuck = analyse(made(("pay", "permission", compare("ship.units", "gt", 0), ["refund"])), source)
        assert {"fact-not-carried", "tool-never-allowed"} <= {finding.code for finding in stuck}
    with use_domain("shop"):
        assert carried_facts("ship") is None and "tool_facts" not in domain_schema()


def test_a_prerequisite_several_tools_wait_for_is_asked_about_for_the_tool_left_out():
    """"Before any action that changes an order (shipping, refunding) get the customer's yes" is easily compiled for
    the listed tools alone. The clause is asked, once, whether its sentence covers the other tools whose calls carry
    the prerequisite; the answer may add a tool and may not drop one."""
    from policyguard.agents import validate_output
    from policyguard.followup import clause_packet, left_out, take, to_ask

    facts = {"order.paid": ("bool", "The order is paid."), "customer.said_yes": ("bool", "The customer confirmed this call.")}
    tools = {"ship": "Ship an order.", "refund": "Refund an order.", "cancel": "Cancel an order.", "look": "Read an order."}
    register_domain("desk", facts, tools, fact_tools={"customer.said_yes": ["ship", "refund", "cancel"]},
                    prerequisites=["customer.said_yes"])
    source = SourceDocument.from_bytes("desk", TEXT.encode())
    yes = (TRUE, compare("customer.said_yes", "eq", True))
    made = lambda *rules: PolicyDraft.model_validate(json.loads(
        draft(("may", "permission", TRUE, ["ship", "refund", "cancel", "look"]), *rules).model_dump_json().replace('"shop"', '"desk"')))
    with use_domain("desk"):
        partly = made(("ask", "requirement", yes, ["ship", "refund"]))
        question = left_out(partly)
        assert list(question) == ["ask"] and "Calls of cancel carry" in question["ask"] and "look" not in question["ask"]
        assert "ship, refund wait for customer.said_yes" in question["ask"].replace("refund, ship", "ship, refund")
        assert to_ask(partly, source) == {"ask": [question["ask"]]}
        assert not left_out(made(("ask", "requirement", yes, ["ship", "refund", "cancel"]))), "every tool that carries it waits"
        assert not left_out(made(("ask", "requirement", yes, ["ship"]))), "a prerequisite of one tool is that tool's own"
        base = partly.model_dump(mode="json")
        clause = next(clause for clause in base["clauses"] if clause["clause_id"] == "ask")
        sent = clause_packet(source, base, clause, to_ask(partly, source)["ask"])["context"]["clause"]
        assert sent["problems"] == [question["ask"]] and sent["its_rules"][0]["tools"] == ["ship", "refund"]
        checked = lambda payload: validate_output("compiler", payload, source)
        answer = lambda tools: json.dumps({"disposition": "SUPPORTED", "affected_tools": tools, "clarification": None, "rules": [
            {"rule_id": "ask", "kind": "requirement", "tools": tools, "when": yes[0], "requirement": yes[1]}]})
        taken, outcome, _ = take(source, base, "ask", answer(["ship", "refund", "cancel"]), checked)
        assert outcome == "rewritten" and not left_out(PolicyDraft.model_validate(taken))
        same, outcome, _ = take(source, base, "ask", answer(["ship", "refund"]), checked)
        assert outcome == "rewritten" and left_out(PolicyDraft.model_validate(same)) == question, "the sentence covers no more"
        dropped, outcome, problem = take(source, base, "ask", answer(["ship", "cancel"]), checked)
        assert dropped is None and outcome == "refused" and "refund" in problem
        # the tool comes under the rule that refuses; a permission the answer hands it along the way is left out
        widened = json.loads(answer(["ship", "refund", "cancel"]))
        widened["rules"].append({"rule_id": "ask.may", "kind": "permission", "tools": ["cancel"], "when": TRUE, "requirement": None})
        handed, outcome, problem = take(source, base, "ask", json.dumps(widened), checked)
        assert outcome == "rewritten" and problem is None
        assert [(rule["kind"], rule["tools"]) for rule in handed["rules"] if rule["clause_id"] == "ask"] == [
            ("requirement", ["ship", "refund", "cancel"])]
        from policyguard.analysis import weakening
        from policyguard.models import RuleIR
        clause = PolicyDraft.model_validate(base).clauses[1]
        told = weakening(clause, [rule for rule in partly.rules if rule.clause_id == "ask"],
                         [RuleIR.model_validate({**rule, "clause_id": "ask", "source": base["rules"][1]["source"]})
                          for rule in widened["rules"]])
        assert "give cancel a permission" in told and "leave every permission's tools as they were" in told
    with use_domain("shop"):
        assert not left_out(draft(*GOOD)), "a vocabulary that names no prerequisite asks nothing"


def test_a_rule_static_analysis_faulted_is_corrected_by_a_call_of_its_own_that_cannot_weaken_it():
    from policyguard.agents import validate_output
    from policyguard.analysis import weakening
    from policyguard.followup import clause_packet, take, to_ask

    facts = {"order.paid": ("bool", "The order is paid."), "refund.reason": ("str", "Reason given in the refund call."),
             "ship.units": ("int", "Units in the shipping call.")}
    register_domain("depot", facts, {"ship": "Ship an order.", "refund": "Refund an order."},
                    fact_tools={"refund.reason": ["refund"], "ship.units": ["ship"]})
    source = SourceDocument.from_bytes("depot", TEXT.encode())
    with use_domain("depot"):
        made = PolicyDraft.model_validate(json.loads(draft(
            ("pay", "permission", compare("order.paid", "eq", True), ["ship", "refund"]),
            ("many", "prohibition", compare("ship.units", "gt", 500), ["ship", "refund"])).model_dump_json().replace('"shop"', '"depot"')))
        asked = to_ask(made, source)
        assert list(asked) == ["many"] and "fact-not-carried" in asked["many"][0]
        base = made.model_dump(mode="json")
        clause = next(clause for clause in base["clauses"] if clause["clause_id"] == "many")
        packet = clause_packet(source, base, clause, asked["many"])
        sent = packet["context"]
        assert sent["clause"]["its_rules"][0]["rule_id"] == "many" and sent["clause"]["problems"] == asked["many"]
        assert [rule["rule_id"] for rule in sent["rules_these_tools_already_have"]] == ["pay"]
        assert "left_open_because" not in sent["clause"] and packet["stage"] == "clause-follow-up"
        checked = lambda payload: validate_output("compiler", payload, source)
        answer = lambda *rules, disposition="SUPPORTED": json.dumps(
            {"disposition": disposition, "affected_tools": ["ship"], "clarification": None,
             "rules": [{"rule_id": name, "kind": "prohibition", "tools": tools, "when": when, "requirement": None}
                       for name, tools, when in rules]})

        taken, outcome, problem = take(source, base, "many", answer(("many", ["ship"], compare("ship.units", "gt", 500))), checked)
        assert outcome == "rewritten" and problem is None
        assert [rule["tools"] for rule in taken["rules"] if rule["clause_id"] == "many"] == [["ship"]]
        assert not to_ask(PolicyDraft.model_validate(taken), source)
        assert "corrected by a follow-up" in next(c for c in taken["clauses"] if c["clause_id"] == "many")["clarification"]

        taken, outcome, problem = take(source, base, "many", answer(("many", ["ship"], compare("ship.units", "gt", 900))), checked)
        assert taken is None and outcome == "refused" and "old rules gave BLOCK" in problem and "ship.units=501" in problem
        taken, outcome, problem = take(source, base, "many", answer(("many", ["ship", "refund"], compare("ship.units", "gt", 500))), checked)
        assert taken is None and outcome == "refused" and "fact-not-carried [many]" in problem
        split = answer(("many", ["ship"], compare("ship.units", "gt", 500)), ("pay", ["refund"], compare("refund.reason", "eq", "none")))
        taken, outcome, problem = take(source, base, "many", split, checked)
        assert outcome == "rewritten" and sorted(rule["rule_id"] for rule in taken["rules"]) == ["many", "many.1", "pay"], \
            "a rule id another clause uses is not taken over"
        assert take(source, base, "many", answer(disposition="UNSUPPORTED"), checked) == (None, "kept", None)
        assert take(source, base, "many", "not json", checked)[1] == "refused"
        taken, outcome, problem = take(source, base, "many", answer(disposition="NON_NORMATIVE"), checked)
        assert taken is None and outcome == "refused" and "refuse calls today" in problem, "it blocks large shipments"
        astray = made.model_dump(mode="json")
        astray["rules"][1]["tools"] = ["refund"]  # the rule was written only for the tool that never carries the fact
        taken, outcome, problem = take(source, astray, "many", answer(disposition="NON_NORMATIVE"), checked)
        gone = next(clause for clause in taken["clauses"] if clause["clause_id"] == "many")
        assert outcome == "dismissed" and [rule["rule_id"] for rule in taken["rules"]] == ["pay"]
        assert gone["disposition"] == "NON_NORMATIVE" and "never decided a call" in gone["clarification"]

        # A clause the compiler left open on the wrong tool: the answer attaches it to the tool that carries its fact.
        opened = made.model_dump(mode="json")
        opened["rules"] = opened["rules"][:1]
        opened["clauses"][1].update(disposition="UNSUPPORTED", affected_tools=["refund"], clarification="No refund fact says this.")
        assert to_ask(PolicyDraft.model_validate(opened), source) == {"many": []}
        assert "ship.units" in clause_packet(source, opened, opened["clauses"][1])["context"]["vocabulary"]["fact_types"]
        taken, outcome, problem = take(source, opened, "many", answer(("many", ["ship"], compare("ship.units", "gt", 500))), checked)
        moved = next(clause for clause in taken["clauses"] if clause["clause_id"] == "many")
        assert outcome == "resolved" and moved["disposition"] == "SUPPORTED" and moved["affected_tools"] == ["ship"]
        taken, outcome, problem = take(source, opened, "many", answer(("many", ["fly"], compare("ship.units", "gt", 500))), checked)
        assert taken is None and "fly is not a registered tool" in problem and "refund, ship" in problem

        rules = {rule.rule_id: rule for rule in made.rules}
        loose = rules["many"].model_copy(update={"kind": "permission"})
        assert weakening(made.clauses[1], [rules["many"]], [rules["many"]]) is None
        assert "gave BLOCK" in weakening(made.clauses[1], [rules["many"]], [])
        assert "gave BLOCK" in weakening(made.clauses[1], [rules["many"]], [loose]), "a new permission where the clause gave none"


def test_only_for_a_or_b_written_as_not_a_or_not_b_is_read_as_neither():
    """One fact cannot have two values, so "not A or not B" holds for every call. The host reads it as "neither A
    nor B", in one condition or across the prohibitions of one clause, and leaves everything else alone."""
    from policyguard.analysis import ALTERNATIVES, alternatives
    from policyguard.reference import evaluate_reference

    register_domain("claims", {"claim.reason": ("str", "Why.", ["delay", "cancel", "other"]), "claim.paid": ("bool", "Paid."),
                               "claim.state": ("str", "State.", ["open", "closed"]), "claim.cents": ("int", "Amount.")},
                    {"ship": "Pay a claim.", "refund": "Close a claim."})
    source = SourceDocument.from_bytes("claims", TEXT.encode())
    no = lambda fact, value: {"op": "not", "operand": compare(fact, "eq", value)}
    both = lambda *parts: {"op": "all", "operands": list(parts)}
    either = lambda *parts: {"op": "any", "operands": list(parts)}
    base = ("base", "permission", TRUE, ["ship", "refund"])
    with use_domain("claims"):
        made = lambda *rules: PolicyDraft.model_validate(json.loads(draft(base, *rules).model_dump_json().replace('"shop"', '"claims"')))
        kind = lambda made_draft, **facts: evaluate_reference(made_draft, source, "ship", facts)["kind"]

        split = made(("a", "prohibition", no("claim.reason", "delay"), ["ship"], "why"),
                     ("b", "prohibition", no("claim.reason", "cancel"), ["ship"], "why"))
        assert ("error", "tool-never-allowed", "ship") in codes(analyse(split, source))
        fixed = alternatives(split)
        assert [rule.rule_id for rule in fixed.rules] == ["base", "a"] and not errors(analyse(fixed, source))
        assert [kind(fixed, **{"claim.reason": reason}) for reason in ("delay", "cancel", "other")] == ["ALLOW", "ALLOW", "BLOCK"]
        assert next(clause for clause in fixed.clauses if clause.clause_id == "why").clarification == ALTERNATIVES
        assert alternatives(fixed) is fixed

        guarded = made(("a", "prohibition", both(compare("claim.paid", "eq", True), no("claim.reason", "delay")), ["ship"], "why"),
                       ("b", "prohibition", both(no("claim.reason", "cancel"), compare("claim.paid", "eq", True)), ["ship"], "why"))
        fixed = alternatives(guarded)
        assert len(fixed.rules) == 2 and kind(fixed, **{"claim.reason": "delay", "claim.paid": True}) == "ALLOW"
        assert kind(fixed, **{"claim.reason": "other", "claim.paid": True}) == "BLOCK"
        assert kind(fixed, **{"claim.reason": "other", "claim.paid": False}) == "ALLOW"

        inside = made(("a", "prohibition", both(compare("claim.paid", "eq", True),
                                                either(no("claim.reason", "delay"), no("claim.reason", "cancel"))), ["ship"]))
        assert kind(inside, **{"claim.reason": "delay", "claim.paid": True}) == "BLOCK", "as written it refuses whatever the reason"
        fixed = alternatives(inside)
        assert kind(fixed, **{"claim.reason": "delay", "claim.paid": True}) == "ALLOW"
        assert kind(fixed, **{"claim.reason": "other", "claim.paid": True}) == "BLOCK"

        for untouched in (
                made(("a", "prohibition", no("claim.reason", "delay"), ["ship"]), ("b", "prohibition", no("claim.reason", "cancel"), ["ship"])),
                made(("a", "prohibition", no("claim.reason", "delay"), ["ship"], "why"), ("b", "prohibition", no("claim.reason", "cancel"), ["refund"], "why")),
                made(("a", "prohibition", no("claim.reason", "delay"), ["ship"], "why"), ("b", "prohibition", no("claim.cents", 5), ["ship"], "why")),
                made(("a", "prohibition", no("claim.state", "open"), ["ship"], "why"), ("b", "prohibition", no("claim.state", "closed"), ["ship"], "why")),
                made(("a", "prohibition", either(no("claim.paid", True), no("claim.paid", False)), ["ship"])),
                made(("a", "prohibition", either(no("claim.reason", "delay"), compare("claim.paid", "eq", True)), ["ship"])),
                made(("a", "prohibition", both(compare("claim.paid", "eq", True), no("claim.reason", "delay")), ["ship"], "why"),
                     ("b", "prohibition", no("claim.reason", "cancel"), ["ship"], "why"))):
            assert alternatives(untouched) is untouched


def test_a_sound_draft_has_no_findings_and_untouched_policy_text_is_pointed_out():
    assert codes(analyse(draft(*GOOD), SOURCE)) == []
    partial = [finding for finding in analyse(draft(*GOOD, covered="Clerks may ship an order only when it is paid."), SOURCE)
               if finding.code == "sentence-not-covered"]
    assert len(partial) == 2 and all(finding.severity == "warning" for finding in partial)
    assert any("must never ship without a manager" in finding.message for finding in partial)
    assert not any("friendly" in finding.message for finding in partial)


def test_a_rule_that_can_never_apply_is_an_error():
    dead = {"op": "all", "operands": [compare("order.units", "gt", 500), compare("order.units", "lt", 100)]}
    found = analyse(draft(*GOOD, ("dead", "prohibition", dead, ["ship"])), SOURCE)
    assert ("error", "rule-never-fires", "dead") in codes(found)
    assert "false for every possible input" in errors(found)[0].message


def test_a_value_the_fact_never_takes_is_an_error_naming_its_values():
    found = analyse(draft(*GOOD[:2], ("gone", "prohibition", compare("order.status", "eq", "Cancelled"), ["ship"])), SOURCE)
    assert ("error", "value-not-in-vocabulary", "gone") in codes(found) and ("error", "rule-never-fires", "gone") in codes(found)
    assert "'open', 'cancelled'" in next(f.message for f in found if f.code == "value-not-in-vocabulary")
    given = {"op": "not", "operand": compare("order.status", "eq", "")}
    idiom = analyse(draft(*GOOD, ("named", "requirement", (compare("order.paid", "eq", True), given), ["ship"])), SOURCE)
    assert ("error", "value-not-in-vocabulary", "named") in codes(idiom) and ("error", "rule-never-fires", "named") not in codes(idiom)


def test_defective_rules_are_quarantined_and_an_empty_or_unread_draft_is_a_defect():
    from policyguard.analysis import defects, quarantine

    dead = ("gone", "prohibition", compare("order.status", "eq", "Cancelled"), ["ship"])
    broken = draft(*GOOD[:2], dead, ("refund", "permission", TRUE, ["refund"]))
    cleaned = quarantine(broken, analyse(broken, SOURCE))
    assert [rule.rule_id for rule in cleaned.rules] == ["pay", "big", "refund"]
    clause = next(clause for clause in cleaned.clauses if clause.clause_id == "gone")
    assert clause.disposition == "NEEDS_CLARIFICATION" and "rule-never-fires" in clause.clarification
    assert quarantine(draft(*GOOD), analyse(draft(*GOOD), SOURCE)) == draft(*GOOD)
    unread = draft(GOOD[0], covered="Clerks should be friendly.")
    assert [finding.code for finding in defects(analyse(unread, SOURCE))] == ["policy-mostly-unread"]


def test_rules_that_contradict_each_other_are_an_error_but_an_outright_ban_is_not():
    clash = draft(GOOD[0], ("unpaid", "prohibition", compare("order.paid", "eq", True), ["ship"]))
    assert ("error", "tool-never-allowed", "ship") in codes(analyse(clash, SOURCE))
    banned = draft(("base", "permission", TRUE, ["ship", "refund"]), ("ban", "prohibition", TRUE, ["refund"]),
                   ("gone", "prohibition", compare("order.status", "eq", "cancelled"), ["ship"]))
    assert not errors(analyse(banned, SOURCE))


def test_a_requirement_that_can_never_hold_is_an_error_but_one_guarded_by_its_own_negation_is_fine():
    never = {"op": "all", "operands": [compare("order.units", "gt", 5), compare("order.units", "lt", 3)]}
    found = analyse(draft(GOOD[0], ("big", "requirement", (compare("order.paid", "eq", True), never), ["ship"])), SOURCE)
    assert ("error", "requirement-never-holds", "big") in codes(found)
    guarded = ({"op": "all", "operands": [compare("order.units", "gt", 500), compare("manager.present", "eq", False)]},
               compare("manager.present", "eq", True))
    assert not errors(analyse(draft(GOOD[0], ("big", "requirement", guarded, ["ship"])), SOURCE))


def test_a_restriction_written_as_a_narrower_permission_is_reported_as_changing_nothing():
    shadowed = draft(("base", "permission", TRUE, ["ship"]), ("pay", "permission", compare("order.paid", "eq", True), ["ship"]),
                     ("gone", "prohibition", compare("order.status", "eq", "cancelled"), ["ship"]))
    found = analyse(shadowed, SOURCE)
    assert ("warning", "rule-has-no-effect", "pay") in codes(found) and ("warning", "clause-not-enforced", "pay") in codes(found)
    assert "base" in next(f.message for f in found if f.subject == "pay" and f.code == "rule-has-no-effect")
    assert not errors(found)


def test_a_requirement_that_is_always_met_and_facts_compared_with_each_other():
    over_limit = {"op": "gt", "left": {"fact": "order.units"}, "right": {"fact": "order.limit"}}
    assert codes(analyse(draft(GOOD[0], ("limit", "prohibition", over_limit, ["ship"])), SOURCE)) == []
    always = (compare("order.paid", "eq", True), compare("order.paid", "eq", True))
    assert ("warning", "requirement-always-met", "big") in codes(analyse(draft(GOOD[0], ("big", "requirement", always, ["ship"])), SOURCE))


def test_consensus_picks_the_draft_that_decides_like_the_majority_and_reports_where_they_differ():
    usual = draft(*GOOD)
    twin = draft(GOOD[0], ("big", "prohibition", {"op": "all", "operands": [
        compare("order.units", "gt", 500), compare("manager.present", "eq", False)]}, ["ship"]), GOOD[2])
    odd = draft(("pay", "permission", TRUE, ["ship"]), GOOD[2])
    chosen = consensus([odd, usual, usual], SOURCE)
    assert chosen["index"] == 1 and chosen["agreements"][0] < chosen["agreements"][1] == 1.0
    assert set(chosen["contested"]) == {"ship"} and chosen["contested"]["ship"]["examples"][0]["decisions"]
    # REQUIRE and BLOCK readings of the same sentence disagree only where a manager is missing
    split = consensus([usual, twin], SOURCE)
    assert all(example["facts"]["manager.present"] is False and example["facts"]["order.units"] > 500
               for example in split["contested"]["ship"]["examples"])
    with pytest.raises(ValueError, match="at least two"):
        consensus([usual], SOURCE)


def test_a_draft_that_leaves_a_tool_unusable_is_passed_over_however_many_drafts_share_the_hole():
    """Two of three compiles wrote no permission for the tool, so the majority blocks every call of it. That is a
    hole in two drafts, not a reading of the policy: the draft that can use the tool is kept."""
    usual, holed = draft(*GOOD), draft(GOOD[1], GOOD[2])
    assert ("error", "tool-without-permission", "ship") in codes(analyse(holed, SOURCE))
    chosen = consensus([holed, holed, usual], SOURCE)
    assert chosen["unusable_tools"] == [["ship"], ["ship"], []] and chosen["index"] == 2
    assert chosen["agreements"][2] < chosen["agreements"][0] == 1.0, "agreement alone would keep a draft with the hole"
    assert consensus([holed, holed], SOURCE)["index"] == 0, "among drafts with the same holes agreement decides as before"
    banned = draft(GOOD[0], ("gone", "prohibition", TRUE, ["ship"]))
    assert consensus([banned, banned, usual], SOURCE)["index"] == 0, "a tool the rules ban outright is a reading"
    # rules that contradict each other are a fault of single rules, which settling repairs: only a missing permission counts
    clashing = draft(GOOD[0], ("big", "prohibition", compare("order.units", "gt", 500), ["ship"]),
                     ("small", "prohibition", compare("order.units", "le", 500), ["ship"]))
    assert ("error", "tool-never-allowed", "ship") in codes(analyse(clashing, SOURCE))
    chosen = consensus([clashing, clashing, usual], SOURCE)
    assert chosen["unusable_tools"] == [[], [], []] and chosen["index"] == 0
    # nor is a tool an open clause holds: the permission is what that clause's answer is expected to give
    payload = holed.model_dump(mode="json")
    payload["clauses"].append({**payload["clauses"][0], "clause_id": "when", "disposition": "NEEDS_CLARIFICATION",
                               "affected_tools": ["ship"], "clarification": "When may an order be shipped at all?"})
    waiting = PolicyDraft.model_validate(payload)
    assert ("error", "tool-without-permission", "ship") in codes(analyse(waiting, SOURCE))
    chosen = consensus([waiting, waiting, usual], SOURCE)
    assert chosen["unusable_tools"] == [[], [], []] and chosen["index"] == 0


def test_an_unresolved_clause_scoped_to_every_tool_leaves_nothing_allowed_and_is_a_defect():
    from policyguard.analysis import defects

    payload = draft(*GOOD, ("refund", "permission", TRUE, ["refund"])).model_dump(mode="json")
    vague = {**payload["clauses"][0], "clause_id": "vague", "disposition": "UNSUPPORTED", "clarification": "No fact for it.",
             "affected_tools": ["refund"]}
    payload["clauses"].append(vague)
    partly = analyse(PolicyDraft.model_validate(payload), SOURCE)
    assert ("warning", "tool-quarantined", "refund") in codes(partly) and not defects(partly)
    vague["affected_tools"] = ["refund", "ship"]
    wholly = analyse(PolicyDraft.model_validate(payload), SOURCE)
    assert [finding.code for finding in defects(wholly)] == ["all-tools-quarantined"] and "vague" in wholly[0].message


def test_a_tool_with_restrictions_and_no_permission_is_an_error_and_a_draft_allowing_nothing_a_defect():
    from policyguard.analysis import DRAFT_DEFECTS, defects

    restricted = draft(*GOOD, ("late", "prohibition", compare("order.units", "gt", 900), ["refund"]))
    found = analyse(restricted, SOURCE)
    assert ("error", "tool-without-permission", "refund") in codes(found)
    assert not [finding for finding in found if finding.subject == "late"], "no noise about rules of a tool that is dead anyway"
    assert not [finding for finding in defects(found) if finding.code in DRAFT_DEFECTS], "ship can still be allowed"
    nothing = analyse(draft(*GOOD[1:], ("late", "prohibition", compare("order.units", "gt", 900), ["refund"])), SOURCE)
    assert {("error", "tool-without-permission", "ship"), ("error", "tool-without-permission", "refund"),
            ("error", "no-tool-allowed", "draft")} <= set(codes(nothing))
    banned = draft(*GOOD, ("ban", "prohibition", TRUE, ["refund"]))
    assert not errors(analyse(banned, SOURCE)), "an outright ban needs no permission"


def test_an_unresolved_clause_goes_back_with_the_facts_that_may_express_it_but_is_not_a_defect():
    from policyguard.analysis import defects, shortfalls

    payload = draft(*GOOD, ("refund", "permission", TRUE, ["refund"])).model_dump(mode="json")
    start = TEXT.index("A cancelled order cannot be shipped.")
    payload["clauses"].append({**payload["clauses"][0], "clause_id": "vague", "disposition": "UNSUPPORTED",
                               "source": {**payload["clauses"][0]["source"], "start": start, "end": start + 36,
                                          "quote": "A cancelled order cannot be shipped."},
                               "clarification": "No registered fact says whether the order status is cancelled.",
                               "affected_tools": ["refund"]})
    found = analyse(PolicyDraft.model_validate(payload), SOURCE)
    unresolved = next(finding for finding in found if finding.code == "clause-unresolved")
    assert unresolved.subject == "vague" and "order.status (Order status.)" in unresolved.message
    assert "a reviewer decides" in unresolved.message and "refund" in unresolved.message
    assert not defects(found) and [finding.code for finding in shortfalls(found)] == ["clause-unresolved"]


def test_restriction_wording_that_names_a_tools_action_and_is_marked_non_normative_is_pointed_out():
    payload = draft(*GOOD).model_dump(mode="json")
    for sentence, name in (("A cancelled order cannot be shipped.", "dismissed"), ("Clerks should be friendly.", "manner"),
                           ("Clerks may ship an order only when it is paid.", "kept")):
        start = TEXT.index(sentence)
        payload["clauses"].append({**payload["clauses"][0], "clause_id": name, "affected_tools": [],
                                   "disposition": "SUPPORTED" if name == "kept" else "NON_NORMATIVE",
                                   "source": {**payload["clauses"][0]["source"], "start": start, "end": start + len(sentence),
                                              "quote": sentence}})
    payload["rules"].append({**payload["rules"][0], "rule_id": "kept", "clause_id": "kept"})
    found = [finding for finding in analyse(PolicyDraft.model_validate(payload), SOURCE) if finding.code == "restriction-dismissed"]
    assert [(finding.severity, finding.subject) for finding in found] == [("warning", "dismissed")]
    assert "ship" in found[0].message and "cannot be shipped" in found[0].message


def test_a_restriction_written_as_a_permission_gets_the_prohibition_of_the_opposite_case():
    from policyguard.analysis import tighten
    from policyguard.reference import evaluate_reference

    base = ("base", "permission", TRUE, ["ship"])
    paid = ("paid", "permission", compare("order.paid", "eq", True), ["ship"])
    lost = draft(base, paid)
    found = analyse(lost, SOURCE)
    assert ("warning", "restriction-as-permission", "paid") in codes(found)
    decide = lambda candidate, facts: evaluate_reference(candidate, SOURCE, "ship", facts)["kind"]
    assert decide(lost, {"order.paid": False}) == "ALLOW", "the sentence says only when paid, yet the unpaid order ships"

    fixed = tighten(lost, found, SOURCE)
    added = fixed.rules[-1]
    assert (added.rule_id, added.kind, added.clause_id, added.tools) == ("paid.only", "prohibition", "paid", ["ship"])
    assert [rule.kind for rule in fixed.rules[:2]] == ["permission", "permission"], "permissions stay as written"
    assert [decide(fixed, {"order.paid": value}) for value in (False, True, None)] == ["BLOCK", "ALLOW", "ESCALATE"]
    assert "Host" in next(clause for clause in fixed.clauses if clause.clause_id == "paid").clarification
    again = analyse(fixed, SOURCE)
    assert not [finding for finding in again if finding.code == "restriction-as-permission" or finding.severity == "error"]
    assert tighten(fixed, again, SOURCE) is fixed, "nothing is added twice"

    open_order = ("open", "permission", compare("order.status", "eq", "open"), ["ship"])
    either = draft(paid, open_order)
    found = analyse(either, SOURCE)
    assert {("warning", "restriction-as-permission", "paid"), ("warning", "restriction-as-permission", "open")} <= set(codes(found)), \
        "neither permission is overridden outright, yet each lets through what the other's sentence restricts"
    both = tighten(either, found, SOURCE)
    assert decide(both, {"order.paid": True, "order.status": "cancelled"}) == "BLOCK"
    assert decide(both, {"order.paid": True, "order.status": "open"}) == "ALLOW"

    alternatives = draft(base, paid, ("small", "permission", compare("order.units", "le", 500), ["ship"], "paid"))
    one = tighten(alternatives, analyse(alternatives, SOURCE), SOURCE)
    assert one.rules[-1].rule_id == "paid.only" and len(one.rules) == 4, "permissions of one clause are alternatives"
    assert decide(one, {"order.paid": False, "order.units": 5}) == "ALLOW"
    assert decide(one, {"order.paid": False, "order.units": 900}) == "BLOCK"

    for untouched, why in (
            (draft(base, paid, covered="Clerks should be friendly."), "a sentence without restriction wording"),
            (draft(base, paid, ("unpaid", "prohibition", compare("order.paid", "eq", False), ["ship"], "paid")),
             "a clause that already restricts the tool on the same fact"),
            (draft(paid), "a permission that is the only way to allow the call"),
            (draft(base, ("paid", "permission", TRUE, ["ship"])), "an unconditional grant")):
        assert "restriction-as-permission" not in {finding.code for finding in analyse(untouched, SOURCE)}, why
    status = {"op": "any", "operands": [compare("order.status", "eq", "open"), compare("order.status", "eq", "cancelled"),
                                         {"op": "not", "operand": {"op": "exists", "operand": {"fact": "order.status"}}}]}
    always = draft(base, ("known", "permission", status, ["ship"]))
    assert tighten(always, analyse(always, SOURCE), SOURCE) is always, "a prohibition that could never apply is not added"


def test_a_tool_permitted_outright_keeps_the_conditions_other_sentences_state_for_it(monkeypatch):
    """ "Can be shipped if paid", written as a permission next to a permission with no condition, limits nothing. The
    sentences that state when the tool is permitted are alternatives, so one prohibition of "none of them" is added."""
    from policyguard import analysis
    from policyguard.analysis import tighten
    from policyguard.reference import evaluate_reference

    sentences = {"base": "Clerks ship orders for the shop.", "paid": "An order can be shipped if it is paid.",
                 "only": "Only small orders are shipped.",
                 "signed": "An order can also be shipped when a manager signed off.", "nice": "Clerks should be friendly.",
                 "gone": "A cancelled order is not shipped."}
    source = SourceDocument.from_bytes("shop", " ".join(sentences.values()).encode())
    paid, signed = compare("order.paid", "eq", True), compare("manager.present", "eq", True)

    def made(*rules):
        spans = {}
        for name, sentence in sentences.items():
            start = source.text.index(sentence)
            spans[name] = {"document_id": "shop", "document_sha256": source.sha256, "start": start,
                           "end": start + len(sentence), "quote": sentence}
        return PolicyDraft.model_validate({"change_rationale": None, "clauses": [
            {"clause_id": name, "source": spans[name], "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
             "affected_tools": ["ship"], "scope_known": True, "clarification": None} for name in dict.fromkeys(rule[0] for rule in rules)],
            "rules": [{"rule_id": f"{name}.{position}", "clause_id": name, "source": spans[name], "tools": ["ship"], "kind": kind,
                       "when": when, "requirement": None} for position, (name, kind, when) in enumerate(rules)]})

    decide = lambda candidate, **facts: evaluate_reference(candidate, source, "ship", facts)["kind"]
    loose = made(("base", "permission", TRUE), ("paid", "permission", paid), ("signed", "permission", signed))
    assert decide(loose, **{"order.paid": False, "manager.present": False}) == "ALLOW"
    found = [finding for finding in analyse(loose, source) if finding.code == "restriction-as-permission"]
    assert [finding.subject for finding in found] == ["paid"] and "states when" in found[0].message
    assert "paid.1" in found[0].message and "signed.2" in found[0].message
    fixed = tighten(loose, analyse(loose, source), source)
    added = fixed.rules[-1]
    assert (added.rule_id, added.kind, added.clause_id, added.tools) == ("paid.only", "prohibition", "paid", ["ship"])
    assert added.when.model_dump(mode="json") == {"op": "not", "operand": {"op": "any", "operands": [paid, signed]}}
    assert len(fixed.rules) == 4, "one prohibition for the tool: the stated cases are alternatives"
    assert [decide(fixed, **{"order.paid": a, "manager.present": b}) for a, b in ((False, False), (True, False), (False, True))] == [
        "BLOCK", "ALLOW", "ALLOW"]
    assert tighten(fixed, analyse(fixed, source), source) is fixed, "nothing is added twice"

    members = made(("only", "permission", compare("order.units", "le", 500)), ("paid", "permission", paid))
    assert decide(members, **{"order.paid": False, "order.units": 5}) == "ALLOW", "the sentence that restricts allows it"
    both = tighten(members, analyse(members, source), source)
    assert sorted(rule.rule_id for rule in both.rules if rule.kind == "prohibition") == ["only.only", "paid.only"]
    assert [decide(both, **{"order.paid": a, "order.units": b}) for a, b in ((False, 5), (True, 900), (True, 5))] == [
        "BLOCK", "BLOCK", "ALLOW"], "a restriction has to hold and one stated case has to apply"

    for untouched, why in (
            (made(("paid", "permission", paid), ("signed", "permission", signed)), "no other permission allows the call"),
            (made(("base", "permission", TRUE), ("nice", "permission", paid)), "a sentence that states no condition"),
            (made(("base", "permission", TRUE), ("paid", "permission", paid), ("paid", "prohibition", {"op": "not", "operand": paid})),
             "a clause that already restricts the tool on the same fact")):
        assert tighten(untouched, analyse(untouched, source), source) is untouched, why
    shut = made(("base", "permission", TRUE), ("paid", "permission", paid), ("gone", "prohibition", paid))
    assert tighten(shut, analyse(shut, source), source) is shut, "a prohibition that would leave no call allowed is not added"

    # A tool with too many inputs to decide each one: a sample of them shows the same, and is the proof.
    monkeypatch.setattr(analysis, "MAX_INPUTS_PER_TOOL", 1)
    assert [finding.subject for finding in analyse(loose, source) if finding.code == "restriction-as-permission"] == ["paid"]
    sampled = tighten(loose, analyse(loose, source), source)
    assert [rule.model_dump(mode="json") for rule in sampled.rules] == [rule.model_dump(mode="json") for rule in fixed.rules]
    assert tighten(shut, analyse(shut, source), source) is shut, "nor where no sampled call would be allowed any more"
    worded = draft(("base", "permission", TRUE, ["ship"]), ("paid", "permission", compare("order.paid", "eq", True), ["ship"]))
    assert tighten(worded, analyse(worded, SOURCE), SOURCE).rules[-1].rule_id == "paid.only", "a restriction as a permission too"


def test_a_restriction_leaves_alone_the_case_another_sentence_grants_apart_from_it():
    """ "Another clerk's order only when a manager is present" restricts the orders it names. The sentence beside it
    grants one's own, and no call is both, so the opposite case of the restriction does not refuse one's own."""
    from policyguard.analysis import tighten
    from policyguard.reference import evaluate_reference

    sentences = {"base": "Clerks ship orders for the shop.", "own": "A clerk can ship an open order.",
                 "other": "A cancelled order is shipped only when a manager is present."}
    source = SourceDocument.from_bytes("shop", " ".join(sentences.values()).encode())
    is_open, cancelled = compare("order.status", "eq", "open"), compare("order.status", "eq", "cancelled")
    present = compare("manager.present", "eq", True)
    narrow = {"op": "all", "operands": [cancelled, present]}

    def made(*rules):
        spans = {}
        for name, sentence in sentences.items():
            start = source.text.index(sentence)
            spans[name] = {"document_id": "shop", "document_sha256": source.sha256, "start": start,
                           "end": start + len(sentence), "quote": sentence}
        return PolicyDraft.model_validate({"change_rationale": None, "clauses": [
            {"clause_id": name, "source": spans[name], "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
             "affected_tools": ["ship"], "scope_known": True, "clarification": None} for name in dict.fromkeys(rule[0] for rule in rules)],
            "rules": [{"rule_id": f"{name}.{position}", "clause_id": name, "source": spans[name], "tools": ["ship"], "kind": kind,
                       "when": when, "requirement": None} for position, (name, kind, when) in enumerate(rules)]})

    decide = lambda candidate, status, manager: evaluate_reference(
        candidate, source, "ship", {"order.status": status, "manager.present": manager})["kind"]
    cases = (("open", False), ("open", True), ("cancelled", True), ("cancelled", False))

    apart = made(("own", "permission", is_open), ("other", "permission", narrow))
    assert "restriction-as-permission" not in {finding.code for finding in analyse(apart, source)}
    assert tighten(apart, analyse(apart, source), source) is apart
    assert [decide(apart, *case) for case in cases] == ["ALLOW", "ALLOW", "ALLOW", "BLOCK"]

    # A permission with no condition lets the restricted case through: it is refused, and the case granted apart stays.
    loose = made(("base", "permission", TRUE), ("own", "permission", is_open), ("other", "permission", narrow))
    assert decide(loose, "cancelled", False) == "ALLOW"
    found = analyse(loose, source)
    assert [finding.subject for finding in found if finding.code == "restriction-as-permission"] == ["other"]
    fixed = tighten(loose, found, source)
    added = fixed.rules[-1]
    assert (added.rule_id, added.kind, added.clause_id) == ("other.only", "prohibition", "other")
    assert added.when.model_dump(mode="json") == {"op": "not", "operand": {"op": "any", "operands": [narrow, is_open]}}
    assert [decide(fixed, *case) for case in cases] == ["ALLOW", "ALLOW", "ALLOW", "BLOCK"]
    assert tighten(fixed, analyse(fixed, source), source) is fixed, "nothing is added twice"

    # A case that can apply to the same call as the restriction is not apart from it: the restriction covers it.
    paid = compare("order.paid", "eq", True)
    within = made(("own", "permission", paid), ("other", "permission", narrow))
    closed = tighten(within, analyse(within, source), source)
    assert closed.rules[-1].rule_id == "other.only"
    assert closed.rules[-1].when.model_dump(mode="json") == {"op": "not", "operand": narrow}


def test_a_fact_whose_absence_two_tools_test_is_analysed():
    known = {"op": "exists", "operand": {"fact": "order.paid"}}
    shared = draft(("ship-known", "permission", known, ["ship"]), ("refund-known", "permission", known, ["refund"]),
                   ("unpaid", "prohibition", compare("order.paid", "eq", False), ["ship", "refund"]))
    assert not errors(analyse(shared, SOURCE))


def test_every_input_of_a_tool_gets_the_outcome_each_rule_gives_it_worked_out_once_per_combination_the_rule_reads():
    """Deciding every input of a tool evaluates a rule once per combination of the facts it reads, not once per
    input, and gives every input the outcome evaluating the rule on it gives."""
    from policyguard import analysis

    rules = draft(*GOOD, ("mine", "prohibition", {"op": "all", "operands": [
        {"op": "gt", "left": {"fact": "order.units"}, "right": {"fact": "order.limit"}},
        {"op": "not", "operand": {"op": "exists", "operand": {"fact": "manager.present"}}}]}, ["ship"])).rules
    names = ["manager.present", "order.limit", "order.paid", "order.status", "order.units"]
    options = [[True, False, None], [0, 1, 500, 501, None], [True, False, None], ["open", "cancelled", None], [0, 500, 501, None]]
    calls = []
    real = analysis._outcome
    analysis._outcome = lambda rule, facts: calls.append(rule.rule_id) or real(rule, facts)
    try:
        rows = list(analysis._rows(rules, names, options))
    finally:
        analysis._outcome = real
    assert len(rows) == 3 * 5 * 3 * 3 * 4
    assert {name: calls.count(name) for name in ("pay", "big", "gone", "mine")} == {"pay": 3, "big": 12, "gone": 3, "mine": 60}
    for picked, row in rows:
        facts = analysis._input(names, options, picked)
        assert row == tuple(real(rule, facts) for rule in rules), facts
    assert {outcome for _, row in rows for outcome in row} == {"PERMIT", "IRRELEVANT", "UNKNOWN", "BLOCK", "REQUIRE", "SATISFIED"}
