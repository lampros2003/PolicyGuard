import json

import pytest

from policyguard import register_domain
from policyguard.analysis import OVERRIDE, analyse, overridden
from policyguard.authoring import draft_checker
from policyguard.followup import take, to_ask
from policyguard.models import PolicyDraft, SourceDocument, use_domain
from policyguard.reference import evaluate_reference

OWN = "The agent can reset the password of the person asking."
OTHERS = "It can reset another employee's password only when the person asking is that employee's manager."
GOLD = "Refunds are permitted for gold members."
DELIVERED = "Refunds are permitted only if the order is delivered."
TEXT = " ".join((OWN, OTHERS, GOLD, DELIVERED))
SOURCE = SourceDocument.from_bytes("desk", TEXT.encode())
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
is_ = lambda fact, value=True: {"op": "eq", "left": {"fact": fact}, "right": {"literal": value}}
NEITHER = {"op": "all", "operands": [is_("is_owner", False), is_("is_manager", False)]}


@pytest.fixture(autouse=True)
def desk():
    register_domain("scoped-desk", {"is_owner": ("bool", "The person asking owns the account."),
                                    "is_manager": ("bool", "The person asking manages the account's owner."),
                                    "locked": ("bool", "The account is locked."),
                                    "customer.gold": ("bool", "The customer is a gold member."),
                                    "order.delivered": ("bool", "The order was delivered.")},
                    {"reset_password": "Reset an account's password.", "refund": "Refund an order."},
                    fact_tools={"is_owner": ["reset_password"], "is_manager": ["reset_password"],
                                "locked": ["reset_password"], "customer.gold": ["refund"],
                                "order.delivered": ["refund"]})
    with use_domain("scoped-desk"):
        yield


def compiled(*clauses):
    """The draft the host records for (clause id, sentence, [(kind, when, requirement)], tool)."""
    items, rules = [], []
    for name, sentence, written, tool in clauses:
        start = TEXT.index(sentence)
        span = {"document_id": "desk", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(sentence),
                "quote": sentence}
        items.append({"clause_id": name, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                      "affected_tools": [tool], "scope_known": True, "clarification": None})
        rules += [{"rule_id": f"{name}.{position}", "clause_id": name, "source": span, "tools": [tool], "kind": kind,
                   "when": when, "requirement": requirement}
                  for position, (kind, when, requirement) in enumerate(written)]
    return draft_checker(SOURCE)({"change_rationale": None, "clauses": items, "rules": rules})


def resets(draft, **facts):
    return evaluate_reference(draft, SOURCE, "reset_password", facts)["kind"]


def answer(*rules):
    return json.dumps({"disposition": "SUPPORTED", "affected_tools": ["reset_password"], "clarification": None,
                       "rules": [{"rule_id": None, "kind": kind, "tools": ["reset_password"], "when": when,
                                  "requirement": None} for kind, when in rules]})


def passwords():
    return compiled(("own", OWN, [("permission", is_("is_owner"), None)], "reset_password"),
                    ("others", OTHERS, [("permission", is_("is_manager"), None)], "reset_password"),
                    ("base", GOLD, [("permission", TRUE, None)], "refund"))


def test_a_derived_restriction_that_refuses_a_call_another_sentence_grants_is_asked_about_with_that_call():
    draft = passwords()
    assert [rule.rule_id for rule in draft.rules if rule.clause_id == "others"] == ["others.0", "others.only"]
    assert resets(draft, is_owner=True, is_manager=False) == "BLOCK", "until it is answered the restriction stands"
    assert [(rule.rule_id, tool, other.rule_id, facts) for rule, tool, other, facts in overridden(draft)] == [
        ("others.only", "reset_password", "own.0", {"is_owner": True, "is_manager": False})]
    found = [finding for finding in analyse(draft, SOURCE) if finding.code == OVERRIDE]
    assert [finding.subject for finding in found] == ["others"] and OWN in found[0].message
    asked = to_ask(draft, SOURCE)
    assert list(asked) == ["others"]
    assert asked["others"][0].startswith("QUESTION restriction-scope:")
    assert "is_manager=False, is_owner=True" in asked["others"][0]


def test_an_answer_that_scopes_the_restriction_lets_through_the_call_the_other_sentence_grants():
    draft = passwords()
    base = draft.model_dump(mode="json")
    scoped = answer(("permission", is_("is_manager")), ("prohibition", NEITHER))
    taken, outcome, problem = take(SOURCE, base, "others", scoped, draft_checker(SOURCE))
    assert (outcome, problem) == ("rewritten", None)
    after = PolicyDraft.model_validate(taken)
    assert not overridden(after) and not any(rule.rule_id.endswith(".only") for rule in after.rules)
    assert [resets(after, is_owner=owner, is_manager=manager) for owner, manager in
            ((True, False), (False, True), (False, False), (True, True))] == ["ALLOW", "ALLOW", "BLOCK", "ALLOW"]
    assert to_ask(after, SOURCE) == {}


def test_an_answer_to_that_question_may_not_let_through_a_call_no_sentence_grants():
    draft = passwords()
    loose = ("prohibition", {"op": "all", "operands": [NEITHER, is_("locked")]})
    taken, outcome, problem = take(SOURCE, draft.model_dump(mode="json"), "others",
                                   answer(("permission", is_("is_manager")), loose), draft_checker(SOURCE))
    assert taken is None and outcome == "refused" and "is_owner" in problem and "'is_owner': False" not in problem
    assert "the old rules gave BLOCK" in problem


def test_a_restriction_that_covers_the_granted_case_stays_when_the_answer_keeps_it():
    """ "Refunds are permitted for gold members. Refunds are permitted only if the order is delivered.": the
    restriction refuses undelivered orders of gold members too when the answer says it covers them."""
    draft = compiled(("gold", GOLD, [("permission", is_("customer.gold"), None)], "refund"),
                     ("delivered", DELIVERED, [("permission", is_("order.delivered"), None)], "refund"))
    refunds = lambda candidate, gold, delivered: evaluate_reference(
        candidate, SOURCE, "refund", {"customer.gold": gold, "order.delivered": delivered})["kind"]
    assert [rule.rule_id for rule in draft.rules if rule.clause_id == "delivered"] == ["delivered.0", "delivered.only"]
    assert list(to_ask(draft, SOURCE)) == ["delivered"]
    kept = json.dumps({"disposition": "SUPPORTED", "affected_tools": ["refund"], "clarification": None, "rules": [
        {"rule_id": "delivered.0", "kind": "permission", "tools": ["refund"], "when": is_("order.delivered"),
         "requirement": None}]})
    taken, outcome, problem = take(SOURCE, draft.model_dump(mode="json"), "delivered", kept, draft_checker(SOURCE))
    assert taken is not None, problem
    after = PolicyDraft.model_validate(taken)
    assert outcome == "rewritten" and "delivered.only" in {rule.rule_id for rule in after.rules}
    assert [refunds(after, gold, delivered) for gold, delivered in ((True, False), (True, True), (False, True))] == [
        "BLOCK", "ALLOW", "ALLOW"]
    assert refunds(draft, True, False) == "BLOCK", "and so it is before any answer"


def test_a_permission_the_host_reads_as_a_condition_is_no_grant_to_ask_about():
    """Two sentences that each state a condition ("can be refunded if gold", "only if delivered") both hold: neither
    grants what the other refuses, so nothing is asked."""
    text = "A refund can be issued if the customer is gold."
    global TEXT, SOURCE
    saved = TEXT, SOURCE
    TEXT = " ".join((text, DELIVERED))
    SOURCE = SourceDocument.from_bytes("desk", TEXT.encode())
    try:
        draft = compiled(("gold", text, [("permission", is_("customer.gold"), None)], "refund"),
                         ("delivered", DELIVERED, [("permission", is_("order.delivered"), None)], "refund"))
        assert {rule.rule_id for rule in draft.rules} >= {"delivered.only", "gold.only"}
        assert overridden(draft) == [] and to_ask(draft, SOURCE) == {}
    finally:
        TEXT, SOURCE = saved


def test_with_other_compiles_readings_the_scoped_answer_keeps_its_refusal_and_lets_the_owner_through():
    """In a compile with several samples the clause is asked with the other compiles' rules for the sentence. A clause
    that only granted keeps to granting there, except when it is asked whether its derived block covers a call
    another sentence grants: the answer's refusal of "neither the owner nor the manager" is then what it is for."""
    draft = passwords()
    base = draft.model_dump(mode="json")
    readings = [[rule for rule in draft.rules if rule.rule_id == "others.0"]] * 2
    scoped = answer(("permission", is_("is_manager")), ("prohibition", NEITHER))
    taken, outcome, problem = take(SOURCE, base, "others", scoped, draft_checker(SOURCE), readings=readings, compiles=3)
    assert (outcome, problem) == ("rewritten", None)
    after = PolicyDraft.model_validate(taken)
    assert not any(rule.rule_id.endswith(".only") for rule in after.rules)
    assert [resets(after, is_owner=owner, is_manager=manager) for owner, manager in
            ((True, False), (False, True), (False, False))] == ["ALLOW", "ALLOW", "BLOCK"]
    loose = ("prohibition", {"op": "all", "operands": [NEITHER, is_("locked")]})
    taken, outcome, problem = take(SOURCE, base, "others", answer(("permission", is_("is_manager")), loose),
                                   draft_checker(SOURCE), readings=readings, compiles=3)
    assert taken is None and outcome == "refused", "a refusal that lets more through than the derived block still is"


def test_with_other_compiles_readings_a_clause_not_asked_about_scope_keeps_to_granting():
    """ "Refunds are permitted for gold members" written with no condition is a general grant, which the derived block
    of "only if delivered" is meant to restrict: nothing is asked about scope, and the clause keeps to granting."""
    draft = compiled(("gold", GOLD, [("permission", TRUE, None)], "refund"),
                     ("delivered", DELIVERED, [("permission", is_("order.delivered"), None)], "refund"))
    assert not overridden(draft, "delivered")
    readings = [[rule for rule in draft.rules if rule.rule_id == "delivered.0"]] * 2
    rewritten = json.dumps({"disposition": "SUPPORTED", "affected_tools": ["refund"], "clarification": None, "rules": [
        {"rule_id": None, "kind": "permission", "tools": ["refund"], "when": is_("order.delivered"), "requirement": None},
        {"rule_id": None, "kind": "prohibition", "tools": ["refund"], "when": is_("order.delivered", False),
         "requirement": None}]})
    taken, outcome, problem = take(SOURCE, draft.model_dump(mode="json"), "delivered", rewritten, draft_checker(SOURCE),
                                   readings=readings, compiles=3)
    assert taken is not None, problem
    rules = [rule for rule in PolicyDraft.model_validate(taken).rules if rule.clause_id == "delivered"]
    assert [rule.kind for rule in rules].count("permission") == 1
    assert [rule.rule_id for rule in rules if rule.kind == "prohibition"] == ["delivered.only"], (
        "the clause keeps its permission and the host derives the block from it")
