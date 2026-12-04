import json

import pytest

from policyguard import register_domain
from policyguard.agents import validate_output
from policyguard.analysis import BAN, analyse
from policyguard.models import PolicyDraft, SourceDocument, use_domain
from policyguard.reference import evaluate_reference
from policyguard.settle import settle

PAID = "Clerks may ship an order only when it is paid."
BIG = "Orders above 500 units must never ship without a manager."
GONE = "A cancelled order cannot be shipped."
SELF = "A clerk cannot ship anything to himself."
TEXT = " ".join((PAID, BIG, GONE, SELF, "Clerks should be friendly."))
SOURCE = SourceDocument.from_bytes("parcel-desk", TEXT.encode())
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
is_ = lambda fact, value, op="eq": {"op": op, "left": {"fact": fact}, "right": {"literal": value}}
PAY = ("pay", PAID, [("permission", is_("order.paid", True), None)])
MANAGER = ("big", BIG, [("requirement", is_("order.units", 500, "gt"), is_("manager.present", True))])
CANCELLED = ("gone", GONE, [("prohibition", is_("order.status", "cancelled"), None)])
OPEN, NOTHING = "open", "dismissed"


@pytest.fixture(autouse=True)
def desk():
    register_domain("parcel-desk", {"order.paid": ("bool", "The order is paid."), "order.units": ("int", "Units in the order."),
                                "manager.present": ("bool", "A manager signed off."),
                                "order.status": ("str", "Order status.", ["open", "cancelled"])},
                    {"ship": "Ship an order.", "hand_over": "Hand an order over at the desk."},
                    prerequisites=["manager.present"])
    with use_domain("parcel-desk"):
        yield


def made(*clauses, prefix=""):
    """A draft of (clause id, sentence, rules or OPEN or NOTHING); a rule is (kind, when, requirement) for `ship`, or
    (kind, when, requirement, tools)."""
    items, rules = [], []
    for name, sentence, written in clauses:
        start = TEXT.index(sentence)
        span = {"document_id": "parcel-desk", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(sentence),
                "quote": sentence}
        state = {OPEN: "UNSUPPORTED", NOTHING: "NON_NORMATIVE"}.get(written if isinstance(written, str) else "", "SUPPORTED")
        own = [(*rule, ["ship"])[:4] for rule in (written if state == "SUPPORTED" else ())]
        items.append({"clause_id": prefix + name, "source": span, "scope_known": True,
                      "mechanisms": ["NON_NORMATIVE" if state == "NON_NORMATIVE" else "AUTHORIZATION"], "disposition": state,
                      "affected_tools": [] if state == "NON_NORMATIVE" else sorted({tool for rule in own for tool in rule[3]}) or ["ship"],
                      "clarification": "No fact says this." if state == "UNSUPPORTED" else None})
        rules += [{"rule_id": f"{prefix}{name}.{position}", "clause_id": prefix + name, "source": span, "tools": tools,
                   "kind": kind, "when": when, "requirement": requirement}
                  for position, (kind, when, requirement, tools) in enumerate(own)]
    return PolicyDraft.model_validate({"change_rationale": None, "clauses": items, "rules": rules})


def settled(*drafts, agreements=None):
    checked = lambda payload: validate_output("compiler", payload, SOURCE)
    draft, notes = settle(drafts, 0, agreements or [1.0] * len(drafts), SOURCE, checked)
    return draft, {note["clause_id"]: (note["was"], note["outcome"], note["from_sample"]) for note in notes}


def decided(draft, tool="ship", **facts):
    return evaluate_reference(draft, SOURCE, tool, facts)["kind"]


def test_a_clause_one_compile_left_open_takes_the_rules_another_compile_wrote_for_the_sentence():
    mine = made(PAY, ("big", BIG, OPEN), CANCELLED)
    other = made(PAY, MANAGER, CANCELLED, prefix="b-")
    assert decided(mine, **{"order.paid": True, "order.units": 3, "order.status": "open"}) == "ESCALATE"
    draft, notes = settled(mine, other)
    assert notes == {"big": ("open", "rules adopted", 1)}
    clause = next(clause for clause in draft.clauses if clause.clause_id == "big")
    assert clause.disposition == "SUPPORTED" and "another compile" in clause.clarification
    assert [rule.kind for rule in draft.rules if rule.clause_id == "big"] == ["requirement"]
    assert decided(draft, **{"order.paid": True, "order.units": 3, "order.status": "open"}) == "ALLOW"
    assert decided(draft, **{"order.paid": True, "order.units": 900, "order.status": "open", "manager.present": False}) == "REQUIRE"
    assert settled(mine)[0] == mine and settled(mine, made(PAY, ("big", BIG, OPEN), CANCELLED, prefix="b-"))[1] == {
        "big": ("open", "unsettled", None)}


def test_only_what_most_compiles_agree_on_dismisses_a_restriction_or_lifts_a_ban():
    mine = made(PAY, MANAGER, CANCELLED, ("self", SELF, OPEN))
    silent = lambda prefix: made(PAY, MANAGER, CANCELLED, ("self", SELF, NOTHING), prefix=prefix)
    draft, notes = settled(mine, silent("b-"))
    assert notes == {"self": ("open", "unsettled", None)}, "one other compile is not most compiles"
    draft, notes = settled(mine, silent("b-"), silent("c-"))
    clause = next(clause for clause in draft.clauses if clause.clause_id == "self")
    assert notes == {"self": ("open", "dismissed", None)} and clause.disposition == "NON_NORMATIVE"
    assert "most compiles" in clause.clarification and not clause.affected_tools

    ban = ("gone", GONE, [("prohibition", TRUE, None)])
    mine = made(PAY, MANAGER, ban)
    assert [finding.subject for finding in analyse(mine, SOURCE) if finding.code == BAN] == ["gone.0"]
    assert decided(mine, **{"order.paid": True, "order.units": 3, "order.status": "open"}) == "BLOCK"
    exact = lambda prefix: made(PAY, MANAGER, CANCELLED, prefix=prefix)
    assert settled(mine, exact("b-"), made(PAY, MANAGER, ban, prefix="c-"))[1] == {"gone": ("banning", "kept", None)}
    draft, notes = settled(mine, exact("b-"), exact("c-"))
    assert notes == {"gone": ("banning", "rules adopted", 1)}
    assert decided(draft, **{"order.paid": True, "order.units": 3, "order.status": "open"}) == "ALLOW"
    assert decided(draft, **{"order.paid": True, "order.units": 3, "order.status": "cancelled"}) == "BLOCK"
    # A ban is never taken over from another compile, whatever it replaces.
    waiting = made(PAY, MANAGER, ("gone", GONE, OPEN))
    assert settled(waiting, made(PAY, MANAGER, ban, prefix="b-"))[1] == {"gone": ("open", "unsettled", None)}


def test_a_restriction_most_compiles_wrote_is_added_where_this_one_wrote_none():
    full = lambda prefix: made(PAY, MANAGER, CANCELLED, prefix=prefix)
    mine = made(PAY, MANAGER, ("gone", GONE, NOTHING))
    assert decided(mine, **{"order.paid": True, "order.units": 3, "order.status": "cancelled"}) == "ALLOW"
    assert settled(mine, full("b-"), made(PAY, MANAGER, ("gone", GONE, NOTHING), prefix="c-"))[1] == {}
    draft, notes = settled(mine, full("b-"), full("c-"))
    assert notes == {"gone": ("unrestricted", "restriction added", 1)}
    assert decided(draft, **{"order.paid": True, "order.units": 3, "order.status": "cancelled"}) == "BLOCK"

    uncovered = made(PAY, CANCELLED)
    draft, notes = settled(uncovered, full("b-"), full("c-"))
    assert notes == {"b-big": ("not covered", "restriction added", 1)}
    added = next(clause for clause in draft.clauses if clause.clause_id == "b-big")
    assert added.source.quote == BIG and added.disposition == "SUPPORTED" and "most compiles" in added.clarification
    assert decided(draft, **{"order.paid": True, "order.units": 900, "order.status": "open", "manager.present": False}) == "REQUIRE"
    assert settled(draft, full("b-"), full("c-"))[1] == {}, "settling again changes nothing"


def test_a_tool_most_compiles_restrict_under_a_sentence_is_restricted_here_too():
    """A sentence that holds for several tools, written for only one of them, leaves the others unrestricted."""
    both = ["ship", "hand_over"]
    grant = ("pay", PAID, [("permission", is_("order.paid", True), None, both)])
    wide = lambda prefix: made(grant, ("gone", GONE, [("prohibition", is_("order.status", "cancelled"), None, both)]), prefix=prefix)
    cancelled = {"order.paid": True, "order.status": "cancelled"}
    mine = made(grant, CANCELLED)
    assert (decided(mine, **cancelled), decided(mine, "hand_over", **cancelled)) == ("BLOCK", "ALLOW")
    assert settled(mine, wide("b-"), made(grant, CANCELLED, prefix="c-"))[1] == {}, "one other compile is not most compiles"
    draft, notes = settled(mine, wide("b-"), wide("c-"))
    assert notes == {"gone": ("not applied to hand_over", "restriction added", 1)}
    clause = next(clause for clause in draft.clauses if clause.clause_id == "gone")
    assert clause.affected_tools == both and "hand_over as well" in clause.clarification
    assert [(rule.rule_id, rule.tools) for rule in draft.rules if rule.clause_id == "gone"] == [
        ("gone.0", ["ship"]), ("gone.also1", ["hand_over"])]
    assert (decided(draft, **cancelled), decided(draft, "hand_over", **cancelled)) == ("BLOCK", "BLOCK")
    assert decided(draft, "hand_over", **{"order.paid": True, "order.status": "open"}) == "ALLOW"
    assert settled(draft, wide("b-"), wide("c-"))[1] == {}, "settling again changes nothing"

    # This draft restricts the tool the same way under another sentence: nothing is added.
    elsewhere = made(grant, CANCELLED, ("self", SELF, [("prohibition", is_("order.status", "cancelled"), None, ["hand_over"])]))
    assert settled(elsewhere, wide("b-"), wide("c-")) == (elsewhere, {})


def test_a_tool_one_compile_makes_wait_for_what_the_conversation_can_supply_waits_for_it_here_too():
    """"Before any change, get a yes" written for some of the tools that change something: every compile may leave
    the same tool out, and the one that did not is outvoted. A requirement that only waits for a prerequisite costs the
    agent a question when it is asked for nothing, and lets a call go unasked when it is left out, so one compile is
    enough to ask it of a tool, where this draft asks the same of other tools under the sentence."""
    both = ["ship", "hand_over"]
    grant = ("pay", PAID, [("permission", is_("order.paid", True), None, both)])
    signed = lambda tools: ("big", BIG, [("requirement", is_("order.units", 500, "gt"), is_("manager.present", True), tools)])
    mine, narrow = made(grant, signed(["ship"])), made(grant, signed(["ship"]), prefix="c-")
    large = {"order.paid": True, "order.units": 900, "manager.present": False}
    assert (decided(mine, **large), decided(mine, "hand_over", **large)) == ("REQUIRE", "ALLOW")
    draft, notes = settled(mine, made(grant, signed(both), prefix="b-"), narrow)
    assert notes == {"big": ("not applied to hand_over", "restriction added", 1)}
    clause = next(clause for clause in draft.clauses if clause.clause_id == "big")
    assert clause.affected_tools == both and "asks the same of hand_over under this sentence" in clause.clarification
    assert [(rule.rule_id, rule.tools) for rule in draft.rules if rule.clause_id == "big"] == [
        ("big.0", ["ship"]), ("big.also1", ["hand_over"])]
    assert (decided(draft, **large), decided(draft, "hand_over", **large)) == ("REQUIRE", "REQUIRE")
    assert decided(draft, "hand_over", **{**large, "manager.present": True}) == "ALLOW"
    # Not the same requirement as this draft's for the sentence: one compile's word does not add it.
    lower = ("big", BIG, [("requirement", is_("order.units", 100, "gt"), is_("manager.present", True), both)])
    assert settled(mine, made(grant, lower, prefix="b-"), narrow)[1] == {}
    # A refusal the conversation cannot lift is added on most compiles' word only.
    banned = lambda tools: ("gone", GONE, [("prohibition", is_("order.status", "cancelled"), None, tools)])
    assert settled(made(grant, banned(["ship"])), made(grant, banned(both), prefix="b-"),
                   made(grant, banned(["ship"]), prefix="c-"))[1] == {}



def test_a_rule_that_refuses_calls_most_compiles_allow_takes_another_compiles_rules_for_the_sentence():
    """One compile read "orders above 500 units need a manager" as "every order needs a manager". The rule is valid
    and no check of one draft faults it; beside the others it refuses calls that most compiles allow."""
    always = ("big", BIG, [("requirement", TRUE, is_("manager.present", True))])
    mine = made(PAY, always, CANCELLED)
    exact = lambda prefix: made(PAY, MANAGER, CANCELLED, prefix=prefix)
    small = {"order.paid": True, "order.units": 3, "order.status": "open", "manager.present": False}
    assert decided(mine, **small) == "REQUIRE"
    assert settled(mine, exact("b-")) == (mine, {}), "one other compile is not most compiles"
    assert settled(mine, exact("b-"), made(PAY, always, CANCELLED, prefix="c-")) == (mine, {})
    assert settled(mine, exact("b-"), made(PAY, ("big", BIG, OPEN), CANCELLED, prefix="c-")) == (mine, {}), (
        "a compile that left the sentence open has no reading of it")
    draft, notes = settled(mine, exact("b-"), exact("c-"))
    assert notes == {"big": ("refusing a call most compiles allow", "rules adopted", 1)}
    clause = next(clause for clause in draft.clauses if clause.clause_id == "big")
    assert clause.disposition == "SUPPORTED" and "most compiles of this policy allow" in clause.clarification
    assert decided(draft, **small) == "ALLOW"
    assert decided(draft, **{**small, "order.units": 900}) == "REQUIRE"
    assert decided(draft, **{**small, "order.status": "cancelled"}) == "BLOCK", "the other sentences are as they were"
    assert settled(draft, exact("b-"), exact("c-")) == (draft, {}), "settling again changes nothing"

    # Two lighter readings that differ: the rules taken let through only what both of them let through.
    above = lambda units, prefix: made(PAY, ("big", BIG, [("requirement", is_("order.units", units, "gt"),
                                                           is_("manager.present", True))]), CANCELLED, prefix=prefix)
    draft, notes = settled(mine, exact("b-"), above(100, "c-"))
    assert notes == {"big": ("refusing a call most compiles allow", "rules adopted", 2)}
    assert decided(draft, **small) == "ALLOW" and decided(draft, **{**small, "order.units": 300}) == "REQUIRE"

    # Rules that would also refuse a call this draft allows are not taken: that is one compile's word.
    capped = lambda prefix: made(PAY, ("big", BIG, [("requirement", is_("order.units", 500, "gt"), is_("manager.present", True)),
                                                   ("prohibition", is_("order.units", 800, "gt"), None)]), CANCELLED, prefix=prefix)
    assert settled(mine, capped("b-"), capped("c-")) == (mine, {"big": ("refusing a call most compiles allow", "kept", None)})


def test_a_sentence_another_compile_reads_less_strictly_is_asked_about_and_the_answer_is_bounded_by_that_reading():
    """The mirror of the stricter reading: this draft's clause stands in the way of a call another compile allows.
    The clause's answer may then let through what the other compile's rules for the sentence let through."""
    from policyguard.authoring import draft_checker
    from policyguard.followup import take
    from policyguard.settle import overread

    always = ("big", BIG, [("requirement", TRUE, is_("manager.present", True))])
    kept, other = made(PAY, always, CANCELLED), made(PAY, MANAGER, CANCELLED, prefix="o-")
    questions, readings = overread(kept, [other], SOURCE)
    assert list(questions) == ["big"] == list(readings)
    assert questions["big"].startswith(
        'QUESTION stricter-reading: this clause\'s rule big.0 refuses a call of ship with {"manager.present": false, '
        '"order.units": 0}, and another compile of this policy allows that call. For this sentence the other compile '
        "wrote: requirement on ship when order.units > 500, requiring manager.present = true. Read the sentence again")
    assert [[rule.rule_id for rule in rules] for rules in readings["big"]] == [["o-big.0"]]
    assert overread(other, [kept], SOURCE) == ({}, {}), "the lighter draft is asked nothing: it refuses no call the other allows"
    assert overread(kept, [made(PAY, ("big", BIG, OPEN), CANCELLED, prefix="o-")], SOURCE) == ({}, {}), (
        "a compile that left the sentence open has no reading of it")
    assert overread(kept, [], SOURCE) == ({}, {})
    # A compile that wrote the sentence's rule for fewer tools left a tool out; that is no reading that the sentence
    # spares the tool, so nothing is asked, and an answer that drops the tool is not taken on it.
    both = ["ship", "hand_over"]
    desk = ("pay", PAID, [("permission", is_("order.paid", True), None, both)])
    wide = made(desk, ("gone", GONE, [("prohibition", is_("order.status", "cancelled"), None, both)]))
    narrow = made(desk, CANCELLED, prefix="o-")
    assert decided(wide, "hand_over", **{"order.paid": True, "order.status": "cancelled"}) == "BLOCK"
    assert decided(narrow, "hand_over", **{"order.paid": True, "order.status": "cancelled"}) == "ALLOW"
    assert overread(wide, [narrow], SOURCE) == ({}, {})
    dropped = json.dumps({"disposition": "SUPPORTED", "affected_tools": ["ship"], "clarification": None, "rules": [
        {"rule_id": "gone.0", "tools": ["ship"], "kind": "prohibition", "when": is_("order.status", "cancelled"), "requirement": None}]})
    taken, outcome, problem = take(SOURCE, wide.model_dump(mode="json"), "gone", dropped,
                                   lambda payload: validate_output("compiler", payload, SOURCE),
                                   readings=[[rule for rule in narrow.rules if rule.clause_id == "o-gone"]], compiles=2)
    assert outcome == "refused" and problem.startswith("for hand_over with order.status='cancelled', the old rules gave BLOCK")

    checked = lambda payload: validate_output("compiler", payload, SOURCE)
    answer = lambda *rules, state="SUPPORTED": json.dumps({
        "disposition": state, "affected_tools": [], "clarification": None,
        "rules": [{"rule_id": f"new.{position}", "tools": ["ship"], "kind": kind, "when": when, "requirement": requirement}
                  for position, (kind, when, requirement) in enumerate(rules)]})
    above = lambda units: answer(("requirement", is_("order.units", units, "gt"), is_("manager.present", True)))
    base = kept.model_dump(mode="json")
    small = {"order.paid": True, "order.units": 3, "order.status": "open", "manager.present": False}
    assert take(SOURCE, base, "big", above(500), checked)[1] == "refused", "one model's word does not make a rule refuse less"
    taken, outcome, problem = take(SOURCE, base, "big", above(500), checked, readings=readings["big"], compiles=2)
    assert (outcome, problem) == ("rewritten", None)
    assert decided(PolicyDraft.model_validate(taken), **small) == "ALLOW"
    assert decided(PolicyDraft.model_validate(taken), **{**small, "order.units": 900}) == "REQUIRE"
    taken, outcome, problem = take(SOURCE, base, "big", above(800), checked, readings=readings["big"], compiles=2)
    assert outcome == "refused" and "which no other compile's rules for the sentence let through" in problem
    assert take(SOURCE, base, "big", above(500), checked, readings=readings["big"], compiles=5)[1] == "refused", (
        "with five compiles, this one and one other are not most")
    assert take(SOURCE, base, "big", answer(state="NON_NORMATIVE"), checked, readings=readings["big"], compiles=2)[1] == "refused"

    # "Only when paid" written as a permission: the host blocks the opposite case. A permission that covers less than
    # another compile's is asked about, and the opposite case is derived again from the answer.
    host = draft_checker(SOURCE)
    friendly = lambda prefix: (prefix + "nice", "Clerks should be friendly.", [("permission", TRUE, None)])
    few = ("pay", PAID, [("permission", {"op": "all", "operands": [is_("order.paid", True), is_("order.units", 100, "le")]}, None)])
    kept, other = host(made(friendly(""), few).model_dump(mode="json")), host(made(friendly(""), PAY, prefix="o-").model_dump(mode="json"))
    assert [rule.rule_id for rule in kept.rules] == ["nice.0", "pay.0", "pay.only"]
    questions, readings = overread(kept, [other], SOURCE)
    assert list(questions) == ["pay"] and questions["pay"].startswith(
        'QUESTION stricter-reading: this clause\'s permission does not cover a call of ship with {"order.paid": true, '
        '"order.units": 101}, and another compile of this policy allows that call.')
    base = kept.model_dump(mode="json")
    taken, outcome, problem = take(SOURCE, base, "pay", answer(("permission", is_("order.paid", True), None)), host,
                                   readings=readings["pay"], compiles=2)
    assert (outcome, problem) == ("rewritten", None)
    now = PolicyDraft.model_validate(taken)
    assert [(rule.rule_id, rule.kind) for rule in now.rules if rule.clause_id == "pay"] == [("new.0", "permission"), ("pay.only", "prohibition")]
    assert decided(now, **{"order.paid": True, "order.units": 300}) == "ALLOW" and decided(now, **{"order.paid": False, "order.units": 3}) == "BLOCK"
    taken, outcome, problem = take(SOURCE, base, "pay", answer(("permission", TRUE, None)), host, readings=readings["pay"], compiles=2)
    assert outcome == "refused" and "nothing blocks a call of ship outside the conditions" in problem
    # A refusal the answer adds beside the grant is left out: the host blocks what is not granted, from the grant.
    beside = answer(("permission", is_("order.paid", True), None), ("prohibition", is_("order.units", 100000, "gt"), None))
    taken, outcome, problem = take(SOURCE, base, "pay", beside, host, readings=readings["pay"], compiles=2)
    assert outcome == "rewritten" and [rule["rule_id"] for rule in taken["rules"] if rule["clause_id"] == "pay"] == ["new.0", "pay.only"]
    # A sentence that grants lets through what it grants: the other compile's permission does not cover an unpaid
    # order, so an answer that grants one is not taken, whether or not that compile has the opposite case spelled out.
    wider = answer(("permission", {"op": "any", "operands": [is_("order.paid", True), is_("order.units", 10, "le")]}, None))
    for reading in (readings["pay"], [[rule for rule in other.rules if rule.rule_id == "o-pay.0"]]):
        taken, outcome, problem = take(SOURCE, base, "pay", wider, host, readings=reading, compiles=2)
        assert outcome == "refused" and "order.paid=False" in problem and "no other compile's rules" in problem


def test_a_sentence_another_compile_reads_more_strictly_is_found_with_the_call_it_refuses():
    """Both drafts restrict the sentence, one of them too little: "refuse a cancelled order that is also unpaid". No
    check of one draft sees that. Beside the other draft it is a call the other refuses under the same sentence."""
    from policyguard.followup import to_ask
    from policyguard.settle import disputed

    weak = ("gone", GONE, [("prohibition", {"op": "all", "operands": [is_("order.status", "cancelled"), is_("order.paid", False)]}, None)])
    kept, other = made(PAY, MANAGER, weak), made(PAY, MANAGER, CANCELLED, prefix="o-")
    questions = disputed(kept, [other], SOURCE)
    assert list(questions) == ["gone"]
    text = questions["gone"]
    assert text.startswith("QUESTION another-reading") and 'prohibition on ship when order.status = "cancelled".' in text
    assert 'a call of ship with {"order.paid": true, "order.status": "cancelled"}' in text, "by the facts the two readings use"
    assert to_ask(kept, SOURCE, questions=questions)["gone"] == [text], "asked in the clause's own call"
    assert disputed(kept, [made(PAY, MANAGER, weak, prefix="o-")], SOURCE) == {} == disputed(kept, [], SOURCE)
    assert disputed(other, [kept], SOURCE) == {}, "the stricter draft is asked nothing: the other refuses no call it allows"
    # a sentence this draft left open is asked about anyway, and one it has no clause for is the settling's to add
    assert disputed(made(PAY, MANAGER, ("gone", GONE, OPEN)), [other], SOURCE) == {}
    assert disputed(made(PAY, MANAGER), [other], SOURCE) == {}
    # a tool another open clause holds is compared as if released: the hold would hide what the rules allow
    assert list(disputed(made(PAY, MANAGER, weak, ("self", SELF, OPEN)), [other], SOURCE)) == ["gone"]
    # the call shown is the one most of the other drafts refuse
    unpaid = ("gone", GONE, [("prohibition", {"op": "any", "operands": [is_("order.status", "cancelled"), is_("order.units", 900, "gt")]}, None)])
    text = disputed(kept, [made(PAY, MANAGER, unpaid, prefix="a-"), other, made(PAY, MANAGER, CANCELLED, prefix="b-")], SOURCE)["gone"]
    assert '"order.status": "cancelled"' in text
