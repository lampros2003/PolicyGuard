import pytest

from policyguard import register_domain
from policyguard.authoring import draft_checker
from policyguard.models import SourceDocument, use_domain
from policyguard.reference import evaluate_reference

HELP = "As a telecom agent, you can help users with line suspension and password resets."
RESUME = ("You are allowed to lift the suspension after the user has paid all their overdue bills. You are not allowed "
          "to lift the suspension if the line's contract end date is in the past.")
OWN = "The agent can reset the password of the person asking."
OTHERS = "It can reset another employee's password only when the person asking is that employee's manager."
TEXT = " ".join((HELP, RESUME, OWN, OTHERS))
SOURCE = SourceDocument.from_bytes("lines", TEXT.encode())
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
is_ = lambda fact, value=True: {"op": "eq", "left": {"fact": fact}, "right": {"literal": value}}
both = lambda *operands: {"op": "all", "operands": list(operands)}


@pytest.fixture(autouse=True)
def lines():
    register_domain("relied-lines", {"bills.paid": ("bool", "The user has no overdue bill."),
                                     "line.contract_ended": ("bool", "The line's contract end date is in the past."),
                                     "is_owner": ("bool", "The person asking owns the account."),
                                     "is_manager": ("bool", "The person asking manages the account's owner.")},
                    {"resume_line": "Lift the suspension of a line.", "reset_password": "Reset an account's password."},
                    fact_tools={"bills.paid": ["resume_line"], "line.contract_ended": ["resume_line"],
                                "is_owner": ["reset_password"], "is_manager": ["reset_password"]})
    with use_domain("relied-lines"):
        yield


def compiled(*clauses):
    """The draft the host records for (clause id, sentence, [(kind, when)], tool)."""
    items, rules = [], []
    for name, sentence, written, tool in clauses:
        start = TEXT.index(sentence)
        span = {"document_id": "lines", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(sentence),
                "quote": sentence}
        items.append({"clause_id": name, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                      "affected_tools": [tool], "scope_known": True, "clarification": None})
        rules += [{"rule_id": f"{name}.{position}", "clause_id": name, "source": span, "tools": [tool], "kind": kind,
                   "when": when, "requirement": None} for position, (kind, when) in enumerate(written)]
    return draft_checker(SOURCE)({"change_rationale": None, "clauses": items, "rules": rules})


def decided(draft, tool, **facts):
    return evaluate_reference(draft, SOURCE, tool, facts)["kind"]


def test_a_condition_stays_a_limit_when_its_sentence_forbids_another_case_and_a_general_sentence_permits_the_tool():
    draft = compiled(("help", HELP, [("permission", TRUE)], "resume_line"),
                     ("resume", RESUME, [("permission", both(is_("bills.paid"), is_("line.contract_ended", False))),
                                         ("prohibition", is_("line.contract_ended"))], "resume_line"))
    assert [rule.rule_id for rule in draft.rules if rule.clause_id == "resume"] == ["resume.0", "resume.1", "resume.only"]
    resume = lambda paid, ended: decided(draft, "resume_line", **{"bills.paid": paid, "line.contract_ended": ended})
    assert resume(False, False) == "BLOCK", "the general sentence does not lift 'after the bills are paid'"
    assert resume(True, False) == "ALLOW"
    assert resume(True, True) == "BLOCK" and resume(False, True) == "BLOCK"


def test_no_limit_is_added_when_the_sentence_forbids_every_case_it_leaves_out_but_one_another_sentence_grants():
    neither = both(is_("is_owner", False), is_("is_manager", False))
    for general in ((), (("help", HELP, [("permission", TRUE)], "reset_password"),)):
        draft = compiled(*general, ("own", OWN, [("permission", is_("is_owner"))], "reset_password"),
                         ("others", OTHERS, [("permission", is_("is_manager")), ("prohibition", neither)], "reset_password"))
        assert [rule.rule_id for rule in draft.rules if rule.clause_id == "others"] == ["others.0", "others.1"]
        kinds = [decided(draft, "reset_password", is_owner=owner, is_manager=manager)
                 for owner, manager in ((True, False), (False, True), (False, False))]
        assert kinds == ["ALLOW", "ALLOW", "BLOCK"], "one's own password is the case the other sentence grants"
