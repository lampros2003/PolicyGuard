from policyguard import Guard, register_domain
from policyguard.authoring import draft_checker
from policyguard.models import SourceDocument, use_domain

OVERDUE = "Send the user a payment request for the overdue bill."
LIMIT = "The maximum amount of data that can be refueled is 2GB."
TEXT = " ".join((OVERDUE, LIMIT))
SOURCE = SourceDocument.from_bytes("bills", TEXT.encode())


def guard():
    register_domain("unpermitted-bills", {"bill.status": ("str", "The bill's status."),
                                          "refuel.gb": ("int", "Gigabytes asked for.")},
                    {"send_payment_request": "Ask the user to pay a bill.", "refuel_data": "Add data to a line."},
                    fact_tools={"bill.status": ["send_payment_request"], "refuel.gb": ["refuel_data"]})

    def clause(name, sentence, tool, kind, when):
        start = TEXT.index(sentence)
        span = {"document_id": "bills", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(sentence),
                "quote": sentence}
        return ({"clause_id": name, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                 "affected_tools": [tool], "scope_known": True, "clarification": None},
                {"rule_id": name, "clause_id": name, "source": span, "tools": [tool], "kind": kind, "when": when,
                 "requirement": None})

    overdue = {"op": "eq", "left": {"fact": "bill.status"}, "right": {"literal": "Overdue"}}
    over = {"op": "gt", "left": {"fact": "refuel.gb"}, "right": {"literal": 2}}
    parts = [clause("overdue", OVERDUE, "send_payment_request", "permission", overdue),
             clause("limit", LIMIT, "refuel_data", "prohibition", over)]
    with use_domain("unpermitted-bills"):
        draft = draft_checker(SOURCE)({"change_rationale": None, "clauses": [part[0] for part in parts],
                                       "rules": [part[1] for part in parts]})
    return Guard("unpermitted-bills", draft, SOURCE, engine="python")


def test_a_call_no_rule_permits_is_told_so_with_the_sentence_that_permits_its_tool():
    gate = guard()
    decision = {**gate.decide("send_payment_request", {"bill.status": "Issued"}), "tool": "send_payment_request"}
    assert (decision["kind"], decision["rules"]) == ("BLOCK", [])
    assert gate.feedback(decision) == (
        "POLICY_GUARD BLOCK: this call was NOT executed. No sentence of the policy permits this call. The policy "
        f'permits send_payment_request here: "{OVERDUE}" This call is not permitted as proposed; do not retry it '
        "unchanged.")
    assert gate.feedback(gate.decide("send_payment_request", {"bill.status": "Overdue"})) == ""


def test_a_tool_with_no_permission_and_a_decision_without_its_tool_get_the_plain_sentence():
    gate = guard()
    refused = gate.decide("refuel_data", {"refuel.gb": 1})
    assert refused["kind"] == "BLOCK" and "No sentence of the policy permits this call. This call" in gate.feedback(
        {**refused, "tool": "refuel_data"})
    assert "No sentence of the policy permits this call. This call" in gate.feedback(
        gate.decide("send_payment_request", {"bill.status": "Issued"}))
    cited = gate.feedback(gate.decide("refuel_data", {"refuel.gb": 3}))
    assert LIMIT in cited and "No sentence" not in cited
    unknown = gate.feedback(gate.decide("delete_everything", {}))
    assert unknown.startswith("POLICY_GUARD BLOCK") and "No sentence" not in unknown
