"""Drafted facts are readings of the call, the state and the session; the policy's numbers and conditions stay in the
rules. A fact the conversation can still make true is marked as a prerequisite, and the refusal kinds follow."""
import json
from pathlib import Path

import pytest

from policyguard import Bindings, Guard, domain_from_tools
from policyguard.analysis import refusal_kinds
from policyguard.conversation import Conversation
from policyguard.fact_authoring import draft_bindings, packet, verdict
from policyguard.facts import check_bindings, load_vocabulary
from policyguard.models import PolicyDraft, SourceDocument, names_prerequisites, prerequisite_facts, use_domain

from test_web import OPA

HELPDESK = Path(__file__).resolve().parents[2] / "examples" / "helpdesk"
TOOLS = [{"type": "function", "function": {"name": "order_hardware", "description": "Order hardware for a team.",
          "parameters": {"type": "object", "properties": {"team_id": {"type": "string"}, "total_usd": {"type": "integer"}},
                         "required": ["team_id", "total_usd"]}}},
         {"type": "function", "function": {"name": "reset_password", "description": "Reset a password.",
          "parameters": {"type": "object", "properties": {"account_id": {"type": "string"}}, "required": ["account_id"]}}}]
TEAM = {"get": {"get": {"state": "teams"}, "key": {"arg": "team_id"}}, "key": "member_count"}
ACCOUNT = {"get": {"state": "accounts"}, "key": {"arg": "account_id"}}
STATE = {"teams": {"t1": {"member_count": 4, "kind": "dev"}},
         "accounts": {"ana": {"manager_id": "bo", "status": "left", "days": 45, "resets": 1, "logins": [{"ok": True}]}}}
EXAMPLES = [{"tool": "order_hardware", "arguments": {"team_id": "t1", "total_usd": 1800}, "state": STATE,
             "session": {"requester_id": "bo", "identity_verified": True}},
            {"tool": "reset_password", "arguments": {"account_id": "ana"}, "state": STATE,
             "session": {"requester_id": "bo", "identity_verified": True}}]
READINGS = {
    "lookup": {"get": ACCOUNT, "key": "status"},
    "count of matching items": {"count": {"get": ACCOUNT, "key": "logins"}, "where": "ok", "is": {"const": True}},
    "sum": {"sum": {"get": ACCOUNT, "key": "logins"}, "field": "ok"},
    "length": {"len": {"state": "teams"}},
    "unit scaling": {"scale": {"arg": "total_usd"}, "by": 100},
    "requester is the manager": {"eq": [{"session": "requester_id"}, {"get": ACCOUNT, "key": "manager_id"}]},
    "membership": {"in": [{"arg": "team_id"}, {"state": "teams"}]},
    "earlier calls": {"history": "reset_password", "same": ["account_id"], "hours": 24},
    "confirmation": {"confirmed": "call"},
    "constant key": {"get": {"state": "teams"}, "key": {"const": "t1"}},
}
VERDICTS = {
    "comparison with a constant": ({"lt": [{"get": ACCOUNT, "key": "resets"}, {"const": 3}]}, "bind each side"),
    "comparison of two readings by order": ({"le": [{"arg": "total_usd"}, TEAM]}, "bind each side"),
    "arithmetic with a policy number": ({"scale": TEAM, "by": 500}, '"calc": "mul"'),
    "conditions combined": ({"all": [{"session": "identity_verified"}, {"get": ACCOUNT, "key": "left"}]}, "rule combines"),
    "negation": ({"not": {"session": "identity_verified"}}, "rule combines"),
    "equality with a constant": ({"eq": [{"get": ACCOUNT, "key": "status"}, {"const": "left"}]}, "listing its values"),
    "a default value": ({"first": [{"get": ACCOUNT, "key": "resets"}, {"const": 0}]}, "Drop the constant"),
    "a constant as the fact": ({"const": True}, "Drop the constant"),
}


def test_a_reading_locates_counts_adds_converts_units_and_relates_two_readings_and_nothing_else_is_judged():
    for name, source in READINGS.items():
        assert verdict(source) is None, name
    for name, (source, advice) in VERDICTS.items():
        found = verdict(source)
        assert found and advice in found, name
    assert verdict({"eq": [{"session": "requester_id"}, {"get": ACCOUNT, "key": {"const": "manager_id"}}]}) is None
    assert "with lt" in verdict({"count": {"get": ACCOUNT, "key": "logins"}, "where": "ok", "is": {"lt": [{"arg": "a"}, {"const": 0}]}})


LOGINS = {"get": ACCOUNT, "key": "logins"}
ITEM_OK = {"get": {"var": "item"}, "key": "ok"}
WALKS = {
    "a value per item": {"map": LOGINS, "to": ITEM_OK},
    "the items a relation holds for": {"filter": LOGINS, "where": {"eq": [ITEM_OK, {"session": "identity_verified"}]}},
    "items without repeats, side by side": {"zip": [{"distinct": {"map": LOGINS, "to": ITEM_OK}}, LOGINS]},
    "a name for a value": {"let": {"team": TEAM}, "in": {"add": [{"var": "team"}, {"len": LOGINS}]}},
    "one reading or another": {"if": {"eq": [{"tool": "name"}, {"session": "tool"}]}, "then": TEAM, "else": {"len": LOGINS}},
    "the difference of two readings": {"sub": [{"arg": "total_usd"}, TEAM]},
    "the larger reading": {"max": [{"arg": "total_usd"}, TEAM]},
    "days between two dates": {"duration": [{"session": "joined"}, {"session": "now"}], "unit": "days"},
    "what the user wrote": {"mentioned": {"arg": "team_id"}},
    "the reason the user gave": {"stated": {"moving": ["moving", "relocat*"], "left": ["left the company"]}},
    "a list of readings": {"in": [{"arg": "team_id"}, {"list": [{"session": "team"}, {"session": "other_team"}]}]},
}
WALKED_VERDICTS = {
    "a branch that is a constant": ({"if": {"session": "identity_verified"}, "then": {"const": 1}, "else": TEAM},
                                    "Drop the constant"),
    "a named comparison with a policy number": ({"let": {"n": TEAM}, "in": {"le": [{"var": "n"}, {"const": 5}]}},
                                                "bind each side"),
    "a filter on a policy value": ({"count": {"filter": LOGINS, "where": {"eq": [ITEM_OK, {"const": True}]}}},
                                   "listing its values"),
    "a mapped condition": ({"map": LOGINS, "to": {"not": ITEM_OK}}, "rule combines"),
    "a policy number taken off": ({"sub": [TEAM, {"const": 2}]}, "Drop the constant"),
    "a list of policy values": ({"in": [{"arg": "team_id"}, {"const": ["t1", "t2"]}]}, "the rule compares it"),
}


def test_list_walks_names_branches_and_what_the_user_wrote_are_readings_and_every_part_of_them_is_checked():
    for name, source in WALKS.items():
        assert verdict(source) is None, name
    for name, (source, advice) in WALKED_VERDICTS.items():
        found = verdict(source)
        assert found and advice in found, (name, found)
    for name, source in WALKS.items():
        Bindings.model_validate({"facts": {"a.fact": {"type": "int", "meaning": name, "from": source}}})


def test_records_picked_by_two_conditions_are_counted_one_condition_at_a_time_and_the_drafter_is_told_how():
    """"The open tickets of the customer the call names" picks records by a relation and a status. Picked with all
    in one filter, the status is a constant compared inside a condition; picked one condition at a time, it is the
    `is` of a count, which says where to read. The prompt shows the second way and the check names it."""
    tickets = {"state": "tickets"}
    mine = {"eq": [{"get": {"var": "t"}, "key": "customer_id"}, {"arg": "customer_id"}]}
    nested = {"count": {"filter": tickets, "as": "t", "where": mine}, "where": "status", "is": {"const": "open"}}
    assert verdict(nested) is None
    together = {"len": {"filter": tickets, "as": "t", "where": {"all": [
        mine, {"eq": [{"get": {"var": "t"}, "key": "status"}, {"const": "open"}]}]}}}
    found = verdict(together)
    assert found and "one condition at a time" in found and '{"count": {"filter"' in found
    assert "one condition at a time" in packet(TOOLS, {}, {}, policy="Policy.")["instructions"]
    state = {"tickets": {"k1": {"customer_id": "c1", "status": "open"}, "k2": {"customer_id": "c1", "status": "closed"},
                         "k3": {"customer_id": "c2", "status": "open"}}}
    bindings = Bindings.model_validate({"facts": {"customer.open_tickets": {"type": "int", "meaning": "Open tickets.",
                                                                           "from": nested}}})
    assert bindings.compute("close_customer", {"customer_id": "c1"}, state) == {"customer.open_tickets": 1}
    example = "the prompt's example must itself be a binding that validates"
    shown = packet(TOOLS, {}, {}, policy="Policy.")["instructions"]
    assert json.dumps(nested["is"]) in shown and '"is": "open"' not in shown and '"is": "open"' not in found, example

    # drafted all the same, the pick by both conditions at once is rewritten into the pick one at a time
    close = [{"type": "function", "function": {"name": "close_customer", "description": "Close a customer.", "parameters": {
        "type": "object", "properties": {"customer_id": {"type": "string"}}, "required": ["customer_id"]}}}]
    calls = [{"tool": "close_customer", "arguments": {"customer_id": "c1"}, "state": state, "session": {}}]
    reversed_ = {"filter": tickets, "as": "t", "where": {"all": [{"eq": [{"const": "open"}, {"get": {"var": "t"}, "key": "status"}]}, mine]}}
    for drafted in (together, {"len": reversed_}):
        transport, _ = fake({"facts": {"customer.open_tickets": {"type": "int", "meaning": "Open tickets.", "from": drafted}}})
        bindings, report = draft_bindings(transport, close, {}, {}, policy="A customer with open tickets is not closed.",
                                          examples=lambda: calls, retries=0)
        assert report["accepted"] == ["customer.open_tickets"] and bindings.facts["customer.open_tickets"].source == nested
    two = {"len": {"filter": tickets, "as": "t", "where": {"all": [
        {"eq": [{"get": {"var": "t"}, "key": "status"}, {"const": "open"}]},
        {"eq": [{"get": {"var": "t"}, "key": "kind"}, {"const": "billing"}]}]}}}
    transport, _ = fake({"facts": {"customer.open_tickets": {"type": "int", "meaning": "Open tickets.", "from": two}}})
    _, report = draft_bindings(transport, close, {}, {}, policy="P.", examples=lambda: calls, retries=0)
    assert "a verdict" in report["rejected"]["customer.open_tickets"], "a second comparison with a constant stays one"


def test_both_prompts_list_every_operator_the_bindings_read():
    from policyguard.facts import OPERATORS

    for text in (packet(TOOLS, {}, {}, policy="Policy.")["instructions"],
                 packet(TOOLS, {}, {}, vocabulary={"a": ("int", "A.")})["instructions"]):
        assert not [operator for operator in OPERATORS if f'{{"{operator}"' not in text and f'"{operator}"|' not in text
                    and f'|"{operator}"' not in text], "an operator the prompt does not teach"


def test_the_check_rejects_exactly_the_six_verdicts_the_shipped_helpdesk_draft_used_to_hold():
    """The bindings the helpdesk example was first drafted with: the six that carry the policy's 3, 500, 30 and its
    whole conditions are verdicts, every lookup and relation is a reading."""
    old = {"reset.within_limit": {"lt": [{"get": ACCOUNT, "key": "password_resets_today"}, {"const": 3}]},
           "access.ticket_kind_access": {"eq": [{"get": {"get": {"state": "tickets"}, "key": {"arg": "ticket_id"}}, "key": "kind"},
                                                {"const": "access"}]},
           "access.contractor_admin_production": {"all": [{"eq": [{"arg": "level"}, {"const": "admin"}]},
                                                          {"eq": [{"arg": "system"}, {"const": "production"}]}]},
           "hardware.max_total_usd": {"scale": TEAM, "by": 500},
           "hardware.total_within_limit": {"le": [{"arg": "total_usd"}, {"scale": TEAM, "by": 500}]},
           "close.eligible": {"all": [{"eq": [{"get": ACCOUNT, "key": "status"}, {"const": "left"}]},
                                      {"ge": [{"get": ACCOUNT, "key": "days_since_last_day"}, {"const": 30}]}]},
           "reset.is_manager": READINGS["requester is the manager"],
           "hardware.total_confirmed": {"eq": [{"arg": "total_usd"}, {"session": "confirmed_total_usd"}]},
           "hardware.team_member_count": TEAM}
    assert sorted(name for name, source in old.items() if verdict(source)) == [
        "access.contractor_admin_production", "access.ticket_kind_access", "close.eligible", "hardware.max_total_usd",
        "hardware.total_within_limit", "reset.within_limit"]


def fake(*outputs):
    outputs, packets = list(outputs), []

    class Fake:
        def send(self, request, max_tokens):
            packets.append(request)
            return json.dumps(outputs.pop(0)), {"tokens": 10, "cost_microusd": 0}

    return Fake(), packets


def test_a_drafted_verdict_or_a_repeated_argument_goes_back_saying_what_to_bind_and_the_readings_that_replace_it_are_kept():
    verdicts = {"facts": {
        "hardware.within_limit": {"type": "bool", "meaning": "Total within 500 per member.", "tools": ["order_hardware"],
                                  "from": {"le": [{"arg": "total_usd"}, {"scale": TEAM, "by": 500}]}},
        "close.eligible": {"type": "bool", "meaning": "Left the company.", "tools": ["reset_password"], "from": VERDICTS["equality with a constant"][0]},
        "team.member_count": {"type": "int", "meaning": "Members of the team.", "from": TEAM, "tools": ["order_hardware"]},
        "order.total": {"type": "int", "meaning": "Order total.", "from": {"arg": "total_usd"}, "tools": ["order_hardware"]}}}
    readings = {"facts": {
        "account.status": {"type": "str", "meaning": "Account status.", "values": ["active", "left"], "tools": ["reset_password"],
                           "from": {"get": ACCOUNT, "key": "status"}}}}
    transport, packets = fake(verdicts, readings)
    bindings, report = draft_bindings(transport, TOOLS, {"teams": "map"}, {}, policy="At most $500 per member.",
                                      examples=lambda: EXAMPLES)
    sent = packets[1]["context"]["feedback"]
    assert sent["accepted"] == ["team.member_count"]
    assert set(sent["rejected"]) == {"hardware.within_limit", "close.eligible", "order.total"}
    assert "already give the fact total_usd" in sent["rejected"]["order.total"]
    assert packets[0]["context"]["argument_facts"]["total_usd"] == {"arg": "total_usd"}
    assert sent["rejected"]["hardware.within_limit"].startswith("a verdict, not a reading: it compares two values with le")
    assert "str fact listing its values" in sent["rejected"]["close.eligible"]
    assert report["accepted"] == ["account.status", "team.member_count"] and report["rounds"] == 2

    transport, _ = fake(verdicts)
    bindings, report = draft_bindings(transport, TOOLS, {"teams": "map"}, {}, examples=lambda: EXAMPLES, vocabulary={
        name: (spec["type"], spec["meaning"]) for name, spec in verdicts["facts"].items()})
    assert report["accepted"] == ["close.eligible", "hardware.within_limit", "order.total", "team.member_count"], \
        "a named vocabulary is bound as asked"


def test_a_deep_binding_closed_too_early_is_put_back_together_and_still_checked():
    """What a model wrote for "the requester's role in the workspace": the last `key` of the walk closed too early,
    beside `from`, and the fact's "values" and "tools" closed out to the level of the facts, as facts of their own.
    Both are put back; the repaired binding passes the same checks as any other, and a repair that does not hold (a
    value the examples contradict) is still dropped."""
    member = {"get": {"get": {"get": {"state": "teams"}, "key": {"arg": "team_id"}}, "key": "members"},
              "key": {"session": "requester_id"}}
    state = {"teams": {"t1": {"member_count": 4, "members": {"bo": {"role": "lead"}, "cy": {"role": "member"}}}}}
    examples = [{"tool": "order_hardware", "arguments": {"team_id": "t1", "total_usd": 900}, "state": state,
                 "session": {"requester_id": who}} for who in ("bo", "cy")]
    role = {"type": "str", "meaning": "The requester's role in the team.", "from": member, "key": "role"}
    size = {"type": "int", "meaning": "Members of the team.", "from": TEAM}

    def drafted(*answers):
        transport, _ = fake(*answers, {"facts": {}})
        return draft_bindings(transport, TOOLS, {"teams": "map"}, {"requester_id": "who asks"},
                              policy="Only a team lead may order.", examples=lambda: examples)

    bindings, report = drafted({"facts": {"requester.role": role, "values": ["lead", "member"],
                                          "tools": ["order_hardware"], "team.size": size}})
    assert report["accepted"] == ["requester.role", "team.size"] and not report["rejected"]
    repaired = bindings.facts["requester.role"]
    assert repaired.source == {"get": member, "key": "role"}
    assert (repaired.values, repaired.tools) == (["lead", "member"], ["order_hardware"])
    assert check_bindings(bindings, examples)["requester.role"]["values"] == ["lead", "member"]

    _, report = drafted({"facts": {"team.size": size, "values": ["lead", "member"]}})
    assert report["accepted"] == ["team.size"] and "values" in report["rejected"], "values go to a text fact only"
    _, report = drafted({"facts": {"requester.role": role, "values": ["lead"]}})
    assert "outside its listed values" in report["rejected"]["requester.role"], "a repaired binding is checked as well"


def test_several_drafts_of_a_policys_facts_keep_every_reading_a_draft_found_once_each():
    """One draft of a policy's facts can miss a whole record the policy speaks of; another reads it. Several drafts
    keep every fact any of them found that passes the checks, the same binding under two names once, and say how many
    drafts proposed each, under any name; what no draft got right stays rejected."""
    size = {"type": "int", "meaning": "Members of the team.", "from": TEAM, "tools": ["order_hardware"]}
    manager = {"type": "bool", "meaning": "The requester manages the account.", "tools": ["reset_password"],
               "from": {"eq": [{"session": "requester_id"}, {"get": ACCOUNT, "key": "manager_id"}]}}
    status = {"type": "str", "meaning": "Account status.", "values": ["active", "left"], "tools": ["reset_password"],
              "from": {"get": ACCOUNT, "key": "status"}}
    transport, packets = fake({"facts": {"team.size": size}},
                              {"facts": {"team.member_count": {**size, "meaning": "Team members."},
                                         "requester.is_manager": manager, "broken": {"type": "int", "from": {"nope": 1}}}},
                              {"facts": {"account.status": status, "requester.is_manager": manager}})
    bindings, report = draft_bindings(transport, TOOLS, {"teams": "map", "accounts": "map"}, {"requester_id": "who asks"},
                                      policy="At most $500 per member. Managers reset passwords.",
                                      examples=lambda: EXAMPLES, retries=0, samples=3)
    assert len(packets) == 3 and report["samples"] == 3
    assert report["accepted"] == ["account.status", "requester.is_manager", "team.size"]
    assert {name: entry["drafts"] for name, entry in report["agreement"].items()} == {
        "team.size": 2, "requester.is_manager": 2, "account.status": 1}
    assert list(report["rejected"]) == ["broken"]
    assert bindings.compute("reset_password", {"account_id": "ana"}, STATE, {"requester_id": "bo"}) == {
        "requester.is_manager": True, "account.status": "left"}


def test_one_reading_drafted_under_several_names_for_other_tools_or_as_a_prerequisite_once_is_one_fact():
    """Three drafts read the user's yes to the call, one of them not marking it a prerequisite, and whether the
    requester's identity was checked, each for other tools. Each reading is shown and kept once: under the name most
    drafts used, for every tool any named, a prerequisite since one draft saw that the conversation can still give it."""
    checked = {"session": "identity_verified"}

    def fact(source, tools, prerequisite=False):
        return {"type": "bool", "meaning": "A reading.", "from": source, "tools": tools, "prerequisite": prerequisite}
    transport, _ = fake(
        {"facts": {"verified": fact(checked, ["reset_password"]), "confirmed": fact({"confirmed": "call"}, ["reset_password"])}},
        {"facts": {"requester.verified": fact(checked, ["order_hardware"]),
                   "user_confirmed": fact({"confirmed": "call"}, ["order_hardware"], True)}},
        {"facts": {"requester.verified": fact(checked, ["reset_password"]),
                   "user_confirmed": fact({"confirmed": "call"}, ["reset_password", "order_hardware"], True)}})
    bindings, report = draft_bindings(transport, TOOLS, {}, {}, policy="Managers reset passwords, with a yes.",
                                      examples=lambda: EXAMPLES, retries=0, samples=3)
    assert sorted(bindings.facts) == ["requester.verified", "user_confirmed"]
    assert bindings.facts["requester.verified"].tools == ["reset_password", "order_hardware"]
    assert bindings.facts["user_confirmed"].prerequisite and bindings.prerequisites() == ["user_confirmed"]
    assert {name: entry["drafts"] for name, entry in report["agreement"].items()} == {
        "requester.verified": 3, "user_confirmed": 3}


def test_a_date_drafted_as_text_goes_back_and_the_days_between_two_dates_are_kept():
    """"A refund within 30 days of payment": a rule compares numbers, so the paid date as text decides nothing. Such a
    fact goes back saying to bind the days between the dates, and the number of days the model answers with is kept."""
    state = {"invoices": {"i1": {"paid_on": "2026-11-20"}, "i2": {"paid_on": "2026-10-01"}}}
    tools = [{"type": "function", "function": {"name": "issue_refund", "description": "Refund an invoice.", "parameters": {
        "type": "object", "properties": {"invoice_id": {"type": "string"}}, "required": ["invoice_id"]}}}]
    examples = [{"tool": "issue_refund", "arguments": {"invoice_id": invoice}, "state": state,
                 "session": {"today": "2026-12-04"}} for invoice in ("i1", "i2")]
    paid = {"get": {"get": {"state": "invoices"}, "key": {"arg": "invoice_id"}}, "key": "paid_on"}
    as_text = {"invoice.paid_on": {"type": "str", "meaning": "When the invoice was paid.", "from": paid}}
    days = {"invoice.days_since_paid": {"type": "int", "meaning": "Whole days from payment to today.",
                                        "from": {"duration": [paid, {"session": "today"}], "unit": "days"}}}
    transport, packets = fake({"facts": as_text}, {"facts": days})
    bindings, report = draft_bindings(transport, tools, state, {"today": "today's date"},
                                      policy="A refund is possible only within 30 days of the date the invoice was paid.",
                                      examples=lambda: examples)
    assert len(packets) == 2 and "reads a date as text" in packets[1]["context"]["feedback"]["rejected"]["invoice.paid_on"]
    assert report["accepted"] == ["invoice.days_since_paid"] and list(report["rejected"]) == ["invoice.paid_on"]
    assert [bindings.compute("issue_refund", example["arguments"], state, example["session"]) for example in examples] \
        == [{"invoice.days_since_paid": 14}, {"invoice.days_since_paid": 64}]
    assert '{"duration": [X, Y], "unit": "days"}' in packets[0]["instructions"]
    status = {"invoice.status": {"type": "str", "meaning": "Status.", "from": {"get": paid["get"], "key": "status"}}}
    _, kept = draft_bindings(fake({"facts": status})[0], tools, state, {}, policy="Only paid invoices.",
                             examples=lambda: [{**examples[0], "state": {"invoices": {"i1": {"status": "paid"}}}}])
    assert kept["accepted"] == ["invoice.status"], "text that is not a date stays a reading"


def test_a_count_of_the_records_of_a_window_of_time_is_a_reading_as_the_hours_of_history_are():
    """"At most two credits in any 30-day period" over credits the state keeps: the window says which records to
    count, as `history`'s hours say which calls; the count is the reading and the rule compares it with two. Any other
    comparison with a constant, inside a filter or not, is still a verdict."""
    credits = {"get": {"get": {"state": "workspaces"}, "key": {"arg": "workspace_id"}}, "key": "credits"}
    age = {"duration": [{"get": {"var": "c"}, "key": "issued_on"}, {"session": "today"}], "unit": "days"}
    window = {"len": {"filter": credits, "as": "c", "where": {"lt": [age, {"const": 30}]}}}
    assert verdict(window) is None
    for wrong in ({"lt": [age, {"const": 30}]},                                                  # a verdict on its own
                  {"len": {"filter": credits, "as": "c", "where": {"gt": [age, {"const": 30}]}}},  # not a window
                  {"len": {"filter": credits, "as": "c", "where": {"lt": [{"get": {"var": "c"}, "key": "amount_usd"},
                                                                          {"const": 50}]}}},     # not a time
                  {"lt": [{"len": {"filter": credits, "as": "c", "where": {"lt": [age, {"const": 30}]}}}, {"const": 2}]}):
        assert verdict(wrong), wrong
    tools = [{"type": "function", "function": {"name": "apply_credit", "description": "Credit a workspace.", "parameters": {
        "type": "object", "properties": {"workspace_id": {"type": "string"}}, "required": ["workspace_id"]}}}]
    state = {"workspaces": {"w1": {"credits": [{"issued_on": "2026-11-10"}, {"issued_on": "2026-11-28"},
                                               {"issued_on": "2026-10-01"}]}}}
    drafted = {"workspace.credits_last_30_days": {"type": "int", "meaning": "Credits the workspace got in the last 30 days.",
                                                  "from": window, "tools": ["apply_credit"]}}
    bindings, report = draft_bindings(fake({"facts": drafted})[0], tools, state, {"today": "today's date"},
                                      policy="A workspace can receive at most two credits in any 30-day period.",
                                      examples=lambda: [{"tool": "apply_credit", "arguments": {"workspace_id": "w1"},
                                                         "state": state, "session": {"today": "2026-12-04"}}])
    assert report["accepted"] == ["workspace.credits_last_30_days"]
    assert bindings.compute("apply_credit", {"workspace_id": "w1"}, state, {"today": "2026-12-04"}) == {
        "workspace.credits_last_30_days": 2}
    assert '"where": {"le":' in packet(TOOLS, {}, {}, policy="Policy.")["instructions"]


def test_a_step_the_agent_must_take_first_in_the_same_chat_is_read_from_the_conversation_and_can_be_drafted():
    """"Before deleting a workspace, the assistant must export its data in the same chat": the conversation keeps which
    tools ran, so `called.<tool>` is a session reading the drafter is told about though no session field lists it. It
    resolves on the examples (no call ran before them) and is a prerequisite the agent can still meet."""
    instructions = packet(TOOLS, {}, {}, policy="Policy.")["instructions"]
    assert '{"session": "called.<tool>"}' in instructions and "in the same chat" in instructions
    drafted = {"team.ordered_before": {"type": "bool", "meaning": "Hardware was ordered earlier in this chat.",
                                       "from": {"session": "called.order_hardware"}, "prerequisite": True,
                                       "tools": ["reset_password"]}}
    bindings, report = draft_bindings(fake({"facts": drafted})[0], TOOLS, {}, {"requester_id": "who asks"},
                                      policy="Reset a password only after ordering hardware in the same chat.",
                                      examples=lambda: EXAMPLES)
    assert report["accepted"] == ["team.ordered_before"] and bindings.prerequisites() == ["team.ordered_before"]
    talk = Conversation({"requester_id": "bo"})
    assert bindings.compute("reset_password", {"account_id": "ana"}, STATE, talk) == {"team.ordered_before": False}
    talk.executed("order_hardware", {"team_id": "t1", "total_usd": 10})
    assert bindings.compute("reset_password", {"account_id": "ana"}, STATE, talk) == {"team.ordered_before": True}


def test_an_answer_the_provider_loses_costs_only_itself():
    """A stream cut on the second answer (the rejected facts sent back) keeps what the first answer got right; one of
    several drafts lost leaves the others; only when every draft is lost does drafting fail."""
    from policyguard.transport import ProviderRefusal
    size = {"type": "int", "meaning": "Members of the team.", "from": TEAM, "tools": ["order_hardware"]}
    status = {"type": "str", "meaning": "Account status.", "values": ["active", "left"], "tools": ["reset_password"],
              "from": {"get": ACCOUNT, "key": "status"}}

    def answers(*outputs):
        outputs, sent = list(outputs), []

        class Cut:
            def send(self, request, max_tokens):
                sent.append(request)
                answer = outputs.pop(0)
                if answer is None:
                    raise ProviderRefusal("PROVIDER_STREAM_CUT: the stream ended before the answer was finished")
                return json.dumps(answer), {"tokens": 10, "cost_microusd": 0}
        return Cut(), sent

    policy = "At most $500 per member. Only accounts that left are closed."
    transport, sent = answers({"facts": {"team.size": size, "broken": {"type": "int", "from": {"nope": 1}}}}, None)
    bindings, report = draft_bindings(transport, TOOLS, {}, {}, policy=policy, examples=lambda: EXAMPLES)
    assert len(sent) == 2 and report["accepted"] == ["team.size"] and report["rounds"] == 1

    transport, sent = answers({"facts": {"team.size": size}}, None, {"facts": {"account.status": status}})
    bindings, report = draft_bindings(transport, TOOLS, {}, {}, policy=policy, examples=lambda: EXAMPLES, retries=0,
                                      samples=3)
    assert len(sent) == 3 and report["samples"] == 2 and report["accepted"] == ["account.status", "team.size"]

    transport, _ = answers(None, None)
    with pytest.raises(ProviderRefusal, match="STREAM_CUT"):
        draft_bindings(transport, TOOLS, {}, {}, policy=policy, examples=lambda: EXAMPLES, retries=0, samples=2)


def test_the_policy_prompt_explains_readings_and_both_prompts_teach_the_log_and_the_confirmation():
    for_policy = packet(TOOLS, {}, {}, policy="Policy.")["instructions"]
    for_vocabulary = packet(TOOLS, {}, {}, vocabulary={"a": ("int", "A.")})["instructions"]
    for text in (for_policy, for_vocabulary):
        assert '{"history": "tool", "same": ["argument", ...], "hours": 24}' in text and '{"confirmed": "call"}' in text
    assert "a reading, not a verdict" in for_policy and '"prerequisite": true' in for_policy
    assert "a reading, not a verdict" not in for_vocabulary


def test_facts_over_the_log_and_the_confirmations_resolve_on_examples_as_a_fresh_conversation():
    bindings = Bindings.model_validate({"facts": {
        "reset.earlier_today": {"type": "int", "meaning": "Resets of this account today.", "from": READINGS["earlier calls"],
                                "tools": ["reset_password"]},
        "order.confirmed": {"type": "bool", "meaning": "The user confirmed this order.", "from": {"confirmed": "call"},
                            "tools": ["order_hardware"]},
        "reset.by_team": {"type": "int", "meaning": "Resets naming this team.", "tools": ["reset_password"],
                          "from": {"history": "reset_password", "same": ["team_id"]}}}})
    report = check_bindings(bindings, EXAMPLES)
    assert report["reset.earlier_today"]["values"] == [0] and report["order.confirmed"]["values"] == [False]
    assert not report["reset.by_team"]["ok"], "a count over an argument the tool does not have never resolves"
    conversation = Conversation({"requester_id": "bo"})
    conversation.confirm("order_hardware", EXAMPLES[0]["arguments"])
    assert check_bindings(bindings, [{**EXAMPLES[0], "session": conversation}])["order.confirmed"]["values"] == [True]
    assert bindings.compute("order_hardware", EXAMPLES[0]["arguments"], STATE, {}) == {}, "unknown at run time without them"

    transport, _ = fake({"facts": {name: binding.model_dump(mode="json", by_alias=True, exclude_defaults=True)
                                   for name, binding in bindings.facts.items()}}, {"facts": {}})
    _, drafted = draft_bindings(transport, TOOLS, {}, {}, policy="Policy.", examples=lambda: EXAMPLES)
    assert drafted["accepted"] == ["order.confirmed", "reset.earlier_today"] and "never resolved" in drafted["rejected"]["reset.by_team"]


def test_an_example_is_checked_as_the_first_call_of_a_conversation_where_nothing_ran_and_the_user_said_nothing():
    bindings = Bindings.model_validate({"facts": {
        "calls.before": {"type": "int", "meaning": "Calls that ran in this conversation.", "from": {"len": {"session": "calls"}}},
        "reset.ran": {"type": "bool", "meaning": "A reset ran in this conversation.", "from": {"session": "called.reset_password"}},
        "team.named_by_user": {"type": "bool", "meaning": "The user wrote the team id.", "from": {"mentioned": {"arg": "team_id"}},
                               "tools": ["order_hardware"]},
        "request.reason": {"type": "str", "meaning": "The reason the user gave.", "from": {"stated": {"moving": ["moving"]}}}}})
    report = check_bindings(bindings, EXAMPLES)
    assert [report[name]["values"] for name in ("calls.before", "reset.ran", "team.named_by_user")] == [[0], [False], [False]]
    assert not report["request.reason"]["ok"], "no message, so no reason the user gave"
    assert EXAMPLES[0]["session"] == {"requester_id": "bo", "identity_verified": True}, "the example is left as it was"


def test_only_a_yes_no_fact_that_reads_the_conversation_can_be_a_prerequisite():
    mark = lambda kind, source: Bindings.model_validate(  # noqa: E731
        {"facts": {"f": {"type": kind, "meaning": "F.", "from": source, "prerequisite": True}}})
    assert mark("bool", {"session": "identity_verified"}).prerequisites() == ["f"]
    assert mark("bool", {"confirmed": "call"}).prerequisites() == ["f"]
    assert mark("bool", READINGS["requester is the manager"]).prerequisites() == ["f"]
    for kind, source in (("bool", {"get": ACCOUNT, "key": "left"}), ("bool", {"arg": "urgent"}),
                         ("int", {"history": "reset_password"}), ("int", {"session": "age"}),
                         ("bool", {"in": [{"arg": "team_id"}, {"state": "teams"}]})):
        with pytest.raises(ValueError, match="A prerequisite is a yes/no fact the conversation can still make true"):
            mark(kind, source)

    wrong = {"facts": {"account.left": {"type": "bool", "meaning": "Left.", "prerequisite": True,
                                        "from": {"get": ACCOUNT, "key": "manager_id"}}}}
    transport, packets = fake(wrong, {"facts": {}})
    draft_bindings(transport, TOOLS, {}, {}, policy="Policy.", examples=lambda: EXAMPLES)
    assert "drop \"prerequisite\"" in packets[1]["context"]["feedback"]["rejected"]["account.left"]


def draft(source, rules):
    clauses, compiled = [], []
    for index, (quote, kind, when, requirement) in enumerate(rules):
        start = source.text.index(quote)
        span = {"document_id": source.document_id, "document_sha256": source.sha256, "start": start,
                "end": start + len(quote), "quote": quote}
        clauses.append({"clause_id": f"c{index}", "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                        "affected_tools": ["order_hardware"], "scope_known": True, "clarification": None})
        compiled.append({"rule_id": f"r{index}", "clause_id": f"c{index}", "tools": ["order_hardware"], "kind": kind,
                         "when": when, "requirement": requirement, "source": span})
    return PolicyDraft.model_validate({"clauses": clauses, "rules": compiled, "change_rationale": None})


POLICY = ("Hardware may be ordered. An order may cost at most $500 for each member of the team. "
          "The user must confirm the order before it is placed.")
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
CONFIRMED = {"op": "eq", "left": {"fact": "order.confirmed"}, "right": {"literal": True}}
WITHIN = {"op": "le", "left": {"fact": "total_usd"},
          "right": {"calc": "mul", "left": {"fact": "team.member_count"}, "right": {"literal": 500}}}
AS_WRITTEN = [("Hardware may be ordered.", "permission", TRUE, None),
              ("An order may cost at most $500 for each member of the team.", "requirement", TRUE, WITHIN),
              ("The user must confirm the order before it is placed.", "prohibition", {"op": "not", "operand": CONFIRMED}, None)]


def vocabulary(tmp_path, name, marked):
    facts = {"team.member_count": {"type": "int", "meaning": "Members of the team.", "from": TEAM, "tools": ["order_hardware"]},
             "order.confirmed": {"type": "bool", "meaning": "The user confirmed exactly this order.",
                                 "from": {"confirmed": "call"}, "tools": ["order_hardware"], **({"prerequisite": True} if marked else {})}}
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps({"name": name, "tool_schemas": TOOLS, "bindings": {"facts": facts}}), encoding="utf-8")
    return load_vocabulary(path)


def test_an_approval_given_outside_the_chat_is_a_fact_the_host_records_later_and_until_then_a_person_decides(tmp_path):
    """"An order above $1000 needs the approval of a manager": no example call carries the approval, as the host
    records it only once a manager gives it. The drafted fact is kept all the same (a misspelt field the session
    lists, or one marked a prerequisite, is not), and the gate allows a small order, sends a large one to a person
    until the approval is recorded, then decides by it."""
    approved = {"type": "bool", "meaning": "A manager approved this order.", "from": {"session": "manager_approved"},
                "tools": ["order_hardware"]}
    transport, _ = fake({"facts": {"order.manager_approved": approved,
                                   "requester.verified": {**approved, "from": {"session": "identity_verifed"}, "prerequisite": True},
                                   "requester.listed": {**approved, "from": {"session": "requester_role"}}}})
    bindings, report = draft_bindings(transport, TOOLS, {}, {"requester_id": "who asks", "requester_role": "their role"},
                                      policy="An order above $1000 needs the approval of a manager.",
                                      examples=lambda: EXAMPLES, retries=0)
    assert report["accepted"] == ["order.manager_approved"] and not report["incomplete"]
    assert sorted(report["rejected"]) == ["requester.listed", "requester.verified"]
    assert "approval a person gives outside the chat" in packet(TOOLS, {}, {}, policy="P.")["instructions"]

    policy = "Hardware may be ordered. An order above $1000 needs the approval of a manager."
    source = SourceDocument.from_bytes("hardware", policy.encode())
    above = {"op": "gt", "left": {"fact": "total_usd"}, "right": {"literal": 1000}}
    rules = [("Hardware may be ordered.", "permission", TRUE, None),
             ("An order above $1000 needs the approval of a manager.", "requirement", above,
              {"op": "eq", "left": {"fact": "order.manager_approved"}, "right": {"literal": True}})]
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps({"name": "approvals", "tool_schemas": TOOLS,
                                "bindings": bindings.model_dump(mode="json", by_alias=True)}), encoding="utf-8")
    _, loaded = load_vocabulary(path)
    with use_domain("approvals"):
        fixed = refusal_kinds(draft(source, rules))
    guard = Guard("approvals", fixed, source, OPA, server=False, bindings=loaded)

    def order(total, **session):
        talk = Conversation({"requester_id": "bo", **session})
        return guard.decide_call("order_hardware", {"team_id": "t1", "total_usd": total}, STATE, talk)["kind"]
    assert [order(800), order(1500), order(1500, manager_approved=True), order(1500, manager_approved=False)] == [
        "ALLOW", "ESCALATE", "ALLOW", "BLOCK"]


def test_a_vocabulary_from_tool_schemas_gives_require_only_for_its_marked_prerequisites_and_block_for_the_rest(tmp_path):
    """The confirmation is marked: an order over the limit is a BLOCK although the compiler wrote it as a requirement,
    and an unconfirmed order, or one whose confirmation was for another total, is a REQUIRE. With nothing marked
    every refusal is a BLOCK, since nothing said in the conversation can lift it."""
    source = SourceDocument.from_bytes("hardware", POLICY.encode())
    decided = {}
    for name, marked in (("hardware-marked", True), ("hardware-unmarked", False)):
        _, bindings = vocabulary(tmp_path, name, marked)
        with use_domain(name):
            assert names_prerequisites() and prerequisite_facts() == ({"order.confirmed"} if marked else set())
            fixed = refusal_kinds(draft(source, AS_WRITTEN))
        guard = Guard(name, fixed, source, OPA, server=False, bindings=bindings)

        def order(total, confirmed=None, guard=guard):
            talk = Conversation({"requester_id": "bo"})
            if confirmed is not None:
                talk.confirm("order_hardware", {"team_id": "t1", "total_usd": confirmed})
            return guard.decide_call("order_hardware", {"team_id": "t1", "total_usd": total}, STATE, talk)["kind"]

        decided[name] = [order(2000, 2000), order(2100, 2100), order(1800), order(1800, 1500)]
    assert decided["hardware-marked"] == ["ALLOW", "BLOCK", "REQUIRE", "REQUIRE"]
    assert decided["hardware-unmarked"] == ["ALLOW", "BLOCK", "BLOCK", "BLOCK"]
    domain_from_tools("hardware-plain", TOOLS)
    with use_domain("hardware-plain"):
        assert names_prerequisites() and not prerequisite_facts()


def test_draft_facts_writes_the_prerequisite_mark_only_where_the_model_set_it_and_reports_the_marked_facts(
        tmp_path, monkeypatch, capsys):
    from policyguard import cli

    drafted = {"facts": {"team.member_count": {"type": "int", "meaning": "Members.", "from": TEAM, "tools": ["order_hardware"]},
                         "identity_verified": {"type": "bool", "meaning": "Identity checked.", "prerequisite": True,
                                               "from": {"session": "identity_verified"}}}}
    transport, _ = fake(drafted)
    monkeypatch.setattr(cli, "_provider", lambda config: transport)
    for name, value in (("tools.json", TOOLS), ("state.json", {"teams": "map"}), ("model.json", {}),
                        ("session.json", {"identity_verified": "bool"}), ("calls.json", EXAMPLES)):
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    (tmp_path / "policy.md").write_text("Verify identity first. At most $500 per member.", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["policyguard", "draft-facts", "--tools", str(tmp_path / "tools.json"), "--state-schema",
                                     str(tmp_path / "state.json"), "--session", str(tmp_path / "session.json"), "--policy",
                                     str(tmp_path / "policy.md"), "--examples", str(tmp_path / "calls.json"), "--config",
                                     str(tmp_path / "model.json"), "--name", "verified-orders", "--output",
                                     str(tmp_path / "out.json")])
    cli.main()
    assert json.loads(capsys.readouterr().out)["prerequisites"] == ["identity_verified"]
    written = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["bindings"]["facts"]
    assert written["identity_verified"]["prerequisite"] is True and "prerequisite" not in written["team.member_count"]
    _, bindings = load_vocabulary(tmp_path / "out.json")
    with use_domain("verified-orders"):
        assert prerequisite_facts() == {"identity_verified"} and bindings.prerequisites() == ["identity_verified"]


def test_the_shipped_helpdesk_vocabulary_reads_and_marks_its_two_conversation_steps():
    spec = json.loads((HELPDESK / "helpdesk.json").read_text(encoding="utf-8"))
    bindings = Bindings.model_validate(spec["bindings"])
    assert not [name for name, binding in bindings.facts.items() if verdict(binding.source)]
    assert sorted(bindings.prerequisites()) == sorted(name for name, binding in bindings.facts.items()
                                                      if binding.source in ({"confirmed": "call"}, {"session": "identity_verified"}))
