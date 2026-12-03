import copy
import json
import sys

import pytest

from policyguard import cli, register_domain
from policyguard.cases import (check_cases, cases_for, diff_bundles, reference_guard, review_sheet, sign_cases,
                               write_cases)
from policyguard.facts import Binding, Bindings, domain_from_tools
from policyguard.models import PolicyDraft, SourceDocument, use_domain

POLICY = ("Staff may order hardware. A hardware order may cost at most $500 for each member of the team. "
          "The requester must confirm the total first. Phones are never ordered.")
SOURCE = SourceDocument.from_bytes("shop", POLICY.encode())
FACTS = {"order.total": ("int", "Total of the order in dollars."),
         "team.members": ("int", "Members of the requesting team."),
         "total.confirmed": ("bool", "Whether the requester confirmed this total."),
         "order.kind": ("str", "What is ordered.", ["laptop", "phone"])}
TOOLS = {"order_hardware": "Order hardware for a team.", "cancel_order": "Cancel an order."}
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
OVER = {"op": "gt", "left": {"fact": "order.total"},
        "right": {"calc": "mul", "left": {"fact": "team.members"}, "right": {"literal": 500}}}
SENTENCES = {"may": "Staff may order hardware.",
             "cap": "A hardware order may cost at most $500 for each member of the team.",
             "confirm": "The requester must confirm the total first.", "phones": "Phones are never ordered."}


@pytest.fixture(autouse=True)
def shop():
    register_domain("cases-shop", FACTS, TOOLS)


def span(quote):
    start = POLICY.index(quote)
    return {"document_id": "shop", "document_sha256": SOURCE.sha256, "start": start, "end": start + len(quote),
            "quote": quote}


def rules(limit=500):
    over = copy.deepcopy(OVER)
    over["right"]["right"]["literal"] = limit
    return [{"rule_id": "may", "kind": "permission", "when": TRUE, "requirement": None},
            {"rule_id": "cap", "kind": "prohibition", "when": over, "requirement": None},
            {"rule_id": "confirm", "kind": "requirement", "when": TRUE,
             "requirement": {"op": "eq", "left": {"fact": "total.confirmed"}, "right": {"literal": True}}},
            {"rule_id": "phones", "kind": "prohibition", "requirement": None,
             "when": {"op": "eq", "left": {"fact": "order.kind"}, "right": {"literal": "phone"}}}]


def draft(made=None, domain="cases-shop"):
    made = rules() if made is None else made
    clauses = dict.fromkeys(rule.get("clause_id", rule["rule_id"]) for rule in made)
    with use_domain(domain):
        return PolicyDraft.model_validate({"change_rationale": None, "clauses": [
            {"clause_id": clause, "source": span(SENTENCES[clause]), "mechanisms": ["AUTHORIZATION"],
             "disposition": "SUPPORTED", "affected_tools": ["order_hardware"], "scope_known": True,
             "clarification": None} for clause in clauses],
            "rules": [{"clause_id": rule["rule_id"], **rule, "tools": ["order_hardware"],
                       "source": span(SENTENCES[rule.get("clause_id", rule["rule_id"])])} for rule in made]})


def guard(made=None, domain="cases-shop", bindings=None):
    return reference_guard(domain, draft(made, domain), SOURCE, bindings)


def renamed():
    """The same rules under other ids, in the opposite order: what an equivalent recompile gives."""
    return [{**rule, "rule_id": f"r{position}", "clause_id": rule["rule_id"]}
            for position, rule in reversed(list(enumerate(rules())))]


def find(cases, **facts):
    return [case for case in cases if case["facts"] == facts]


def signed(tmp_path, gate=None):
    path = tmp_path / "cases.json"
    write_cases(gate or guard(), path)
    sign_cases(path, "rita")
    return path, json.loads(path.read_text())


def test_each_rule_gets_a_call_it_stops_and_the_nearest_call_it_does_not_on_both_sides_of_a_calculated_limit():
    cases = cases_for(guard())
    over = find(cases, **{"order.total": 1001, "team.members": 2, "total.confirmed": True, "order.kind": "laptop"})
    under = find(cases, **{"order.total": 1000, "team.members": 2, "total.confirmed": True, "order.kind": "laptop"})
    assert over and under
    assert over[0]["decision"]["kind"] == "BLOCK" and over[0]["decision"]["rules"] == [
        {"rule_id": "cap", "sentence": SENTENCES["cap"]}]
    assert under[0]["decision"]["kind"] == "ALLOW"
    assert over[0]["line"] == ('order_hardware with What is ordered = "laptop"; Total of the order in dollars = 1001; '
                               "Members of the requesting team = 2; the requester confirmed this total: yes: BLOCK, "
                               f'because "{SENTENCES["cap"]}"')
    ordinary = next(case for case in cases if "an ordinary call of order_hardware" in case["shows"])
    assert over[0]["brief"] == (f"order_hardware as the ordinary call {ordinary['id']}, but Total of the order in "
                                f'dollars = 1001: BLOCK, because "{SENTENCES["cap"]}"')
    kinds = {case["decision"]["kind"] for case in cases if case["tool"] == "order_hardware"}
    assert kinds == {"ALLOW", "BLOCK", "REQUIRE", "ESCALATE"}
    required = [case for case in cases if case["decision"]["kind"] == "REQUIRE"]
    assert required and all(case["facts"]["total.confirmed"] is False for case in required)
    waiting = [case for case in cases if case["decision"]["kind"] == "ESCALATE"]
    assert waiting and all("a person decides: not known" in case["line"] for case in waiting)
    met = [case for case in cases if any("both apply" in shown for shown in case["shows"])]
    assert met and {rule["rule_id"] for rule in met[0]["decision"]["rules"]} >= {"cap"}
    assert find(cases)[0]["tool"] == "cancel_order" and "no rule permits this call" in find(cases)[0]["line"]
    assert all(case["expected"] == case["decision"]["kind"] and case["signature"] is None for case in cases)


def test_the_same_draft_gives_the_same_cases_and_a_recompile_with_other_ids_and_order_the_same_ids():
    first, again = cases_for(guard()), cases_for(guard())
    assert first == again
    assert {case["id"] for case in cases_for(guard(renamed()))} == {case["id"] for case in first}


def test_the_cap_keeps_an_allowed_call_of_each_tool_before_the_edges_of_each_rule():
    cases = cases_for(guard(), limit=3)
    assert len(cases) == 3
    assert {case["tool"] for case in cases} == {"order_hardware", "cancel_order"}
    assert any(case["decision"]["kind"] == "ALLOW" for case in cases)


@pytest.mark.parametrize("change, fact", [
    (lambda made: made[1]["when"]["right"]["right"].update(literal=600), "order.total"),
    (lambda made: made.pop(3), "order.kind"),
    (lambda made: made[1].update(kind="permission"), "order.total")])
def test_check_reports_exactly_the_signed_cases_a_changed_bundle_decides_otherwise_and_diff_explains_it(
        tmp_path, change, fact):
    path, data = signed(tmp_path)
    made = rules()
    change(made)
    changed = guard(made)
    report = check_cases(changed, data)
    moved = {case["id"] for case in data["cases"]
             if changed.decide(case["tool"], case["facts"])["kind"] != case["expected"]}
    assert moved and {found["id"] for found in report["differs"]} == moved
    assert report["passed"] == len(data["cases"]) - len(moved) and not report["ok"]
    first = report["differs"][0]
    assert first["expected"]["kind"] != first["now"]["kind"]
    assert all(rule["sentence"] in SENTENCES.values() for side in ("expected", "now") for rule in first[side]["rules"])
    explained = diff_bundles("cases-shop", draft(), SOURCE, draft(made), SOURCE)
    assert not explained["same"] and [tool["tool"] for tool in explained["tools"]] == ["order_hardware"]
    group = explained["tools"][0]["groups"][0]
    assert any(fact in piece for piece in group["where"]) and group["rules"]["draft"]
    assert explained["tools_compared"][0]["how"] == "every input, each fact also unknown"


def test_a_recompile_with_the_same_rules_under_other_ids_and_order_passes_and_diff_finds_nothing(tmp_path):
    _, data = signed(tmp_path)
    report = check_cases(guard(renamed()), data)
    assert report["ok"] and report["passed"] == len(data["cases"]) and not report["differs"]
    explained = diff_bundles("cases-shop", draft(), SOURCE, draft(renamed()), SOURCE)
    assert explained["same"] and explained["compared"] > 100


def test_a_raised_limit_is_explained_by_the_totals_between_the_two_limits():
    explained = diff_bundles("cases-shop", draft(), SOURCE, draft(rules(600)), SOURCE)
    group = explained["tools"][0]["groups"][0]
    assert group["where"] == [{"order.total": "501 to 600", "team.members": "1"},
                              {"order.total": "1001 to 1200", "team.members": "2"}]
    assert [rule["rule_id"] for rule in group["rules"]["draft"]] == ["cap"]
    assert any(decision["draft"]["kind"] == "BLOCK" and decision["against"]["kind"] == "ALLOW"
               for decision in group["decisions"])
    assert group["line"].startswith("order_hardware where order.total = ")


def test_a_corrected_expectation_stays_a_disagreement_and_fails_the_check(tmp_path):
    path, data = signed(tmp_path)
    blocked = next(case for case in data["cases"]
                   if case["decision"]["kind"] == "BLOCK" and case["tool"] == "order_hardware")
    signing = sign_cases(path, "sam", [blocked["id"]], "ALLOW", "The policy lets a manager approve more.")
    assert [found["id"] for found in signing["disagreements"]] == [blocked["id"]]
    data = json.loads(path.read_text())
    case = next(case for case in data["cases"] if case["id"] == blocked["id"])
    assert case["signature"]["by"] == "sam" and case["signature"]["draft_hash"] == guard().draft_hash
    report = check_cases(guard(), data)
    assert [found["id"] for found in report["differs"]] == [blocked["id"]]
    assert report["differs"][0]["expected"] == {"kind": "ALLOW", "why": "The policy lets a manager approve more.",
                                                "rules": []}
    assert "**expected ALLOW**: The policy lets a manager approve more." in review_sheet(data)
    with pytest.raises(ValueError, match="--expect goes with --case"):
        sign_cases(path, "sam", None, "ALLOW")


def test_unsigned_edited_and_vanished_cases_are_reported_as_such_and_never_as_passed(tmp_path):
    path = tmp_path / "cases.json"
    write_cases(guard(), path)
    data = json.loads(path.read_text())
    report = check_cases(guard(), data)
    assert report["ok"] and report["passed"] == 0 and len(report["unsigned"]) == len(data["cases"])
    sign_cases(path, "rita")
    data = json.loads(path.read_text())
    data["cases"][0]["expected"] = "ESCALATE" if data["cases"][0]["expected"] != "ESCALATE" else "ALLOW"
    assert check_cases(guard(), data)["changed_after_signing"] == [data["cases"][0]["id"]]
    register_domain("cases-lean", {name: kind for name, kind in FACTS.items() if name != "order.kind"}, TOOLS)
    lean = guard([rule for rule in rules() if rule["rule_id"] != "phones"], "cases-lean")
    report = check_cases(lean, json.loads(path.read_text()))
    gone = [found for found in report["not_in_vocabulary"] if found["missing"] == ["order.kind"]]
    assert gone and not report["ok"]


def test_a_new_cases_file_keeps_the_signed_cases_and_what_was_signed(tmp_path):
    path, data = signed(tmp_path)
    corrected = data["cases"][0]["id"]
    sign_cases(path, "sam", [corrected], "ESCALATE", "Unclear.")
    summary = write_cases(guard(renamed()), path)
    again = json.loads(path.read_text())
    assert summary["kept_signed"] == len(data["cases"]) and all(case["signature"] for case in again["cases"])
    assert next(case for case in again["cases"] if case["id"] == corrected)["expected"] == "ESCALATE"
    assert check_cases(guard(renamed()), again)["differs"][0]["id"] == corrected


def test_example_calls_are_decided_from_their_arguments_state_and_session_as_they_would_be_live(tmp_path):
    schemas = [{"type": "function", "function": {"name": "order_hardware", "description": "Order hardware.",
                                                  "parameters": {"type": "object", "properties": {
                                                      "total": {"type": "integer"}, "team": {"type": "string"}}}}}]
    more = Bindings(facts={
        "team.members": Binding(type="int", meaning="Members of the team.",
                                source={"get": {"get": {"state": "teams"}, "key": {"arg": "team"}}, "key": "members"}),
        "total.confirmed": Binding(type="bool", meaning="The requester confirmed this total.",
                                   source={"eq": [{"session": "confirmed"}, {"arg": "total"}]})})
    bindings = domain_from_tools("cases-calls", schemas, more)
    made = [{**rule, "when": json.loads(json.dumps(rule["when"]).replace("order.total", "total"))}
            for rule in rules() if rule["rule_id"] != "phones"]
    gate = guard(made, "cases-calls", bindings)
    state = {"teams": {"t1": {"members": 4}}}
    examples = [{"tool": "order_hardware", "arguments": {"total": 2100, "team": "t1"}, "state": state,
                 "session": {"confirmed": 2100}},
                {"tool": "order_hardware", "arguments": {"total": 1800, "team": "t1"}, "state": state,
                 "session": {"confirmed": 1500}}]
    cases = cases_for(gate, examples)
    over, unconfirmed = cases[0], cases[1]
    assert over["arguments"] == {"total": 2100, "team": "t1"} and over["state"] == state
    assert over["facts"] == {"team": "t1", "team.members": 4, "total": 2100, "total.confirmed": True}
    assert over["decision"]["kind"] == "BLOCK" and over["shows"] == ["an example call"]
    assert over["line"].startswith('order_hardware("total": 2100, "team": "t1") with Members of the team = 4; ')
    assert unconfirmed["decision"]["kind"] == "REQUIRE"
    with pytest.raises(ValueError, match="tool_schemas"):
        cases_for(guard(), examples)
    path = tmp_path / "cases.json"
    write_cases(gate, path, examples)
    sign_cases(path, "rita")
    state["teams"]["t1"]["members"] = 5
    data = json.loads(path.read_text())
    for case in data["cases"]:
        if case.get("state"):
            case["state"] = state
    assert check_cases(gate, data)["changed_after_signing"]


def run(monkeypatch, capsys, *arguments):
    monkeypatch.setattr(sys, "argv", ["policyguard", *arguments])
    try:
        cli.main()
        code = 0
    except SystemExit as stop:
        code = stop.code
    return code, capsys.readouterr().out


def bundle(folder, made=None):
    folder.mkdir()
    (folder / "source.json").write_text(SOURCE.model_dump_json(), encoding="utf-8")
    (folder / "draft.json").write_text(draft(made).model_dump_json(), encoding="utf-8")
    return str(folder)


def test_the_commands_draft_sign_check_and_diff_and_check_exits_non_zero_when_a_signed_case_differs(
        tmp_path, monkeypatch, capsys):
    vocabulary = tmp_path / "shop.json"
    vocabulary.write_text(json.dumps({"name": "cases-shop", "facts": FACTS, "tools": TOOLS}), encoding="utf-8")
    old, new = bundle(tmp_path / "old"), bundle(tmp_path / "new", rules(600))
    cases, sheet = str(tmp_path / "cases.json"), tmp_path / "cases.md"
    code, out = run(monkeypatch, capsys, "cases", "--draft", old, "--domain-file", str(vocabulary), "--output", cases,
                    "--sheet", str(sheet))
    assert code == 0 and json.loads(out)["cases"] == len(json.loads((tmp_path / "cases.json").read_text())["cases"])
    assert "## order_hardware" in sheet.read_text() and "cases-sign --cases" in sheet.read_text()
    code, out = run(monkeypatch, capsys, "cases-sign", "--cases", cases, "--by", "rita")
    assert code == 0 and json.loads(out)["unsigned"] == 0
    code, out = run(monkeypatch, capsys, "check", "--cases", cases, "--draft", old, "--domain-file", str(vocabulary))
    assert code == 0 and json.loads(out)["ok"]
    code, out = run(monkeypatch, capsys, "check", "--cases", cases, "--draft", new, "--domain-file", str(vocabulary))
    assert code == 1 and json.loads(out)["differs"]
    code, out = run(monkeypatch, capsys, "diff", "--draft", old, "--against", new, "--domain-file", str(vocabulary))
    assert code == 0 and json.loads(out)["tools"][0]["groups"][0]["where"][1]["order.total"] == "1001 to 1200"


def test_compile_checks_the_signed_cases_against_the_bundle_it_wrote_and_exits_non_zero_when_one_differs(
        tmp_path, monkeypatch, capsys):
    vocabulary = tmp_path / "shop.json"
    vocabulary.write_text(json.dumps({"name": "cases-shop", "facts": FACTS, "tools": TOOLS}), encoding="utf-8")
    cases = str(tmp_path / "cases.json")
    run(monkeypatch, capsys, "cases", "--draft", bundle(tmp_path / "old"), "--domain-file", str(vocabulary), "--output", cases)
    run(monkeypatch, capsys, "cases-sign", "--cases", cases, "--by", "rita")
    for name in ("policy.md", "config.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    compile_ = lambda made: ["compile", "--source", str(tmp_path / "policy.md"), "--document-id", "shop", "--config",
                             str(tmp_path / "config.json"), "--database", str(tmp_path / "db.sqlite"), "--output",
                             str(tmp_path / made), "--domain-file", str(vocabulary), "--cases", cases]
    written = {"same": None, "raised": rules(600)}
    monkeypatch.setattr("policyguard.compile.compile_policy",
                        lambda *given, **options: bundle(given[4], written[given[4].name]) and {"output": str(given[4])})
    code, out = run(monkeypatch, capsys, *compile_("same"))
    assert code == 0 and json.loads(out)["cases"]["ok"]
    code, out = run(monkeypatch, capsys, *compile_("raised"))
    assert code == 1 and json.loads(out)["cases"]["differs"]
