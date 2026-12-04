import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from policyguard import Guard
from policyguard.journal import Journal
from policyguard.models import SourceDocument

from test_web import OPA

POLICY = "A password can be reset at most three times per day for the same account. An order can be modified only once."
TOOLS = [{"name": "reset_password", "description": "Reset an account's password.", "parameters": {
              "type": "object", "properties": {"account_id": {"type": "string"}}}},
         {"name": "modify_order", "description": "Change the items of an order.", "parameters": {
              "type": "object", "properties": {"order_id": {"type": "string"}, "items": {"type": "array"}}}}]
COUNTED = {"facts": {
    "account.resets_today": {"type": "int", "meaning": "Password resets of this account that ran in the last 24 hours.",
                             "from": {"history": "reset_password", "same": ["account_id"], "hours": 24},
                             "tools": ["reset_password"]},
    "order.times_modified": {"type": "int", "meaning": "Earlier modifications of this order that ran.",
                             "from": {"history": "modify_order", "same": ["order_id"]}, "tools": ["modify_order"]}}}
DAY = 24 * 3600


def span(quote):
    source = SourceDocument.from_bytes("counted", POLICY.encode())
    start = POLICY.index(quote)
    return {"document_id": "counted", "document_sha256": source.sha256, "start": start, "end": start + len(quote),
            "quote": quote}


@pytest.fixture
def files(tmp_path):
    """A vocabulary made from tool schemas with two facts bound to the log, and a bundle with one rule each."""
    resets, once = span(POLICY.split(". ")[0] + "."), span("An order can be modified only once.")
    clause = lambda clause_id, where, tool: {"clause_id": clause_id, "source": where, "mechanisms": ["AUTHORIZATION"],
                                             "disposition": "SUPPORTED", "affected_tools": [tool], "scope_known": True,
                                             "clarification": None}
    rule = lambda rule_id, clause_id, where, tool, kind, fact, op, limit: {
        "rule_id": rule_id, "clause_id": clause_id, "source": where, "tools": [tool], "kind": kind,
        "when": {"op": op, "left": {"fact": fact}, "right": {"literal": limit}}, "requirement": None}
    draft = {"change_rationale": None, "clauses": [clause("resets", resets, "reset_password"),
                                                   clause("once", once, "modify_order")],
             "rules": [rule("resets-counted", "resets", resets, "reset_password", "permission", "account.resets_today",
                            "ge", 0),
                       rule("three-a-day", "resets", resets, "reset_password", "prohibition", "account.resets_today",
                            "ge", 3),
                       rule("modifications-counted", "once", once, "modify_order", "permission",
                            "order.times_modified", "ge", 0),
                       rule("modify-once", "once", once, "modify_order", "prohibition", "order.times_modified", "ge", 1)]}
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "draft.json").write_text(json.dumps(draft), encoding="utf-8")
    (bundle / "source.json").write_text(SourceDocument.from_bytes("counted", POLICY.encode()).model_dump_json(),
                                        encoding="utf-8")
    vocabulary = tmp_path / "counted.json"
    vocabulary.write_text(json.dumps({"name": "counted", "tool_schemas": TOOLS, "bindings": COUNTED}), encoding="utf-8")
    return vocabulary, bundle


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


def opened(files, path, clock=None, **options):
    vocabulary, bundle = files
    return Guard.from_files(vocabulary, bundle, OPA, log=Journal(path, clock or Clock()), **options)


def reset(guard, account="a1", **options):
    return guard.decide_call("reset_password", {"account_id": account}, **options)


def test_at_most_three_a_day_refuses_the_fourth_frees_a_dropped_slot_survives_a_restart_and_moves_with_the_clock(
        files, tmp_path):
    clock = Clock()
    guard = opened(files, tmp_path / "log.sqlite3", clock)
    allowed = [reset(guard) for _ in range(3)]
    assert [decision["kind"] for decision in allowed] == ["ALLOW"] * 3
    assert [decision["facts"]["account.resets_today"] for decision in allowed] == [0, 1, 2]  # never counts itself
    guard.executed(allowed[0])  # reported or not, an allowed call counts from the moment it was allowed
    fourth = reset(guard)
    assert (fourth["kind"], fourth["rules"]) == ("BLOCK", ["three-a-day"])
    assert "three times per day" in guard.feedback(fourth)
    assert reset(guard, "a2")["kind"] == "ALLOW"  # another account has its own three
    assert reset(guard)["facts"]["account.resets_today"] == 3  # refused calls never count

    guard.dropped(allowed[2])  # the tool failed: the slot is free again
    clock.now += 600
    again = reset(guard)
    assert again["kind"] == "ALLOW" and reset(guard)["kind"] == "BLOCK"

    guard.journal.close()
    clock.now += 3000
    guard = opened(files, tmp_path / "log.sqlite3", clock)  # a restart keeps the count
    assert reset(guard)["kind"] == "BLOCK"
    clock.now = Clock().now + DAY + 1  # a day after the first three, only the call allowed after the drop is in the window
    assert reset(guard)["facts"]["account.resets_today"] == 1


def test_an_order_is_modified_once_and_only_calls_that_ran_or_were_allowed_count(files, tmp_path):
    guard = opened(files, ":memory:")
    modify = lambda order, **options: guard.decide_call("modify_order", {"order_id": order, "items": ["x"]}, **options)
    preview = modify("o1", record=False)
    assert preview["kind"] == "ALLOW" and "log_id" not in preview and guard.journal.entries() == []
    first = modify("o1")
    assert first["kind"] == "ALLOW" and modify("o1")["rules"] == ["modify-once"]
    assert modify("o2")["kind"] == "ALLOW"
    assert modify("o1", record=False)["kind"] == "BLOCK"  # a preview reads the count without adding to it
    guard.executed(first)
    guard.executed(first)
    assert guard.journal.count("modify_order", {"order_id": "o1"}) == 1  # reporting twice counts once

    # A call the host ran without the guard logging it (a preview it ran anyway) counts once reported.
    unlogged = modify("o3", record=False)
    guard.executed(unlogged)
    assert modify("o3")["kind"] == "BLOCK"
    # decide() with facts given directly is logged, with no arguments.
    direct = guard.decide("modify_order", {"order.times_modified": 0})
    entry = guard.journal.entries()[-1]
    assert direct["log_id"] == entry["id"] and entry["arguments"] is None and entry["kind"] == "ALLOW"
    assert entry["draft"] == guard.draft_hash and entry["shadow"] is False


def test_counting_compares_argument_values_by_type_and_leaves_an_unknown_argument_unknown(tmp_path, files):
    journal = Journal()
    for arguments in ({"n": 1}, {"n": True}, {"n": "1"}, {"n": 1.0}, {"n": {"b": 1, "a": [1, 2]}}, {"n": None}, {}):
        journal.decided({"tool": "t", "arguments": arguments, "facts": {}, "kind": "ALLOW", "rules": []})
    assert journal.count("t", {"n": 1}) == 2 and journal.count("t", {"n": True}) == 1
    assert journal.count("t", {"n": "1"}) == 1 and journal.count("t", {"n": {"a": [1, 2], "b": 1}}) == 1
    assert journal.count("t", {"n": None}) == 1 and journal.count("t", {}) == 7 and journal.count("u", {}) == 0
    guard = opened(files, ":memory:")
    assert guard.decide_call("reset_password", {})["kind"] == "ESCALATE"  # no account: the count is unknown


def test_with_counts_only_the_earlier_calls_whose_argument_held_that_value():
    """`with` picks earlier calls by a value one of their arguments held, the kind of a message: "before the restriction
    is lifted, the data subject is told so" counts the notices about lifting sent for this request, and no other
    message. The fact stays a reading the drafting checks accept, and init says it in words."""
    from policyguard import Bindings
    from policyguard.fact_authoring import INSTRUCTIONS, verdict
    from policyguard.init import binding_words

    source = {"history": "notify", "same": ["request_id"], "with": {"about": "lifting"}}
    notices = Bindings.model_validate({"facts": {"lifting_notices": {
        "type": "int", "meaning": "Notices sent for this request that its restriction is being lifted.", "from": source,
        "tools": ["lift"]}}})
    journal = Journal()

    def sent(request, about, kind="ALLOW"):
        journal.decided({"tool": "notify", "arguments": {"request_id": request, "about": about}, "facts": {}, "kind": kind,
                         "rules": []})

    def told(request):
        return notices.compute("lift", {"request_id": request}, history=journal)["lifting_notices"]

    sent("r1", "action_taken")
    sent("r2", "lifting")
    sent("r1", "lifting", kind="BLOCK")  # refused: it never ran
    assert told("r1") == 0 and told("r2") == 1
    sent("r1", "lifting")
    assert told("r1") == 1 and told("r3") == 0
    assert verdict(source) is None
    assert binding_words(source) == ('how many notify calls already ran with the same request_id, whose about was '
                                     '"lifting" (the guard\'s log)')
    assert '"with": {"argument":' in INSTRUCTIONS  # the drafting model is told of it
    for wrong in ({"with": {}}, {"with": {"about": None}}, {"with": {"about": ["lifting"]}}, {"with": ["about"]},
                  {"with": {"request_id": "r1"}}):
        with pytest.raises(ValueError, match="'with'"):
            Bindings.model_validate({"facts": {"n": {"type": "int", "meaning": "N.", "from": {**source, **wrong}}}})


def test_a_guard_whose_facts_count_earlier_calls_needs_a_log_from_the_start(files):
    vocabulary, bundle = files
    with pytest.raises(ValueError, match="account.resets_today.*pass log="):
        Guard.from_files(vocabulary, bundle, OPA)


def test_two_processes_sharing_one_file_see_each_others_calls_and_never_take_the_same_last_slot(tmp_path):
    path = tmp_path / "shared.sqlite3"
    Journal(path).decided({"tool": "t", "arguments": {"k": "a"}, "facts": {}, "kind": "ALLOW", "rules": []})
    taker = ("import sys\nfrom policyguard.journal import Journal\njournal = Journal(sys.argv[1])\ntaken = 0\n"
             "for _ in range(5):\n    with journal.deciding():\n        if journal.count('t', {'k': 'a'}) < 6:\n"
             "            journal.decided({'tool': 't', 'arguments': {'k': 'a'}, 'facts': {}, 'kind': 'ALLOW', "
             "'rules': []})\n            taken += 1\nprint(taken)\n")
    backend = str(Path(__file__).resolve().parents[1])
    processes = [subprocess.Popen([sys.executable, "-c", taker, str(path)], stdout=subprocess.PIPE, text=True,
                                  env={"PYTHONPATH": backend, "PATH": ""}) for _ in range(3)]
    taken = [int(process.communicate(timeout=60)[0]) for process in processes]
    assert sum(taken) == 5 and Journal(path).count("t", {"k": "a"}) == 6


def test_threads_sharing_one_guard_allow_exactly_the_limit(files):
    guard = opened(files, ":memory:")
    kinds: list[str] = []
    workers = [threading.Thread(target=lambda: kinds.append(reset(guard)["kind"])) for _ in range(8)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert sorted(kinds) == ["ALLOW"] * 3 + ["BLOCK"] * 5


def test_shadow_mode_lets_every_call_through_and_logs_what_it_would_have_refused(files, tmp_path):
    guard = opened(files, tmp_path / "log.sqlite3", shadow=True)
    answers = [reset(guard) for _ in range(5)]
    assert {answer["kind"] for answer in answers} == {"ALLOW"} and all(answer["rules"] == [] for answer in answers)
    assert [answer["shadow"]["kind"] for answer in answers] == ["ALLOW"] * 3 + ["BLOCK"] * 2
    assert answers[4]["shadow"]["rules"] == ["three-a-day"] and answers[4]["shadow"]["facts"]["account.resets_today"] == 4
    assert answers[4]["arguments"] == {"account_id": "a1"} and guard.feedback(answers[4]) == ""
    guard.dropped(answers[0])
    assert reset(guard)["shadow"]["facts"]["account.resets_today"] == 4
    logged = guard.journal.entries()
    assert [entry["kind"] for entry in logged] == ["ALLOW"] * 3 + ["BLOCK"] * 3 and all(entry["shadow"] for entry in logged)


def test_the_report_says_per_tool_and_per_rule_what_the_guard_refused_and_what_shadow_mode_would_have(
        files, tmp_path, monkeypatch, capsys):
    from policyguard import cli

    clock = Clock()
    guard = opened(files, tmp_path / "log.sqlite3", clock)
    for _ in range(4):
        decision = reset(guard)
        if decision["kind"] == "ALLOW":
            guard.executed(decision)
    guard.dropped(guard.decide_call("modify_order", {"order_id": "o1"}))
    guard.decide_call("modify_order", {"order_id": "o2"})
    guard.decide_call("modify_order", {"order_id": "o2"})
    guard.decide_call("modify_order", {})
    guard.decide_call("wipe_disk", {"disk": "c"})
    guard.journal.close()
    clock.now += DAY
    shadowed = opened(files, tmp_path / "log.sqlite3", clock, shadow=True)
    for account in ("b", "b", "b", "b", "c"):
        reset(shadowed, account)
    shadowed.journal.close()

    vocabulary, bundle = files
    monkeypatch.setattr("sys.argv", ["policyguard", "report", "--log", str(tmp_path / "log.sqlite3"), "--draft",
                                     str(bundle), "--domain-file", str(vocabulary)])
    cli.main()
    report = json.loads(capsys.readouterr().out)
    assert report["decisions"] == 14 and report["enforced"] == {
        "decisions": 9, "allowed": 5, "refused": 4, "require": 0, "block": 3, "escalate": 1}
    assert report["tools"]["reset_password"] == {"calls": 4, "allowed": 3, "required": 0, "blocked": 1, "escalated": 0,
                                                 "ran": 3, "dropped": 0, "unreported": 0}
    assert report["tools"]["modify_order"] == {"calls": 4, "allowed": 2, "required": 0, "blocked": 1, "escalated": 1,
                                               "ran": 0, "dropped": 1, "unreported": 1}
    assert report["rules"]["three-a-day"] == {"stopped": 1, "tools": {"reset_password": 1}, "kinds": {"BLOCK": 1},
                                              "quote": POLICY.split(". ")[0] + "."}
    # A call whose count is unknown (no order named) goes to a person and names the rule it could not settle.
    assert report["rules"]["modify-once"]["kinds"] == {"BLOCK": 1, "ESCALATE": 1}
    assert report["refused_without_rule"] == {"wipe_disk": 1}
    assert report["shadow"]["decisions"] == 5 and report["shadow"]["would_refuse"] == 1
    assert report["shadow"]["rules"]["three-a-day"]["stopped"] == 1
    latest = report["latest_refused"]
    assert latest[0] == {"at": latest[0]["at"], "tool": "reset_password", "arguments": {"account_id": "b"},
                         "kind": "BLOCK", "rules": ["three-a-day"], "shadow": True} and len(latest) == 5
    assert report["drafts"] == {shadowed.draft_hash: 14} and report["other_drafts"] == 0

    monkeypatch.setattr("sys.argv", ["policyguard", "report", "--log", str(tmp_path / "log.sqlite3"),
                                     "--since", "2027-01-16"])
    cli.main()
    later = json.loads(capsys.readouterr().out)
    assert later["decisions"] == 5 and later["enforced"]["decisions"] == 0
    monkeypatch.setattr("sys.argv", ["policyguard", "report", "--log", str(tmp_path / "missing.sqlite3")])
    with pytest.raises(SystemExit):
        cli.main()
    assert "No log at" in capsys.readouterr().err
