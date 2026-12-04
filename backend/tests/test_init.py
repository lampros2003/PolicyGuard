"""`policyguard init`: from a policy and the agent's tools to a running gate, with a model that answers from fixtures."""
import importlib.util
import io
import json
import os
import shlex
import sys
from collections import Counter
from pathlib import Path

import pytest

from policyguard import Guard, cli
from policyguard.init import Stopped, binding_words, run_init
from policyguard.models import DOMAINS, EXTERNAL_DOMAINS

ROOT = Path(__file__).resolve().parents[2]
HELPDESK = ROOT / "examples" / "helpdesk"
POLICY = """# Desk policy

## Passwords
The agent can reset the password of the person asking.

## Closing accounts
An account can be closed only when the employee has left the company.

## Wiki
The wiki holds the help pages.
"""
OWN, LEFT, WIKI = ("The agent can reset the password of the person asking.",
                   "An account can be closed only when the employee has left the company.",
                   "The wiki holds the help pages.")


def tool(name, description, **arguments):
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {
        "type": "object", "properties": {key: {"type": kind} for key, kind in arguments.items()},
        "required": list(arguments)}}}


TOOLS = [tool("reset_password", "Reset the password of an account.", account_id="string"),
         tool("close_account", "Close an account for good.", account_id="string"),
         tool("unlock_account", "Unlock an account after failed logins.", account_id="string"),
         tool("read_wiki", "Read a help page.", page="string")]
STATE = {"accounts": {"ana": {"status": "active", "manager": "bo"}, "old": {"status": "left", "manager": "bo"}}}
CALLS = [{"tool": "reset_password", "arguments": {"account_id": "ana"}, "state": STATE, "session": {"requester_id": "ana"}},
         {"tool": "reset_password", "arguments": {"account_id": "old"}, "state": STATE, "session": {"requester_id": "ana"}},
         {"tool": "close_account", "arguments": {"account_id": "old"}, "state": STATE, "session": {"requester_id": "bo"}},
         {"tool": "close_account", "arguments": {"account_id": "ana"}, "state": STATE, "session": {"requester_id": "bo"}}]
ACCOUNT = {"get": {"state": "accounts"}, "key": {"arg": "account_id"}}
ACCOUNT_TOOLS = ["reset_password", "close_account", "unlock_account"]
FACTS = {"is_owner": {"type": "bool", "meaning": "Whether the person asking owns the account",
                      "from": {"eq": [{"session": "requester_id"}, {"arg": "account_id"}]}, "tools": ACCOUNT_TOOLS},
         "account.status": {"type": "str", "meaning": "Status of the account", "from": {"get": ACCOUNT, "key": "status"},
                            "values": ["active", "left"], "tools": ACCOUNT_TOOLS},
         "account.manager": {"type": "str", "meaning": "The account's manager", "from": {"get": ACCOUNT, "key": "manager"},
                             "tools": ACCOUNT_TOOLS},
         "account.owner_name": {"type": "str", "meaning": "Name of the owner", "from": {"get": ACCOUNT, "key": "name"},
                                "tools": ACCOUNT_TOOLS}}
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
CONFIG = {"base_url": "https://example.invalid", "model": "offline-fixture", "key_env": "POLICYGUARD_INIT_TEST_KEY",
          "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
          "reservation": {"tokens": 100000, "cost_microusd": 10000}, "contract_retries": 0, "follow_ups": 0,
          "concurrency": 1}


def clause(name, quote, when, tool):
    return ({"clause_id": name, "source": {"quote": quote}, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
             "affected_tools": [tool], "scope_known": True, "clarification": None},
            {"rule_id": f"{name}.0", "clause_id": name, "tools": [tool], "kind": "permission", "when": when,
             "requirement": None})


ENTRIES = [clause("own", OWN, {"op": "eq", "left": {"fact": "is_owner"}, "right": {"literal": True}}, "reset_password"),
           clause("left", LEFT, {"op": "eq", "left": {"fact": "account.status"}, "right": {"literal": "left"}},
                  "close_account")]
DRAFT = {"change_rationale": None, "clauses": [entry[0] for entry in ENTRIES], "rules": [entry[1] for entry in ENTRIES]}
UNLOCK = {"disposition": "SUPPORTED", "affected_tools": ["unlock_account"], "clarification": None, "sentence": OWN,
          "rules": [{"rule_id": None, "kind": "permission", "tools": ["unlock_account"], "requirement": None,
                     "when": {"op": "eq", "left": {"fact": "is_owner"}, "right": {"literal": True}}}]}


class Model:
    """Drafts FACTS, compiles DRAFT and answers a clause's own call with each of `replies` in turn; counts the calls."""
    name = "fixture"

    def __init__(self, facts=FACTS, draft=DRAFT, replies=()):
        self.facts, self.draft, self.replies, self.calls = facts, draft, list(replies), Counter()

    def send(self, packet, max_tokens):
        usage = {"tokens": 10, "cost_microusd": 1}
        if "argument_facts" in packet.get("context", {}):
            self.calls["facts"] += 1
            return json.dumps({"facts": self.facts}), usage
        if packet.get("stage") == "clause-follow-up":
            self.calls["answer"] += 1
            return json.dumps(self.replies.pop(0)), usage
        self.calls["compile"] += 1
        return json.dumps(self.draft), usage


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    """Each test registers its folder's vocabulary under its own name; the model's key is set unless a test unsets it."""
    monkeypatch.setenv(CONFIG["key_env"], "not-a-real-key")
    for name in ("gate", "helpdesk-init"):
        DOMAINS.pop(name, None)
        EXTERNAL_DOMAINS.pop(name, None)
    yield
    for name in ("gate", "helpdesk-init"):
        DOMAINS.pop(name, None)
        EXTERNAL_DOMAINS.pop(name, None)


@pytest.fixture
def inputs(tmp_path):
    files = {"policy.md": POLICY, "tools.json": TOOLS, "calls.json": CALLS, "model.json": CONFIG,
             "state.json": {"accounts": {"<account_id>": {"status": "active | left", "manager": "account id"}}},
             "session.json": {"requester_id": "account id of the person asking"}}
    for name, content in files.items():
        (tmp_path / name).write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return {"policy": tmp_path / "policy.md", "tools": tmp_path / "tools.json", "config": tmp_path / "model.json",
            "state_schema": tmp_path / "state.json", "session": tmp_path / "session.json",
            "examples": tmp_path / "calls.json", "samples": 2}


def answering(monkeypatch, *lines):
    monkeypatch.setattr(sys, "stdin", io.StringIO("".join(f"{line}\n" for line in lines)))


def decide(out, tool, arguments, requester="ana"):
    guard = Guard.from_files(out / "vocabulary.json", out / "bundle", server=False, engine="python")
    return guard.decide_call(tool, arguments, state=STATE, session={"requester_id": requester})["kind"]


def test_a_person_keeps_and_drops_facts_answers_each_open_item_and_signs_and_the_folder_runs_the_gate(
        tmp_path, inputs, monkeypatch, capsys):
    out = tmp_path / "gate"
    model = Model(replies=[UNLOCK])
    answering(monkeypatch, "y", "", "n",                                       # keep, keep, drop the facts
              "a", "Wiki pages are free to read.", "the help pages are public",  # not a sentence of the policy
              "a", WIKI, "the help pages are public",
              "w", "Anyone may unlock their own account.",                     # the model writes the rules
              "rita")
    record = run_init(out, **inputs, transport=model)
    printed = capsys.readouterr().out
    assert list(record["done"]) == ["vocabulary", "facts", "compile", "open items", "cases", "files"]
    assert model.calls == {"facts": 4, "compile": 2, "answer": 1}, "two drafts, each sends its rejections back once"
    assert "Asking the model for 2 drafts, 1 at once" in printed and "proposed by 2 of 2 drafts" in printed

    assert "1. Vocabulary from the tool schemas: 4 tools, 2 facts from their arguments" in printed
    assert "read as: session.requester_id is args.account_id" in printed
    assert 'read as: state.accounts[args.account_id].status' in printed
    assert "on the example calls: known on 4 of 4 calls of its tools; values seen: no, yes" in printed
    assert "account.owner_name: never resolved on 4 real calls" in printed, "the checks' rejections are shown"
    vocabulary = json.loads((out / "vocabulary.json").read_text())
    assert vocabulary["name"] == "gate" and vocabulary["tool_schemas"] == TOOLS
    assert set(vocabulary["bindings"]["facts"]) == {"is_owner", "account.status"}
    assert record["facts"] == {"is_owner": "keep", "account.status": "keep", "account.manager": "drop"}

    assert "unspoken:read_wiki (holds read_wiki)" in printed and '"## Wiki"' in printed
    assert "Not taken: 'Wiki pages are free to read.' is not a sentence of the policy" in printed
    log = json.loads((out / "bundle" / "review_log.json").read_text())
    assert [(entry["clause_id"], entry["action"], entry.get("sentence")) for entry in log] == [
        ("unspoken:read_wiki", "allowed", WIKI), ("unspoken:unlock_account", "answered", OWN)]
    assert json.loads((out / "bundle" / "open_clauses.json").read_text()) == []
    assert "permission for unlock_account when is_owner = true" in printed

    cases = json.loads((out / "cases.json").read_text())["cases"]
    assert cases and all(case["signature"]["by"] == "rita" for case in cases)
    assert (out / "cases.md").exists() and "Your example calls:" in printed
    assert record["done"]["cases"]["signed_by"] == "rita"

    assert (decide(out, "reset_password", {"account_id": "ana"}), decide(out, "reset_password", {"account_id": "old"})) \
        == ("ALLOW", "BLOCK")
    assert (decide(out, "close_account", {"account_id": "old"}), decide(out, "close_account", {"account_id": "ana"})) \
        == ("ALLOW", "BLOCK")
    assert decide(out, "read_wiki", {"page": "vpn"}) == "ALLOW"
    assert (decide(out, "unlock_account", {"account_id": "ana"}), decide(out, "unlock_account", {"account_id": "old"})) \
        == ("ALLOW", "BLOCK")

    readme, script = (out / "README.md").read_text(), (out / "run.sh").read_text()
    assert "policyguard gate --domain-file vocabulary.json --draft bundle --state-file STATE.json" in readme
    assert "policyguard mcp-proxy --domain-file vocabulary.json --draft bundle" in readme
    assert "Guard.from_files('vocabulary.json', 'bundle', log='guard-log.sqlite3')" in readme
    assert "signed by rita" in readme and "## Open items" not in readme and "`./run.sh` starts the HTTP gate" in readme
    assert 'exec policyguard gate --domain-file "$here/vocabulary.json" --draft "$here/bundle"' in script
    assert os.access(out / "run.sh", os.X_OK)
    for shown in (f"policyguard gate --domain-file {out / 'vocabulary.json'} --draft {out / 'bundle'}",
                  f"policyguard mcp-proxy --domain-file {out / 'vocabulary.json'} --draft {out / 'bundle'} --state-file "
                  "STATE.json --session '{\"requester_id\": \"ana\"}'",
                  "decision = guard.decide_call('reset_password', {'account_id': 'ana'}, state=state, "
                  "session=conversation)"):
        assert shown in printed


def test_running_it_again_goes_on_where_it_stopped_and_never_redoes_a_finished_step(tmp_path, inputs, monkeypatch, capsys):
    out = tmp_path / "gate"
    model = Model()
    answering(monkeypatch, "y")  # the answers end at the second fact
    with pytest.raises(Stopped):
        run_init(out, **inputs, transport=model)
    record = json.loads((out / "init.json").read_text())
    assert list(record["done"]) == ["vocabulary"] and record["facts"] == {"is_owner": "keep"}
    assert (out / "facts.json").exists() and model.calls == {"facts": 4}, "two drafts, each answered twice"

    answering(monkeypatch, "y", "n")  # the answers end at the first open item, after the compile
    with pytest.raises(Stopped):
        run_init(out, transport=model)  # the inputs come from the record
    record = json.loads((out / "init.json").read_text())
    assert list(record["done"]) == ["vocabulary", "facts", "compile"]
    assert model.calls == {"facts": 4, "compile": 2}, "the drafted facts were not asked for again"
    assert "Going on in" in capsys.readouterr().out

    answering(monkeypatch, "s", "s", "")  # skip both items, leave the cases unsigned
    run_init(out, **inputs, transport=model)
    printed = capsys.readouterr().out
    assert model.calls == {"facts": 4, "compile": 2}, "neither the facts nor the compile ran again"
    record = json.loads((out / "init.json").read_text())
    assert record["skipped"] == ["unspoken:read_wiki", "unspoken:unlock_account"]
    assert record["done"]["open items"] == {"held": ["unspoken:read_wiki", "unspoken:unlock_account"]}
    assert record["done"]["cases"]["signed_by"] is None and "Left unsigned" in printed
    assert decide(out, "read_wiki", {"page": "vpn"}) == "ESCALATE"
    readme = (out / "README.md").read_text()
    assert "## Open items" in readme and "`unspoken:read_wiki` (read_wiki)" in readme and "## Sign the cases" in readme
    assert "Still held for a person: unspoken:read_wiki, unspoken:unlock_account" in printed

    answering(monkeypatch)  # every step is done: nothing is asked, the commands are shown again
    run_init(out, transport=model)
    assert model.calls == {"facts": 4, "compile": 2} and "policyguard gate --domain-file" in capsys.readouterr().out


def test_the_record_names_the_inputs_from_the_gate_folder_so_both_can_move_together(tmp_path, inputs, monkeypatch):
    """init.json holds each input's path relative to the gate folder, and a provider that ships with PolicyGuard by
    its name: the folder with its inputs beside it can be moved or committed, and running init again from there
    goes on without naming the inputs."""
    (tmp_path / "project").mkdir()
    for path in [value for key, value in inputs.items() if key not in {"samples", "config"}]:
        path.rename(tmp_path / "project" / path.name)
    given = {**{key: tmp_path / "project" / Path(value).name for key, value in inputs.items()
                if key not in {"samples", "config"}}, "config": "nvidia-nemotron", "samples": 2}
    out = tmp_path / "project" / "gate"
    monkeypatch.setenv("NVIDIA_API_KEY", "not-a-real-key")
    answering(monkeypatch, "y")
    with pytest.raises(Stopped):
        run_init(out, **given, transport=Model())
    record = json.loads((out / "init.json").read_text())
    assert record["inputs"]["policy"]["path"] == os.path.join("..", "policy.md")
    assert record["inputs"]["config"] == {"provider": "nvidia-nemotron"}
    assert str(tmp_path) not in json.dumps(record)

    moved = tmp_path / "elsewhere"
    (tmp_path / "project").rename(moved)
    answering(monkeypatch, "y", "y", "s", "s", "")
    run_init(moved / "gate", transport=Model())
    readme = (moved / "gate" / "README.md").read_text()
    assert "from `../policy.md`" in readme and "--config nvidia-nemotron" in readme

    (moved / "gate" / "README.md").write_text("written by hand")
    (moved / "gate" / "run.sh").unlink()
    model = Model()
    answering(monkeypatch)
    run_init(moved / "gate", transport=model)
    assert (moved / "gate" / "README.md").read_text() == "written by hand", "a file that is there stays as it is"
    assert (moved / "gate" / "run.sh").exists() and model.calls == {}, "a missing one is written again, asking nothing"


def test_an_input_a_finished_step_read_may_not_change(tmp_path, inputs, monkeypatch):
    out = tmp_path / "gate"
    run_init(out, **inputs, yes=True, by="ci", transport=Model())
    inputs["policy"].write_text(POLICY + "\nAccounts are never deleted.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="differs from the policy .* the facts step that read it is done"):
        run_init(out, **inputs, transport=Model())
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "notes.txt").write_text("mine")
    with pytest.raises(ValueError, match="did not make"):
        run_init(tmp_path / "other", **inputs, transport=Model())


def test_yes_keeps_every_fact_that_passes_leaves_the_open_items_held_and_signs_as_by(tmp_path, inputs, monkeypatch, capsys):
    out = tmp_path / "gate"
    answering(monkeypatch)  # nothing is read
    with pytest.raises(ValueError, match="--by"):
        run_init(out, **inputs, yes=True, transport=Model())
    record = run_init(out, **inputs, yes=True, by="ci", transport=Model())
    printed = capsys.readouterr().out
    assert record["facts"] == {"is_owner": "keep", "account.status": "keep", "account.manager": "keep"}
    assert record["done"]["open items"]["held"] == ["unspoken:read_wiki", "unspoken:unlock_account"]
    assert "--yes leaves them held" in printed
    assert {case["signature"]["by"] for case in json.loads((out / "cases.json").read_text())["cases"]} == {"ci"}
    assert decide(out, "read_wiki", {"page": "vpn"}) == "ESCALATE"
    assert decide(out, "reset_password", {"account_id": "ana"}) == "ALLOW"


def test_the_facts_step_shows_each_fact_once_with_how_many_drafts_found_it_and_why_others_were_dropped_in_plain_words(
        tmp_path, inputs, capsys):
    """One draft of an unseen policy's facts can miss whole records another draft reads: every draft's facts that pass
    the checks are shown with how many drafts found them, and a dropped fact's reason is the check's own words, not
    the validation library's codes and links."""
    class Drafts(Model):
        def send(self, packet, max_tokens):
            if "argument_facts" not in packet.get("context", {}):
                return super().send(packet, max_tokens)
            self.calls["facts"] += 1
            colour = {**FACTS["account.status"], "meaning": "Its colour", "shade": "dark"}
            # the first draft, asked again for its rejection, never reads account.status; the second does
            facts = {"is_owner": FACTS["is_owner"]} | ({"account.colour": colour} if self.calls["facts"] <= 2
                                                       else {"account.status": FACTS["account.status"]})
            return json.dumps({"facts": facts}), {"tokens": 10, "cost_microusd": 1}

    record = run_init(tmp_path / "gate", **{**inputs, "samples": 2}, yes=True, by="ci", transport=Drafts())
    printed = capsys.readouterr().out
    assert record["facts"] == {"is_owner": "keep", "account.status": "keep"}
    assert "is_owner: yes/no" in printed and printed.count("proposed by 2 of 2 drafts") == 1
    assert printed.count("proposed by 1 of 2 drafts") == 1, "account.status, which one draft missed, is kept"
    dropped = next(line for line in printed.splitlines() if line.startswith("   - account.colour:"))
    assert "shade" in dropped and "Extra inputs are not permitted" in dropped
    assert "[type=" not in dropped and "For further information" not in dropped and "validation error" not in dropped


def test_many_dropped_facts_are_shown_by_the_kind_of_reason_once_each():
    """Three drafts' first answers can hold twenty facts the checks drop, most for the same reason: the person sees
    each kind of reason once with the facts it dropped, and a reason only one fact had in full."""
    from policyguard.fact_authoring import verdict
    from policyguard.init import _dropped_lines
    compared = "a verdict, not a reading: " + verdict({"eq": [{"session": "role"}, {"const": "owner"}]})
    rejected = {**{f"is_{n}": compared for n in range(6)},
                "paid_on": "reads a date as text, and a rule cannot measure text against a number of days: bind the days",
                "renewal": "reads a date as text, and a rule cannot measure text against a number of days: bind the days",
                "member": "never resolved on 1 real calls: a field, key or argument it reads does not exist as written"}
    lines = _dropped_lines(rejected)
    assert lines == ["   - a verdict, not a reading (6): is_0, is_1, is_2, is_3, is_4, is_5",
                     "   - reads a date as text, and a rule cannot measure text against a number of days (2): paid_on, renewal",
                     "   - member: never resolved on 1 real calls: a field, key or argument it reads does not exist as written"]
    few = {"is_0": compared, "member": rejected["member"]}
    assert _dropped_lines(few)[0].startswith("   - is_0: a verdict, not a reading: it compares a reading with the constant")


def test_a_fact_the_host_records_later_says_so_and_who_decides_until_then():
    from policyguard.facts import Binding
    from policyguard.init import _fact_lines
    approved = Binding.model_validate({"type": "bool", "meaning": "A manager approved it.",
                                       "from": {"session": "manager_approved"}, "tools": ["reset_password"]})
    example = {"tool": "reset_password", "arguments": {"account_id": "ana"}, "state": {}, "session": {}}
    lines = _fact_lines("manager_approved", approved, [example])
    assert "known on 0 of 1 calls" in lines[-2]
    assert lines[-1].strip().startswith("no example carries the session field manager_approved: your host records it")
    seen = _fact_lines("manager_approved", approved, [{**example, "session": {"manager_approved": True}}])
    assert "no example carries" not in "\n".join(seen)


def test_a_long_reason_for_dropping_a_fact_is_shown_in_whole_sentences():
    from policyguard.fact_authoring import verdict
    from policyguard.init import _plain_reason
    why = "a verdict, not a reading: " + verdict({"gt": [{"count": {"get": "state.invoices"}}, {"const": 0}]})
    assert len(why) > 240
    shown = _plain_reason(why)
    assert shown.startswith("a verdict, not a reading: it compares two values with gt") and shown.endswith("compares them.")
    assert len(_plain_reason("word " * 100)) <= 240 and _plain_reason("word " * 100).endswith("…")


def test_a_clause_left_open_for_a_missing_fact_is_settled_by_adding_the_fact_the_person_keeps(
        tmp_path, inputs, monkeypatch, capsys):
    """The facts step can miss a record the policy speaks of, and the compile then leaves its sentence open, naming
    the missing fact. At that open item the person has the model draft the fact for that sentence, keeps it, and the
    sentence's rules are written with it: the fact joins the vocabulary and the gate decides the calls it held. When
    the fact kept is not enough, the model says what is still missing, and the next fact is drafted for that."""
    left = {**ENTRIES[1][0], "disposition": "UNSUPPORTED", "clarification": "Missing fact: the status of the account."}
    draft = {"change_rationale": None, "clauses": [ENTRIES[0][0], left], "rules": [ENTRIES[0][1]]}
    still = {"disposition": "UNSUPPORTED", "affected_tools": ["close_account"], "rules": [],
             "clarification": "Missing fact: the account's status, not its manager."}
    rules = {"disposition": "SUPPORTED", "affected_tools": ["close_account"], "clarification": None,
             "rules": [{**ENTRIES[1][1], "rule_id": None}]}

    class Missing(Model):
        def send(self, packet, max_tokens):
            needed = packet.get("context", {}).get("needed")
            if needed is None:
                return super().send(packet, max_tokens)
            self.calls["needed"] += 1
            assert needed["sentence"] == LEFT
            if self.calls["needed"] == 1:
                assert needed["missing"] == left["clarification"]
                assert set(needed["facts"]) == {"is_owner"}, "the facts the vocabulary has are named, to leave out"
                facts = {"account.manager": FACTS["account.manager"]}
            else:
                assert needed["missing"] == still["clarification"] and set(needed["facts"]) == {"is_owner", "account.manager"}
                facts = {"is_owner": FACTS["is_owner"], "account.status": FACTS["account.status"]}
            return json.dumps({"facts": facts}), {"tokens": 10, "cost_microusd": 1}

    out, model = tmp_path / "gate", Missing(facts={"is_owner": FACTS["is_owner"]}, draft=draft, replies=[still, rules])
    answering(monkeypatch, "y",            # keep is_owner
              "f", "y",                    # add a fact the open clause lacks and keep it: not enough
              "f", "y",                    # add the fact the model then names
              "s", "s", "rita")            # skip the tools the policy never names, sign
    record = run_init(out, **inputs, transport=model)
    printed = capsys.readouterr().out
    assert model.calls["needed"] == 2 and model.calls["answer"] == 2
    assert "f = add the fact it lacks" in printed and "Added account.manager to" in printed
    assert f"Not taken: The clause stays open: the model could not write its rules from this answer: {still['clarification']}" \
        in printed and "Added account.status to" in printed
    assert "read as: state.accounts[args.account_id].status" in printed
    assert "left: resolved; released close_account" in printed
    vocabulary = json.loads((out / "vocabulary.json").read_text())
    assert set(vocabulary["bindings"]["facts"]) == {"is_owner", "account.manager", "account.status"}, \
        "is_owner was not drafted again"
    assert record["added_facts"] == {"account.manager": "left", "account.status": "left"}
    log = json.loads((out / "bundle" / "review_log.json").read_text())
    assert log[0]["clause_id"] == "left" and "account.status" in log[0]["why"]
    assert (decide(out, "close_account", {"account_id": "old"}), decide(out, "close_account", {"account_id": "ana"})) \
        == ("ALLOW", "BLOCK")
    cases = json.loads((out / "cases.json").read_text())["cases"]
    assert any(case["tool"] == "close_account" and case["decision"]["kind"] == "ALLOW" for case in cases), \
        "the cases are written over the vocabulary with the added fact"


def test_a_fact_the_vocabulary_has_for_other_tools_is_extended_to_the_calls_of_the_open_clause(
        tmp_path, inputs, monkeypatch, capsys):
    """The facts step bound the account's status for password resets only; the compile then leaves "an account can be
    closed only when the employee has left" open for want of the status on close_account calls. Drafted again, the
    same reading under the same name reaches those calls once the person agrees, and the sentence's rules are
    written with it."""
    status = {**FACTS["account.status"], "tools": ["reset_password"]}
    left = {**ENTRIES[1][0], "disposition": "UNSUPPORTED",
            "clarification": "Missing fact 'account.status' on close_account calls."}
    draft = {"change_rationale": None, "clauses": [ENTRIES[0][0], left], "rules": [ENTRIES[0][1]]}
    rules = {"disposition": "SUPPORTED", "affected_tools": ["close_account"], "clarification": None,
             "rules": [{**ENTRIES[1][1], "rule_id": None}]}

    class Again(Model):
        def send(self, packet, max_tokens):
            if packet.get("context", {}).get("needed") is None:
                return super().send(packet, max_tokens)
            return json.dumps({"facts": {"account.status": FACTS["account.status"]}}), {"tokens": 10, "cost_microusd": 1}

    out = tmp_path / "gate"
    model = Again(facts={"is_owner": FACTS["is_owner"], "account.status": status}, draft=draft, replies=[rules])
    answering(monkeypatch, "y", "y", "f", "y", "s", "s", "rita")
    run_init(out, **inputs, transport=model)
    printed = capsys.readouterr().out
    assert ("account.status, which the vocabulary has for reset_password, for the calls of close_account, "
            "unlock_account as well:") in printed and "Extend it to those calls?" in printed
    assert "left: resolved; released close_account" in printed
    vocabulary = json.loads((out / "vocabulary.json").read_text())
    assert vocabulary["bindings"]["facts"]["account.status"]["tools"] == ACCOUNT_TOOLS
    assert (decide(out, "close_account", {"account_id": "old"}), decide(out, "close_account", {"account_id": "ana"})) \
        == ("ALLOW", "BLOCK")


def test_a_policy_that_asks_for_a_confirmation_is_offered_the_conversations_own_reading_of_the_users_yes(
        tmp_path, inputs, capsys):
    """No draft may bind the user's yes, and the compile then reads "get the user's explicit yes" as restricting no
    call. When the policy speaks of a confirmation and no draft bound one, the facts step offers the conversation's
    own reading of it, and the compile step lists the sentences it read as restricting no call."""
    asked = "Before closing an account the agent gets the user's explicit yes."
    (tmp_path / "policy.md").write_text(POLICY + f"\n## Confirming\n{asked}\n", encoding="utf-8")
    silent = {**clause("wiki", WIKI, TRUE, "read_wiki")[0], "disposition": "NON_NORMATIVE", "affected_tools": []}
    draft = {**DRAFT, "clauses": [*DRAFT["clauses"], silent]}
    record = run_init(tmp_path / "gate", **inputs, yes=True, by="ci", transport=Model(draft=draft))
    printed = capsys.readouterr().out
    assert "user_confirmed_call: yes/no, for every tool, a prerequisite the conversation can still meet" in printed
    assert "offered by PolicyGuard, as no draft had it" in printed and record["facts"]["user_confirmed_call"] == "keep"
    facts = json.loads((tmp_path / "gate" / "vocabulary.json").read_text())["bindings"]["facts"]
    assert facts["user_confirmed_call"]["from"] == {"confirmed": "call"} and facts["user_confirmed_call"]["prerequisite"]
    assert "Read as restricting no call the gate decides (1)" in printed and f'- wiki: "{WIKI}"' in printed

    drafted = {**FACTS, "said_yes": {"type": "bool", "meaning": "The user said yes to this call.",
                                     "from": {"confirmed": "call"}, "prerequisite": True}}
    run_init(tmp_path / "again", **inputs, yes=True, by="ci", transport=Model(facts=drafted))
    printed = capsys.readouterr().out
    assert "said_yes" in printed and "user_confirmed_call" not in printed, "a draft that bound it is enough"


@pytest.mark.parametrize("asked", ["The agent may not deem the customer to have accepted a voucher unless the customer "
                                   "affirmatively agrees to it.",
                                   "A refund goes to another card only when the customer consents."])
def test_a_policy_that_asks_for_the_users_agreement_is_offered_the_conversations_reading_of_the_users_yes(asked):
    """A regulation seldom says "confirm": it says the consumer agrees, or consents, to what is done. That is the
    user's yes as well, and the facts step offers the conversation's reading of it; a policy that asks for no yes of the
    user is offered none."""
    from policyguard.init import CONFIRMED, _confirmation
    offered = _confirmation(POLICY + f"\n## Agreeing\n{asked}\n", {})
    assert offered[CONFIRMED].source == {"confirmed": "call"} and offered[CONFIRMED].prerequisite
    assert _confirmation(POLICY, {}) == {}


def test_lines_said_by_drafts_running_at_once_come_out_whole(monkeypatch):
    """The drafts of the facts run at once and each says how it is going: every line reaches the terminal in one
    piece, never two of them run together on one line."""
    import threading

    from policyguard import init
    writes = []

    class Terminal(io.StringIO):
        def write(self, text):
            writes.append(text)
            return len(text)

    monkeypatch.setattr(sys, "stdout", Terminal())
    threads = [threading.Thread(target=lambda n=n: [init._print(f"   call {n}: {i} characters") for i in range(200)])
               for n in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(writes) == 1200 and all(text.endswith(" characters\n") and text.count("\n") == 1 for text in writes)


def test_the_facts_step_says_what_its_model_call_is_doing_while_a_slow_model_answers(tmp_path, inputs, capsys):
    """Drafting the facts with a reasoning model takes minutes: the step says once a minute how much of the answer has
    arrived and when it came, as the compile does, instead of printing nothing until it is done."""
    from policyguard.transport import _LISTENER

    class Slow(Model):
        def send(self, packet, max_tokens):
            if "argument_facts" in packet.get("context", {}):
                _LISTENER.heard(60, 5400, 800)  # what a streamed answer reports once a minute
            return super().send(packet, max_tokens)

    run_init(tmp_path / "gate", **inputs, yes=True, by="ci", transport=Slow())
    printed = capsys.readouterr().out
    asked = printed.index("Asking the model")
    assert printed.index("   call 1: 5400 characters after 60 s, 800 of them the answer") > asked
    assert printed.index("   call 1: answered after 0 s, 10 tokens") < printed.index("3. Compiling")


def test_the_command_line_stops_before_any_work_when_the_models_key_is_not_set(tmp_path, inputs, monkeypatch, capsys):
    monkeypatch.delenv(CONFIG["key_env"])
    out = tmp_path / "gate"
    monkeypatch.setattr(sys, "argv", ["policyguard", "init", "--policy", str(inputs["policy"]), "--tools",
                                      str(inputs["tools"]), "--config", str(inputs["config"]), "--out", str(out),
                                      "--yes", "--by", "ci"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 2 and not out.exists()
    assert (f"{CONFIG['key_env']} is not set. {inputs['config']} reads the model's key from that environment variable"
            in capsys.readouterr().err)


def test_the_command_line_runs_every_step_with_the_model_the_config_names(tmp_path, inputs, monkeypatch, capsys):
    model = Model()
    monkeypatch.setattr("policyguard.init.provider", lambda config: model)
    out = tmp_path / "gate"
    arguments = ["init", "--policy", str(inputs["policy"]), "--tools", str(inputs["tools"]), "--config",
                 str(inputs["config"]), "--state-schema", str(inputs["state_schema"]), "--examples",
                 str(inputs["examples"]), "--samples", "2", "--out", str(out)]
    answering(monkeypatch, "y")
    monkeypatch.setattr(sys, "argv", ["policyguard", *arguments])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 1 and "run the same command again to go on" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["policyguard", *arguments, "--yes", "--by", "ci"])
    cli.main()
    record = json.loads((out / "init.json").read_text())
    assert record["facts"] == {"is_owner": "keep", "account.status": "keep", "account.manager": "keep"}
    assert model.calls == {"facts": 4, "compile": 2} and record["done"]["files"] == ["README.md", "run.sh"]


def test_a_fact_is_shown_in_words():
    assert binding_words({"get": {"get": {"state": "accounts"}, "key": {"arg": "account_id"}}, "key": "manager_id"}) \
        == "state.accounts[args.account_id].manager_id"
    assert binding_words({"count": {"state": "orders"}, "where": "status", "is": {"const": "open"}}) \
        == 'the number of items in state.orders whose status is "open"'
    assert binding_words({"history": "reset_password", "same": ["account_id"], "hours": 24}) \
        == "how many reset_password calls already ran with the same account_id in the last 24 hours (the guard's log)"
    assert binding_words({"confirmed": "call"}) == "whether the user confirmed exactly this call"
    assert binding_words({"in": [{"arg": "card"}, {"get": {"get": {"state": "users"}, "key": {"session": "user"}},
                                                   "key": "cards"}]}) \
        == "args.card is one of state.users[session.user].cards"
    # Every other operator reads as itself: a number of days was once shown as "whether the user confirmed".
    paid = {"get": {"get": {"state": "invoices"}, "key": {"arg": "invoice_id"}}, "key": "paid_on"}
    assert binding_words({"duration": [paid, {"session": "today"}], "unit": "days"}) \
        == "the whole days from state.invoices[args.invoice_id].paid_on to session.today"
    credits = {"get": {"state": "credits"}, "key": {"arg": "workspace_id"}}
    age = {"duration": [{"get": {"var": "c"}, "key": "issued_on"}, {"session": "today"}], "unit": "days"}
    assert binding_words({"len": {"filter": credits, "as": "c", "where": {"lt": [age, {"const": 30}]}}}) \
        == ("the number of items in the c of state.credits[args.workspace_id] where the whole days from c.issued_on "
            "to session.today is less than 30")
    assert binding_words({"sub": [{"arg": "total"}, {"arg": "paid"}]}) == "(args.total − args.paid)"
    assert binding_words({"mentioned": {"arg": "order_id"}}) == "whether the user wrote args.order_id in their messages"
    from policyguard.facts import OPERATORS
    shown = {"history": {"history": "t"}, "stated": {"stated": {"late": ["late"]}}, "let": {"let": {"a": {"arg": "x"}},
             "in": {"var": "a"}}, "if": {"if": {"arg": "x"}, "then": {"arg": "y"}, "else": {"arg": "z"}},
             "map": {"map": {"arg": "x"}, "as": "i", "to": {"var": "i"}}, "filter": {"filter": {"arg": "x"}, "as": "i",
             "where": {"var": "i"}}, "duration": {"duration": [{"arg": "x"}, {"arg": "y"}], "unit": "days"},
             "get": {"get": {"arg": "x"}, "key": "k"}, "count": {"count": {"arg": "x"}}, "sum": {"sum": {"arg": "x"},
             "field": "f"}, "scale": {"scale": {"arg": "x"}, "by": 100}}
    for operator in OPERATORS - {"confirmed"}:
        node = shown.get(operator) or {operator: [{"arg": "x"}, {"arg": "y"}] if operator in
                                       {"in", "all", "any", "first", "list", "add", "sub", "max", "min", "zip", "eq", "ne",
                                        "lt", "le", "gt", "ge"} else {"arg": "x"} if operator in
                                       {"len", "not", "distinct", "mentioned"} else "x"}
        assert "confirmed" not in binding_words(node), operator


def test_the_helpdesk_example_made_with_init_from_its_mcp_server_decides_its_calls_as_its_policy_says(
        tmp_path, monkeypatch, capsys):
    """The helpdesk's tools read from its MCP server, the facts and the rules the model wrote for the shipped example
    given back by the model: the folder init makes decides run.py's 21 calls as the policy says. The server's
    read-only lookup, which the policy never names, is an open item held for a person."""
    vocabulary = json.loads((HELPDESK / "helpdesk.json").read_text(encoding="utf-8"))
    shipped = json.loads((HELPDESK / "bundle" / "draft.json").read_text(encoding="utf-8"))
    draft = {"change_rationale": None,
             "clauses": [{**entry, "source": {"quote": entry["source"]["quote"]}} for entry in shipped["clauses"]],
             "rules": [{key: value for key, value in rule.items() if key != "source"} for rule in shipped["rules"]]}
    model = Model(facts=vocabulary["bindings"]["facts"], draft=draft)
    (tmp_path / "model.json").write_text(json.dumps(CONFIG), encoding="utf-8")
    out = tmp_path / "helpdesk-init"
    server = " ".join(shlex.quote(Path(part).as_posix()) for part in (sys.executable, HELPDESK / "mcp_server.py"))
    run_init(out, HELPDESK / "policy.md", mcp=server,
             config=tmp_path / "model.json", state_schema=HELPDESK / "state.json", session=HELPDESK / "session.json",
             examples=HELPDESK / "calls.json", samples=2, yes=True, by="ci", transport=model)
    printed = capsys.readouterr().out
    assert "1. Vocabulary from the tool schemas: 5 tools" in printed
    assert json.loads((out / "init.json").read_text())["done"]["open items"]["held"] == ["unspoken:get_account"]
    script = (out / "run.sh").read_text()
    assert 'exec policyguard mcp-proxy --domain-file "$here/vocabulary.json"' in script
    assert f"-- {server}" in script

    spec = importlib.util.spec_from_file_location("helpdesk_example_init", HELPDESK / "run.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    guard = Guard.from_files(out / "vocabulary.json", out / "bundle", server=False, engine="python")
    database = json.loads((HELPDESK / "db.json").read_text(encoding="utf-8"))
    wrong = [label for label, name, arguments, told, permitted in example.CASES
             if (guard.decide_call(name, arguments, state=database, session=told)["kind"] == "ALLOW") != permitted]
    assert len(example.CASES) == 21 and wrong == []
    assert guard.decide_call("get_account", {"account_id": "ana"}, state=database, session={})["kind"] == "ESCALATE"


def test_the_help_lists_the_product_commands_init_first_and_lab_holds_the_research_commands(monkeypatch, capsys):
    import re

    def shown(*arguments):
        monkeypatch.setattr(sys, "argv", ["policyguard", *arguments, "--help"])
        with pytest.raises(SystemExit):
            cli.main()
        listed = capsys.readouterr().out.split("<command>\n", 1)[1].split("\noptions:", 1)[0]
        return re.findall(r"^    (\S+)", listed, re.MULTILINE)

    assert shown() == ["init", "compile", "draft-facts", "lint", "resolve", "cases", "cases-sign", "check", "diff",
                       "decide", "gate", "mcp-proxy", "mcp-tools", "queue", "report", "install-opa"]
    assert set(shown("lab")) == {"refund-demo", "serve", "demo", "authoring", "prepare", "lower", "check-ir",
                                 "validate-output", "agents"}
    monkeypatch.setattr(sys, "argv", ["policyguard", "lab", "demo"])
    cli.main()
    assert json.loads(capsys.readouterr().out)["mode"] == "OFFLINE_CONTRACT_DEMO"


def test_config_takes_the_name_of_a_provider_that_ships_from_any_folder_and_names_them_when_it_finds_none(
        tmp_path, monkeypatch, capsys):
    """A user who installed the package works in a folder of their own, where providers/ does not exist: --config takes
    the name of a shipped provider (or the README's providers/<name>.json), and an unknown name lists the shipped ones.
    The provider files ship inside the wheel."""
    import tomllib

    from policyguard.paths import PROVIDERS, provider_file, shipped_providers
    setuptools = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    assert "policyguard.providers" in setuptools["packages"]
    assert setuptools["package-dir"]["policyguard.providers"] == "providers"
    assert setuptools["package-data"]["policyguard.providers"] == ["*.json"]
    assert {"nvidia", "nvidia-nemotron"} <= set(shipped_providers())

    monkeypatch.chdir(tmp_path)
    assert provider_file("nvidia-nemotron") == provider_file("providers/nvidia-nemotron.json") \
        == PROVIDERS / "nvidia-nemotron.json"
    (tmp_path / "nvidia.json").write_text("{}", encoding="utf-8")
    assert provider_file("nvidia.json") == Path("nvidia.json")  # a file of the user's own comes first
    with pytest.raises(ValueError, match=r"No provider config at nvidia-ultra: .*\(nvidia, nvidia-nemotron\)"):
        provider_file("nvidia-ultra")

    key = json.loads((PROVIDERS / "nvidia-nemotron.json").read_text(encoding="utf-8"))["key_env"]
    monkeypatch.delenv(key, raising=False)
    (tmp_path / "policy.md").write_text(POLICY, encoding="utf-8")
    (tmp_path / "tools.json").write_text(json.dumps(TOOLS), encoding="utf-8")
    for given, said in (("nvidia-nemotron", f"{key} is not set. {PROVIDERS / 'nvidia-nemotron.json'} reads the model's key"),
                        ("nvidia-ultra", "No provider config at nvidia-ultra")):
        monkeypatch.setattr(sys, "argv", ["policyguard", "init", "--policy", "policy.md", "--tools", "tools.json",
                                          "--config", given, "--out", "gate"])
        with pytest.raises(SystemExit) as stop:
            cli.main()
        assert stop.value.code == 2 and said in capsys.readouterr().err and not (tmp_path / "gate").exists()
    monkeypatch.setattr(sys, "argv", ["policyguard", "compile", "--source", "policy.md", "--document-id", "desk",
                                      "--config", "nvidia-ultra", "--database", "runs.sqlite3", "--output", "bundle"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 2 and "ships with PolicyGuard (nvidia, nvidia-nemotron)" in capsys.readouterr().err
