import json

import pytest

from policyguard import Guard, register_domain
from policyguard.models import SourceDocument

from test_web import OPA

POLICY = "Staff may open the vault only with two keys present. The vault never opens after closing time."
FACTS = {"keys.present": ("int", "Physical keys inserted right now."),
         "clock.after_closing": ("bool", "The branch clock is past closing time.")}
TOOLS = {"open_vault": "Open the vault door.", "read_log": "Read the access log."}


def span(quote):
    source = SourceDocument.from_bytes("vault", POLICY.encode())
    start = POLICY.index(quote)
    return {"document_id": "vault", "document_sha256": source.sha256, "start": start, "end": start + len(quote), "quote": quote}


def recorded():
    two_keys, closing = span("Staff may open the vault only with two keys present."), span("The vault never opens after closing time.")
    clause = lambda clause_id, source: {"clause_id": clause_id, "source": source, "mechanisms": ["AUTHORIZATION"],
                                        "disposition": "SUPPORTED", "affected_tools": ["open_vault"], "scope_known": True,
                                        "clarification": None}
    rule = lambda rule_id, clause_id, source, kind, when: {"rule_id": rule_id, "clause_id": clause_id, "source": source,
                                                           "tools": ["open_vault"], "kind": kind, "when": when,
                                                           "requirement": None}
    return {"document_id": "vault", "draft": {"change_rationale": None, "clauses": [clause("keys", two_keys), clause("hours", closing)], "rules": [
        rule("two-keys", "keys", two_keys, "permission", {"op": "ge", "left": {"fact": "keys.present"}, "right": {"literal": 2}}),
        rule("closed", "hours", closing, "prohibition",
             {"op": "eq", "left": {"fact": "clock.after_closing"}, "right": {"literal": True}})]}}


@pytest.fixture
def guard(tmp_path):
    register_domain("vault", FACTS, TOOLS)
    (tmp_path / "policy.md").write_bytes(POLICY.encode())
    (tmp_path / "rules.json").write_text(json.dumps(recorded()), encoding="utf-8")
    return Guard.load("vault", tmp_path / "rules.json", tmp_path / "policy.md", OPA)


def test_a_guard_decides_calls_for_a_vocabulary_registered_by_the_caller(guard):
    assert guard.allows("open_vault", {"keys.present": 2, "clock.after_closing": False})
    blocked = guard.decide("open_vault", {"keys.present": 2, "clock.after_closing": True})
    assert (blocked["kind"], blocked["rules"]) == ("BLOCK", ["closed"])
    assert '"The vault never opens after closing time."' in guard.feedback(blocked)
    assert guard.decide("open_vault", {"keys.present": 1, "clock.after_closing": False})["kind"] == "BLOCK"


def test_what_the_host_cannot_establish_is_never_allowed(guard):
    for facts in ({"keys.present": 2}, {"keys.present": 2, "clock.after_closing": None},
                  {"keys.present": "two", "clock.after_closing": False}):
        assert guard.decide("open_vault", facts)["kind"] == "ESCALATE"
    assert guard.decide("open_vault", {"keys.present": 2, "clock.after_closing": False, "made.up": True})["kind"] == "ESCALATE"


def test_default_deny_covers_ruleless_and_unregistered_tools_and_a_missing_engine(guard, tmp_path):
    assert guard.decide("read_log", {})["kind"] == "BLOCK"
    unknown = guard.decide("wire_funds", {})
    assert unknown["kind"] == "BLOCK" and "not a registered tool" in unknown["error"]
    broken = Guard.load("vault", tmp_path / "rules.json", tmp_path / "policy.md", tmp_path / "no-opa-here")
    assert broken.decide("open_vault", {"keys.present": 2, "clock.after_closing": False})["kind"] == "ESCALATE"


def test_a_clause_left_open_holds_its_tool_and_the_decision_names_it(guard, tmp_path):
    """A draft with an unresolved clause still loads and decides. The tool the clause is about is never allowed: what
    the rules block stays blocked, the rest goes to a person with the clause to settle."""
    draft = recorded()
    emergency = "Staff may open the vault only with two keys present."
    draft["draft"]["clauses"].append({"clause_id": "who", "source": span(emergency), "mechanisms": ["AUTHORIZATION"],
                                      "disposition": "NEEDS_CLARIFICATION", "affected_tools": ["open_vault"],
                                      "scope_known": True, "clarification": "Who counts as staff?"})
    (tmp_path / "open.json").write_text(json.dumps(draft), encoding="utf-8")
    held = Guard.load("vault", tmp_path / "open.json", tmp_path / "policy.md", OPA)
    assert held.held == {"open_vault": ["who"]} and held.open_clauses[0]["question"] == "Who counts as staff?"
    waiting = held.decide("open_vault", {"keys.present": 2, "clock.after_closing": False})
    assert (waiting["kind"], waiting["rules"], waiting["open_clauses"]) == ("ESCALATE", [], ["who"])
    assert f'unresolved clause who: "{emergency}"' in held.feedback(waiting) and not held.allows("open_vault", waiting["facts"])
    blocked = held.decide("open_vault", {"keys.present": 2, "clock.after_closing": True})
    assert (blocked["kind"], blocked["rules"]) == ("BLOCK", ["closed"]) and "open_clauses" not in blocked
    unknown = held.decide("open_vault", {"keys.present": 2})
    assert unknown["kind"] == "ESCALATE" and unknown["rules"] == ["closed"] and "open_clauses" not in unknown
    assert held.decide("open_vault", {"keys.present": 1, "clock.after_closing": False})["open_clauses"] == ["who"]
    assert guard.held == {} and guard.decide("read_log", {})["kind"] == "BLOCK"


def test_a_domain_cannot_be_redefined_and_a_bad_draft_is_refused_at_load(tmp_path):
    register_domain("vault", FACTS, TOOLS)
    with pytest.raises(ValueError, match="different vocabulary"):
        register_domain("vault", {**FACTS, "extra.fact": ("bool", "x")}, TOOLS)
    with pytest.raises(ValueError, match="type"):
        register_domain("vault-2", {"keys.present": ("float", "x")}, TOOLS)
    with pytest.raises(ValueError, match="Unknown policy domain"):
        Guard.load("nowhere", tmp_path / "rules.json", tmp_path / "policy.md", OPA)
    draft = recorded()
    draft["draft"]["rules"][0]["when"]["left"]["fact"] = "keys.missing_from_vocabulary"
    (tmp_path / "policy.md").write_bytes(POLICY.encode())
    (tmp_path / "bad.json").write_text(json.dumps(draft), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown fact"):
        Guard.load("vault", tmp_path / "bad.json", tmp_path / "policy.md", OPA)


def test_the_command_line_compiles_for_and_decides_with_a_vocabulary_file(guard, tmp_path, monkeypatch, capsys):
    from policyguard import cli
    from policyguard.compile import compile_policy

    (tmp_path / "domain.json").write_text(json.dumps({"name": "vault", "facts": FACTS, "tools": TOOLS}), encoding="utf-8")
    (tmp_path / "facts.json").write_text(json.dumps({"keys.present": 2, "clock.after_closing": True}), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["policyguard", "decide", "--domain-file", str(tmp_path / "domain.json"),
                                     "--draft", str(tmp_path / "rules.json"), "--policy", str(tmp_path / "policy.md"),
                                     "--tool", "open_vault", "--facts", str(tmp_path / "facts.json"), "--opa", str(OPA)])
    cli.main()
    printed = json.loads(capsys.readouterr().out)
    assert printed["kind"] == "BLOCK" and printed["rules"] == ["closed"] and "NOT executed" in printed["feedback"]

    challenge = {"hypotheses": [{"hypothesis_id": "h1", "source": span("The vault never opens after closing time."),
                                 "scope": "FULL_DECISION", "assumptions": "Two keys are present.",
                                 "varied_facts": ["clock.after_closing"], "proposed_case": "Opening after closing.",
                                 "expected_behavior": "Blocked.", "alternative_reading": None,
                                 "provenance": "MODEL_HYPOTHESIS"}]}
    outputs = [challenge, recorded()["draft"]]

    class Fixture:
        name = "fixture"

        def send(self, packet, max_tokens):
            assert packet["context"]["domain_schema"]["fact_descriptions"]["keys.present"] == FACTS["keys.present"][1]
            return json.dumps(outputs.pop(0)), {"tokens": 10, "cost_microusd": 1}

    config = {"base_url": "https://example.invalid", "model": "offline-fixture",
              "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
              "reservation": {"tokens": 100000, "cost_microusd": 10000}}
    result = compile_policy(POLICY.encode(), "vault", config, tmp_path / "run.sqlite3", tmp_path / "bundle", Fixture(),
                            domain="vault")
    assert result["domain"] == "vault" and result["activated"] is False
    compiled = Guard.from_bundle("vault", tmp_path / "bundle", OPA)
    assert compiled.draft.rules == guard.draft.rules, "the recorded draft's rules"
    assert (result["open_clauses"], result["held_tools"]) == (["unspoken:read_log"], ["read_log"]), \
        "and read_log, of which the policy says nothing, is an open item"
    assert compiled.allows("open_vault", {"keys.present": 3, "clock.after_closing": False})

    # A compile that leaves a clause open still delivers a gate: the clause's tool waits for a person.
    partial = recorded()["draft"]
    partial["clauses"][1].update(disposition="UNSUPPORTED", affected_tools=["read_log"],
                                 clarification="May the log be read after closing time?")
    partial["rules"] = partial["rules"][:1]
    outputs[:] = [challenge, *[partial] * 6]
    result = compile_policy(POLICY.encode(), "vault", config, tmp_path / "run2.sqlite3", tmp_path / "bundle2", Fixture(),
                            domain="vault")
    assert result["open_clauses"] == ["hours"] and result["held_tools"] == ["read_log"]
    listed = json.loads((tmp_path / "bundle2" / "open_clauses.json").read_text(encoding="utf-8"))
    assert listed[0]["quote"] == "The vault never opens after closing time." and listed[0]["tools"] == ["read_log"]
    partly = Guard.from_bundle("vault", tmp_path / "bundle2", OPA)
    waiting = partly.decide("read_log", {})
    assert (waiting["kind"], waiting["open_clauses"]) == ("ESCALATE", ["hours"])
    assert partly.allows("open_vault", {"keys.present": 3, "clock.after_closing": False})


def test_the_command_line_lints_a_draft_and_decides_from_call_arguments(tmp_path, monkeypatch, capsys):
    from policyguard import cli

    schemas = [{"name": "wire", "description": "Send money.", "parameters": {"type": "object", "properties": {
        "amount": {"type": "number"}, "currency": {"type": "string", "enum": ["EUR", "USD"]}}}}]
    (tmp_path / "domain.json").write_text(json.dumps({"name": "wires", "tool_schemas": schemas}), encoding="utf-8")
    policy = "Wires above 1000 are never allowed. Only EUR wires are allowed."
    source = SourceDocument.from_bytes("wires", policy.encode())
    where = lambda quote: {"document_id": "wires", "document_sha256": source.sha256, "start": policy.index(quote),
                           "end": policy.index(quote) + len(quote), "quote": quote}
    cap, eur = where("Wires above 1000 are never allowed."), where("Only EUR wires are allowed.")
    clause = lambda name, span: {"clause_id": name, "source": span, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                                 "affected_tools": ["wire"], "scope_known": True, "clarification": None}
    rule = lambda name, span, kind, when: {"rule_id": name, "clause_id": name, "source": span, "tools": ["wire"], "kind": kind,
                                           "when": when, "requirement": None}
    compare = lambda fact, op, value: {"op": op, "left": {"fact": fact}, "right": {"literal": value}}
    draft = {"document_id": "wires", "draft": {"change_rationale": None, "clauses": [clause("eur", eur), clause("cap", cap)], "rules": [
        rule("eur", eur, "permission", compare("currency", "eq", "EUR")),
        rule("cap", cap, "prohibition", compare("currency", "eq", "GBP"))]}}
    (tmp_path / "policy.md").write_bytes(policy.encode())
    (tmp_path / "rules.json").write_text(json.dumps(draft), encoding="utf-8")
    base = ["--domain-file", str(tmp_path / "domain.json"), "--draft", str(tmp_path / "rules.json"), "--policy", str(tmp_path / "policy.md")]
    monkeypatch.setattr("sys.argv", ["policyguard", "lint", *base])
    cli.main()
    linted = json.loads(capsys.readouterr().out)
    assert linted["errors"] == 2 and {finding["code"] for finding in linted["findings"]} >= {"value-not-in-vocabulary", "rule-never-fires"}

    draft["draft"]["rules"][1]["when"] = compare("amount_x100", "gt", 100000)
    (tmp_path / "rules.json").write_text(json.dumps(draft), encoding="utf-8")
    for arguments, expected in (({"amount": 999.5, "currency": "EUR"}, "ALLOW"), ({"amount": 1000.01, "currency": "EUR"}, "BLOCK"),
                                ({"amount": 5, "currency": "USD"}, "BLOCK"), ({"currency": "EUR"}, "ESCALATE")):
        (tmp_path / "call.json").write_text(json.dumps(arguments), encoding="utf-8")
        monkeypatch.setattr("sys.argv", ["policyguard", "decide", *base, "--tool", "wire", "--arguments", str(tmp_path / "call.json"),
                                         "--opa", str(OPA)])
        cli.main()
        assert json.loads(capsys.readouterr().out)["kind"] == expected, arguments


def test_a_person_answers_an_open_clause_and_the_bundle_releases_its_tool(guard, tmp_path, monkeypatch, capsys):
    """An open clause holds its tool until the person who owns the policy answers it: the sentence restricts no call
    (dismiss), or these are its rules. The answer is checked like any other, the bundle is rewritten and the decision
    is logged with its reason; an answer that does not pass leaves the bundle as it was."""
    from policyguard import cli
    from policyguard.lowering import save_lowered
    from policyguard.models import PolicyDraft, use_domain
    from policyguard.resolve import resolve_clause, write_findings
    from policyguard.transport import ProviderRefusal

    source = SourceDocument.from_bytes("vault", POLICY.encode())

    def bundle(name):
        partial = recorded()["draft"]
        partial["clauses"][1].update(disposition="UNSUPPORTED", clarification="Is there a fact for closing time?")
        partial["rules"] = partial["rules"][:1]
        with use_domain("vault"):
            draft = PolicyDraft.model_validate(partial)
            save_lowered(draft, source, tmp_path / name)
            write_findings(draft, source, tmp_path / name)
        return tmp_path / name

    facts = {"keys.present": 2, "clock.after_closing": True}
    folder = bundle("open")
    waiting = Guard.from_bundle("vault", folder, OPA).decide("open_vault", facts)
    assert (waiting["kind"], waiting["open_clauses"]) == ("ESCALATE", ["hours"])
    untouched = (folder / "draft.json").read_bytes()
    closed = {"kind": "prohibition", "tools": ["open_vault"], "requirement": None,
              "when": {"op": "eq", "left": {"fact": "clock.after_closing"}, "right": {"literal": True}}}
    for refused, match in (({"clause_id": "keys", "why": "x", "dismiss": True}, "not an open clause.*open: hours"),
                           ({"clause_id": "hours", "why": " ", "dismiss": True}, "Say why"),
                           ({"clause_id": "hours", "why": "x"}, "Give one of"),
                           ({"clause_id": "hours", "why": "x", "dismiss": True, "rules": [closed]}, "Give one of"),
                           ({"clause_id": "hours", "answer": "After closing it stays shut."}, "needs a model"),
                           ({"clause_id": "hours", "why": "x", "rules": [{**closed, "tools": ["open_safe"]}]}, "not a registered tool"),
                           ({"clause_id": "hours", "why": "x", "rules": [{**closed, "when": {"op": "eq", "left": {
                               "fact": "clock.hour"}, "right": {"literal": 22}}}]}, "clock.hour")):
        with pytest.raises(ValueError, match=match):
            resolve_clause("vault", folder, **refused)
    assert (folder / "draft.json").read_bytes() == untouched and not (folder / "review_log.json").exists()

    result = resolve_clause("vault", folder, "hours", "The branch clock is a registered fact.", rules=[closed])
    assert (result["outcome"], result["released_tools"], result["open_clauses"]) == ("resolved", ["open_vault"], [])
    settled = Guard.from_bundle("vault", folder, OPA)
    written = [rule["rule_id"] for rule in result["rules"]]
    assert settled.decide("open_vault", facts)["kind"] == "BLOCK" and settled.decide("open_vault", facts)["rules"] == written
    assert result["rules"][0]["kind"] == "prohibition" and "clock.after_closing" in result["rules"][0]["when"]
    assert settled.allows("open_vault", {**facts, "clock.after_closing": False}) and settled.open_clauses == []
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    logged = json.loads((folder / "review_log.json").read_text(encoding="utf-8"))
    assert manifest["draft_hash"] == settled.draft_hash == logged[0]["draft_hash_after"] != logged[0]["draft_hash_before"]
    assert (logged[0]["action"], logged[0]["why"], logged[0]["rules"]) == ("rules", "The branch clock is a registered fact.", written)
    assert json.loads((folder / "open_clauses.json").read_text(encoding="utf-8")) == []
    clause = next(clause for clause in settled.draft.clauses if clause.clause_id == "hours")
    assert clause.disposition == "SUPPORTED" and clause.clarification == "Reviewer: The branch clock is a registered fact."

    # the answer in plain words: one model call writes the rules, the host checks them and sends its objection back once
    reply = lambda rules: json.dumps({"disposition": "SUPPORTED", "affected_tools": ["open_vault"], "clarification": None,
                                      "rules": rules})

    class Model:
        def __init__(self, *answers):
            self.answers, self.packets, self.rooms = list(answers), [], []

        def send(self, packet, max_tokens):
            self.packets.append(packet)
            self.rooms.append(max_tokens)
            if isinstance(self.answers[0], Exception):
                raise self.answers.pop(0)
            return self.answers.pop(0), {"tokens": 10, "cost_microusd": 1}

    folder = bundle("answered")
    model = Model(reply([{**closed, "tools": ["open_safe"]}]), reply([closed]))
    said = "Closing time is what the branch clock says; after it the vault stays shut."
    result = resolve_clause("vault", folder, "hours", answer=said, transport=model)
    assert (result["outcome"], result["released_tools"], result["rules"][0]["kind"]) == ("resolved", ["open_vault"], "prohibition")
    first, second = (packet["context"] for packet in model.packets)
    assert first["clause"]["reviewer_answer"] == said and first["clause"]["left_open_because"] == "Is there a fact for closing time?"
    assert "reviewer_answer" in model.packets[0]["instructions"] and "open_safe" in second["why_it_was_not_taken"]
    assert Guard.from_bundle("vault", folder, OPA).decide("open_vault", facts)["kind"] == "BLOCK"
    logged = json.loads((folder / "review_log.json").read_text(encoding="utf-8"))
    assert (logged[0]["action"], logged[0]["why"], logged[0]["outcome"]) == ("answered", said, "resolved")
    folder, untouched = bundle("unanswered"), None
    untouched = (folder / "draft.json").read_bytes()
    missing = json.dumps({"disposition": "UNSUPPORTED", "affected_tools": ["open_vault"], "rules": [],
                          "clarification": "No fact records which weekday it is."})
    with pytest.raises(ValueError, match="stays open.*which weekday"):
        resolve_clause("vault", folder, "hours", answer="Only on weekdays.", transport=Model(missing))
    with pytest.raises(ValueError, match="open_safe"):
        resolve_clause("vault", folder, "hours", answer=said, transport=Model(*[reply([{**closed, "tools": ["open_safe"]}])] * 2))
    assert (folder / "draft.json").read_bytes() == untouched and not (folder / "review_log.json").exists()
    # a call that is lost (a model can spend its allowance thinking) is sent once more with twice the room
    cut = ProviderRefusal("PROVIDER_EMPTY_OUTPUT (finish_reason='length')")
    model = Model(cut, reply([closed]))
    assert resolve_clause("vault", folder, "hours", answer=said, transport=model)["outcome"] == "resolved"
    assert model.rooms == [8000, 16000] and "why_it_was_not_taken" not in model.packets[1]["context"]
    model = Model(cut, reply([closed]))
    resolve_clause("vault", bundle("small"), "hours", answer=said, transport=model, max_tokens=6000)
    assert model.rooms == [6000, 6000], "never more than the provider's own limit"
    with pytest.raises(ProviderRefusal):
        resolve_clause("vault", bundle("twice"), "hours", answer=said, transport=Model(cut, cut))

    # an answer may not leave the tool it releases with rules and no permission: no call could ever be allowed
    partial = recorded()["draft"]
    partial["clauses"][0].update(disposition="UNSUPPORTED", clarification="How many keys count as present?")
    partial["rules"] = partial["rules"][1:]
    folder = tmp_path / "unpermitted"
    with use_domain("vault"):
        save_lowered(PolicyDraft.model_validate(partial), source, folder)
        write_findings(PolicyDraft.model_validate(partial), source, folder)
    untouched = (folder / "draft.json").read_bytes()
    with pytest.raises(ValueError, match="open_vault with rules and no permission"):
        resolve_clause("vault", folder, "keys", "Any member of staff may open it.", dismiss=True)
    with pytest.raises(ValueError, match="open_vault with rules and no permission"):
        resolve_clause("vault", folder, "keys", "One more limit.", rules=[{**closed, "when": {
            "op": "lt", "left": {"fact": "keys.present"}, "right": {"literal": 2}}}])
    assert (folder / "draft.json").read_bytes() == untouched
    permit = {"kind": "permission", "tools": ["open_vault"], "requirement": None,
              "when": {"op": "ge", "left": {"fact": "keys.present"}, "right": {"literal": 2}}}
    model = Model(reply([{**closed, "when": permit["when"]}]), reply([permit]))
    assert resolve_clause("vault", folder, "keys", answer="Two keys or more.", transport=model)["outcome"] == "resolved"
    assert "no permission" in model.packets[1]["context"]["why_it_was_not_taken"]
    assert Guard.from_bundle("vault", folder, OPA).allows("open_vault", {"keys.present": 2, "clock.after_closing": False})

    # the same from the command line, dismissing: the sentence then restricts nothing and its tool is released
    folder = bundle("dismissed")
    (tmp_path / "domain.json").write_text(json.dumps({"name": "vault", "facts": FACTS, "tools": TOOLS}), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["policyguard", "resolve", "--domain-file", str(tmp_path / "domain.json"), "--draft",
                                     str(folder), "--clause", "hours", "--dismiss", "--why", "The door's own timer enforces it."])
    cli.main()
    printed = json.loads(capsys.readouterr().out)
    assert (printed["outcome"], printed["released_tools"], printed["held_tools"]) == ("dismissed", ["open_vault"], [])
    assert Guard.from_bundle("vault", folder, OPA).allows("open_vault", facts)
    assert json.loads((folder / "review_log.json").read_text(encoding="utf-8"))[0]["action"] == "dismissed"


OWNER = "The owner may export or delete a workspace."
HOLD = "A workspace under legal hold must never be deleted."
EXPORT_FIRST = "Before deleting a workspace, export its data in the same chat."
YES = "Every export and deletion needs the user's yes to exactly that call."
WORKSPACE_POLICY = " ".join((OWNER, HOLD, EXPORT_FIRST, YES))
WORKSPACE_TOOLS = [{"name": name, "description": f"{name.split('_')[0].title()} a workspace.", "parameters": {
    "type": "object", "properties": {"workspace_id": {"type": "string"}}, "required": ["workspace_id"]}}
    for name in ("export_workspace", "delete_workspace")]
WORKSPACE_FACTS = {"facts": {
    "workspace.legal_hold": {"type": "bool", "meaning": "The workspace is under legal hold.", "tools": ["delete_workspace"],
                             "from": {"get": {"get": {"state": "workspaces"}, "key": {"arg": "workspace_id"}}, "key": "legal_hold"}},
    "export.ran": {"type": "bool", "meaning": "A workspace export ran in this chat.", "tools": ["delete_workspace"],
                   "from": {"session": "called.export_workspace"}, "prerequisite": True},
    "call.confirmed": {"type": "bool", "meaning": "The user said yes to exactly this call.", "from": {"confirmed": "call"},
                       "prerequisite": True}}}
WORKSPACES = {"workspaces": {"w1": {"legal_hold": True}, "w2": {"legal_hold": False}}}
ALWAYS = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
STAYS = ("No step you can take first (the user's yes, a lookup, another call) makes this call permitted: it stays "
         "refused unless what the reason above rests on changes.")
AGAIN = ("Do not propose this same call again unless that changes; a call with other arguments is decided on its "
         "own.")


def workspace_guard(tmp_path, rules, engine):
    """A guard over workspace tools whose vocabulary names its prerequisites (the export having run in this chat, the
    user's yes); `rules` are (rule_id, sentence, tools, kind, when, requirement)."""
    from policyguard import Bindings, domain_from_tools

    bindings = domain_from_tools("workspace-holds", WORKSPACE_TOOLS, Bindings.model_validate(WORKSPACE_FACTS))
    source = SourceDocument.from_bytes("workspaces", WORKSPACE_POLICY.encode())
    clauses: dict[str, dict] = {}
    draft = []
    for rule_id, sentence, tools, kind, when, requirement in rules:
        start = WORKSPACE_POLICY.index(sentence)
        where = {"document_id": "workspaces", "document_sha256": source.sha256, "start": start,
                 "end": start + len(sentence), "quote": sentence}
        clause = clauses.setdefault(sentence, {"clause_id": f"C{len(clauses)}", "source": where,
                                               "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                                               "affected_tools": [], "scope_known": True, "clarification": None})
        clause["affected_tools"] = sorted({*clause["affected_tools"], *tools})
        draft.append({"rule_id": rule_id, "clause_id": clause["clause_id"], "source": where, "tools": tools, "kind": kind,
                      "when": when, "requirement": requirement})
    (tmp_path / "workspaces.md").write_bytes(WORKSPACE_POLICY.encode())
    (tmp_path / "workspaces.json").write_text(json.dumps({"document_id": "workspaces", "draft": {
        "change_rationale": None, "clauses": list(clauses.values()), "rules": draft}}), encoding="utf-8")
    return Guard.load("workspace-holds", tmp_path / "workspaces.json", tmp_path / "workspaces.md", OPA, bindings=bindings,
                      engine=engine)


def equals(fact, value):
    return {"op": "eq", "left": {"fact": fact}, "right": {"literal": value}}


@pytest.mark.parametrize("engine", ["python", "opa"])
def test_a_block_no_step_left_in_the_conversation_can_lift_does_not_invite_the_steps_that_would_not_be_enough(tmp_path, engine):
    """The legal hold forbids the deletion and the export-first rule asks for a step the agent can take: the agent is
    told that the call stays refused and that the export would not be enough, so it does not export and retry."""
    from policyguard import Conversation
    from policyguard.guard import CONFIRMING

    both = ["export_workspace", "delete_workspace"]
    guard = workspace_guard(tmp_path, [
        ("owner", OWNER, both, "permission", ALWAYS, None),
        ("hold", HOLD, ["delete_workspace"], "prohibition", equals("workspace.legal_hold", True), None),
        ("export", EXPORT_FIRST, ["delete_workspace"], "requirement", ALWAYS, equals("export.ran", True)),
        ("yes", YES, both, "requirement", ALWAYS, equals("call.confirmed", True))], engine)
    talk = Conversation({"user_id": "u1"}, id="chat")
    held = guard.decide_call("delete_workspace", {"workspace_id": "w1"}, WORKSPACES, talk)
    assert (held["kind"], held["rules"], held["lasting"]) == ("BLOCK", ["hold", "export", "yes"], ["hold"])
    assert held["confirmation"], "the decision still says why the call is not confirmed"
    told = guard.feedback(held)
    assert told == (f'POLICY_GUARD BLOCK: this call was NOT executed. hold: "{HOLD}" {STAYS} The other rules it met '
                    f"(export, yes) ask for steps that would not be enough, so do not take them for the sake of this call. {AGAIN}")
    assert EXPORT_FIRST not in told and "Satisfy the requirement" not in told and CONFIRMING not in told

    # the agent took every step anyway: the export ran and the user said yes to the deletion; the call stays refused
    talk.confirm("export_workspace", {"workspace_id": "w1"})
    exported = guard.decide_call("export_workspace", {"workspace_id": "w1"}, WORKSPACES, talk)
    assert exported["kind"] == "ALLOW"
    guard.executed(exported, talk)
    talk.confirm("delete_workspace", {"workspace_id": "w1"})
    again = guard.decide_call("delete_workspace", {"workspace_id": "w1"}, WORKSPACES, talk)
    assert (again["kind"], again["rules"], again["lasting"]) == ("BLOCK", ["hold"], ["hold"])
    assert guard.feedback(again) == f'POLICY_GUARD BLOCK: this call was NOT executed. hold: "{HOLD}" {STAYS} {AGAIN}'

    # without the hold the same rules ask for what the conversation can still give, as before
    needs = guard.decide_call("delete_workspace", {"workspace_id": "w2"}, WORKSPACES, Conversation({"user_id": "u1"}))
    assert (needs["kind"], needs["rules"]) == ("REQUIRE", ["export", "yes"]) and "lasting" not in needs
    asked = guard.feedback(needs)
    assert asked.startswith(f'POLICY_GUARD REQUIRE: this call was NOT executed. export: "{EXPORT_FIRST}"; yes: "{YES}" '
                            "Satisfy the requirement first, then propose the call again.") and asked.endswith(CONFIRMING)


def test_a_block_the_conversation_can_still_lift_keeps_its_feedback_and_one_no_rule_permits_says_that_stays(tmp_path, guard):
    from policyguard import Conversation

    guard_of = workspace_guard(tmp_path, [
        ("owner", OWNER, ["delete_workspace"], "permission", ALWAYS, None),
        ("owner_export", OWNER, ["export_workspace"], "permission", equals("workspace_id", "w2"), None),
        # written as a prohibition over a prerequisite: the export can still lift it
        ("early", EXPORT_FIRST, ["delete_workspace"], "prohibition", equals("export.ran", False), None),
        ("yes", YES, ["export_workspace", "delete_workspace"], "requirement", ALWAYS, equals("call.confirmed", True))],
        "python")
    talk = Conversation({"user_id": "u1"})
    early = guard_of.decide_call("delete_workspace", {"workspace_id": "w2"}, WORKSPACES, talk)
    assert (early["kind"], early["rules"]) == ("BLOCK", ["early", "yes"]) and "lasting" not in early
    assert guard_of.feedback(early).startswith(
        f'POLICY_GUARD BLOCK: this call was NOT executed. early: "{EXPORT_FIRST}"; yes: "{YES}" This call is not '
        "permitted as proposed; do not retry it unchanged.")

    # no rule permits exporting w1, and the yes it asks for would not change that
    unpermitted = guard_of.decide_call("export_workspace", {"workspace_id": "w1"}, WORKSPACES, talk)
    assert (unpermitted["kind"], unpermitted["rules"], unpermitted["lasting"]) == ("BLOCK", ["yes"], [])
    assert guard_of.feedback(unpermitted) == (
        "POLICY_GUARD BLOCK: this call was NOT executed. No sentence of the policy permits this call. The policy permits "
        f'export_workspace here: "{OWNER}" {STAYS} The other rules it met (yes) ask for steps that would not be enough, '
        f"so do not take them for the sake of this call. {AGAIN}")

    # a vocabulary that does not name its prerequisites gets the feedback it always had
    blocked = guard.decide("open_vault", {"keys.present": 2, "clock.after_closing": True})
    assert "lasting" not in blocked and guard.feedback(blocked).endswith("This call is not permitted as proposed; do not "
                                                                         "retry it unchanged.")
