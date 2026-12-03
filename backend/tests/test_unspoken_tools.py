import json

import pytest

from policyguard import Guard, register_domain
from policyguard.compile import compile_policy
from policyguard.models import DOMAINS, EXTERNAL_DOMAINS, PolicyDraft, SourceDocument, use_domain
from policyguard.paths import find_opa
from policyguard.resolve import UNSPOKEN_QUESTION, resolve_clause, unspoken

CONFIG = {"base_url": "https://example.invalid", "model": "offline-fixture",
          "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
          "reservation": {"tokens": 100000, "cost_microusd": 10000}, "contract_retries": 0, "follow_ups": 0,
          "concurrency": 1}
ABROAD = "If the line is abroad, the agent can turn roaming on for it."
NEVER = "The agent never reads the usage log."
OFF = "Roaming can be turned off from the line settings."
POLICY = (f"# Line desk\n\n## Data Roaming\n{ABROAD}\n{OFF}\n\n## Usage\n{NEVER}\n\n"
          "## Billing\nBills are sent monthly.\n")
ITEM = "unspoken:disable_roaming"
ON = {"op": "eq", "left": {"fact": "line.abroad"}, "right": {"literal": True}}
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
WHY = "the policy puts no condition on turning roaming off"


@pytest.fixture(autouse=True)
def desk():
    DOMAINS.pop("line-desk", None)
    EXTERNAL_DOMAINS.pop("line-desk", None)
    register_domain("line-desk", {"line.abroad": ("bool", "The line is abroad right now.")},
                    {"enable_roaming": "Turn data roaming on for a line.", "disable_roaming": "Turn data roaming off.",
                     "read_usage_log": "Read a line's usage log."},
                    fact_tools={"line.abroad": ["enable_roaming", "disable_roaming"]})
    with use_domain("line-desk"):
        yield


def clause(name, quote, kind, when, tool):
    return ({"clause_id": name, "source": {"quote": quote}, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
             "affected_tools": [tool], "scope_known": True, "clarification": None},
            {"rule_id": f"{name}.0", "clause_id": name, "tools": [tool], "kind": kind, "when": when,
             "requirement": None})


class Model:
    """Compiles the policy into a permission to turn roaming on and a ban on the usage log, and answers a clause's
    own call with each of `replies` in turn."""
    name = "fixture"

    def __init__(self, *replies):
        self.replies, self.asked = list(replies), []

    def send(self, packet, max_tokens):
        usage = {"tokens": 10, "cost_microusd": 1}
        if packet.get("stage") == "clause-follow-up":
            self.asked.append(packet)
            return json.dumps(self.replies.pop(0)), usage
        entries = [clause("abroad", ABROAD, "permission", ON, "enable_roaming"),
                   clause("never", NEVER, "prohibition", TRUE, "read_usage_log")]
        return json.dumps({"change_rationale": None, "clauses": [entry[0] for entry in entries],
                           "rules": [entry[1] for entry in entries]}), usage


@pytest.fixture
def bundle(tmp_path):
    said = []
    result = compile_policy(POLICY.encode(), "line-desk", CONFIG, tmp_path / "runs.sqlite3", tmp_path / "bundle",
                            Model(), domain="line-desk", samples=2, progress=said.append)
    return tmp_path / "bundle", result, said


def decide(folder, tool, engine="python", **facts):
    return Guard.from_bundle("line-desk", folder, server=False, engine=engine).decide(tool, facts)


def test_a_tool_the_policy_never_speaks_about_is_an_open_item_of_the_bundle_with_its_question(bundle):
    folder, result, said = bundle
    question = ("The policy has no sentence that says when disable_roaming may be used. Until a person says so, no "
                "call of it is allowed.")
    assert UNSPOKEN_QUESTION.format(tool="disable_roaming") == question
    assert result["open_clauses"] == [ITEM] and result["held_tools"] == ["disable_roaming"]
    assert f"open item {ITEM}: {question}" in said
    listed = json.loads((folder / "open_clauses.json").read_text(encoding="utf-8"))
    assert listed == [{"clause_id": ITEM, "quote": "## Data Roaming", "tools": ["disable_roaming"],
                       "question": question}]


def test_the_calls_of_an_open_item_escalate_naming_it_and_both_engines_agree(bundle):
    folder, _, _ = bundle
    engines = ["python", *(["opa"] if find_opa() else [])]
    for engine in engines:
        held = decide(folder, "disable_roaming", engine)
        assert (held["kind"], held["open_clauses"]) == ("ESCALATE", [ITEM]), engine
        assert decide(folder, "read_usage_log", engine)["kind"] == "BLOCK", "a tool the policy forbids is no open item"
        assert decide(folder, "enable_roaming", engine, **{"line.abroad": True})["kind"] == "ALLOW"
        assert decide(folder, "enable_roaming", engine, **{"line.abroad": False})["kind"] == "BLOCK"


def test_a_person_permits_the_tool_resting_on_a_sentence_and_the_decision_is_logged(bundle):
    folder, _, _ = bundle
    untouched = (folder / "draft.json").read_bytes()
    for refused, match in (({}, "rests on a sentence"), ({"dismiss": True, "allow": False}, "kept refused"),
                           ({"sentence": "Roaming is free."}, "not a sentence of the policy")):
        with pytest.raises(ValueError, match=match):
            resolve_clause("line-desk", folder, ITEM, WHY, **{"allow": True, **refused})
    with pytest.raises(ValueError, match="clause of the policy"):
        resolve_clause("line-desk", folder, "abroad", WHY, allow=True, sentence=OFF)
    assert (folder / "draft.json").read_bytes() == untouched and not (folder / "review_log.json").exists()
    spaced = "roaming can be turned off from the line\nsettings."
    result = resolve_clause("line-desk", folder, ITEM, WHY, allow=True, sentence=spaced)
    assert (result["outcome"], result["released_tools"], result["open_clauses"]) == (
        "resolved", ["disable_roaming"], [])
    assert decide(folder, "disable_roaming")["kind"] == "ALLOW"
    draft = json.loads((folder / "draft.json").read_text(encoding="utf-8"))
    assert {rule["source"]["quote"] for rule in draft["rules"] if rule["clause_id"] == ITEM} == {OFF}
    [logged] = json.loads((folder / "review_log.json").read_text(encoding="utf-8"))
    assert (logged["clause_id"], logged["action"], logged["why"], logged["sentence"]) == (ITEM, "allowed", WHY, OFF)
    with use_domain("line-desk"):
        settled = PolicyDraft.model_validate(draft)
        assert unspoken(settled, SourceDocument.model_validate_json((folder / "source.json").read_bytes())) is settled


def test_a_person_permits_the_tool_with_rules_resting_on_a_sentence(bundle):
    folder, _, _ = bundle
    rules = [{"kind": "permission", "tools": ["disable_roaming"], "when": ON, "requirement": None}]
    resolve_clause("line-desk", folder, ITEM, "only lines abroad have roaming on", rules=rules, sentence=ABROAD)
    assert decide(folder, "disable_roaming", **{"line.abroad": True})["kind"] == "ALLOW"
    assert decide(folder, "disable_roaming", **{"line.abroad": False})["kind"] == "BLOCK"
    assert json.loads((folder / "review_log.json").read_text(encoding="utf-8"))[0]["action"] == "rules"


def test_a_person_keeps_the_tool_refused_and_its_calls_are_blocked_from_then_on(bundle):
    folder, _, _ = bundle
    result = resolve_clause("line-desk", folder, ITEM, "turning roaming off is done in the shop", refuse=True)
    assert (result["outcome"], result["open_clauses"], result["held_tools"]) == ("dismissed", [], [])
    assert decide(folder, "disable_roaming")["kind"] == "BLOCK"
    [logged] = json.loads((folder / "review_log.json").read_text(encoding="utf-8"))
    assert (logged["action"], logged["rules"]) == ("refused", []) and "sentence" not in logged
    draft = json.loads((folder / "draft.json").read_text(encoding="utf-8"))
    with use_domain("line-desk"):
        settled = PolicyDraft.model_validate(draft)
        source = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
        assert unspoken(settled, source) is settled, "the person's decision stands as the item's record"


def test_an_answer_in_words_has_the_model_name_the_sentence_which_the_host_finds_before_it_takes_the_rules(bundle):
    folder, _, _ = bundle
    allowed = {"disposition": "SUPPORTED", "affected_tools": ["disable_roaming"], "clarification": None,
               "rules": [{"rule_id": None, "kind": "permission", "tools": ["disable_roaming"], "when": TRUE,
                          "requirement": None}]}
    model = Model({**allowed, "sentence": "Roaming may always be turned off."}, {**allowed, "sentence": OFF})
    result = resolve_clause("line-desk", folder, ITEM, answer="Any line may have roaming turned off.", transport=model)
    assert result["outcome"] == "resolved" and decide(folder, "disable_roaming")["kind"] == "ALLOW"
    first, second = model.asked
    assert "sentence" in first["output_schema"]["properties"] and "`sentence`" in first["instructions"]
    assert "not a sentence of the policy" in second["context"]["why_it_was_not_taken"]
    [logged] = json.loads((folder / "review_log.json").read_text(encoding="utf-8"))
    assert (logged["action"], logged["sentence"]) == ("answered", OFF)


def test_the_command_line_permits_an_open_item_resting_on_a_sentence(bundle, monkeypatch, capsys):
    from policyguard import cli
    folder, _, _ = bundle
    monkeypatch.setattr("sys.argv", ["policyguard", "resolve", "--domain", "line-desk", "--draft", str(folder),
                                     "--clause", ITEM, "--allow", "--sentence", OFF, "--why", WHY])
    cli.main()
    assert json.loads(capsys.readouterr().out)["released_tools"] == ["disable_roaming"]
    assert decide(folder, "disable_roaming")["kind"] == "ALLOW"


def test_a_draft_loaded_as_recorded_keeps_blocking_a_tool_it_never_permits(tmp_path):
    source = SourceDocument.from_bytes("line-desk", POLICY.encode())
    entries = [clause("abroad", ABROAD, "permission", ON, "enable_roaming")]
    start = POLICY.index(ABROAD)
    span = {"document_id": "line-desk", "document_sha256": source.sha256, "start": start, "end": start + len(ABROAD),
            "quote": ABROAD}
    draft = {"change_rationale": None, "clauses": [{**entries[0][0], "source": span}],
             "rules": [{**entries[0][1], "source": span}]}
    (tmp_path / "policy.md").write_bytes(POLICY.encode())
    (tmp_path / "rules.json").write_text(json.dumps({"document_id": "line-desk", "draft": draft}), encoding="utf-8")
    guard = Guard.load("line-desk", tmp_path / "rules.json", tmp_path / "policy.md", engine="python")
    assert guard.decide("disable_roaming", {})["kind"] == "BLOCK" and guard.open_clauses == []
