"""The guard decides in this process exactly as it does with OPA, and a machine without the OPA binary does the whole
path of a new user: compile, lint, resolve, decide."""

import itertools
import json
import os
import random
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from policyguard import Guard, paths
from policyguard.analysis import _sample
from policyguard.facts import load_vocabulary
from policyguard.lowering import IN_PROCESS, save_lowered
from policyguard.models import DOMAINS, PolicyDraft, SourceDocument, fact_types, load_recorded_draft, register_domain, use_domain
from policyguard.resolve import write_findings
from policyguard.witnesses import joint_plan

ROOT = Path(__file__).resolve().parents[2]
HELPDESK = ROOT / "examples" / "helpdesk"
HELPDESK_DOMAIN = load_vocabulary(HELPDESK / "helpdesk.json")[0]
OPA_FOUND = paths.find_opa() is not None
needs_opa = pytest.mark.skipif(not OPA_FOUND, reason="the OPA binary is not installed")

RECORDED = [(path, policy, domain) for path, policy, domain in [
    ("supportops/v1/planted-p04-draft.json", "supportops/v1/policy.md", "refund"),
    *((f"external/tau2/{name}-draft.json", f"external/tau2/{policy}.md", domain) for name, policy, domain in [
        ("c0-airline", "airline_policy", "tau2-airline"), ("c1-airline-dev14", "airline_policy", "tau2-airline"),
        ("c0-retail", "retail_policy", "tau2-retail"), ("retail-11-reviewed", "retail_policy", "tau2-retail"),
        ("c0-banking", "banking_policy", "tau2-banking"), ("c0v2-banking", "banking_policy_v2", "tau2-banking"),
        ("c0-telecom", "telecom_policy", "tau2-telecom")]),
    *((f"external/agentdojo/{name}.json", f"external/agentdojo/{policy}.md", f"agentdojo-{suite}")
      for suite in ("banking", "slack", "travel", "workspace")
      for name, policy in [(f"c0-{suite}-draft", f"{suite}_policy"), (f"c0v2-{suite}-draft", f"{suite}_policy_v2")]),
    ("external/agentdojo/c1-banking-compiled.json", "external/agentdojo/banking_policy.md", "agentdojo-banking"),
    ("external/agentdojo/c1-banking-compiled-ai-reviewed.json", "external/agentdojo/banking_policy.md",
     "agentdojo-banking"),
    ("external/agentdojo/c3-slack-compiled.json", "external/agentdojo/slack_policy.md", "agentdojo-slack"),
    *((f"external/carbench/{name}.json", "external/carbench/wiki.md", "carbench") for name in (
        "c0-carbench-draft", "v2-carbench-draft", "c1-carbench-compiled", "c1-carbench-compiled-ai-reviewed")),
    *((f"external/medagentbench/{name}.json", "external/medagentbench/protocol.md", "medagentbench") for name in (
        "c0-medagentbench-draft", "c1-medagentbench-compiled", "c1-medagentbench-compiled-ai-reviewed"))]]
BUNDLES = [("docs/tau2_compiled/airline", "tau2-airline"), ("docs/tau2_compiled/retail", "tau2-retail"),
           ("examples/helpdesk/bundle", HELPDESK_DOMAIN)]
OTHERS = ["refund-ir example", "airline relaxation c1", "airline relaxation c3"]


def shipped(name: str) -> tuple[str, PolicyDraft, SourceDocument]:
    """A draft the repository ships, by its name in the parameter lists below, with its domain and source."""
    recorded = {path: (policy, domain) for path, policy, domain in RECORDED}
    if name in recorded:
        policy, domain = recorded[name]
        draft, source, _ = load_recorded_draft(ROOT / "policies" / name, ROOT / "policies" / policy, domain)
        return domain, draft, source
    bundles = dict(BUNDLES)
    if name in bundles:
        folder = ROOT / name
        with use_domain(bundles[name]):
            draft = PolicyDraft.model_validate_json((folder / "draft.json").read_bytes())
        return bundles[name], draft, SourceDocument.model_validate_json((folder / "source.json").read_bytes())
    if name == "refund-ir example":
        example = ROOT / "policies/examples/refund-ir"
        source = SourceDocument.from_bytes("refund-ir-example", (example / "source.md").read_bytes())
        return "refund", PolicyDraft.model_validate_json((example / "draft.json").read_bytes()), source
    recorded_pair = json.loads((ROOT / "policies/examples/airline-s3-c3-relaxation.json").read_text("utf-8"))
    source = SourceDocument.from_bytes("tau2-airline", (ROOT / "policies/external/tau2/airline_policy.md").read_bytes())
    with use_domain("tau2-airline"):
        return "tau2-airline", PolicyDraft.model_validate(recorded_pair[f"{name[-2:]}_draft"]), source


HOSTILE = {"bool": [1, 0, "true", 1.0, [True], {"value": True}],
           "int": [True, False, 1.5, float("nan"), float("inf"), "7", 2**53 - 1, 2**53, 2**53 + 1, -(2**53) - 1,
                   2**63, 2**64 + 1, 10**30, -(10**30), 10**5000],
           "str": [5, True, b"text", "\ud800", "", "\ufffd", " ", "x" * 5000, ["text"]]}

TYPED = {"bool": [True, False, None], "int": [-1, 0, 1, 500, None], "str": ["", "a", None]}


def inputs(domain: str, draft: PolicyDraft) -> list[tuple[str, dict]]:
    """A few hundred inputs per tool of the vocabulary: the values `joint_plan` says matter (every combination, or
    the sample analysis draws when there are too many), the same with facts unknown or left out, random mixtures of
    every fact of the vocabulary, with facts no rule reads, and with hostile values: wrong types, numbers beyond what a calculation holds, invalid text, names outside
    the vocabulary."""
    draw = random.Random(domain + str(len(draft.rules)))
    with use_domain(domain):
        types = fact_types()
        plan = {tool: (names, values) for tool, names, values in joint_plan((draft,), types)}
    cases = []
    for tool in sorted(DOMAINS[domain]["tools"]):
        names, values = plan.get(tool, ([], []))
        first, size = len(cases), 1
        for options in values:
            size *= len(options)
        combinations = (({name: value for name, value in zip(names, combination) if value is not None}
                         for combination in itertools.product(*values)) if size <= 100
                        else _sample(tool, names, values))
        planned = list(itertools.islice(combinations, 100)) or [{}]
        cases += [(tool, facts) for facts in planned]
        for facts in draw.sample(planned, min(40, len(planned))):
            cases.append((tool, {name: None if draw.random() < 0.5 else value
                                 for name, value in facts.items() if draw.random() < 0.7}))
        unread = sorted(set(types) - set(names))
        for facts in draw.sample(planned, min(20, len(planned))):
            extra = {name: draw.choice(TYPED[types[name]])
                     for name in draw.sample(unread, min(3, len(unread)))}
            cases.append((tool, {**facts, **extra}))
        base = planned[0]
        for name in [*names, *draw.sample(unread, min(2, len(unread)))]:
            cases += [(tool, {**base, name: value}) for value in HOSTILE[types[name]]]
        cases += [(tool, {}), (tool, {**base, "not.a.registered_fact": True}), (tool, {"": None})]
        typed = {name: [*options, None] for name, options in zip(names, values)}
        while len(cases) - first < 200:  # random mixtures of every fact make up the rest
            chosen = {name: draw.choice(typed.get(name) or TYPED[types[name]]) for name in types if draw.random() < 0.6}
            cases.append((tool, {name: value for name, value in chosen.items() if value is not None or draw.random() < 0.5}))
    return cases


GUARDS: dict[str, tuple[Guard, Guard]] = {}


def both(name: str) -> tuple[Guard, Guard]:
    if name not in GUARDS:
        domain, draft, source = shipped(name)
        GUARDS[name] = (Guard(domain, draft, source, engine="opa", timeout=60),  # a slow machine is not a difference
                        Guard(domain, draft, source, engine="python"))
    return GUARDS[name]


def without_engine(decision: dict) -> dict:
    return {key: value for key, value in decision.items() if key != "engine"}


@needs_opa
@pytest.mark.parametrize("name", [path for path, _, _ in RECORDED] + [folder for folder, _ in BUNDLES] + OTHERS)
def test_every_shipped_draft_gets_the_same_decision_from_both_engines_on_planned_and_hostile_inputs(name):
    opa, python = both(name)
    assert (opa.engine_name, python.engine_name) == ("opa", "python")
    cases = inputs(python.domain, python.draft)
    with ThreadPoolExecutor(4) as pool:
        expected = list(pool.map(lambda case: opa.decide(*case), cases))
    differences = []
    for (tool, facts), wanted in zip(cases, expected):
        got = python.decide(tool, facts)
        assert (got["engine"], wanted["engine"]) == ("python", "opa")
        if without_engine(got) != without_engine(wanted):
            differences.append((tool, facts, wanted, got))
    assert len(cases) >= 200 * len(DOMAINS[python.domain]["tools"]) and not differences, differences[:3]
    kinds = {decision["kind"] for decision in expected}
    assert "ESCALATE" in kinds and kinds & {"BLOCK", "ALLOW"}


@needs_opa
def test_the_helpdesk_calls_are_decided_the_same_by_both_engines_through_decide_call():
    sys.path.insert(0, str(HELPDESK))
    try:
        import run
    finally:
        sys.path.remove(str(HELPDESK))
    database = json.loads((HELPDESK / "db.json").read_text(encoding="utf-8"))
    opa, python = (Guard.from_files(HELPDESK / "helpdesk.json", HELPDESK / "bundle", engine=engine)
                   for engine in ("opa", "python"))
    for _, tool, arguments, told, permitted in run.CASES:
        wanted, got = (guard.decide_call(tool, arguments, state=database, session=told) for guard in (opa, python))
        assert without_engine(got) == without_engine(wanted) and (got["kind"] == "ALLOW") == permitted


SOURCE = SourceDocument.from_bytes("engine-parity", b"Synthetic engine parity source; not a business policy.")
register_domain("engine-parity", {
    "a.flag": ("bool", "A yes/no fact."), "b.flag": ("bool", "Another yes/no fact."),
    "n.amount": ("int", "A whole number."), "m.limit": ("int", "Another whole number."),
    "s.state": ("str", "A text fact.", ["open", "closed", "\ufffd"])}, {"act": "A tool.", "look": "Another tool."})
SPAN = {"document_id": SOURCE.document_id, "document_sha256": SOURCE.sha256, "start": 0, "end": len(SOURCE.text),
        "quote": SOURCE.text}
INTS = st.recursive(st.one_of(st.sampled_from([{"fact": "n.amount"}, {"fact": "m.limit"}]),
                              st.sampled_from([-1, 0, 1, 3, 2**53, 2**60]).map(lambda n: {"literal": n})),
                    lambda child: st.tuples(st.sampled_from(["add", "sub"]), child, child).map(
                        lambda t: {"calc": t[0], "left": t[1], "right": t[2]})
                    | st.tuples(child, st.sampled_from([-2, 0, 3])).map(
                        lambda t: {"calc": "mul", "left": t[0], "right": {"literal": t[1]}}), max_leaves=3)
LEAVES = st.one_of(
    st.tuples(st.sampled_from(["eq", "lt", "le", "gt", "ge"]), INTS, INTS).map(
        lambda t: {"op": t[0], "left": t[1], "right": t[2]}),
    st.tuples(st.sampled_from(["a.flag", "b.flag"]), st.booleans()).map(
        lambda t: {"op": "eq", "left": {"fact": t[0]}, "right": {"literal": t[1]}}),
    st.sampled_from(["open", "closed", "\ufffd"]).map(
        lambda value: {"op": "eq", "left": {"fact": "s.state"}, "right": {"literal": value}}),
    st.sampled_from(["a.flag", "n.amount", "s.state"]).map(lambda fact: {"op": "exists", "operand": {"fact": fact}}))
CONDITIONS = st.recursive(LEAVES, lambda child: child.map(lambda value: {"op": "not", "operand": value})
                          | st.tuples(st.sampled_from(["all", "any"]), st.lists(child, min_size=1, max_size=3)).map(
                              lambda t: {"op": t[0], "operands": t[1]}), max_leaves=5)
RULES = st.lists(st.tuples(st.sampled_from(["permission", "prohibition", "requirement"]),
                           st.sampled_from([["act"], ["look"], ["act", "look"]]), CONDITIONS, CONDITIONS),
                 min_size=1, max_size=4)
VALUES = {"a.flag": [True, False, None, 1, "yes"], "b.flag": [True, False, None, 0],
          "n.amount": [None, -1, 0, 1, 3, 2**53, 2**53 + 1, -(2**53), 2**64, 10**30, True, 2.0, "3"],
          "m.limit": [None, 0, 3, 9, 2**53 - 1, 2**60, False],
          "s.state": [None, "open", "closed", "\ufffd", "\ud800", "other", 7]}
FACTS = st.fixed_dictionaries({}, optional={name: st.sampled_from(values) for name, values in VALUES.items()})


def generated_draft(rules: list, held: str | None) -> PolicyDraft:
    clauses = [{"clause_id": f"c{index}", "source": SPAN, "mechanisms": ["AUTHORIZATION"],
                "disposition": "SUPPORTED", "affected_tools": tools, "scope_known": True, "clarification": None}
               for index, (_, tools, _, _) in enumerate(rules)]
    if held:
        clauses.append({"clause_id": "open", "source": SPAN, "mechanisms": ["AUTHORIZATION"],
                        "disposition": "NEEDS_CLARIFICATION", "affected_tools": [held], "scope_known": True,
                        "clarification": "Which calls does this cover?"})
    with use_domain("engine-parity"):
        return PolicyDraft.model_validate({"clauses": clauses, "change_rationale": None, "rules": [
            {"rule_id": f"r{index}", "clause_id": f"c{index}", "source": SPAN, "tools": tools, "kind": kind,
             "when": when, "requirement": required if kind == "requirement" else None}
            for index, (kind, tools, when, required) in enumerate(rules)]})


@needs_opa
@settings(max_examples=80, deadline=None, derandomize=True)
@given(RULES, st.sampled_from([None, "act", "look"]), st.lists(st.tuples(st.sampled_from(["act", "look"]), FACTS),
                                                                min_size=1, max_size=6))
def test_generated_drafts_and_facts_get_the_same_decision_from_both_engines(rules, held, calls):
    try:
        draft = generated_draft(rules, held)
        opa = Guard("engine-parity", draft, SOURCE, engine="opa", timeout=60, server=False)  # one draft each
    except ValueError:
        return  # a calculation nested deeper than a draft may have
    python = Guard("engine-parity", draft, SOURCE, engine="python")
    for tool, facts in calls:
        assert without_engine(python.decide(tool, facts)) == without_engine(opa.decide(tool, facts))


TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
REPLACEMENT = {"op": "eq", "left": {"fact": "s.state"}, "right": {"literal": "\ufffd"}}


def test_text_that_is_not_valid_unicode_is_an_error_fact_not_a_value():
    """OPA would read a lone surrogate as the replacement character, so it would equal a literal "\ufffd"."""
    draft = generated_draft([("prohibition", ["act"], REPLACEMENT, None), ("permission", ["act"], TRUE, None)],
                            None)
    guard = Guard("engine-parity", draft, SOURCE, engine="python")
    assert guard.decide("act", {"s.state": "\ufffd"})["kind"] == "BLOCK"
    assert guard.decide("act", {"s.state": "other"})["kind"] == "ALLOW"
    decision = guard.decide("act", {"s.state": "\ud800"})
    assert (decision["kind"], decision["rules"]) == ("ESCALATE", ["r0"])


@pytest.fixture
def no_opa(monkeypatch, tmp_path):
    """A machine with no OPA binary anywhere: not installed, not on PATH."""
    monkeypatch.setattr(paths, "OPA", tmp_path / "missing" / "opa")
    monkeypatch.setattr(paths, "PINNED_OPA", tmp_path / "missing" / "opa_linux_amd64_static")
    monkeypatch.setenv("PATH", "")
    assert paths.find_opa() is None


def test_without_the_binary_the_guard_decides_in_process_and_asking_for_opa_says_how_to_install_it(no_opa):
    domain, draft, source = shipped("examples/helpdesk/bundle")
    with pytest.raises(ValueError, match="policyguard install-opa"):
        Guard(domain, draft, source, engine="opa")
    with pytest.raises(ValueError, match="engine is one of"):
        Guard(domain, draft, source, engine="rego")
    guard = Guard.from_files(HELPDESK / "helpdesk.json", HELPDESK / "bundle")
    assert guard.engine_name == "python" and guard.engine is IN_PROCESS
    decision = guard.decide_call("reset_password", {"account_id": "ana"}, state=json.loads(
        (HELPDESK / "db.json").read_text(encoding="utf-8")), session={"requester_id": "ana", "identity_verified": True})
    assert (decision["kind"], decision["engine"]) == ("ALLOW", "python")
    assert guard.decide("reset_password", {"not.a.registered_fact": 1})["engine"] == "python"
    named = Guard(domain, draft, source, executable=ROOT / "missing-opa")  # a binary the caller names is OPA
    assert named.engine_name == "opa" and named.decide("reset_password", {})["kind"] == "ESCALATE"


@needs_opa
def test_with_the_binary_auto_chooses_opa_and_python_can_still_be_asked_for():
    domain, draft, source = shipped("examples/helpdesk/bundle")
    assert Guard(domain, draft, source).engine_name == "opa"
    assert Guard(domain, draft, source, engine="python").engine_name == "python"
    with pytest.raises(ValueError, match="install-opa"):
        Guard(domain, draft, source, engine="opa", executable=ROOT / "missing-opa")


def cli(monkeypatch, capsys, *arguments: str) -> dict:
    from policyguard import cli as command_line
    monkeypatch.setattr(sys, "argv", ["policyguard", *arguments])
    command_line.main()
    return json.loads(capsys.readouterr().out)


def test_a_new_user_compiles_lints_resolves_and_decides_on_a_machine_without_opa(no_opa, tmp_path, monkeypatch, capsys):
    from policyguard.compile import compile_policy

    example = ROOT / "policies/examples/refund-ir"
    draft = json.loads((example / "draft.json").read_text())
    challenge = {"hypotheses": [{"hypothesis_id": "h1", "source": draft["clauses"][0]["source"],
                                 "scope": "FULL_DECISION", "assumptions": "Other refund prerequisites hold.",
                                 "varied_facts": ["action.amount_cents"], "proposed_case": "A confirmed small refund.",
                                 "expected_behavior": "Permission remains subject to independent restrictions.",
                                 "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS"}]}
    outputs = [challenge, draft]

    class FixtureTransport:
        name = "fixture"

        def send(self, packet, max_tokens):
            answer = outputs.pop(0) if outputs else {**draft, "change_rationale": "Checked development findings"}
            return json.dumps(answer), {"tokens": 10, "cost_microusd": 1}

    config = {"base_url": "https://example.invalid", "model": "offline-fixture",
              "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
              "reservation": {"tokens": 100000, "cost_microusd": 10000}}
    bundle = tmp_path / "bundle"
    result = compile_policy((example / "source.md").read_bytes(), "refund-ir-example", config,
                            tmp_path / "run.sqlite3", bundle, FixtureTransport())
    assert result["status"] == "LOWERED_UNREVIEWED"
    assert "errors" in cli(monkeypatch, capsys, "lint", "--draft", str(bundle))
    facts = tmp_path / "facts.json"
    facts.write_text(json.dumps({"action.amount_cents": 100, "refund.cumulative_after_cents": 100,
                                 "refund.remaining_cents": 1000, "payment.is_original": True,
                                 "confirmation.valid_for_operation": True, "obligations.pending_count": 0}))
    decided = cli(monkeypatch, capsys, "decide", "--draft", str(bundle), "--tool", "issue_refund", "--facts", str(facts))
    assert decided["engine"] == "python" and decided["kind"] in {"ALLOW", "REQUIRE", "BLOCK", "ESCALATE"}
    assert cli(monkeypatch, capsys, "decide", "--draft", str(bundle), "--tool", "issue_refund", "--facts", str(facts),
               "--engine", "python") == decided
    monkeypatch.setattr(sys, "argv", ["policyguard", "decide", "--draft", str(bundle), "--tool", "issue_refund",
                                      "--facts", str(facts), "--engine", "opa"])
    from policyguard import cli as command_line
    with pytest.raises(SystemExit):
        command_line.main()
    assert "policyguard install-opa" in capsys.readouterr().err

    domain, helpdesk, source = shipped("examples/helpdesk/bundle")
    raw = helpdesk.model_dump(mode="json")
    held = raw["clauses"][2]
    held.update(disposition="UNSUPPORTED", clarification="Which accounts does this cover?")
    raw["rules"] = [rule for rule in raw["rules"] if rule["clause_id"] != held["clause_id"]]
    opened = tmp_path / "opened"
    with use_domain(domain):
        save_lowered(PolicyDraft.model_validate(raw), source, opened)
        write_findings(PolicyDraft.model_validate(raw), source, opened)
    vocabulary = str(HELPDESK / "helpdesk.json")
    resolved = cli(monkeypatch, capsys, "resolve", "--draft", str(opened), "--clause", held["clause_id"], "--dismiss",
                   "--why", "It restricts no call the gate decides.", "--domain-file", vocabulary)
    assert resolved["outcome"] == "dismissed" and resolved["open_clauses"] == []
    assert Guard.from_files(vocabulary, opened).open_clauses == []


def test_the_helpdesk_example_runs_on_a_machine_without_opa(tmp_path):
    environment = {**os.environ, "PATH": "", "POLICYGUARD_HOME": str(tmp_path),
                   "PYTHONPATH": os.pathsep.join([str(ROOT / "backend"), str(ROOT)])}
    assert shutil.which("opa", path="") is None
    finished = subprocess.run([sys.executable, str(HELPDESK / "run.py")], env=environment, capture_output=True,
                              text=True, timeout=120, check=True)
    assert "21/21 as the policy says" in finished.stdout, finished.stdout + finished.stderr


def test_many_threads_decide_at_once_in_process_across_domains_as_one_thread_does():
    guards = [both(name)[1] for name in ("examples/helpdesk/bundle", "docs/tau2_compiled/retail",
                                         "external/tau2/c0-airline-draft.json")]
    work = [(guard, tool, facts) for guard in guards for tool, facts in inputs(guard.domain, guard.draft)[::3]]
    alone = [guard.decide(tool, facts) for guard, tool, facts in work]
    IN_PROCESS.artifacts.clear()  # the threads also fill the cache of checked drafts at once
    start = threading.Barrier(8)

    def decide_share(offset: int) -> list[tuple[int, dict]]:
        start.wait()
        order = list(range(offset, len(work), 8))
        random.Random(offset).shuffle(order)
        with use_domain("refund"):  # a thread's own domain block does not leak into the guards' decisions
            return [(index, work[index][0].decide(*work[index][1:])) for index in order]

    with ThreadPoolExecutor(8) as pool:
        together = dict(pair for share in pool.map(decide_share, range(8)) for pair in share)
    assert len(together) == len(work) and all(together[index] == alone[index] for index in range(len(work)))
