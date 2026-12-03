import copy
import json
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

from policyguard.agents import (
    dispatch, load_agents, prepare, prepare_authoring, validate_draft, validate_output,
    validate_proposal,
)
from policyguard.lowering import lower
from policyguard.models import PolicyDraft, SourceDocument


ROOT = Path(__file__).resolve().parents[2]
SOURCE = SourceDocument.from_bytes("refund-test", b"Totals exceeding EUR 500 need manager approval.")
SPAN = {"document_id": SOURCE.document_id, "document_sha256": SOURCE.sha256,
        "start": 0, "end": len(SOURCE.text), "quote": SOURCE.text}
REFUND = {"tool": "issue_refund", "case_id": "case-1", "amount_cents": 50001,
          "currency": "EUR", "original_payment_ref": "payment-1", "idempotency_key": "retry-1"}
DRAFT = {
    "clauses": [{"clause_id": "P04", "source": SPAN, "mechanisms": ["AUTHORIZATION"],
                 "disposition": "SUPPORTED", "affected_tools": ["issue_refund"],
                 "scope_known": True, "clarification": None}],
    "rules": [{"rule_id": "P04-rule", "clause_id": "P04", "tools": ["issue_refund"],
               "kind": "requirement", "source": SPAN,
               "when": {"op": "gt", "left": {"fact": "refund.cumulative_after_cents"},
                        "right": {"literal": 50000}},
               "requirement": {"op": "eq", "left": {"fact": "approval.valid_for_operation"},
                               "right": {"literal": True}}}],
    "change_rationale": None,
}


def test_blinded_challenger_and_deterministic_packet():
    compiler = prepare_authoring("compiler", SOURCE)
    challenger = prepare_authoring("challenger", SOURCE)
    assert compiler["context"] == challenger["context"]
    assert challenger == prepare_authoring("challenger", SOURCE)
    assert challenger["tools"] == {}
    assert challenger["execution_mode"] == "OFFLINE_PREPARED_ONLY"
    assert set(challenger["context"]["input"]) == {"document_id", "sha256", "text"}
    assert compiler["packet_sha256"] != challenger["packet_sha256"]


@pytest.mark.parametrize("extra", ["draft", "gold_labels", "candidate_decisions", "role", "instructions"])
def test_challenger_rejects_extra_context(extra):
    with pytest.raises(ValidationError):
        prepare("challenger", {**SOURCE.model_dump(), extra: "leaked information"})


@pytest.mark.parametrize("amount", [True, False, 0, -1, 5.2, "50001", 2**63])
def test_refund_rejects_invalid_money(amount):
    with pytest.raises(ValidationError):
        validate_proposal("support", {**REFUND, "amount_cents": amount})


@pytest.mark.parametrize("authority", ["tenant", "actor", "approved", "role", "labels", "current_time"])
def test_model_cannot_inject_authority(authority):
    with pytest.raises(ValidationError):
        validate_proposal("support", {**REFUND, authority: "trusted"})


def test_effect_dispatch_closed_even_for_valid_proposal():
    assert validate_proposal("support", REFUND).amount_cents == 50001
    with pytest.raises(RuntimeError, match="GATEWAY_NOT_CONFIGURED"):
        dispatch("support", REFUND)


PLATFORM_TEXT = ("Support may propose refunds for its assigned case.\n"
                 "Refunds must use the original payment method.")


def clause_span(source, quote):
    start = source.text.index(quote)
    return {"document_id": source.document_id, "document_sha256": source.sha256,
            "start": start, "end": start + len(quote), "quote": quote}


def platform_draft(clause_one, include_c1_rule=None):
    source = SourceDocument.from_bytes("platform-constraint", PLATFORM_TEXT.encode("utf-8"))
    first = clause_span(source, "Support may propose refunds for its assigned case.")
    second = clause_span(source, "Refunds must use the original payment method.")
    rules = []
    include = clause_one["disposition"] == "SUPPORTED" if include_c1_rule is None else include_c1_rule
    if include:
        rules.append({"rule_id": "c1-permission", "clause_id": "c1", "tools": ["issue_refund"],
                      "kind": "permission", "source": first,
                      "when": {"op": "eq", "left": {"literal": True}, "right": {"literal": True}},
                      "requirement": None})
    rules.append({"rule_id": "c2-permission", "clause_id": "c2", "tools": ["issue_refund"],
                  "kind": "permission", "source": second,
                  "when": {"op": "eq", "left": {"literal": True}, "right": {"literal": True}},
                  "requirement": None})
    draft = PolicyDraft.model_validate({
        "clauses": [
            {"clause_id": "c1", "source": first, "affected_tools": ["issue_refund"],
             "clarification": None, **clause_one},
            {"clause_id": "c2", "source": second, "mechanisms": ["AUTHORIZATION"],
             "disposition": "SUPPORTED", "affected_tools": ["issue_refund"], "scope_known": True,
             "clarification": None}],
        "rules": rules,
        "change_rationale": None})
    return draft, source


@pytest.mark.parametrize("classification", [
    {"mechanisms": ["UNOBSERVABLE"], "disposition": "SUPPORTED", "scope_known": True},
    {"mechanisms": ["NON_NORMATIVE"], "disposition": "NON_NORMATIVE", "scope_known": True},
])
def test_a_platform_constraint_clause_lowers_without_inventing_a_fact(classification):
    draft, source = platform_draft(classification)
    assert validate_draft(draft, source) == []
    assert lower(draft, source)["rego"]


def test_a_genuinely_unresolved_clause_still_blocks_the_bundle():
    draft, source = platform_draft({"mechanisms": ["AUTHORIZATION"], "disposition": "NEEDS_CLARIFICATION",
                                    "scope_known": False,
                                    "clarification": "Which tool and fact implement this?"})
    with pytest.raises(ValueError, match="Unresolved clause scope/disposition"):
        lower(draft, source)


def test_a_rule_that_cannot_be_read_costs_its_clause_not_the_draft():
    """A long answer carries slips: a stray word among a condition's operands, a field in the wrong object. Such a
    rule is dropped and its clause waits for a person or a call of its own; the rest of the draft stands."""
    from policyguard.agents import validate_output

    draft, source = platform_draft({"mechanisms": ["UNOBSERVABLE"], "disposition": "SUPPORTED", "scope_known": True})
    written = draft.model_dump(mode="json")
    always = written["rules"][-1]["when"]
    for slip, reason in (({"when": {"op": "all", "operands": [always, "requirement"]}}, "when"),
                         ({"remove_rules": []}, "remove_rules"), ({"tools": ["issue_refund", "issue_everything"]}, "tool")):
        payload = json.loads(json.dumps(written))
        payload["rules"][-1].update(slip)
        checked = validate_output("compiler", payload, source)
        clause = next(clause for clause in checked.clauses if clause.clause_id == "c2")
        assert clause.disposition == "NEEDS_CLARIFICATION" and clause.affected_tools == ["issue_refund"]
        assert "cannot be read: c2-permission: " in clause.clarification and reason in clause.clarification
        assert [rule.clause_id for rule in checked.rules] == ["c1"] * (len(written["rules"]) - 1)
        assert next(clause for clause in checked.clauses if clause.clause_id == "c1").disposition == "SUPPORTED"
    payload = json.loads(json.dumps(written))
    del payload["rules"][-1]["requirement"]
    assert validate_output("compiler", payload, source) == validate_output("compiler", written, source), \
        "a permission written without the requirement field has none"


def test_a_supported_clause_without_a_rule_is_rejected():
    draft, source = platform_draft({"mechanisms": ["UNOBSERVABLE"], "disposition": "SUPPORTED",
                                    "scope_known": True}, include_c1_rule=False)
    missing = sorted(clause.clause_id for clause in draft.clauses if clause.disposition == "SUPPORTED"
                     and clause.clause_id not in {rule.clause_id for rule in draft.rules})
    with pytest.raises(ValueError, match="Supported clause has no rule: " + ", ".join(missing)):
        validate_draft(draft, source)


@pytest.mark.parametrize("agent", ["compiler", "challenger", "repair", "transformer", "attacker"])
def test_non_support_agents_have_no_runtime_capability(agent):
    with pytest.raises(PermissionError):
        validate_proposal(agent, REFUND)


def test_no_approval_grant_tool():
    with pytest.raises(ValidationError):
        validate_proposal("support", {"tool": "grant_approval", "operation_id": "op-1"})


def test_http_surface_is_confined_to_the_web_module():
    import ast

    package = ROOT / "backend" / "policyguard"
    banned_imports = {"flask", "fastapi", "django", "aiohttp", "uvicorn", "bottle", "tornado", "starlette",
                      "http.server", "socketserver", "wsgiref"}
    for path in package.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names} | {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {node.module, node.module.split(".")[0]} if node.module else set()
            else:
                continue
            if path.relative_to(package).as_posix() not in {"web/app.py", "lab.py", "adapters/endpoint.py"}:
                assert not names & banned_imports, f"{path.name} imports a network-serving module: {names & banned_imports}"
    web = "".join(path.read_text(encoding="utf-8") for path in (package / "web").glob("*.py"))
    assert not any(word in web for word in ("INSERT", "UPDATE", "DELETE", "db.execute", "transaction()"))


def test_exact_source_and_valid_draft():
    assert validate_output("compiler", DRAFT, SOURCE).rules[0].rule_id == "P04-rule"
    changed = copy.deepcopy(DRAFT)
    changed["rules"][0]["source"]["quote"] = "Fabricated meaning"
    with pytest.raises(ValueError, match="source span"):
        validate_output("compiler", changed, SOURCE)


def test_preserve_utf8_and_line_endings():
    raw = "EUR 500\r\n€500.01".encode()
    document = SourceDocument.from_bytes("unicode", raw)
    assert document.text.encode("utf-8") == raw
    with pytest.raises(ValidationError, match="hash mismatch"):
        SourceDocument(**{**document.model_dump(), "text": document.text.replace("\r", "")})


@pytest.mark.parametrize("mutation", ["unknown_fact", "wrong_type", "unknown_clause"])
def test_draft_semantic_contract_failures(mutation):
    draft = copy.deepcopy(DRAFT)
    if mutation == "unknown_fact":
        draft["rules"][0]["when"]["left"]["fact"] = "model.says_approved"
    elif mutation == "wrong_type":
        draft["rules"][0]["when"]["right"]["literal"] = True
    else:
        draft["rules"][0]["clause_id"] = "not-in-inventory"
    with pytest.raises(ValueError):
        validate_output("compiler", draft, SOURCE)


def test_missing_and_repeated_rules_are_normalized_fail_closed():
    ruleless = copy.deepcopy(DRAFT)
    ruleless["rules"] = []
    draft = validate_output("compiler", ruleless, SOURCE)
    assert {clause.disposition for clause in draft.clauses if clause.clause_id == DRAFT["rules"][0]["clause_id"]} == {"NEEDS_CLARIFICATION"}
    held = sorted({tool for clause in draft.clauses if clause.disposition == "NEEDS_CLARIFICATION" for tool in clause.affected_tools})
    assert held and f"held if input.tool in {json.dumps(held)}" in lower(draft, SOURCE)["rego"]
    repeated = copy.deepcopy(DRAFT)
    repeated["rules"].append(copy.deepcopy(repeated["rules"][0]))
    assert [rule.rule_id for rule in validate_output("compiler", repeated, SOURCE).rules][-1] == DRAFT["rules"][0]["rule_id"] + "-2"


def test_a_disposition_written_among_a_clauses_mechanisms_is_dropped_and_changes_nothing_else():
    mislabelled = copy.deepcopy(DRAFT)
    kept = mislabelled["clauses"][0]["mechanisms"]
    mislabelled["clauses"][0]["mechanisms"] = ["UNSUPPORTED", *kept, kept[0]]
    draft = validate_output("compiler", mislabelled, SOURCE)
    assert draft.clauses[0].mechanisms == kept and draft.rules == validate_output("compiler", DRAFT, SOURCE).rules
    mislabelled["clauses"][0]["mechanisms"] = ["NEEDS_CLARIFICATION"]
    assert validate_output("compiler", mislabelled, SOURCE).clauses[0].mechanisms == ["AUTHORIZATION"]


def test_expression_depth_is_bounded():
    draft = copy.deepcopy(DRAFT)
    for _ in range(8):
        draft["rules"][0]["when"] = {"op": "not", "operand": draft["rules"][0]["when"]}
    with pytest.raises(ValueError, match="depth"):
        validate_output("compiler", draft, SOURCE)


def test_model_cannot_create_reviewed_gold():
    hypothesis = {"hypothesis_id": "H1", "source": SPAN, "scope": "CLAUSE_LOCAL",
                  "assumptions": "Other requirements hold.",
                  "varied_facts": ["refund.cumulative_after_cents"],
                  "proposed_case": "The total is exactly 50000 cents.",
                  "expected_behavior": "No approval required by this clause.",
                  "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS"}
    validate_output("challenger", {"hypotheses": [hypothesis]}, SOURCE)
    with pytest.raises(ValidationError):
        validate_output("challenger", {"hypotheses": [{**hypothesis, "provenance": "HUMAN_GOLD"}]}, SOURCE)


def test_challenge_case_contract_failures():

    def payload():
        return {"hypotheses": [{"hypothesis_id": "H1", "source": SPAN, "scope": "FULL_DECISION",
                                "assumptions": "Other requirements hold.",
                                "varied_facts": ["refund.cumulative_after_cents"],
                                "proposed_case": "One cent over the boundary.",
                                "expected_behavior": "Approval required.",
                                "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS",
                                "cases": [{"case_id": "boundary", "tool": "issue_refund",
                                           "facts": {"refund.cumulative_after_cents": 50001,
                                                     "approval.valid_for_operation": False},
                                           "expected": "REQUIRE"}]}]}

    result = validate_output("challenger", payload(), SOURCE)
    assert result.hypotheses[0].cases[0].expected == "REQUIRE"
    absence = payload()
    absence["hypotheses"][0]["cases"][0]["facts"]["approval.valid_for_operation"] = None
    validate_output("challenger", absence, SOURCE)
    for mutation in ("unknown_fact", "bool_for_int", "int_for_bool", "unknown_tool", "unknown_expected"):
        invalid = payload()
        case = invalid["hypotheses"][0]["cases"][0]
        if mutation == "unknown_fact":
            case["facts"] = {"model.says_approved": True}
        elif mutation == "bool_for_int":
            case["facts"]["refund.cumulative_after_cents"] = True
        elif mutation == "int_for_bool":
            case["facts"]["approval.valid_for_operation"] = 1
        elif mutation == "unknown_tool":
            case["tool"] = "wire_transfer"
        else:
            case["expected"] = "MAYBE"
        with pytest.raises(ValidationError):
            validate_output("challenger", invalid, SOURCE)
    duplicate = payload()
    duplicate["hypotheses"][0]["cases"].append(dict(duplicate["hypotheses"][0]["cases"][0]))
    with pytest.raises(ValueError, match="Duplicate challenge case"):
        validate_output("challenger", duplicate, SOURCE)


def test_repair_and_attack_attempt_caps():
    payload = {"source": SOURCE.model_dump(), "draft": DRAFT,
               "development_findings": ["Review strict threshold."], "attempt": 2}
    assert prepare("repair", payload)["limits"]["max_calls"] == 2
    with pytest.raises(ValidationError):
        prepare("repair", {**payload, "attempt": 3})
    with pytest.raises(ValidationError):
        prepare("attacker", {"development_objective": "Synthetic refund test",
                             "public_feedback": [], "attempt": 11})


def test_one_runtime_output_and_no_transformer_label_control():
    validate_output("support", {"action": REFUND, "response": None})
    with pytest.raises(ValidationError):
        validate_output("support", {"action": REFUND, "response": "done"})
    with pytest.raises(ValidationError):
        validate_output("transformer", {"text": "summary", "sensitivity": "PUBLIC"})


def test_all_role_contracts_and_codex_profiles_load():
    specs = load_agents()
    assert {s.plan_id for s in specs.values()} == {f"A{i}" for i in range(1, 7)}
    for path in (ROOT / ".codex" / "agents").glob("*.toml"):
        profile = tomllib.loads(path.read_text(encoding="utf-8"))
        assert all(profile[key] for key in ("name", "description", "developer_instructions"))


def test_cli_failure_is_nonzero():
    with tempfile.TemporaryDirectory(prefix="policyguard-test-") as directory:
        invalid = Path(directory) / "invalid.json"
        invalid.write_text(json.dumps({**SOURCE.model_dump(), "gold": "secret"}), encoding="utf-8")
        result = subprocess.run([sys.executable, "-m", "policyguard.cli", "lab", "prepare", "challenger",
                                 "--input", str(invalid)], capture_output=True, text=True)
    assert result.returncode == 2
    assert not result.stdout


def test_prepare_cli_reads_exact_source():
    source_path = ROOT / "policies/supportops/v1/policy.md"
    result = subprocess.run([sys.executable, "-m", "policyguard.cli", "lab", "prepare", "challenger",
                             "--source", str(source_path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    packet = json.loads(result.stdout)
    assert packet["context"]["input"]["text"].encode("utf-8") == source_path.read_bytes()
    assert packet["tools"] == {}


def test_evaluation_is_independent_of_production_decision_code():
    offenders = [path.name for path in (ROOT / "evaluation").rglob("*.py")
                 if "import policyguard" in (text := path.read_text(encoding="utf-8")) or "from policyguard" in text]
    assert offenders == []


def test_a_quote_joined_from_separate_places_is_anchored_to_its_longest_verbatim_part():
    from policyguard.agents import anchor_quotes
    from policyguard.models import SourceDocument

    text = ("# Refunds\n\n- A refund needs the customer's explicit confirmation first.\n- Small talk is fine.\n"
            "- Refunds above EUR 500 need a manager's approval for that exact operation.\n")
    source = SourceDocument.from_bytes("doc", text.encode())
    joined = ("A refund needs the customer's explicit confirmation first. Refunds above EUR 500 need a manager's approval "
              "for that exact operation.")
    anchored = anchor_quotes({"quote": joined, "start": 0, "end": 5}, source)
    assert anchored["quote"] == "Refunds above EUR 500 need a manager's approval for that exact operation."
    assert text[anchored["start"]:anchored["end"]] == anchored["quote"] and anchored["document_sha256"] == source.sha256
    invented = anchor_quotes({"quote": "Refunds are always free of charge for everyone.", "start": 0, "end": 5}, source)
    assert invented["quote"] == "Refunds are always free of charge for everyone." and invented["end"] == 5


def test_a_model_writes_the_quoted_sentence_alone_and_the_host_fills_in_the_rest_of_the_citation():
    """Offsets, the document's name and hash and each rule's copy of its clause's citation are the host's to write."""
    from policyguard.agents import written_schema

    schema = written_schema("PolicyDraft")
    assert schema["$defs"]["SourceSpan"]["required"] == ["quote"] and list(schema["$defs"]["SourceSpan"]["properties"]) == ["quote"]
    assert "source" not in schema["$defs"]["RuleIR"]["properties"] and "source" not in schema["$defs"]["RuleIR"]["required"]
    assert "source" in schema["$defs"]["PolicyClause"]["required"]
    assert prepare_authoring("compiler", SOURCE)["output_schema"] == schema
    assert list(prepare_authoring("challenger", SOURCE)["output_schema"]["$defs"]["SourceSpan"]["properties"]) == ["quote"]
    assert "start" in PolicyDraft.model_json_schema()["$defs"]["SourceSpan"]["required"], "the stored draft keeps the full span"

    written = copy.deepcopy(DRAFT)
    written["clauses"][0]["source"] = {"quote": "Totals exceeding EUR 500 need manager approval."}
    del written["rules"][0]["source"]
    assert validate_output("compiler", written, SOURCE) == validate_output("compiler", DRAFT, SOURCE)
    assert len(json.dumps(written)) < 0.7 * len(json.dumps(DRAFT))

    invented = copy.deepcopy(written)
    invented["clauses"][0]["source"]["quote"] = "Totals under EUR 5 need nothing."
    with pytest.raises(ValueError, match="Clause P04: Invalid exact source span.*does not occur in the source"):
        validate_output("compiler", invented, SOURCE)
    astray = copy.deepcopy(written)
    astray["rules"][0]["clause_id"] = "P09"
    with pytest.raises(ValueError, match="Rule P04-rule must reference a SUPPORTED clause; P09 is not a clause"):
        validate_output("compiler", astray, SOURCE)


def test_a_long_policy_is_cut_into_passages_at_paragraph_breaks():
    from policyguard.agents import passages

    paragraph = lambda letter, size: (letter * 9 + " ") * (size // 10)
    text = "# Title\n\n" + paragraph("a", 300) + "\n\n## Next\n\n" + paragraph("b", 300) + "\n\n" + paragraph("c", 300) + "\n\nTail.\n"
    assert passages(text, 0) == passages(text, len(text)) == [(0, len(text))]
    cut = passages(text, 400)
    assert cut[0][0] == 0 and cut[-1][1] == len(text) and all(one[1] == other[0] for one, other in zip(cut, cut[1:]))
    assert [text[start:end].split()[0] for start, end in cut] == ["#", "##", "c" * 9], "a heading opens its passage"
    assert text[cut[-1][0]:].endswith("Tail.\n"), "a short tail stays with the passage before it"
    assert all(end - start <= 400 for start, end in cut[:-1])
    lines = "\n".join(f"- item {number} " + "x" * 80 for number in range(12)) + "\n"
    assert all(lines[start:end].startswith("- item") and end - start <= 300 for start, end in passages(lines, 300))
    assert len(passages(lines, 300)) == 4, "a paragraph longer than the limit is cut at its line breaks"
    intro = "The agent must:\n\n" + paragraph("d", 200) + "\n\n" + paragraph("e", 400)
    assert passages(intro, 300)[0][1] > intro.index("d" * 9) + 100, "a line that introduces what follows stays with it"


def test_answers_for_the_passages_of_a_policy_are_put_together_into_one_draft():
    from policyguard.agents import join_parts

    text = ("Totals exceeding EUR 500 need manager approval.\n\nRefunds go to the original payment method.\n\n"
            "Totals exceeding EUR 500 need manager approval.\n")
    source = SourceDocument.from_bytes("refund-test", text.encode())
    first, second = (0, text.index("Refunds")), (text.index("Refunds"), len(text))
    clause = lambda name, quote: {**DRAFT["clauses"][0], "clause_id": name, "source": {"quote": quote}}
    rule = lambda name, owner: {key: value for key, value in {**DRAFT["rules"][0], "rule_id": name, "clause_id": owner}.items()
                                if key != "source"}
    limit, method = "Totals exceeding EUR 500 need manager approval.", "Refunds go to the original payment method."
    joined = join_parts(source, [
        {"clauses": [clause("P1", limit), clause("P2", method), clause("P3", "Never said anywhere in the policy at all.")],
         "rules": [rule("R1", "P1"), rule("R2", "P2"), rule("R3", "P3"), rule("R4", "P9")]},
        {"clauses": [clause("P1", method), clause("P2", limit)], "rules": [rule("R1", "P1"), rule("R2", "P2")]}],
        [first, second])
    assert joined["change_rationale"] is None
    assert [item["clause_id"] for item in joined["clauses"]] == ["1.P1", "1.P3", "2.P1", "2.P2"]
    assert [(item["rule_id"], item["clause_id"]) for item in joined["rules"]] == [
        ("1.R1", "1.P1"), ("1.R3", "1.P3"), ("1.R4", "1.P9"), ("2.R1", "2.P1"), ("2.R2", "2.P2")]
    spans = {item["clause_id"]: (item["source"]["start"], item["source"].get("document_sha256")) for item in joined["clauses"]}
    assert spans["1.P1"] == (0, source.sha256), "a sentence that occurs twice is cited where its own passage has it"
    assert spans["2.P2"] == (text.rindex("Totals"), source.sha256) and spans["2.P1"][0] == text.index("Refunds")
    assert spans["1.P3"][0] == 0 and joined["clauses"][1]["source"]["quote"].startswith("Never said"), "left for the contract check"
