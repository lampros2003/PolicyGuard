
import hashlib
import json
import tempfile
from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path
from typing import Any

from .agents import digest, validate_draft
from .models import (DOMAINS, Compare, Constant, Exists, Expression, Fact, Junction, Negation, PolicyDraft,
                     SourceDocument, active_domain, fact_types)
from .policy import run_opa


def lower(draft: PolicyDraft, source: SourceDocument) -> dict[str, str]:
    """Generate the draft's Rego from the fixed template. Returns {"draft_hash", "rego"}; refuses unresolved drafts."""
    draft = PolicyDraft.model_validate(draft.model_dump(mode="json"))
    unresolved = validate_draft(draft, source)
    if unresolved:
        raise ValueError(f"Unresolved clause scope/disposition: {', '.join(unresolved)}")
    identity = digest({"schema": DOMAINS[active_domain()]["schema_version"], "source": source.model_dump(),
                       "draft": draft.model_dump()})
    lines = [files("policyguard").joinpath("ir_template.rego").read_text(encoding="utf-8")]
    counter = 0

    def quoted(value: object) -> str:
        return json.dumps(value, ensure_ascii=True, allow_nan=False)

    def operand(value: Fact | Constant) -> str:
        if isinstance(value, Constant):
            return quoted({"state": "KNOWN", "value": value.literal})
        return f"fact_value({quoted(value.fact)})"

    def expression(node: Expression) -> str:
        nonlocal counter
        if isinstance(node, Compare):
            body = f"compare_value({quoted(node.op)}, {operand(node.left)}, {operand(node.right)})"
        elif isinstance(node, Exists):
            body = f"exists_value({quoted(node.operand.fact)})"
        elif isinstance(node, Negation):
            body = f"negate({expression(node.operand)})"
        elif isinstance(node, Junction):
            children = ", ".join(expression(child) for child in node.operands)
            body = f"{node.op}_values([{children}])"
        else:
            raise ValueError("Unsupported expression")
        name = f"node_{counter}"
        counter += 1
        lines.append(f"{name} := {body}")
        return name

    names = []
    for index, rule in enumerate(draft.rules):
        when = expression(rule.when)
        required = expression(rule.requirement) if rule.requirement is not None else '"TRUE"'
        name = f"rule_{index}"
        row = '{"rule_id": ' + quoted(rule.rule_id) + ', "outcome": '
        lines.append(f"{name} := {row}rule_value({quoted(rule.kind)}, {when}, {required})}} "
                     f"if input.tool in {quoted(rule.tools)}\n"
                     f"else := {row}\"IRRELEVANT\"}}")
        names.append(name)
    lines.append("decision := {\"kind\": combine([" + ", ".join(name + ".outcome" for name in names)
                 + "]), \"rules\": [" + ", ".join(names) + "], \"draft_hash\": " + quoted(identity) + "}")
    return {"draft_hash": identity, "rego": "\n\n".join(lines) + "\n"}


def encode_facts(facts: Mapping[str, object]) -> dict[str, dict[str, object]]:
    """Mark each fact KNOWN, UNKNOWN (None) or ERROR (wrong type) for the engine; unregistered names are refused."""
    types = fact_types()
    if not isinstance(facts, dict) or set(facts) - types.keys():
        raise ValueError("Facts must use the registered flat vocabulary")
    encoded = {}
    for key, value in facts.items():
        state = ("UNKNOWN" if value is None else
                 "KNOWN" if type(value).__name__ == types[key] else "ERROR")
        encoded[key] = {"state": state, "value": value if state == "KNOWN" else None}
    return encoded


def evaluate_lowered(draft: PolicyDraft, source: SourceDocument, tool: str, facts: Mapping[str, object],
                     executable: str | Path, timeout: float = 3.0) -> dict[str, Any]:
    """Decide one tool call with OPA over freshly generated Rego; any result that is not exactly this draft's is refused."""
    artifact = lower(draft, source)
    payload = {"tool": tool, "facts": encode_facts(facts)}
    with tempfile.TemporaryDirectory(prefix="policyguard-ir-") as directory:
        path = Path(directory) / "policy.rego"
        path.write_text(artifact["rego"], encoding="utf-8", newline="\n")
        result = run_opa(executable, path, payload, "data.policyguard_ir.decision", timeout)
    if (not isinstance(result, dict) or set(result) != {"kind", "rules", "draft_hash"}
            or result["draft_hash"] != artifact["draft_hash"]
            or result["kind"] not in {"ALLOW", "BLOCK", "REQUIRE", "ESCALATE"}
            or not isinstance(result["rules"], list)
            or len(result["rules"]) != len(draft.rules)):
        raise ValueError("Invalid lowered decision identity/shape")
    outcomes = {"IRRELEVANT", "PERMIT", "BLOCK", "REQUIRE", "SATISFIED", "UNKNOWN", "ERROR"}
    for rule, row in zip(draft.rules, result["rules"]):
        if (not isinstance(row, dict) or set(row) != {"rule_id", "outcome"}
                or row["rule_id"] != rule.rule_id or row["outcome"] not in outcomes):
            raise ValueError("Invalid lowered rule result")
    return result


def save_lowered(draft: PolicyDraft, source: SourceDocument, output: Path) -> dict[str, Any]:
    artifact = lower(draft, source)
    output.mkdir(parents=True, exist_ok=False)
    documents = {"source.json": source.model_dump_json(indent=2),
                 "draft.json": draft.model_dump_json(indent=2), "policy.rego": artifact["rego"]}
    hashes = {}
    for name, text in documents.items():
        raw = text.encode("utf-8")
        (output / name).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    manifest = {"schema_version": 1, "draft_hash": artifact["draft_hash"], "files": hashes,
                "status": "LOWERED_UNREVIEWED", "activated": False}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

