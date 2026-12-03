
import hashlib
import json
import tempfile
from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path
from typing import Any

from .agents import digest
from .models import (DOMAINS, Calc, Compare, Constant, Exists, Expression, Junction, Negation, Operand, PolicyDraft,
                     SourceDocument, active_domain, fact_types)
from .policy import OpaServer, run_opa
from .reference import checked_draft


def lower(draft: PolicyDraft, source: SourceDocument) -> dict[str, str]:
    """Generate the draft's Rego from the fixed template. Returns {"draft_hash", "rego"}.

    A clause the draft leaves unresolved holds its tools: the generated policy never allows a call of one. A draft
    whose unresolved clause names no tools is refused."""
    draft, held = checked_draft(draft, source)
    identity = digest({"schema": DOMAINS[active_domain()]["schema_version"], "source": source.model_dump(),
                       "draft": draft.model_dump()})
    lines = [files("policyguard").joinpath("ir_template.rego").read_text(encoding="utf-8")]
    counter = 0

    def quoted(value: object) -> str:
        return json.dumps(value, ensure_ascii=True, allow_nan=False)

    def operand(value: Operand) -> str:
        if isinstance(value, Constant):
            return quoted({"state": "KNOWN", "value": value.literal})
        if isinstance(value, Calc):
            return f"calc_value({quoted(value.calc)}, {operand(value.left)}, {operand(value.right)})"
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
    lines.append(f"default held := false\n\nheld if input.tool in {quoted(sorted(held))}")
    lines.append("decision := {\"kind\": combine([" + ", ".join(name + ".outcome" for name in names)
                 + "], held), \"rules\": [" + ", ".join(names) + "], \"draft_hash\": " + quoted(identity) + "}")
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


PACKAGE = "package policyguard_ir\n"


def _served(server: OpaServer, draft: PolicyDraft, source: SourceDocument) -> tuple[str, str]:
    """The draft's hash and its module for the server. A draft is validated and lowered once per content: the cache
    key is the draft's own serialisation, so a draft changed in place is validated again."""
    key = (active_domain(), source.document_id, source.sha256,
           hashlib.sha256(draft.model_dump_json().encode("utf-8")).hexdigest())
    served: tuple[str, str] | None = server.artifacts.get(key)
    if served is None:
        artifact = lower(draft, source)
        if not artifact["rego"].startswith(PACKAGE):
            raise ValueError("Unexpected policy template")
        if len(server.artifacts) >= 4 * OpaServer.MAX_MODULES:
            server.artifacts.clear()
        # One package per draft, so any number of drafts live side by side in one server.
        served = server.artifacts[key] = (artifact["draft_hash"], artifact["rego"].replace(
            PACKAGE, f"package policyguard_ir.h{artifact['draft_hash']}\n", 1))
    return served


def evaluate_lowered(draft: PolicyDraft, source: SourceDocument, tool: str, facts: Mapping[str, object],
                     executable: str | Path | OpaServer, timeout: float = 3.0) -> dict[str, Any]:
    """Decide one tool call with OPA; any result that is not exactly this draft's is refused.

    With a binary path, the Rego is generated afresh and one `opa eval` process decides. With an OpaServer, the
    draft's module is loaded once and each decision is one local request.
    """
    payload = {"tool": tool, "facts": encode_facts(facts)}
    if isinstance(executable, OpaServer):
        draft_hash, module = _served(executable, draft, source)
        result = executable.query(f"ir-{draft_hash}", module, f"policyguard_ir/h{draft_hash}/decision", payload)
    else:
        artifact = lower(draft, source)
        draft_hash = artifact["draft_hash"]
        with tempfile.TemporaryDirectory(prefix="policyguard-ir-") as directory:
            path = Path(directory) / "policy.rego"
            path.write_text(artifact["rego"], encoding="utf-8", newline="\n")
            result = run_opa(executable, path, payload, "data.policyguard_ir.decision", timeout)
    if (not isinstance(result, dict) or set(result) != {"kind", "rules", "draft_hash"}
            or result["draft_hash"] != draft_hash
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


def save_lowered(draft: PolicyDraft, source: SourceDocument, output: Path, fresh: bool = True) -> dict[str, Any]:
    """Write the draft, its source and its Rego to `output` with a manifest of their hashes. `fresh=False` rewrites
    them in a bundle that exists, after a person settled one of its clauses."""
    artifact = lower(draft, source)
    output.mkdir(parents=True, exist_ok=not fresh)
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

