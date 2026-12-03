"""A person's answer to a clause the compiler left open.

A compiled bundle lists its open clauses with the compiler's question for each (`open_clauses.json`). Each holds its
tools: every call of them the rules would allow goes to a person. `resolve_clause` records the answer of the person
who owns the policy: the sentence restricts no call the gate decides (`dismiss`), or these are its rules (`rules`).

The answer passes the checks a follow-up answer passes (`followup.take`): the draft with it is valid, and rules the
person supplies carry no error and leave the draft with no error it did not have. Then the bundle is rewritten (draft,
Rego, findings, open clauses, manifest) and the decision is appended to `review_log.json` with its reason and the
hashes of the draft before and after, so the bundle says what was settled by a person and why. An answer that does
not pass leaves the bundle exactly as it was.
"""

import json
import time
from pathlib import Path
from typing import Any

from .agents import UNRESOLVED
from .analysis import analyse, feedback
from .authoring import draft_checker
from .followup import RULE_FIELDS, take
from .lowering import save_lowered
from .models import PolicyDraft, SourceDocument, use_domain


def open_clauses(draft: PolicyDraft) -> list[dict[str, Any]]:
    """The clauses a person has to settle, each with its sentence, the tools it holds and the compiler's question."""
    return [{"clause_id": clause.clause_id, "quote": clause.source.quote, "tools": list(clause.affected_tools),
             "question": clause.clarification} for clause in draft.clauses if clause.disposition in UNRESOLVED]


def write_findings(draft: PolicyDraft, source: SourceDocument, output: Path) -> tuple[list[str], list[dict[str, Any]]]:
    """Write `analysis.json` and `open_clauses.json` of a bundle and return both. Call it inside `use_domain(...)`."""
    remaining, unresolved = feedback(analyse(draft, source)), open_clauses(draft)
    (output / "analysis.json").write_text(json.dumps(remaining, indent=1) + "\n", encoding="utf-8")
    (output / "open_clauses.json").write_text(json.dumps(unresolved, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return remaining, unresolved


def resolve_clause(domain: str, folder: str | Path, clause_id: str, why: str, dismiss: bool = False,
                   rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Settle one open clause of the bundle in `folder` and rewrite the bundle.

    `dismiss` says the sentence restricts no call the gate decides; `rules` are the clause's rules, each
    {"kind", "tools", "when", "requirement"} with an optional "rule_id". `why` is the person's reason and stays with
    the clause and in `review_log.json`. Returns what became of the clause and what is still open.
    """
    folder = Path(folder)
    if dismiss == (rules is not None):
        raise ValueError("Either dismiss the clause or give its rules")
    if not isinstance(why, str) or not why.strip():
        raise ValueError("Say why: the reason stays with the clause")
    if rules is not None and (not isinstance(rules, list) or not rules or not all(isinstance(rule, dict) for rule in rules)):
        raise ValueError("Rules are a non-empty JSON list of {kind, tools, when, requirement}")
    source = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
    with use_domain(domain):
        before = PolicyDraft.model_validate(json.loads((folder / "draft.json").read_text(encoding="utf-8")))
        waiting = [clause["clause_id"] for clause in open_clauses(before)]
        if clause_id not in waiting:
            raise ValueError(f"{clause_id} is not an open clause of this bundle; open: {', '.join(waiting) or 'none'}")
        answer = {"disposition": "NON_NORMATIVE" if dismiss else "SUPPORTED", "affected_tools": [], "clarification": None,
                  "rules": [] if rules is None else [{key: rule.get(key) for key in RULE_FIELDS} for rule in rules]}
        reason = " ".join(why.split())[:1500]
        taken, outcome, problem = take(source, before.model_dump(mode="json"), clause_id, json.dumps(answer),
                                       draft_checker(source), agreed=True, why=f"Reviewer: {reason}")
        if taken is None or outcome == "open":
            raise ValueError(problem or "The host kept the clause open: its sentence restricts a tool it names; "
                                        "give its rules instead of dismissing it")
        after = PolicyDraft.model_validate(taken)
        held = {tool for clause in open_clauses(before) for tool in clause["tools"]}
        was = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["draft_hash"]
        manifest = save_lowered(after, source, folder, fresh=False)
        _, unresolved = write_findings(after, source, folder)
    still = {tool for clause in unresolved for tool in clause["tools"]}
    log = folder / "review_log.json"
    entries = json.loads(log.read_text(encoding="utf-8")) if log.exists() else []
    written = [rule.rule_id for rule in after.rules if rule.clause_id == clause_id]
    entries.append({"clause_id": clause_id, "action": "dismissed" if dismiss else "rules", "why": reason, "rules": written,
                    "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "draft_hash_before": was,
                    "draft_hash_after": manifest["draft_hash"]})
    log.write_text(json.dumps(entries, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"clause_id": clause_id, "outcome": outcome, "rules": written, "released_tools": sorted(held - still),
            "open_clauses": [clause["clause_id"] for clause in unresolved], "held_tools": sorted(still),
            "draft_hash": manifest["draft_hash"]}
