
import hashlib
import json
import re
import time
from functools import lru_cache
from pathlib import Path

from ..agents import validate_draft
from ..analysis import analyse as static_findings
from ..models import PolicyDraft, fact_types, tool_names, use_domain
from ..paths import ROOT, TOOLS
from ..reference import describe, evaluate_reference
from .tau2_guard import Tau2Guard
from .tau2_replay import gold_decisions, recorded_decisions, train_task_ids

GROUPS = {"committed": ROOT / "policies/external/tau2", "committed-carbench": ROOT / "policies/external/carbench",
          "committed-medagentbench": ROOT / "policies/external/medagentbench",
          "committed-agentdojo": ROOT / "policies/external/agentdojo",
          "compiled": TOOLS / "compiled-airline",
          "compiled-retail": TOOLS / "compiled-retail", "compiled-carbench": TOOLS / "compiled-carbench",
          "compiled-medagentbench": TOOLS / "compiled-medagentbench", "compiled-agentdojo": TOOLS / "compiled-agentdojo",
          "reviewed": TOOLS / "reviewed-airline", "pilot": TOOLS / "rq3-tasks"}
PILOTS = {"airline": TOOLS / "tau2/airline-pilot1", "retail": TOOLS / "tau2/pilot1"}
DOMAINS = {"tau2-airline": "airline", "tau2-retail": "retail", "tau2-telecom": "telecom", "tau2-banking": "banking_knowledge",
           "carbench": "carbench", "medagentbench": "medagentbench", "agentdojo-banking": "agentdojo-banking",
           "agentdojo-slack": "agentdojo-slack", "agentdojo-travel": "agentdojo-travel",
           "agentdojo-workspace": "agentdojo-workspace"}
VOCABULARY = {workspace: document for document, workspace in DOMAINS.items()}
REPLAYED = {"airline", "retail", "carbench"}
INSTALL = {"carbench": "python -m scripts.install_benchmarks --carbench"}
UNAVAILABLE = (ImportError, OSError)
NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


def catalogue():
    found = {}
    for group, folder in GROUPS.items():
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            try:
                recorded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(recorded, dict) and recorded.get("document_id") in DOMAINS and "draft" in recorded:
                found.setdefault(path.stem, {"name": path.stem, "group": group, "path": path,
                                             "domain": DOMAINS[recorded["document_id"]],
                                             "reviews": len(recorded.get("review_log") or [])})
    return found


def entry_of(name):
    entry = catalogue().get(name) if NAME.match(name or "") else None
    if entry is None:
        raise LookupError("Unknown draft")
    return entry


def path_of(name):
    return entry_of(name)["path"]


def _guard(path, domain="airline"):
    if domain == "carbench":
        from .carbench_guard import CarGuard
        guard = CarGuard(None, path)
    elif domain == "medagentbench":
        from .medagentbench_guard import MedGuard
        guard = MedGuard(None, "http://localhost:8080/fhir/", path)
    elif domain.startswith("agentdojo-"):
        from .agentdojo_guard import GUARDS
        guard = GUARDS[domain.removeprefix("agentdojo-")](None, path)
    else:
        guard = Tau2Guard.load(domain, None, path)
    guard.evaluate = lambda tool, facts: evaluate_reference(guard.draft, guard.source, tool, facts)
    return guard


def analyse(name, pilot=None):
    entry = entry_of(name)
    digest = hashlib.sha256(entry["path"].read_bytes()).hexdigest()
    return _analyse(str(entry["path"]), digest, str(pilot or PILOTS.get(entry["domain"], "")), entry["domain"])


@lru_cache(maxsize=32)
def _analyse(path, digest, pilot, domain="airline"):
    recorded = json.loads(Path(path).read_text(encoding="utf-8"))
    guard = _guard(path, domain)
    with use_domain(VOCABULARY[domain]):
        unresolved = validate_draft(guard.draft, guard.source)
        found = static_findings(guard.draft, guard.source)
    gold, episodes, unavailable = [], [], None
    if domain in REPLAYED:
        try:
            gold, episodes = _reference_actions(guard, domain, pilot)
        except UNAVAILABLE as exc:
            unavailable = (f"Reference actions are not shown: the benchmark is not installed here ({type(exc).__name__}). "
                           f"Run `{INSTALL.get(domain, 'python -m scripts.install_benchmarks')}` and restart.")
    fine = {"ALLOW", "REQUIRE"} if domain == "carbench" else {"ALLOW"}
    by_rule = lambda rows: {rule: [row for row in rows if row["kind"] not in fine and rule in row["rules"]]
                            for rule in {r for row in rows for r in row["rules"]}}
    gold_by_rule, episodes_by_rule = by_rule(gold), by_rule(episodes)
    draft = guard.draft
    rules_of = {clause.clause_id: [rule.rule_id for rule in draft.rules if rule.clause_id == clause.clause_id]
                for clause in draft.clauses}
    return {
        "name": Path(path).stem, "domain": domain, "path": (Path(path).relative_to(ROOT) if Path(path).is_relative_to(ROOT) else Path(path)).as_posix(), "sha256": digest, "provenance": recorded.get("provenance", ""),
        "review_log": recorded.get("review_log") or [],
        "unresolved": unresolved,
        "quarantined_tools": sorted({tool for clause in draft.clauses if clause.clause_id in unresolved
                                     for tool in clause.affected_tools}),
        "clauses": [{"id": clause.clause_id, "disposition": clause.disposition, "quote": clause.source.quote,
                     "clarification": clause.clarification, "tools": clause.affected_tools,
                     "rules": rules_of[clause.clause_id], "flagged": clause.clause_id in unresolved}
                    for clause in draft.clauses],
        "rules": [{"id": rule.rule_id, "clause": rule.clause_id, "kind": rule.kind, "tools": rule.tools,
                   "when": describe(rule.when), "requirement": describe(rule.requirement), "quote": rule.source.quote,
                   "gold_refused": gold_by_rule.get(rule.rule_id, []),
                   "episodes_refused": episodes_by_rule.get(rule.rule_id, [])}
                  for rule in sorted(draft.rules, key=lambda rule: (-len(gold_by_rule.get(rule.rule_id, [])),
                                                                     -len(episodes_by_rule.get(rule.rule_id, []))))],
        "gold": {"total": len(gold), "refused": [row for row in gold if row["kind"] not in fine],
                 "confirm": sum(row["kind"] == "REQUIRE" for row in gold) if domain == "carbench" else 0,
                 "unavailable": unavailable},
        "episodes": {"total": len(episodes), "refused": [row for row in episodes if row["kind"] != "ALLOW"]},
        "deployable": not unresolved,
        "findings": [{"severity": f.severity, "code": f.code, "subject": f.subject, "message": f.message} for f in found
                     if f.code != "sentence-not-covered"],
        "uncovered": [f.message for f in found if f.code == "sentence-not-covered"],
        "evidence": (recorded.get("pilot") or {}).get("evidence", True),
    }


def _reference_actions(guard, domain, pilot):
    """The benchmark's own correct actions (train split only) and recorded pilot writes, each decided by the draft."""
    refusal = lambda decision: {"kind": decision["kind"], "rules": decision["rules"] or
                                (["(quarantined tool)"] if decision["kind"] == "ESCALATE" else [])}
    if domain == "carbench":
        from .carbench_replay import replay
        return [{"where": f"task {task}", "tool": tool, "arguments": arguments, "facts": decision["facts"],
                 **refusal(decision)} for task, tool, arguments, decision in replay(guard)[0]], []
    gold = [{"where": f"task {task}", "tool": call.name, "arguments": call.arguments, "facts": decision["facts"],
             **refusal(decision)} for task, call, decision in gold_decisions(guard, train_task_ids(domain))]
    episodes = [{"where": f"{episode} #{index}", "tool": call.name, "arguments": call.arguments, **refusal(decision)}
                for episode, index, call, decision in (recorded_decisions(guard, pilot) if pilot and Path(pilot).is_dir() else [])]
    return gold, episodes


OPS = ("eq", "lt", "le", "gt", "ge")


def condition(fact, op, literal, domain="airline"):
    with use_domain(VOCABULARY[domain]):
        kind = fact_types().get(fact)
    if kind is None or op not in OPS or (kind != "int" and op != "eq"):
        raise ValueError("Pick a registered fact; only whole-number facts take an ordering")
    text = str(literal).strip()
    if kind == "bool":
        if text.lower() not in {"true", "false"}:
            raise ValueError("A yes/no fact takes true or false")
        value = text.lower() == "true"
    elif kind == "int":
        try:
            value = int(text)
        except ValueError:
            raise ValueError("A whole-number fact takes a whole number") from None
    else:
        value = text
    return {"op": op, "left": {"fact": fact}, "right": {"literal": value}}


def facts(domain="airline"):
    with use_domain(VOCABULARY[domain]):
        return dict(sorted(fact_types().items()))


def tools(domain="airline"):
    with use_domain(VOCABULARY[domain]):
        return sorted(tool_names())


def apply(name, action, target, rationale, reviewer, clock=time.time, fact=None, op=None, literal=None,
          kind=None, tools=(), req_fact=None, req_op=None, req_literal=None):
    rationale = (rationale or "").strip()
    if not rationale:
        raise ValueError("A review action needs a rationale")
    entry = entry_of(name)
    path, domain = entry["path"], entry["domain"]
    recorded = json.loads(path.read_text(encoding="utf-8"))
    payload = recorded["draft"]
    clauses = {clause["clause_id"]: clause for clause in payload["clauses"]}
    note = f"Reviewer {reviewer}: {rationale}"[:2000]
    if action == "drop_rule":
        rule = next((rule for rule in payload["rules"] if rule["rule_id"] == target), None)
        if rule is None:
            raise ValueError("Unknown rule")
        payload["rules"].remove(rule)
        if not any(other["clause_id"] == rule["clause_id"] for other in payload["rules"]):
            clauses[rule["clause_id"]].update(disposition="NEEDS_CLARIFICATION", clarification=note)
    elif action == "add_condition":
        rule = next((rule for rule in payload["rules"] if rule["rule_id"] == target), None)
        if rule is None:
            raise ValueError("Unknown rule")
        rule["when"] = {"op": "all", "operands": [rule["when"], condition(fact, op, literal, domain)]}
    elif action == "add_rule":
        clause = clauses.get(target)
        tools = sorted(set(tools))
        if clause is None or kind not in {"permission", "prohibition", "requirement"} or not tools:
            raise ValueError("Pick a clause, a rule kind and at least one tool")
        when = condition(fact, op, literal, domain) if fact else {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
        existing = {rule["rule_id"] for rule in payload["rules"]}
        rule_id = next(f"review.{target}.{n}" for n in range(1, 1000) if f"review.{target}.{n}" not in existing)
        payload["rules"].append({"rule_id": rule_id, "clause_id": target, "tools": tools, "kind": kind,
                                 "source": clause["source"], "when": when,
                                 "requirement": condition(req_fact, req_op, req_literal, domain) if kind == "requirement" else None})
        clause.update(disposition="SUPPORTED", scope_known=True, clarification=note,
                      affected_tools=sorted(set(clause.get("affected_tools") or []) | set(tools)))
    elif action == "non_normative":
        clause = clauses.get(target)
        if clause is None or clause["disposition"] not in {"NEEDS_CLARIFICATION", "UNSUPPORTED"}:
            raise ValueError("Only a flagged clause can be marked non-normative")
        if any(rule["clause_id"] == target for rule in payload["rules"]):
            raise ValueError("Drop this clause's rules first")
        clause.update(disposition="NON_NORMATIVE", clarification=note, scope_known=True)
    else:
        raise ValueError("Unknown review action")
    with use_domain(VOCABULARY[domain]):
        draft = PolicyDraft.model_validate(payload)
        validate_draft(draft, _guard(path, domain).source)
    base = re.sub(r"-r\d+$", "", path.stem)
    folder = GROUPS["reviewed"]
    folder.mkdir(parents=True, exist_ok=True)
    number = 1 + max([int(match.group(1)) for other in folder.glob(f"{base}-r*.json")
                      if (match := re.fullmatch(re.escape(base) + r"-r(\d+)", other.stem))] or [0])
    entry = {"action": action, "target": target, "rationale": rationale, "reviewer": reviewer, "at": clock(),
             "parent": path.stem, "parent_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    content = json.dumps({**recorded, "draft": draft.model_dump(mode="json"),
                          "review_log": [*(recorded.get("review_log") or []), entry]}, indent=1) + "\n"
    while True:
        out = folder / f"{base}-r{number}.json"
        try:
            with out.open("x", encoding="utf-8") as stream:
                stream.write(content)
            break
        except FileExistsError:
            number += 1
    return out.stem


def known_good_findings(analysis, limit=32):
    texts = []
    for row in analysis["gold"]["refused"]:
        if row["rules"] == ["(quarantined tool)"]:
            continue
        facts = {key: value for key, value in row["facts"].items() if key != "confirmation.explicit_yes"}
        texts.append(f"KNOWN_GOOD_REFUSED ({row['tool']}, {row['where']}): the policy permits this reference action, "
                     f"but the draft decided {row['kind']} because of {', '.join(row['rules'])}. Trusted facts: "
                     f"{json.dumps(facts, sort_keys=True)}. Narrow or correct only the rule(s) named, as the source "
                     "text supports, so this action is allowed without allowing anything the source forbids.")
    return texts[:limit]
