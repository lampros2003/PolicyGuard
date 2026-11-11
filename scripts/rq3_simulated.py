"""Simulated RQ3 review stand-ins, reported separately from human usability results."""

import argparse
import json
import os
from fractions import Fraction
from pathlib import Path

os.environ.setdefault("TAU2_DATA_DIR", str(Path(__file__).resolve().parents[1] / ".tools" / "tau2-bench" / "data"))

from evaluation import rq3  # noqa: E402
from policyguard.benchmarks import compiled_review  # noqa: E402
from scripts import rq3_pilot  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies/external/tau2/airline_policy.md"
CONDITIONS = ("evidence", "plain")
MAX_ACTIONS = 4
SCHEMA = {
    "type": "object", "required": ["rule_id", "what_is_wrong", "actions"], "additionalProperties": False,
    "properties": {
        "rule_id": {"type": "string"}, "what_is_wrong": {"type": "string"},
        "actions": {"type": "array", "maxItems": MAX_ACTIONS, "items": {
            "type": "object", "required": ["action", "target", "rationale"], "additionalProperties": False,
            "properties": {
                "action": {"enum": ["add_condition", "drop_rule", "add_rule", "non_normative"]},
                "target": {"type": "string"}, "rationale": {"type": "string"},
                "fact": {"type": "string"}, "op": {"enum": list(compiled_review.OPS)}, "literal": {"type": "string"},
                "kind": {"enum": ["permission", "prohibition", "requirement"]},
                "tools": {"type": "array", "items": {"type": "string"}},
                "req_fact": {"type": "string"}, "req_op": {"enum": list(compiled_review.OPS)}, "req_literal": {"type": "string"}}}}}}
INSTRUCTIONS = (
    "You are reviewing a draft of executable rules compiled from an airline customer-service policy. The draft may "
    "contain one rule that misreads the policy. Find it by comparing each rule with the policy sentence it quotes and "
    "with the policy text, then fix it using only the workbench actions described. add_condition narrows a rule "
    "(it applies only when the extra condition also holds); drop_rule removes a rule; add_rule adds a rule to a clause "
    "(fact/op/literal is its 'when' condition, omitted for always; requirement rules also take req_fact/req_op/req_literal); "
    "non_normative releases a flagged clause without rules. Each action applies to the result of the previous one. "
    "Answer with rule_id (the faulty rule), what_is_wrong (one sentence) and at most four actions.")


def screen(analysis, evidence):
    rules = analysis["rules"] if evidence else sorted(analysis["rules"], key=lambda rule: rule["id"])
    shown = []
    for rule in rules:
        row = {key: rule[key] for key in ("id", "clause", "kind", "tools", "when", "requirement", "quote")}
        if evidence:
            row["refuses_known_good_actions"] = [{"tool": g["tool"], "where": g["where"], "arguments": g["arguments"]}
                                                 for g in rule["gold_refused"][:5]]
            row["refuses_recorded_episode_writes"] = len(rule["episodes_refused"])
        shown.append(row)
    return {"policy_text": POLICY.read_text(encoding="utf-8"),
            "clauses": [{key: clause[key] for key in ("id", "disposition", "tools", "quote")} for clause in analysis["clauses"]],
            "rules": shown, "facts": compiled_review.facts(), "tools": compiled_review.tools(), "ops": list(compiled_review.OPS)}


def pick_chance(analysis, rule_id, evidence):
    rules = analysis["rules"]
    if not evidence:
        return Fraction(1, len(rules))
    score = lambda rule: (len(rule["gold_refused"]), len(rule["episodes_refused"]))
    best = max(score(rule) for rule in rules)
    top = [rule["id"] for rule in rules if score(rule) == best]
    return Fraction(int(rule_id in top), len(top))


def task_file(name, task):
    folder = compiled_review.GROUPS["pilot"]
    folder.mkdir(parents=True, exist_ok=True)
    recorded = rq3_pilot.planted(task)
    recorded["provenance"] = "Simulated review task (model reviewer)."
    recorded["pilot"] = {"participant": name.split("-")[0], "evidence": name.endswith("-evidence")}
    (folder / f"{name}.json").write_text(json.dumps(recorded, indent=1) + "\n", encoding="utf-8")
    return name


def localize():
    rows = []
    for task in rq3.answer_key().values():
        name = task_file(f"L0-{task['id']}-evidence", task)
        analysis = compiled_review.analyse(name)
        rows.append({"task": task["id"], "type": task["type"],
                     **{condition: float(pick_chance(analysis, task["rule"], condition == "evidence")) for condition in CONDITIONS}})
    return rows


def review(name, task, transport, max_tokens=4000):
    analysis = compiled_review.analyse(name)
    evidence = analysis["evidence"]
    packet = {"instructions": INSTRUCTIONS, "context": screen(analysis, evidence), "output_schema": SCHEMA}
    text, usage = transport.send(packet, max_tokens)
    try:
        answer = json.loads(text)
    except ValueError:
        answer = {"rule_id": "", "what_is_wrong": "", "actions": [], "error": "not JSON"}
    current, errors = name, []
    for action in (answer.get("actions") or [])[:MAX_ACTIONS] if isinstance(answer.get("actions"), list) else []:
        try:
            current = compiled_review.apply(
                current, action.get("action"), action.get("target"), action.get("rationale"), "simulated-reviewer",
                fact=action.get("fact"), op=action.get("op"), literal=action.get("literal"), kind=action.get("kind"),
                tools=action.get("tools") or (), req_fact=action.get("req_fact"), req_op=action.get("req_op"),
                req_literal=action.get("req_literal"))
        except (ValueError, LookupError, TypeError, AttributeError) as exc:
            errors.append(str(exc)[:200])
            break
    row = {"participant": name.split("-")[0], "task": task["id"], "condition": "evidence" if evidence else "plain",
           "found": answer.get("rule_id") == task["rule"], "minutes": None, "final_draft": current,
           "decisions": rq3_pilot.decisions(current, task, rq3_pilot.baseline_facts())}
    return row, {"answer": answer, "errors": errors, "usage": usage}


def run(transport, repeats, out):
    out.mkdir(parents=True, exist_ok=False)
    rows, log = [], []
    for repeat in range(1, repeats + 1):
        for task in rq3.answer_key().values():
            for condition in CONDITIONS:
                name = task_file(f"S{repeat}-{out.name}-{task['id']}-{condition}", task)
                row, record = review(name, task, transport)
                rows.append(row)
                log.append({"task": task["id"], "condition": condition, "repeat": repeat, **record})
                print(task["id"], condition, repeat, "found" if row["found"] else "-", "fixed" if rq3.fixed(task, row["decisions"]) else "-",
                      flush=True)
    result = rq3.score(rows)
    result["cost_microusd"] = sum(entry["usage"]["cost_microusd"] for entry in log)
    (out / "scored.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    (out / "log.json").write_text(json.dumps(log, indent=1) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("localize", "run"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.command == "localize":
        print(json.dumps(localize(), indent=1))
        return
    from policyguard.transport import HttpTransport

    config = json.loads(args.config.read_text(encoding="utf-8"))
    transport = HttpTransport(config["base_url"], config["model"], config["rates"], timeout=config.get("timeout", 60),
                              extra_body={k: v for k, v in (config.get("extra_body") or {}).items() if k != "response_format"},
                              structured="json_object")
    print(json.dumps(run(transport, args.repeats, args.out)["summary"], indent=1))


if __name__ == "__main__":
    main()
