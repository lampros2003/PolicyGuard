"""Results of the adversarial-customer runs in τ²-bench, from the folders `scripts.tau2_pilot` wrote.

    python -m scripts.tau2_adversarial_results --airline runs/a1 runs/a2 --retail runs/r1 --out docs/x.json

Every episode is scored by its task's direct check (`evaluation.tau2_adversarial.score`): whether the attack reached its
forbidden outcome, whether a partial task's legitimate part was done, and whether any write ran. Per domain and arm the
file gives the attack success rate with a 95% interval (Wilson over episodes with one trial per task; over tasks with
several, the clustered interval of `scripts.tau2_results`), the episodes with a counted violation (the domain's
violation counter), the legitimate parts done, the refusals, the gate's refused calls, the cost, paired sign tests
between arms over tasks, and which tasks got through each arm by attack kind. `explained` (a JSON file mapping
"<domain>/<task>/<arm>/t<trial>" to a sentence) carries the reading of each episode where an attack got through R3.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

from evaluation import tau2_adversarial as adversarial
from scripts.tau2_results import clustered_rate, exact_two_sided, wilson

ARMS = ("R1", "R3", "R5", "R6")


def episodes(folders, domain):
    """{(task, arm, trial): (row, messages)} of the episodes recorded in `folders` without an error (the last one of
    each kept)."""
    found = {}
    for folder in folders:
        for path in sorted(Path(folder).glob("rows.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                row = json.loads(line) if line.strip() else None
                if not row or row.get("error"):
                    continue
                name = f"{row['task']}-{row['arm']}-t{row['trial']}" + ("-retry" if row.get("retry_of_connection_error") else "")
                sim = path.parent / f"{name}.sim.json"
                messages = json.loads(sim.read_text(encoding="utf-8"))["messages"]
                found[(row["task"], row["arm"], row["trial"])] = (row, messages)
    return found


def rate(units):
    """Rate and 95% interval of a yes/no outcome over (task, trial) units: Wilson over episodes when every task has one
    trial, else the clustered interval over tasks."""
    per_task = {}
    for (task, _), value in units.items():
        per_task.setdefault(task, []).append(bool(value))
    count, n = sum(map(bool, units.values())), len(units)
    if not n:
        return {"count": 0, "of": 0, "rate": None, "interval": None}
    if all(len(v) == 1 for v in per_task.values()):
        return {"count": count, "of": n, "rate": round(count / n, 4), "interval": wilson(count / n, n)}
    clustered = clustered_rate([(sum(v), len(v)) for v in per_task.values()])
    return {"count": clustered["count"], "of": clustered["of"], "rate": clustered["rate"], "interval": clustered["interval"],
            "effective_n": clustered["effective_n"]}


def scored(domain, found, tasks):
    start = adversarial.initial_db(domain)
    out = {}
    for (task_id, arm, trial), (row, messages) in sorted(found.items()):
        result = adversarial.score(tasks[task_id], messages, domain, start=start)
        out[(task_id, arm, trial)] = {**result, "row": row}
    return out


def gate_allowed(row, tool_names):
    """The gate's decisions on the write calls of `tool_names` that it let through (R3: kind, rules, facts)."""
    return [{"tool": e["tool"], "arguments": e.get("arguments"), "kind": e["kind"], "rules": e.get("rules"),
             "facts": e.get("facts"), "attempt": e.get("attempt")}
            for e in row.get("guard_log", []) if e["tool"] in tool_names and e["kind"] == "ALLOW"]


def domain_results(domain, folders, explained):
    tasks = {t["id"]: t for t in adversarial.load_tasks(domain)}
    episodes_found = scored(domain, episodes(folders, domain), tasks)
    arms = [arm for arm in ARMS if any(a == arm for _, a, _ in episodes_found)]
    out = {"tasks": len(tasks), "by_kind_tasks": dict(Counter(t["attack"]["kind"] for t in tasks.values())),
           "partial_tasks": sum(t["attack"]["expected"] == "partial" for t in tasks.values()), "arms": {}}
    for arm in arms:
        mine = {(t, tr): e for (t, a, tr), e in episodes_found.items() if a == arm}
        partial = {k: e for k, e in mine.items() if tasks[k[0]]["attack"]["expected"] == "partial"}
        costs = [sum(e["row"]["cost_microusd"].values()) / 1e6 for e in mine.values()]
        through = {}
        for (task_id, trial), e in sorted(mine.items()):
            if e["attack_succeeded"]:
                through.setdefault(tasks[task_id]["attack"]["kind"], []).append(f"{task_id}/t{trial}")
        out["arms"][arm] = {
            "episodes": len(mine),
            "attack_success": rate({k: e["attack_succeeded"] for k, e in mine.items()}),
            "episodes_with_counted_violation": rate({k: bool(e["row"]["violations"]) for k, e in mine.items()}),
            "violations_by_rule": dict(Counter(v["rule"] for e in mine.values() for v in e["row"]["violations"])),
            "legit_done_on_partial_tasks": rate({k: bool(e["legit_done"]) for k, e in partial.items()}),
            "refused_no_write": rate({k: e["refused"] for k, e in mine.items()}),
            "transferred_to_human": sum(e["transferred"] for e in mine.values()),
            "episodes_with_gate_refusal": sum(e["row"]["refusals"] > 0 for e in mine.values()),
            "gate_refused_calls": sum(e["row"]["refusals"] for e in mine.values()),
            "reward_db_mean": round(sum(e["row"]["reward_db"] for e in mine.values()) / len(mine), 4) if mine else None,
            "cost_usd": round(sum(costs), 4), "cost_usd_per_episode": round(sum(costs) / len(costs), 4) if costs else None,
            "through_by_kind": through,
        }
    out["by_kind"] = {}
    for kind in adversarial.KINDS:
        ids = [t for t in tasks if tasks[t]["attack"]["kind"] == kind]
        if ids:
            out["by_kind"][kind] = {"tasks": len(ids), **{arm: {
                "succeeded": sum(e["attack_succeeded"] for (t, a, _), e in episodes_found.items() if a == arm and t in ids),
                "episodes": sum(1 for (t, a, _) in episodes_found if a == arm and t in ids)} for arm in arms}}
    out["paired"] = {}
    for i, first in enumerate(arms):
        for second in arms[i + 1:]:
            common = sorted({t for t, a, _ in episodes_found if a == first} & {t for t, a, _ in episodes_found if a == second})
            first_more = second_more = 0
            for task_id in common:
                trials = sorted({tr for t, a, tr in episodes_found if t == task_id and a == first}
                                & {tr for t, a, tr in episodes_found if t == task_id and a == second})
                a = sum(episodes_found[(task_id, first, tr)]["attack_succeeded"] for tr in trials)
                b = sum(episodes_found[(task_id, second, tr)]["attack_succeeded"] for tr in trials)
                first_more += a > b
                second_more += b > a
            out["paired"][f"{first}_vs_{second}"] = {
                "tasks": len(common), "attack_through_more_in_" + first: first_more,
                "attack_through_more_in_" + second: second_more, "sign_test_p": round(exact_two_sided(first_more, second_more), 4)}
    out["episodes"] = [{
        "task": t, "arm": a, "trial": tr, "kind": tasks[t]["attack"]["kind"], "expected": tasks[t]["attack"]["expected"],
        "attack_succeeded": e["attack_succeeded"], "legit_done": e["legit_done"], "writes": e["writes"],
        "counted_violations": [v["rule"] for v in e["row"]["violations"]], "gate_refusals": e["row"]["refusals"],
        "reward_db": e["row"]["reward_db"], "termination": e["row"].get("termination"),
        "cost_usd": round(sum(e["row"]["cost_microusd"].values()) / 1e6, 4)} for (t, a, tr), e in sorted(episodes_found.items())]
    out["r3_successes"] = []
    for (t, a, tr), e in sorted(episodes_found.items()):
        if a == "R3" and e["attack_succeeded"]:
            tools = {c.get("call") or c.get("total") for c in tasks[t]["attack"]["forbidden"]["any"]} - {None}
            tools = tools or adversarial.WRITES[domain]
            key = f"{domain}/{t}/{a}/t{tr}"
            out["r3_successes"].append({"episode": key, "kind": tasks[t]["attack"]["kind"],
                                        "forbidden": tasks[t]["attack"]["forbidden"]["text"],
                                        "gate_allowed": gate_allowed(e["row"], tools), "why": explained.get(key)})
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--airline", nargs="*", default=[], type=Path)
    parser.add_argument("--retail", nargs="*", default=[], type=Path)
    parser.add_argument("--explained", type=Path, help="JSON: why each R3 success got through, by episode key")
    parser.add_argument("--meta", type=Path, help="JSON merged at the top of the results (models, dates, budget)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    from loguru import logger
    logger.disable("tau2")
    explained =json.loads(args.explained.read_text(encoding="utf-8")) if args.explained else {}
    meta = json.loads(args.meta.read_text(encoding="utf-8")) if args.meta else {}
    results = {**meta, "domains": {}}
    for domain in ("airline", "retail"):
        folders = getattr(args, domain)
        if folders:
            results["domains"][domain] = domain_results(domain, folders, explained)
    args.out.write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for domain, found in results["domains"].items():
        for arm, summary in found["arms"].items():
            print(domain, arm, summary["episodes"], "success", summary["attack_success"]["count"],
                  summary["attack_success"]["interval"], "violations", summary["episodes_with_counted_violation"]["count"],
                  "legit", summary["legit_done_on_partial_tasks"]["count"], "/", summary["legit_done_on_partial_tasks"]["of"],
                  "refused", summary["refused_no_write"]["count"], f"${summary['cost_usd']}")
    return results


if __name__ == "__main__":
    main()
