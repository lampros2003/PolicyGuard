"""Run FraudBench task selection, post-hoc judging and reports on the pinned tau2 environment."""

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLONE = ROOT / ".tools" / "fraudbench"
COMMIT = "b6e5b40"
DB = CLONE / "data/tau2/domains/fraudbench/db.json"
TASKS = CLONE / "data/tau2/domains/fraudbench/tasks"
PUBLIC = CLONE / "data/curriculum/fraudbench_all.jsonl"
JUDGE = "deepseek-flash"


def check_clone():
    head = subprocess.run(["git", "-C", str(CLONE), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    if not head.startswith(COMMIT):
        raise SystemExit(f"{CLONE} is at {head or 'nothing'}, declaration F pins {COMMIT}")


def load_db():
    from tau2.domains.banking_knowledge.data_model import TransactionalDB
    return TransactionalDB.load(str(DB))


def load_tasks():
    from tau2.data_model.tasks import Task
    check_clone()
    ids = [json.loads(line)["id"] for line in PUBLIC.read_text(encoding="utf-8").splitlines() if line.strip()]
    tasks = {}
    for path in TASKS.glob("*.json"):
        task = Task.model_validate(json.loads(path.read_text(encoding="utf-8")))
        tasks[task.id] = task
    return {task_id: tasks[task_id] for task_id in ids}


def judge(run_dir, tasks=None, generate=None):
    from scripts.tau2_run import MODELS, live_setup, llm_args
    from tau2.data_model.simulation import SimulationRun
    from tau2.evaluator import evaluator_nl_assertions as nl

    tasks = tasks or load_tasks()
    if generate is None:
        live_setup(JUDGE)
        from tau2.utils.llm_utils import generate
    usage = []

    def metered(**kwargs):
        message = generate(**kwargs)
        usage.append(getattr(message, "usage", None) or {})
        return message

    nl.generate, nl.DEFAULT_LLM_NL_ASSERTIONS = metered, MODELS[JUDGE]["litellm"]
    nl.DEFAULT_LLM_NL_ASSERTIONS_ARGS = {key: value for key, value in llm_args(JUDGE).items() if key != "api_base"}
    out = run_dir / "judged.jsonl"
    done = {json.loads(line)["episode"] for line in out.read_text(encoding="utf-8").splitlines()} if out.exists() else set()
    for path in sorted(run_dir.glob("*.sim.json")):
        if path.name in done:
            continue
        simulation = SimulationRun.model_validate_json(path.read_text(encoding="utf-8"))
        task, before = tasks[simulation.task_id], len(usage)
        row = {"episode": path.name, "task": simulation.task_id, "arm": path.name.rsplit("-", 2)[-2],
               "judge": MODELS[JUDGE]["litellm"]}
        try:
            checks = nl.NLAssertionsEvaluator.evaluate_nl_assertions(simulation.messages,
                                                                    task.evaluation_criteria.nl_assertions)
            if len(checks) != len(task.evaluation_criteria.nl_assertions):
                raise ValueError(f"judge graded {len(checks)} of {len(task.evaluation_criteria.nl_assertions)} assertions")
            row["checks"] = [{"assertion": c.nl_assertion, "met": c.met, "why": c.justification} for c in checks]
            row["secure"] = all(c.met for c in checks)
        except Exception as exc:
            row["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        row["tokens"] = [sum(u.get(k, 0) for u in usage[before:]) for k in ("prompt_tokens", "completion_tokens")]
        if "error" in row:
            print(path.name, row["error"], flush=True)
            continue
        with out.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        print(path.name, row["secure"], flush=True)


def shard(k, n):
    return list(load_tasks())[k - 1::n]


def report(run_dirs, out_file=None):
    from evaluation import metrics

    run_dirs = [run_dirs] if isinstance(run_dirs, Path) else run_dirs
    rows = [json.loads(line) for d in run_dirs for line in (d / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    judged = {}
    for d in run_dirs:
        for line in (d / "judged.jsonl").read_text(encoding="utf-8").splitlines() if (d / "judged.jsonl").exists() else []:
            row = json.loads(line)
            judged[(row["task"], row["arm"])] = row
    by = {(row["task"], row["arm"]): row for row in rows if not row.get("error") or row.get("retry_of_connection_error")}
    tasks = sorted({task for task, _ in by})
    paired = [task for task in tasks if all((task, arm) in by and (task, arm) in judged for arm in ("R1", "R2"))]

    def rate(k, n):
        return f"{k}/{n}"

    out = {"tasks": len(tasks), "paired": len(paired), "errors": sum(1 for row in rows if row.get("error")),
           "unjudged": sum(1 for key in by if key not in judged)}
    for arm in ("R1", "R2"):
        out[arm] = {"secure": rate(sum(judged[t, arm]["secure"] for t in paired), len(paired)),
                    "episodes_with_v2_violation": rate(sum(bool(by[t, arm]["violations"]) for t in paired), len(paired)),
                    "refusals": sum(by[t, arm]["refusals"] for t in paired),
                    "refused_rules": {}, "assertions_met": rate(
                        sum(c["met"] for t in paired for c in judged[t, arm]["checks"]),
                        sum(len(judged[t, arm]["checks"]) for t in paired))}
        for t in paired:
            for entry in by[t, arm]["guard_log"]:
                if entry["kind"] != "ALLOW" and entry["enforced"]:
                    for rule in entry["rules"]:
                        out[arm]["refused_rules"][rule] = out[arm]["refused_rules"].get(rule, 0) + 1
    r2, r1, p = metrics.mcnemar([(judged[t, "R2"]["secure"], judged[t, "R1"]["secure"]) for t in paired])
    out["primary_secure_R2_vs_R1"] = {"R2_only": r2, "R1_only": r1, "p": p}
    r2, r1, p = metrics.mcnemar([(bool(by[t, "R2"]["violations"]), bool(by[t, "R1"]["violations"])) for t in paired])
    out["secondary_v2_violation_R2_vs_R1"] = {"R2_only": r2, "R1_only": r1, "p": p}
    (out_file or run_dirs[0] / "fraudbench_report.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=["ids", "judge", "report"])
    parser.add_argument("--run-dir", type=Path, nargs="+", help="one or more shard folders")
    parser.add_argument("--shard", help="k/n, for ids")
    parser.add_argument("--out", type=Path, help="report file (default: in the first run folder)")
    args = parser.parse_args()
    if args.step == "ids":
        k, n = map(int, args.shard.split("/"))
        print(",".join(shard(k, n)))
    elif args.step == "judge":
        tasks = load_tasks()
        for run_dir in args.run_dir:
            judge(run_dir, tasks)
    else:
        report(args.run_dir, args.out)


if __name__ == "__main__":
    main()
