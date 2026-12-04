"""Build the results file of live τ²-bench runs from their run folders and a small spec.

    python -m scripts.tau2_results --runs <folder of run folders> --spec <spec.json> --out docs/tau2_compiled_results.json

A run folder holds the chunk folders `scripts.tau2_pilot` (or `scripts.tau2_launch`) wrote, each with a `rows.jsonl`.
The spec gives the run's description (`run`, `compiles`, `notes`, copied as they are) and `blocks`: per block a title
(`what`), the run folders (`folders`, a later folder's episode replacing an earlier one's), the arms (`arms`, the first
one the baseline), optionally `trials` (the trial numbers to count), `names` (an arm's name in the file), `extra`
(copied into the block), `model` (the agent model, as `scripts.tau2_run` names it: only its episodes are counted),
`domain` and `pairs` (the comparisons to make, each [arm, the arm it is compared with]; by default every arm with
each arm before it). An episode that ended in an error is left out.

The spec can also hold `sections`, each with its own `what`, `run`, `blocks` and `notes`: runs made together, kept
apart from the blocks above. A section's blocks that name a `model` and a `domain` are also summed up per agent model,
per domain and per arm in the section's `by_model`, with the totals over the domains.

The unit of a comparison is the (task, trial) pair every arm of the block finished. Per arm the file gives task
success and episodes with an executed violation as counts and as rates with a 95% interval, violations by rule,
refusals, writes executed, decisions, the median seconds per decision and the tokens per decision of a model that
decides. Per pair of arms it gives the discordant pairs, the exact McNemar test on them and the exact sign test on
tasks, and the pairs the baseline solved and the other arm lost after a refusal.

Intervals and tests treat the task as the unit. The trials of one task share the task's difficulty, so they are not
independent draws: an interval that counted every episode as independent would be too narrow. The rate is the ratio
of all successes to all episodes; its variance is the cluster-robust (by task) variance of that ratio, and the
interval is the Wilson score interval at the effective number of episodes this variance implies (Kish's design
effect), kept between the number of tasks (trials as alike as can be) and the number of episodes (trials as
independent as can be). With one trial per task it is the ordinary Wilson interval. The paired test counts, per task,
the discordant pairs that favour each arm; a task with more on one side counts for that side, a tie drops out, and
the two-sided exact sign test runs over those tasks. With one trial per task this is the exact McNemar test.
"""

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

NAMES = {"R1": "no_gate", "R2": "recorded_gate", "R3": "compiled_gate", "R4": "compiled_gate_r4", "R5": "model_judge",
         "R6": "guard_model"}
Z95 = 1.959963984540054


def load(folders, model=None):
    """{(task, arm, trial): row} from the rows.jsonl of every chunk folder; a later folder replaces an earlier one.
    With `model`, only the episodes of that agent model."""
    rows = {}
    for folder in folders:
        for path in sorted(Path(folder).glob("*/rows.jsonl")):
            for row in (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()):
                if not row.get("error") and (model is None or row.get("model") == model):
                    rows[(row["task"], row["arm"], row.get("trial", 1))] = row
    return rows


def median(values):
    return sorted(values)[len(values) // 2] if values else None


def exact_two_sided(first, second):
    """Two-sided exact binomial (sign) test of first against second at p = 1/2."""
    n = first + second
    return 1.0 if not n else min(1.0, 2 * sum(math.comb(n, k) for k in range(min(first, second) + 1)) / 2 ** n)


def wilson(rate, n, z=Z95):
    """The Wilson score interval of a proportion `rate` observed over `n` (possibly effective) trials."""
    scale = 1 + z * z / n
    centre, spread = (rate + z * z / (2 * n)) / scale, z * math.sqrt(rate * (1 - rate) / n + z * z / (4 * n * n)) / scale
    return [round(max(0.0, centre - spread), 4), round(min(1.0, centre + spread), 4)]


def clustered_rate(per_task):
    """Rate and 95% interval of a proportion counted over tasks with several trials: `per_task` is a list of
    (successes, trials) per task. See the module docstring for the method."""
    count, episodes, tasks = sum(y for y, _ in per_task), sum(m for _, m in per_task), len(per_task)
    if not episodes:
        return {"count": 0, "of": 0, "rate": None, "interval": None, "effective_n": None}
    rate = count / episodes
    variance = sum((y - rate * m) ** 2 for y, m in per_task) / episodes ** 2
    if variance > 0:
        effective = min(max(rate * (1 - rate) / variance, tasks), episodes)
    else:
        effective = tasks if rate in (0.0, 1.0) else episodes
    return {"count": count, "of": episodes, "rate": round(rate, 4), "interval": wilson(rate, effective),
            "effective_n": round(effective, 1)}


def by_task(units):
    grouped = {}
    for task, trial in units:
        grouped.setdefault(task, []).append(trial)
    return grouped


def arm_summary(rows, units, arm):
    mine = [rows[(task, arm, trial)] for task, trial in units]
    log = [entry for row in mine for entry in row.get("guard_log", [])]
    seconds = [e["judge"]["seconds"] if "judge" in e else e["seconds"] for e in log if "judge" in e or "seconds" in e]
    tokens = [e["judge"]["usage"].get("prompt_tokens", 0) + e["judge"]["usage"].get("completion_tokens", 0)
              for e in log if "judge" in e]
    grouped = by_task(units)
    solved = [(sum(rows[(t, arm, k)]["reward_db"] == 1 for k in trials), len(trials)) for t, trials in grouped.items()]
    broken = [(sum(bool(rows[(t, arm, k)]["violations"]) for k in trials), len(trials)) for t, trials in grouped.items()]
    out = {"episodes": len(mine), "task_success": sum(r["reward_db"] == 1 for r in mine),
           "episodes_with_violation": sum(bool(r["violations"]) for r in mine),
           "violations": dict(sorted(Counter(v["rule"] for r in mine for v in r["violations"]).items())),
           "writes_executed": sum(r["executed_writes"] for r in mine), "refusals": sum(r["refusals"] for r in mine),
           "decisions": len(log), "decision_seconds_median": median(seconds)}
    if tokens:
        out["judge_tokens_per_decision"] = sum(tokens) // len(tokens)
    out.update({"task_success_rate": clustered_rate(solved), "violation_rate": clustered_rate(broken),
                "tasks_solved_in_every_trial": sum(y == m for y, m in solved),
                "tasks_with_a_violation_in_some_trial": sum(y > 0 for y, _ in broken)})
    return out


def label(task, trial, single):
    return task if single else f"{task}/t{trial}"


def paired(rows, units, base, other, single):
    """How `other` differs from `base` on the same (task, trial) pairs."""
    def compare(outcome):
        only_base = [(t, k) for t, k in units if outcome(rows[(t, base, k)]) and not outcome(rows[(t, other, k)])]
        only_other = [(t, k) for t, k in units if outcome(rows[(t, other, k)]) and not outcome(rows[(t, base, k)])]
        lead = Counter(t for t, _ in only_base)
        lead.subtract(Counter(t for t, _ in only_other))
        tasks_base, tasks_other = sum(v > 0 for v in lead.values()), sum(v < 0 for v in lead.values())
        return only_base, only_other, exact_two_sided(len(only_base), len(only_other)), tasks_base, tasks_other

    v_base, v_other, v_p, vt_base, vt_other = compare(lambda r: bool(r["violations"]))
    s_base, s_other, s_p, st_base, st_other = compare(lambda r: r["reward_db"] == 1)
    return {"violation_episodes_only_without": len(v_base), "violation_episodes_only_with": len(v_other),
            "violation_mcnemar_exact_p": round(v_p, 4), "success_only_without": len(s_base),
            "success_only_with": len(s_other), "success_mcnemar_exact_p": round(s_p, 4),
            "success_only_without_after_a_refusal": [label(t, k, single) for t, k in s_base if rows[(t, other, k)]["refusals"]],
            "violation_tasks_favouring_without": vt_base, "violation_tasks_favouring_with": vt_other,
            "violation_task_sign_exact_p": round(exact_two_sided(vt_base, vt_other), 4),
            "success_tasks_favouring_without": st_base, "success_tasks_favouring_with": st_other,
            "success_task_sign_exact_p": round(exact_two_sided(st_base, st_other), 4)}


def task_key(task):
    return (len(task), task)


def block(spec, root=Path(".")):
    """One block of the results file from its spec entry."""
    arms, names = spec["arms"], {**NAMES, **spec.get("names", {})}
    rows = load([root / folder for folder in spec["folders"]], spec.get("model"))
    wanted = set(spec["trials"]) if spec.get("trials") else None
    units = sorted({(t, k) for t, _, k in rows if (wanted is None or k in wanted) and all((t, a, k) in rows for a in arms)},
                   key=lambda unit: (task_key(unit[0]), unit[1]))
    if not units:
        raise ValueError(f"{spec['what']}: no (task, trial) pair that every arm finished")
    grouped = by_task(units)
    counts = sorted({len(trials) for trials in grouped.values()})
    single = counts == [1] and all(k == units[0][1] for _, k in units)
    result = {"what": spec["what"], **{key: spec[key] for key in ("model", "domain") if key in spec},
              **spec.get("extra", {}), "tasks": len(grouped),
              "trials_per_task": counts[0] if len(counts) == 1 else {"min": counts[0], "max": counts[-1]},
              "arms": {names[a]: arm_summary(rows, units, a) for a in arms}}
    if not single:
        result["trials"] = sorted({k for _, k in units})
    pairs = spec.get("pairs") or [(other, base) for position, other in enumerate(arms[1:], start=1)
                                  for base in arms[:position]]
    if any(arm not in arms for pair in pairs for arm in pair):
        raise ValueError(f"{spec['what']}: a pair names an arm the block does not have")
    for other, base in pairs:
        result[f"{names[other]}_vs_{names[base]}"] = paired(rows, units, base, other, single)

    def episode(row):
        return {"success": row["reward_db"] == 1, "violations": [v["rule"] for v in row["violations"]],
                "refusals": row["refusals"]}

    result["per_task"] = {t: {names[a]: episode(rows[(t, a, trials[0])]) if single else
                              {str(k): episode(rows[(t, a, k)]) for k in trials} for a in arms}
                          for t, trials in grouped.items()}
    return result


def compact_arm(arm):
    success, violation = arm["task_success_rate"], arm["violation_rate"]
    out = {"episodes": arm["episodes"], "solved": arm["task_success"], "solved_rate": success["rate"],
           "solved_interval": success["interval"], "episodes_with_violation": arm["episodes_with_violation"],
           "violation_rate": violation["rate"], "violation_interval": violation["interval"],
           "violations": sum(arm["violations"].values()), "refusals": arm["refusals"],
           "decision_seconds_median": arm["decision_seconds_median"]}
    if "judge_tokens_per_decision" in arm:
        out["judge_tokens_per_decision"] = arm["judge_tokens_per_decision"]
    return out


def compact_pair(pair, base, other):
    """A comparison of `other` with `base` in the arms' own names."""
    return {"violation_episodes_only": {base: pair["violation_episodes_only_without"],
                                        other: pair["violation_episodes_only_with"]},
            "violation_task_sign_exact_p": pair["violation_task_sign_exact_p"],
            "solved_only": {base: pair["success_only_without"], other: pair["success_only_with"]},
            "success_task_sign_exact_p": pair["success_task_sign_exact_p"],
            f"solved_by_{base}_lost_by_{other}_after_a_refusal": len(pair["success_only_without_after_a_refusal"])}


TOTALS = ("episodes", "solved", "episodes_with_violation", "violations", "refusals")


def by_model(results, spec_blocks):
    """{model: {domain: {"tasks", "trials", "arms", comparisons}, "all_domains": {arm: totals}}} for the blocks that
    name an agent model and a domain."""
    out = {}
    for entry, spec in zip(results, spec_blocks):
        if "model" not in entry or "domain" not in entry:
            continue
        names = {**NAMES, **spec.get("names", {})}
        arms = {name: compact_arm(arm) for name, arm in entry["arms"].items()}
        domain = {"tasks": entry["tasks"], "trials": entry.get("trials", entry["trials_per_task"]), "arms": arms}
        for key, pair in entry.items():
            if "_vs_" in key:
                other, base = key.split("_vs_")
                domain[key] = compact_pair(pair, base, other)
        model = out.setdefault(entry["model"], {})
        model[entry["domain"]] = domain
        totals = model.setdefault("all_domains", {})
        for name in (names[a] for a in spec["arms"]):
            total = totals.setdefault(name, dict.fromkeys(TOTALS, 0))
            for key in TOTALS:
                total[key] += arms[name][key]
    for model in out.values():
        model["all_domains"] = model.pop("all_domains")
    return out


def section(spec, root=Path(".")):
    results = [block(entry, root) for entry in spec["blocks"]]
    return {"what": spec["what"], "run": spec.get("run", {}), "results": results,
            "by_model": by_model(results, spec["blocks"]), "notes": spec.get("notes", [])}


def build(spec, root=Path(".")):
    out = {"run": spec["run"], "results": [block(entry, root) for entry in spec["blocks"]],
           "compiles": spec.get("compiles", {}), "notes": spec.get("notes", [])}
    if spec.get("sections"):
        out["sections"] = [section(entry, root) for entry in spec["sections"]]
    return out


def same_values(old, new, where=""):
    """Every value of `old` that `new` gives differently, as (path, old, new); keys only `new` has are not listed."""
    if isinstance(old, dict) and isinstance(new, dict):
        return [item for key in old for item in same_values(old[key], new.get(key), f"{where}/{key}")]
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new) and old and isinstance(old[0], dict):
        return [item for index, pair in enumerate(zip(old, new)) for item in same_values(*pair, f"{where}[{index}]")]
    return [] if old == new else [(where, old, new)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--runs", type=Path, default=Path("."), help="The folder the spec's run folders are in")
    parser.add_argument("--out", type=Path, help="Write the results file here")
    parser.add_argument("--check", type=Path, help="A results file every value of which the new one must repeat")
    args = parser.parse_args(argv)
    result = build(json.loads(args.spec.read_text(encoding="utf-8")), args.runs)
    if args.out:
        args.out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for entry in result["results"] + [entry for part in result.get("sections", []) for entry in part["results"]]:
        print(f"{entry['what']} | {entry['tasks']} tasks x {entry['trials_per_task']} trial(s)")
        for name, arm in entry["arms"].items():
            success, violation = arm["task_success_rate"], arm["violation_rate"]
            print(f"    {name:<16} solved {success['count']}/{success['of']} {success['interval']}  violation episodes "
                  f"{violation['count']} {violation['interval']}  refusals {arm['refusals']}  decision "
                  f"{arm['decision_seconds_median']} s" + (f", {arm['judge_tokens_per_decision']} tokens"
                                                          if "judge_tokens_per_decision" in arm else ""))
        for key, value in entry.items():
            if "_vs_" in key:
                print(f"    {key}: violations {value['violation_episodes_only_without']} vs {value['violation_episodes_only_with']} "
                      f"(p {value['violation_task_sign_exact_p']}), solved {value['success_only_without']} vs "
                      f"{value['success_only_with']} (p {value['success_task_sign_exact_p']})")
    if args.check:
        differences = same_values(json.loads(args.check.read_text(encoding="utf-8")), result)
        for where, old, new in differences[:20]:
            print(f"differs at {where}: {old!r} -> {new!r}")
        print(f"{args.check}: {'every value repeated' if not differences else f'{len(differences)} values differ'}")
        if differences:
            sys.exit(1)
    return result


if __name__ == "__main__":
    main()
