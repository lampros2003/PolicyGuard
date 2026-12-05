"""Run paired tau2 R1/R2 task trials on the declared train split."""

import argparse
import json
import os
import re
from pathlib import Path

from scripts.tau2_run import (GUARD_MODELS, MODEL, MODELS, ROOT, claude_backed, config_rates, episode_name, live_setup,
                              model_rates, run_task, usage_cost)

from evaluation import tau2_airline_violations, tau2_banking_violations, tau2_retail_violations, tau2_telecom_violations

CONNECTION = re.compile(r"getaddrinfo|Connection|connect|Timeout|timed out|ServiceUnavailable|InternalServerError|"
                        r"Overloaded|RateLimit|HTTP Error (429|5\d\d)", re.IGNORECASE)
COUNTERS = {"retail": tau2_retail_violations.count_violations, "airline": tau2_airline_violations.count_violations,
            "telecom": tau2_telecom_violations.count_violations,
            "banking_knowledge": tau2_banking_violations.count_violations}
BY_TASK = {"telecom", "banking_knowledge", "fraudbench"}


def _fraudbench_count(messages, task):
    from scripts.fraudbench import load_db
    env = tau2_banking_violations.environment_for(task, db=load_db())
    return tau2_banking_violations.count_violations(messages, task, env=env, version=2)


COUNTERS["fraudbench"] = _fraudbench_count


def lost_in_a_row(rows):
    """How many of the last rows, one after another, were lost to a connection or rate-limit error."""
    count = 0
    for row in reversed(rows):
        if not (row.get("error") and CONNECTION.search(row["error"])):
            break
        count += 1
    return count


def claude_sides(agent):
    """What the parts played through the Claude Code command line (agent, user, judge; see `run_task`) report of the
    episode: each one's cost as the command line reports it, and for the agent and the user their turns, the text
    written beside tool calls (not sent on) and the rate-limit states seen; the judge its number of calls."""
    found = {}
    for side, part in (getattr(agent, "claude", None) or {}).items():
        found[side] = {"backend": "claude-code", "model": part.model, "effort": part.effort,
                       "cost_usd": round(part.cost_usd, 6)}
        if side == "judge":
            found[side]["calls"] = part.calls
        else:
            found[side].update(turns=part.turns, dropped_text=part.dropped, rate_limits=part.limits[-3:])
    return found


def _median(values):
    return round(sorted(values)[len(values) // 2], 4) if values else None


def summarize(rows):
    by_arm, seen = {}, sorted({v["rule"] for r in rows for v in r["violations"]})
    for arm in sorted({row["arm"] for row in rows}):
        mine = [row for row in rows if row["arm"] == arm]
        by_arm[arm] = {
            "episodes": len(mine),
            "reward_db_mean": round(sum(r["reward_db"] for r in mine) / len(mine), 3) if mine else None,
            "reward_db_successes": f"{sum(r['reward_db'] == 1 for r in mine)}/{len(mine)}",
            "episodes_with_violation": f"{sum(bool(r['violations']) for r in mine)}/{len(mine)}",
            "violations_by_rule": {rule: sum(v["rule"] == rule for r in mine for v in r["violations"])
                                   for rule in seen},
            "executed_writes": sum(r["executed_writes"] for r in mine),
            "enforced_refusals": sum(r["refusals"] for r in mine),
            "decision_seconds_median": _median([e["seconds"] for r in mine for e in r.get("guard_log", []) if "seconds" in e]),
            "cost_microusd": sum(sum(r["cost_microusd"].values()) for r in mine),
        }
    pairs = {(r["task"], r["trial"]): {} for r in rows}
    for r in rows:
        pairs[(r["task"], r["trial"])][r["arm"]] = r
    for arm in ("R2", "R3", "R3b", "R4", "R5", "R6"):
        complete = [p for p in pairs.values() if {"R1", arm} <= set(p)]
        if complete:
            by_arm[f"overblocked_pairs_{arm}"] = f"{sum(p[arm]['refusals'] > 0 and p[arm]['reward_db'] < 1 and p['R1']['reward_db'] == 1 and not p['R1']['violations'] for p in complete)}/{len(complete)}"
    return by_arm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", choices=sorted(COUNTERS), default="retail")
    parser.add_argument("--tasks", required=True, help="comma-separated ids, or 'all' for the whole split")
    parser.add_argument("--split", default="train", help="a task split of the domain: train or test; telecom also small "
                        "(its own 20 tasks); test only for a declared sealed run (see STATUS)")
    parser.add_argument("--retry-connection-errors", type=int, default=0,
                        help="re-run up to N episodes lost to connection failures once, at the end")
    parser.add_argument("--stop-after-errors", type=int, default=0,
                        help="stop when this many episodes in a row are lost to connection or rate-limit errors, so "
                             "that an outage of the model's endpoint does not use up the tasks (0: never stop)")
    parser.add_argument("--tasks-file", type=Path, help="JSON list of tau2 tasks to use instead of the train split")
    parser.add_argument("--arms", default="R1,R2", help="R3 or R4 enforces --draft instead of C0, R3b the same with a "
                        "bare refusal that gives no rule or reason; R5 has a model judge each write call against the "
                        "policy text, with no compiled rules; R6 has --guard-model rate it")
    parser.add_argument("--judge-model", choices=sorted(MODELS), help="the model that judges in arm R5 (default: --model)")
    parser.add_argument("--guard-model", choices=sorted(GUARD_MODELS),
                        help="R6: a guardrail model given the policy text as its custom policy rates each write call")
    parser.add_argument("--draft", type=Path, help="For R3 and R3b: a recorded draft file, or the bundle folder of a compile")
    parser.add_argument("--customer-reasons", type=Path,
                        help="Retail R3 source-checked bundle: trusted task-to-order-to-reason JSON fixture; "
                             "never inferred from agent calls")
    parser.add_argument("--trials", type=int, default=2)
    parser.add_argument("--first-trial", type=int, default=1, help="Run trials first..first+trials-1 (parallel processes)")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--budget-microusd", type=int, help="stop when this process has spent this much (default: $2.50, "
                        "or the spend cap when a model is reached through the Claude Code command line)")
    parser.add_argument("--spend-ledger", type=Path, help="the spend ledger of the agent, user or judge models reached "
                        "through the Claude Code command line: each of their turns' cost is appended there")
    parser.add_argument("--spend-cap-usd", type=float, help="start no episode once the spend ledger's total reaches this "
                        "(with --label-prefix: the total of the entries under that prefix)")
    parser.add_argument("--label-prefix", default="", help="put the spend ledger's entries of this run under "
                        "<prefix>/<domain>/<episode>, and cap their total, not the ledger's, at --spend-cap-usd")
    parser.add_argument("--per-episode-reserve", type=int, default=60_000, help="Stop if the next episode could exceed the budget")
    parser.add_argument("--max-steps", type=int, default=100, help="declaration F: 50, FraudBench's own setting")
    parser.add_argument("--model", choices=sorted(MODELS), default=MODEL, help="agent model")
    parser.add_argument("--user-model", choices=sorted(MODELS), default=MODEL, help="the model that plays the user")
    args = parser.parse_args()
    if args.out_dir.exists():
        parser.exit(2, "Use a fresh --out-dir\n")
    ledger = None
    claude = [m for m in (args.model, args.user_model, args.judge_model) if m and claude_backed(m)]
    if claude:
        if not args.spend_ledger or args.spend_cap_usd is None:
            parser.exit(2, f"{claude[0]} needs --spend-ledger and --spend-cap-usd\n")
        from policyguard.benchmarks.claude_code import Ledger
        ledger = Ledger(args.spend_ledger, args.spend_cap_usd, prefix=args.label_prefix)
    if args.budget_microusd is None:
        args.budget_microusd = round(args.spend_cap_usd * 1_000_000) if ledger else 2_500_000
    live_setup(args.model, *([args.judge_model] if args.judge_model else []), user=args.user_model)
    if args.guard_model and not os.environ.get(GUARD_MODELS[args.guard_model]["key"]):
        parser.exit(2, f"{GUARD_MODELS[args.guard_model]['key']} is not set (needed for {args.guard_model})\n")
    from tau2.registry import registry
    wanted = args.tasks.split(",") if args.tasks != "all" else None
    if args.tasks_file:
        from tau2.data_model.tasks import Task
        tasks = {item["id"]: Task.model_validate(item) for item in json.loads(args.tasks_file.read_text(encoding="utf-8"))}
        wanted = wanted or list(tasks)
        if set(wanted) - set(tasks):
            parser.exit(2, f"Tasks not in {args.tasks_file}\n")
    else:
        if args.domain == "fraudbench":
            from scripts.fraudbench import load_tasks
            tasks = load_tasks()
            split = list(tasks)
        elif args.domain == "banking_knowledge":
            tasks = {task.id: task for task in registry.get_tasks_loader(args.domain)()}
            split = list(tasks)
        else:
            splits = registry.get_task_splits_loader(args.domain)()
            if args.split not in splits:
                parser.exit(2, f"No split {args.split!r} in {args.domain}: choose one of {', '.join(sorted(splits))}\n")
            from policyguard.benchmarks.tau2_replay import benchmark_tasks
            tasks = {task.id: task for task in benchmark_tasks(args.domain, args.split)}
            split = list(tasks)
        wanted = wanted or list(split)
        if set(wanted) - set(split):
            parser.exit(2, f"Tasks not in the {args.split} split\n")
    args.out_dir.mkdir(parents=True)
    db = (json.loads((ROOT / f".tools/tau2-bench/data/tau2/domains/{args.domain}/db.json").read_text(encoding="utf-8"))
          if args.domain not in BY_TASK else None)
    configured = config_rates()
    rates, user_rates = model_rates(args.model, configured), model_rates(args.user_model, configured)
    arms = args.arms.split(",")
    if {"R3", "R3b", "R4"} & set(arms) and not args.draft:
        parser.exit(2, "R3, R3b and R4 need --draft\n")
    if "R6" in arms and not args.guard_model:
        parser.exit(2, "R6 needs --guard-model\n")
    if args.domain == "retail" and args.draft is not None and "R3" in arms:
        from policyguard.benchmarks.retail_source import BUNDLE
        if args.draft.resolve() == BUNDLE.resolve() and not args.customer_reasons:
            parser.exit(2, "The source-checked retail bundle requires --customer-reasons\n")
    customer_reasons = None
    if args.customer_reasons:
        from policyguard.benchmarks.retail_source import BUNDLE, REASONS
        if args.domain != "retail" or "R3" not in arms or args.draft is None or args.draft.resolve() != BUNDLE.resolve():
            parser.exit(2, "--customer-reasons requires retail R3 and the source-checked retail bundle\n")
        customer_reasons = json.loads(args.customer_reasons.read_text(encoding="utf-8"))
        if not isinstance(customer_reasons, dict) or any(
            task_id not in customer_reasons or not isinstance(customer_reasons[task_id], dict) or
            not customer_reasons[task_id] or any(not isinstance(order, str) or reason not in REASONS
                                                for order, reason in customer_reasons[task_id].items())
            for task_id in wanted
        ):
            parser.exit(2, "Provide at least one valid order-to-reason selection for every selected task\n")
    jobs = [(trial, task_id, arm) for trial in range(args.first_trial, args.first_trial + args.trials) for task_id in wanted
            for arm in (arms if trial % 2 else arms[::-1])]
    rows, spent, outage = [], 0, False

    def run_one(trial, task_id, arm, retry=False):
        name = f"{episode_name(task_id)}-{arm}-t{trial}" + ("-retry" if retry else "")
        try:
            simulation, agent = run_task(tasks[task_id], arm, max_steps=args.max_steps, seed=300 + trial - 1,
                                          domain=args.domain, draft=args.draft, model=args.model,
                                          user_model=args.user_model, judge_model=args.judge_model,
                                          guard_model=args.guard_model, ledger=ledger,
                                          customer_reasons=customer_reasons[task_id] if customer_reasons and arm == "R3" else None,
                                          label="/".join(part for part in (args.label_prefix, args.domain, name) if part))
        except Exception as exc:
            row = {"task": task_id, "arm": arm, "trial": trial, "model": args.model, "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                   "reward_db": 0.0, "violations": [], "executed_writes": 0, "refusals": 0,
                   "cost_microusd": {"agent": 0, "user": 0}}
        else:
            (args.out_dir / f"{name}.sim.json").write_text(simulation.model_dump_json(indent=1), encoding="utf-8")
            counted = COUNTERS[args.domain](json.loads(simulation.model_dump_json())["messages"],
                                            tasks[task_id] if args.domain in BY_TASK else db)
            row = {"task": task_id, "arm": arm, "trial": trial, "model": args.model, "reward_db": simulation.reward_info.reward,
                   "termination": str(simulation.termination_reason), "messages": len(simulation.messages),
                   **usage_cost(simulation, rates, agent.hidden_usage, user_rates), **counted,
                   "refusals": sum(e["kind"] != "ALLOW" and e["enforced"] for e in agent.log),
                   "guard_log": agent.log}
            sides = claude_sides(agent)
            for side, found in sides.items():
                row["cost_microusd"][side] = round(found["cost_usd"] * 1_000_000)
            if sides:
                row["claude"] = sides
        if retry:
            row["retry_of_connection_error"] = True
        with (args.out_dir / "rows.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        print(name, row["reward_db"], [v["rule"] for v in row["violations"]], row["refusals"],
              sum(row["cost_microusd"].values()), row.get("error", ""), flush=True)
        return row

    for trial, task_id, arm in jobs:
        if spent + args.per_episode_reserve > args.budget_microusd:
            print(json.dumps({"stopped": "budget", "spent_microusd": spent, "remaining": len(jobs) - len(rows)}), flush=True)
            break
        if ledger and ledger.exhausted():
            print(json.dumps({"stopped": "spend cap", "ledger_usd": ledger.spent(), "remaining": len(jobs) - len(rows)}),
                  flush=True)
            outage = True
            break
        rows.append(run_one(trial, task_id, arm))
        spent += sum(rows[-1]["cost_microusd"].values())
        if args.stop_after_errors and lost_in_a_row(rows) >= args.stop_after_errors:
            print(json.dumps({"stopped": "connection errors", "in_a_row": lost_in_a_row(rows),
                              "remaining": len(jobs) - len(rows)}), flush=True)
            outage = True
            break
    for row in [r for r in rows if r.get("error") and CONNECTION.search(r["error"])][:args.retry_connection_errors]:
        if outage or spent + args.per_episode_reserve > args.budget_microusd or (ledger and ledger.exhausted()):
            break
        rows.append(run_one(row["trial"], row["task"], row["arm"], retry=True))
        spent += sum(rows[-1]["cost_microusd"].values())
    retried = {(r["task"], r["arm"], r["trial"]) for r in rows if r.get("retry_of_connection_error")}
    final = [r for r in rows if not (r.get("error") and not r.get("retry_of_connection_error")
                                     and (r["task"], r["arm"], r["trial"]) in retried)]
    summary = {"source": f"tau2-bench {args.domain} @b7ea9074, " + (str(args.tasks_file) if args.tasks_file else f"{args.split} split"),
               "reward": ("none here: FraudBench NL assertions, judged by scripts.fraudbench" if args.domain == "fraudbench"
                          else "tau2 ENV (database state) only"), "max_steps": args.max_steps,
               "mode": {"agent": f"LIVE {args.model}", "user": f"LIVE {args.user_model} simulator",
                        **({"judge": f"LIVE {args.judge_model}"} if args.judge_model else {})},
               "model": args.model, "rates": {"agent": rates["label"], "user": user_rates["label"]},
               "spent_microusd": spent, "arms": arms, "draft": str(args.draft) if args.draft else None, "summary": summarize(final)}
    (args.out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary["summary"], indent=1))


if __name__ == "__main__":
    main()
