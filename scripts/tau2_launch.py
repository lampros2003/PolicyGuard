"""Run every task of τ²-bench domain splits in chosen arms for one trial number, over several processes.

    python -m scripts.tau2_launch --domain airline --arms R1,R3 --draft docs/tau2_compiled/airline --trial 2 \
        --processes 4 --model nemotron-super --user-model nemotron-super --out runs/airline-t2

Each process is one `scripts.tau2_pilot` run over a chunk of one split, writing into its own chunk folder in `--out`
(`<split>-t<trial>-<n>`, with its log beside it); at most `--processes` run at a time. The launch can be repeated with
the same `--out`: an episode already recorded there without an error, for the same task, arm and trial, is not run
again, so a launch that was stopped or lost episodes to errors is finished by starting it once more. `--dry-run`
prints the plan and starts nothing. `scripts.tau2_results` builds the results file from the folders.
"""

import argparse
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path

from scripts.tau2_run import GUARD_MODELS, MODEL, MODELS, ROOT


def recorded(out):
    """{(task, arm, trial)} of the episodes recorded in the chunk folders of `out` without an error."""
    done = set()
    for path in sorted(Path(out).glob("*/rows.jsonl")):
        for row in (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()):
            if not row.get("error"):
                done.add((str(row["task"]), row["arm"], row.get("trial", 1)))
    return done


def plan(splits, arms, trial, processes, done=frozenset()):
    """The chunks to run as (split, arms, task ids): the episodes of `splits` ({split: [task ids]}) not yet in `done`,
    tasks that miss the same arms grouped together, cut into chunks so that the work spreads over `processes`."""
    pending = [(split, tuple(a for a in arms if (task, a, trial) not in done), task)
               for split, tasks in splits.items() for task in tasks]
    pending = [item for item in pending if item[1]]
    if not pending:
        return []
    size = math.ceil(len(pending) / processes)
    groups = {}
    for split, missing, task in pending:
        groups.setdefault((split, missing), []).append(task)
    chunks = []
    for (split, missing), tasks in groups.items():
        count = math.ceil(len(tasks) / size)
        chunks += [(split, list(missing), tasks[k::count]) for k in range(count)]
    return chunks


def folder_for(out, split, trial, index):
    name = f"{split}-t{trial}-{index}"
    attempt = 1
    while (out / name).exists() or (out / f"{name}.log").exists():
        attempt += 1
        name = f"{split}-t{trial}-{index}r{attempt}"
    return out / name


def command(args, split, arms, tasks, folder):
    return [sys.executable, "-m", "scripts.tau2_pilot", "--domain", args.domain, "--split", split,
            "--tasks", ",".join(tasks), "--arms", ",".join(arms), "--trials", "1", "--first-trial", str(args.trial),
            "--model", args.model, "--user-model", args.user_model,
            "--retry-connection-errors", str(args.retry_connection_errors), "--out-dir", str(folder),
            *(["--draft", str(args.draft)] if args.draft else []),
            *(["--customer-reasons", str(args.customer_reasons)] if getattr(args, "customer_reasons", None) else []),
            *(["--judge-model", args.judge_model] if args.judge_model else []),
            *(["--guard-model", args.guard_model] if args.guard_model else []),
            *(["--stop-after-errors", str(args.stop_after_errors)] if args.stop_after_errors else []),
            *(["--spend-ledger", str(args.spend_ledger)] if getattr(args, "spend_ledger", None) else []),
            *(["--spend-cap-usd", str(args.spend_cap_usd)] if getattr(args, "spend_cap_usd", None) is not None else []),
            *(["--label-prefix", args.label_prefix] if getattr(args, "label_prefix", "") else [])]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--splits", default="train,test", help="comma-separated task splits (telecom: small)")
    parser.add_argument("--arms", default="R1,R3")
    parser.add_argument("--trial", type=int, default=1, help="the trial number; it also sets the simulation seed")
    parser.add_argument("--processes", type=int, default=4)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--draft", type=Path, help="R3/R3b/R4: a recorded draft or a compiled bundle folder")
    parser.add_argument("--customer-reasons", type=Path, help="Retail R3 source-checked bundle: trusted choice fixture")
    parser.add_argument("--judge-model", choices=sorted(MODELS))
    parser.add_argument("--guard-model", choices=sorted(GUARD_MODELS))
    parser.add_argument("--model", choices=sorted(MODELS), default=MODEL)
    parser.add_argument("--user-model", choices=sorted(MODELS), default=MODEL)
    parser.add_argument("--retry-connection-errors", type=int, default=5)
    parser.add_argument("--stop-after-errors", type=int, default=0,
                        help="each process stops when this many episodes in a row are lost to connection or rate-limit "
                             "errors; launching again runs what is left")
    parser.add_argument("--spend-ledger", type=Path, help="models reached through the Claude Code command line "
                        "(agent, user or judge): the ledger their cost goes to")
    parser.add_argument("--spend-cap-usd", type=float, help="start no chunk, and no episode, once the ledger's total "
                        "reaches this")
    parser.add_argument("--label-prefix", default="", help="the spend ledger's entries go under this prefix, and the cap "
                        "is on their total")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    arms = args.arms.split(",")
    if {"R3", "R3b", "R4"} & set(arms) and not args.draft:
        parser.exit(2, "R3, R3b and R4 need --draft\n")
    if "R6" in arms and not args.guard_model:
        parser.exit(2, "R6 needs --guard-model\n")
    if args.processes < 1:
        parser.exit(2, "--processes must be at least 1\n")
    from tau2.registry import registry
    known = registry.get_task_splits_loader(args.domain)()
    names = args.splits.split(",")
    if set(names) - set(known):
        parser.exit(2, f"Unknown split(s) {sorted(set(names) - set(known))}: {args.domain} has {', '.join(sorted(known))}\n")
    chunks = plan({name: list(known[name]) for name in names}, arms, args.trial, args.processes, recorded(args.out))
    print(f"{sum(len(tasks) * len(a) for _, a, tasks in chunks)} episodes to run in {len(chunks)} chunks", flush=True)
    if args.dry_run:
        for split, chunk_arms, tasks in chunks:
            print(f"  {split} {','.join(chunk_arms)}: {','.join(tasks)}")
        return chunks
    args.out.mkdir(parents=True, exist_ok=True)
    ledger = None
    if args.spend_ledger and args.spend_cap_usd is not None:
        from policyguard.benchmarks.claude_code import Ledger
        ledger = Ledger(args.spend_ledger, args.spend_cap_usd, prefix=args.label_prefix)
    waiting, running = list(enumerate(chunks)), []
    while waiting or running:
        if waiting and ledger and ledger.exhausted():
            print(f"spend cap reached (${ledger.spent():.2f}): {len(waiting)} chunks not started", flush=True)
            waiting = []
        while waiting and len(running) < args.processes:
            index, (split, chunk_arms, tasks) = waiting.pop(0)
            folder = folder_for(args.out, split, args.trial, index)
            log = (args.out / f"{folder.name}.log").open("w", encoding="utf-8")
            running.append((subprocess.Popen(command(args, split, chunk_arms, tasks, folder), stdout=log,
                                             stderr=subprocess.STDOUT, cwd=ROOT, env=os.environ), log, folder.name))
        time.sleep(2)
        for item in [item for item in running if item[0].poll() is not None]:
            running.remove(item)
            item[1].close()
            print(f"{item[2]} finished with exit code {item[0].returncode}", flush=True)
    left = plan({name: list(known[name]) for name in names}, arms, args.trial, args.processes, recorded(args.out))
    print(f"episodes still missing: {sum(len(tasks) * len(a) for _, a, tasks in left)}", flush=True)
    return chunks


if __name__ == "__main__":
    main()
