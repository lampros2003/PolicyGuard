"""Replay CAR-bench train reference actions against a draft without model calls."""

import argparse
import json
from collections import Counter
from pathlib import Path

from policyguard.benchmarks.carbench_replay import replay


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--task-type", default="base")
    parser.add_argument("--draft", type=Path, help="a recorded draft instead of C0 (e.g. a compiler draft)")
    parser.add_argument("--scoped", action="store_true", help="evaluation only: the reference interpreter with scoped "
                        "quarantine (a flagged clause blocks only its own tools); OPA refuses such a draft whole")
    args = parser.parse_args()
    from policyguard.benchmarks.carbench_guard import CarGuard
    from scripts.tau2_run import OPA

    guard = CarGuard(OPA, args.draft)
    if args.scoped:
        from policyguard.reference import evaluate_reference
        guard.evaluate = lambda tool, facts: evaluate_reference(guard.draft, guard.source, tool, facts)
    rows, tasks = replay(guard, args.task_type)
    kinds = Counter(d["kind"] for *_, d in rows)
    blocked = [(task, tool, d["rules"]) for task, tool, _, d in rows if d["kind"] == "BLOCK"]
    print(json.dumps({"tasks": tasks, "guarded_decisions": dict(kinds), "blocked": blocked}, indent=1))


if __name__ == "__main__":
    main()
