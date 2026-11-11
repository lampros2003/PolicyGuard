"""Replay CAR-bench train reference actions against a draft without model calls."""

import argparse
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path

from scripts.carbench_run import CLONE, ROOT, pin_data


def replay(guard, task_type="base"):
    os.environ.setdefault("HF_HOME", str(ROOT / ".tools" / "hf"))
    os.environ["HF_HUB_OFFLINE"] = "1"
    pin_data()
    spec = importlib.util.spec_from_file_location("carbench_main", CLONE / "run.py")
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    from car_bench.envs import get_env
    from car_bench.envs.car_voice_assistant.context.dynamic_context_state import context_state
    from car_bench.envs.car_voice_assistant.mock_data import car_va_data_manager
    from car_bench.envs.policy_evaluator import policy_errors_during_runtime
    from car_bench.envs.tool_execution_error_evaluator import tool_execution_errors_during_runtime

    car_va_data_manager.initialize()
    env = get_env("car_voice_assistant", user_strategy="llm", user_model="x", user_provider="x",
                  policy_evaluator_strategy="llm", policy_evaluator_model="x", policy_evaluator_provider="x",
                  task_type=task_type, task_split="train")
    rows = []
    for idx, task in enumerate(env.tasks):
        tokens = harness._init_context_state(env, idx)
        policy_errors_during_runtime.set([])
        tool_execution_errors_during_runtime.set([])
        messages = [{"role": "user", "content": "(reference replay)"}]
        batches = []
        for action in task.actions:
            if batches and not action.name.startswith("get_") and not batches[-1][-1].name.startswith("get_"):
                batches[-1].append(action)
            else:
                batches.append([action])
        for b, batch in enumerate(batches):
            calls = [{"id": f"k{b}-{n}", "type": "function", "function": {"name": a.name, "arguments": json.dumps(a.kwargs)}}
                     for n, a in enumerate(batch)]
            for call, decision in guard.decide_batch(calls, messages, context_state.get()):
                rows.append((task.task_id, call["function"]["name"], json.loads(call["function"]["arguments"]), decision))
            messages.append({"role": "assistant", "content": None, "tool_calls": calls})
            for action in batch:
                if action.name in env.tools_map:
                    env.tools_map[action.name].invoke(data=env.data, **action.kwargs)
        harness._reset_context_state(*tokens)
    return rows, len(env.tasks)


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
