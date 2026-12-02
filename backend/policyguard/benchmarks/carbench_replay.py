"""Replay CAR-bench train reference actions against a draft, without model calls."""

import importlib.util
import json
import os

from ..paths import TOOLS

CLONE = TOOLS / "car-bench"
COMMIT = "54990894241f2c07e9b523928c2a29e9b693d313"
REPO, REVISION = "johanneskirmayr/car-bench-dataset", "1fcf24ad802c42e04a0d8fe05b5ca0d481a4e7af"


def pin_data():
    """Serve CAR-bench's task files from the pinned dataset snapshot whatever revision the harness asks for."""
    import datasets
    import huggingface_hub

    snapshot = huggingface_hub.snapshot_download(repo_id=REPO, repo_type="dataset", revision=REVISION)
    real_snapshot, real_load = huggingface_hub.snapshot_download, datasets.load_dataset

    def snapshot_download(repo_id, **kwargs):
        return snapshot if repo_id == REPO else real_snapshot(repo_id=repo_id, **kwargs)

    def load_dataset(path, name=None, split=None, **kwargs):
        if path != REPO:
            return real_load(path, name, split=split, **kwargs)
        return real_load("json", data_files=f"{snapshot}/tasks/{name.removeprefix('tasks_')}_{split}.jsonl", split="train")

    huggingface_hub.snapshot_download, datasets.load_dataset = snapshot_download, load_dataset
    return snapshot


def replay(guard, task_type="base"):
    os.environ.setdefault("HF_HOME", str(TOOLS / "hf"))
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
