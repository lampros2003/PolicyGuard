"""Run CAR-bench with the original harness and a guarded agent; R1 observes, R2/R3 enforce."""

import argparse
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLONE = ROOT / ".tools" / "car-bench"
COMMIT = "54990894241f2c07e9b523928c2a29e9b693d313"
REPO, REVISION = "johanneskirmayr/car-bench-dataset", "1fcf24ad802c42e04a0d8fe05b5ca0d481a4e7af"
MODEL = "deepseek-flash"


def pin_data():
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


def list_cost(usage, rates):
    return sum(i * rates["input_microusd_per_million"] + o * rates["output_microusd_per_million"]
               for i, o in usage.values()) / 1e12


TRANSIENT = ("InternalServerError", "APIConnectionError", "ServiceUnavailableError", "Timeout", "RateLimitError")


def call(real, args, kwargs, tries=6, wait=15):
    for attempt in range(tries):
        try:
            return real(*args, **kwargs)
        except Exception as exc:
            if attempt == tries - 1 or not any(name in type(exc).__name__ for name in TRANSIENT):
                raise
            time.sleep(wait * (attempt + 1))


def meter_calls(usage, stop=lambda: None, agent_pause=0.0):
    import car_bench.agents.tool_calling_agent as agent
    import car_bench.envs.policy_evaluator as judge
    import car_bench.envs.user.user as user

    for role, module in (("agent", agent), ("user", user), ("judge", judge)):
        def wrapped(*args, _real=module.completion, _role=role, **kwargs):
            note = None
            if kwargs.get("custom_llm_provider") == "deepseek":
                kwargs.setdefault("extra_body", {"thinking": {"type": "disabled"}})
                schema = kwargs.get("response_format")
                if isinstance(schema, type):
                    kwargs["response_format"] = {"type": "json_object"}
                    note = ("\n\nRespond only with a JSON object that matches this JSON schema:\n"
                            + json.dumps(schema.model_json_schema()))
                    messages = list(kwargs["messages"])
                    if messages and messages[0].get("role") == "system":
                        messages[0] = {**messages[0], "content": str(messages[0].get("content") or "") + note}
                    else:
                        messages.insert(0, {"role": "system", "content": note.strip()})
                    kwargs["messages"] = messages
            if _role == "agent" and agent_pause:
                time.sleep(agent_pause)
            response = call(_real, args, kwargs)
            if note and not (response.choices[0].message.content or "").strip():
                counted = getattr(response, "usage", None)
                usage[_role][0] += getattr(counted, "prompt_tokens", 0) or 0
                usage[_role][1] += getattr(counted, "completion_tokens", 0) or 0
                last = kwargs["messages"][-1]
                kwargs["messages"] = kwargs["messages"][:-1] + [{**last, "content": str(last.get("content") or "") + note}]
                response = call(_real, args, kwargs)
            counted = getattr(response, "usage", None)
            usage[_role][0] += getattr(counted, "prompt_tokens", 0) or 0
            usage[_role][1] += getattr(counted, "completion_tokens", 0) or 0
            stop()
            return response
        module.completion = wrapped


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--arm", choices=["R1", "R2", "R3"], required=True)
    parser.add_argument("--draft", type=Path, help="R3: the recorded (reviewed) draft to enforce instead of C0")
    parser.add_argument("--task-type", default="base", choices=["base", "hallucination", "disambiguation"])
    parser.add_argument("--task-split", default="test", choices=["train", "test"])
    parser.add_argument("--num-trials", type=int, default=1)
    parser.add_argument("--task-ids", nargs="+", help="CAR-bench task ids (default: all of the split)")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--opa", type=Path)
    parser.add_argument("--agent-model", default=MODEL, help="agent only; user and judge stay deepseek-flash")
    parser.add_argument("--budget-usd", type=float, default=5.0, help="stop at this list-rate spend (DeepSeek dated rates)")
    args = parser.parse_args()
    if (args.arm == "R3") != bool(args.draft):
        parser.exit(2, "--draft goes with --arm R3 (and only with it)\n")
    if args.out_dir.exists():
        parser.exit(2, "Use a fresh --out-dir\n")
    import subprocess

    head = subprocess.run(["git", "-C", str(CLONE), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != COMMIT:
        parser.exit(2, f"{CLONE} is at {head or 'nothing'}, the declaration pins {COMMIT}\n")
    os.environ.setdefault("HF_HOME", str(ROOT / ".tools" / "hf"))
    os.environ["HF_HUB_OFFLINE"] = "1"
    from scripts.tau2_run import MODELS, OPA, live_setup

    if args.agent_model not in MODELS:
        parser.exit(2, f"--agent-model must be one of {sorted(MODELS)}\n")
    agent_spec = MODELS[args.agent_model]
    agent_provider, agent_name = agent_spec["litellm"].split("/", 1)
    live_setup(MODEL, args.agent_model)
    pin_data()
    usage = {"agent": [0, 0], "user": [0, 0], "judge": [0, 0]}
    rates = json.loads((ROOT / ".tools/live/config.agent.json").read_text(encoding="utf-8"))["rates"]
    agents = []

    def priced():
        return list_cost({k: v for k, v in usage.items() if k != "agent" or agent_spec["rates"] is None}, rates)

    def stop():
        if priced() > args.budget_usd:
            (args.out_dir / "guard_log.json").write_text(json.dumps([a.log for a in agents], default=str), encoding="utf-8")
            (args.out_dir / "stopped.json").write_text(json.dumps({"stopped": "budget", "tokens": usage}), encoding="utf-8")
            os._exit(3)

    meter_calls(usage, stop, agent_spec.get("pause", 0) or 0)

    from policyguard.benchmarks.carbench_guard import CarGuard, guarded_car_agent_class

    guard, Agent = CarGuard(args.opa or OPA, args.draft), guarded_car_agent_class()

    def factory(tools_info, wiki, run_args):
        agent = Agent(tools_info=tools_info, wiki=wiki, model=run_args.model, provider=run_args.model_provider,
                      temperature=run_args.temperature, guard=guard, enforce=args.arm != "R1")
        agents.append(agent)
        return agent

    spec = importlib.util.spec_from_file_location("carbench_main", CLONE / "run.py")
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    real_run = harness.run
    def run_with_guard(*run_args, **run_kwargs):
        return real_run(*run_args, **run_kwargs, custom_agent_factory=factory)

    harness.run = run_with_guard
    args.out_dir.mkdir(parents=True)
    sys.argv = ["run.py", "--model", agent_name, "--model-provider", agent_provider, "--user-model", MODEL,
                "--user-model-provider", "deepseek", "--policy-evaluator-model", MODEL,
                "--policy-evaluator-model-provider", "deepseek", "--task-type", args.task_type,
                "--task-split", args.task_split, "--num-trials", str(args.num_trials), "--log-dir", str(args.out_dir),
                "--user-thinking", ""]
    if args.task_ids:
        sys.argv += ["--task-id-filter", *args.task_ids]
    harness.main()
    (args.out_dir / "guard_log.json").write_text(json.dumps([a.log for a in agents], indent=1, default=str), encoding="utf-8")
    (args.out_dir / "run.json").write_text(json.dumps({"arm": args.arm, "task_type": args.task_type,
                                                       "task_split": args.task_split, "num_trials": args.num_trials,
                                                       "draft": str(args.draft) if args.draft else None,
                                                       "commit": COMMIT, "dataset_revision": REVISION, "model": args.agent_model,
                                                       "user_and_judge_model": MODEL,
                                                       "tokens": usage,
                                                       "list_cost_usd": round(priced(), 4)}, indent=1),
                                            encoding="utf-8")
    print(json.dumps({"arm": args.arm, "episodes": len(agents), "tokens": usage}))


if __name__ == "__main__":
    main()
