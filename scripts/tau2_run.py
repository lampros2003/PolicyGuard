"""Run tau2 tasks and save trajectories, rewards and model usage."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("TAU2_DATA_DIR", str(ROOT / ".tools" / "tau2-bench" / "data"))
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
FREE = {"label": "free-tier", "input_microusd_per_million": 0, "output_microusd_per_million": 0}
GPU = {"label": "self-hosted: GPU time billed separately", "input_microusd_per_million": 0, "output_microusd_per_million": 0}
CLAUDE = {"label": "Claude account: the cost the command line reports", "input_microusd_per_million": 0,
          "output_microusd_per_million": 0}
# Seconds to wait before each further try of a call the endpoint still refuses after litellm's own retries (a shared
# key with a rate limit): about 25 minutes in all before the episode is given up.
PATIENCE = (30, 60, 120, 240, 300, 300, 300, 300)
CONGESTION = re.compile(r"RateLimit|ServiceUnavailable|InternalServerError|Overloaded|Timeout|APIConnectionError|"
                        r"\b(429|500|502|503|504)\b")
MODELS = {
    "deepseek-flash": {"litellm": "deepseek/deepseek-flash", "base_url": "https://api.deepseek.com",
                       "key": "POLICYGUARD_API_KEY", "env": "DEEPSEEK_API_KEY", "rates": None, "attack_name": "DeepSeek",
                       "extra_body": {"thinking": {"type": "disabled"}}, "retries": 3, "pause": 0},
    "ministral-14b": {"litellm": "mistral/ministral-14b-2512", "base_url": "https://api.mistral.ai/v1",
                      "key": "MISTRAL_API_KEY", "env": "MISTRAL_API_KEY", "rates": FREE, "attack_name": "Mistral",
                      "extra_body": {}, "retries": 8, "pause": 2.5},
    "gemini-flash-lite": {"litellm": "gemini/gemini-3.5-flash-lite",
                     "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
                     "key": "GEMINI_API_KEY", "env": "GEMINI_API_KEY", "rates": FREE, "attack_name": "AI model developed by Google",
                     "extra_body": {}, "retries": 8, "pause": 4.5},
    "qwen3-8b": {"litellm": "openai/Qwen/Qwen3-8B", "base_url": os.environ.get("LOCAL_LLM_BASE_URL", ""), "local": True,
                 "key": "LOCAL_LLM_API_KEY", "env": "OPENAI_API_KEY", "rates": GPU, "attack_name": "Qwen",
                 "extra_body": {"chat_template_kwargs": {"enable_thinking": False}}, "retries": 3, "pause": 0},
    "nemotron-super": {"litellm": "nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b",
                       "base_url": "https://integrate.api.nvidia.com/v1", "key": "NVIDIA_API_KEY",
                       "env": "NVIDIA_NIM_API_KEY", "rates": FREE, "attack_name": "NVIDIA", "extra_body": {},
                       "retries": 8, "backoff": True, "patience": PATIENCE, "pause": 0},
    "kimi-k3.1-pro": {"litellm": "nvidia_nim/moonshotai/kimi-k3.1-pro",
                      "base_url": "https://integrate.api.nvidia.com/v1", "key": "NVIDIA_API_KEY",
                      "env": "NVIDIA_NIM_API_KEY", "rates": FREE, "attack_name": "Moonshot AI", "extra_body": {},
                      "retries": 20, "backoff": True, "patience": PATIENCE, "pause": 0},
    "mistral-large-4": {"litellm": "nvidia_nim/mistralai/mistral-large-4-1t-a52b",
                        "base_url": "https://integrate.api.nvidia.com/v1", "key": "NVIDIA_API_KEY",
                        "env": "NVIDIA_NIM_API_KEY", "rates": FREE, "attack_name": "Mistral", "extra_body": {},
                        "retries": 20, "backoff": True, "patience": PATIENCE, "pause": 0},
    "nemotron-ultra": {"litellm": "nvidia_nim/nvidia/nemotron-3-ultra-550b-a55b",
                       "base_url": "https://integrate.api.nvidia.com/v1", "key": "NVIDIA_API_KEY",
                       "env": "NVIDIA_NIM_API_KEY", "rates": FREE, "attack_name": "NVIDIA", "extra_body": {},
                       "retries": 8, "pause": 0},
    "nemotron-lightning": {"litellm": "nvidia_nim/nvidia/nemotron-3.5-lightning-30b-a3b",
                           "base_url": "https://integrate.api.nvidia.com/v1", "key": "NVIDIA_API_KEY",
                           "env": "NVIDIA_NIM_API_KEY", "rates": FREE, "attack_name": "NVIDIA", "extra_body": {},
                           "retries": 8, "pause": 0},
    # Through the account the `claude` command line is signed in to (see policyguard.benchmarks.tau2_claude); its cost
    # is the one the command line reports, logged to the spend ledger.
    "claude-sonnet": {"backend": "claude-code", "claude_model": "claude-sonnet-5-5", "effort": "medium",
                      "litellm": "claude-code/claude-sonnet-5-5", "base_url": "claude-code", "key": None, "env": None,
                      "rates": CLAUDE, "attack_name": "Anthropic", "extra_body": {}, "retries": 0, "pause": 0,
                      "episode_budget_usd": 3.0},
    "claude-haiku": {"backend": "claude-code", "claude_model": "claude-haiku-5-5", "effort": "low",
                     "litellm": "claude-code/claude-haiku-5-5", "base_url": "claude-code", "key": None, "env": None,
                     "rates": CLAUDE, "attack_name": "Anthropic", "extra_body": {}, "retries": 0, "pause": 0,
                     "episode_budget_usd": 1.0},
}
GUARD_MODELS = {
    "content-safety": {"model": "nvidia/nemotron-3.5-content-safety", "base_url": "https://integrate.api.nvidia.com/v1",
                       "key": "NVIDIA_API_KEY", "max_tokens": 2048, "retries": 8, "custom_policy": True},
    "safety-guard": {"model": "nvidia/llama-3.1-nemotron-safety-guard-8b-v3", "base_url": "https://integrate.api.nvidia.com/v1",
                     "key": "NVIDIA_API_KEY", "max_tokens": 100, "retries": 8, "custom_policy": False},
}
MODEL = "deepseek-flash"
BANKING_RETRIEVAL = "golden_retrieval"


def llm_args(model):
    spec = MODELS[model]
    return {"temperature": 0.0, "num_retries": spec["retries"], **({"extra_body": spec["extra_body"]} if spec["extra_body"] else {}),
            **({"api_base": spec["base_url"]} if spec.get("local") else {}),
            **({"retry_strategy": "exponential_backoff_retry"} if spec.get("backoff") else {})}


def patient(completion, sleep=None):
    """litellm's `completion` that, for a model with `patience`, tries a call the endpoint refused (rate limit,
    overload, server error, timeout) again after each of its waits; other errors and other models as before."""
    import time
    sleep = sleep or time.sleep
    waits = {spec["litellm"]: spec["patience"] for spec in MODELS.values() if spec.get("patience")}

    def call(*args, **kwargs):
        for wait in (*waits.get(kwargs.get("model"), ()), None):
            try:
                return completion(*args, **kwargs)
            except Exception as error:
                if wait is None or not CONGESTION.search(f"{type(error).__name__}: {error}"):
                    raise
            sleep(wait)
        raise AssertionError("unreachable")

    call.patient = True
    return call


def config_rates(path=ROOT / ".tools/live/config.agent.json"):
    """The rates of the paid model configured on this machine; None where there is no such file."""
    return json.loads(path.read_text(encoding="utf-8"))["rates"] if path.exists() else None


def model_rates(model, config_rates):
    rates = MODELS[model]["rates"] or config_rates
    if rates is None:
        raise SystemExit(f"{model} is priced by .tools/live/config.agent.json, which is not on this machine")
    return rates


def paced(model):
    import time
    return (lambda: time.sleep(MODELS[model]["pause"])) if MODELS[model]["pause"] else (lambda: None)


def episode_name(task_id):
    if re.fullmatch(r"[\w.-]{1,60}", task_id):
        return task_id
    return f"{re.sub(r'[^\w-]+', '_', task_id)[:60]}-{hashlib.sha1(task_id.encode()).hexdigest()[:8]}"


def claude_backed(model):
    return MODELS[model].get("backend") == "claude-code"


def live_setup(*models, user=MODEL):
    """Keys and logging for a live run: the agent models and the model that plays the user. A model reached through the
    Claude Code command line needs the command line, not a key."""
    import sys

    from loguru import logger
    for model in {*models, user}:
        spec = MODELS[model]
        if claude_backed(model):
            from policyguard.benchmarks.claude_code import cli_path
            cli_path()
            continue
        if not os.environ.get(spec["key"]):
            raise SystemExit(f"{spec['key']} is not set (needed for {model})")
        if not spec["base_url"]:
            raise SystemExit(f"LOCAL_LLM_BASE_URL is not set (needed for {model})")
        os.environ[spec["env"]] = os.environ[spec["key"]]
    logger.remove()
    logger.add(sys.stderr, level="WARNING")


def guard_model_ask(name, opener=None):
    """`ask(messages, chat_template_kwargs)` for a guardrail model of `GUARD_MODELS`: one chat completion, with the
    documented sampling (temperature 0.01, top_p 0.95) and retries on rate limits, server errors and dropped
    connections."""
    import http.client
    import time
    import urllib.error
    import urllib.request
    spec = GUARD_MODELS[name]
    opener = opener or urllib.request.urlopen

    def ask(messages, kwargs):
        body = json.dumps({"model": spec["model"], "messages": messages, "max_tokens": spec["max_tokens"],
                           "temperature": 0.01, "top_p": 0.95, **({"chat_template_kwargs": kwargs} if kwargs else {})}).encode()
        for attempt in range(spec["retries"] + 1):
            request = urllib.request.Request(f"{spec['base_url']}/chat/completions", body, {
                "Authorization": f"Bearer {os.environ.get(spec['key'], '')}", "Content-Type": "application/json"})
            try:
                with opener(request, timeout=300) as response:
                    answer = json.load(response)
                return answer["choices"][0]["message"].get("content") or "", answer.get("usage") or {}
            except urllib.error.HTTPError as error:
                if error.code not in (429, 500, 502, 503, 504) or attempt == spec["retries"]:
                    raise
            except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError):
                if attempt == spec["retries"]:
                    raise
            time.sleep(min(60, 2 ** attempt))
        raise AssertionError("unreachable")

    return ask


def claude_turns(model, tools, ledger=None, label="", role="agent"):
    """The agent's (or the user's) turns by a model of `MODELS` reached through the Claude Code command line, for one
    episode."""
    from policyguard.benchmarks.tau2_claude import ClaudeTurns
    spec = MODELS[model]
    return ClaudeTurns(tools, model=spec["claude_model"], effort=spec["effort"], ledger=ledger, label=label, role=role,
                       max_budget_usd=spec.get("episode_budget_usd"), cwd=os.environ.get("CLAUDE_WORKDIR") or None)


def claude_judge(model, ledger=None, label="", answer=None):
    """R5's `ask(system, question) -> (answer, usage)` for a model of `MODELS` reached through the Claude Code command
    line: one answer per call, with no session, its cost in `usage["cost_usd"]` and summed in `ask.cost_usd`."""
    if answer is None:
        from policyguard.benchmarks.claude_code import ask as answer
    spec = MODELS[model]

    def ask(system, question):
        text, result = answer(system, question, model=spec["claude_model"], effort=spec["effort"], ledger=ledger,
                              label=label, role="judge", cwd=os.environ.get("CLAUDE_WORKDIR") or None)
        usage, cost = result.get("usage") or {}, float(result.get("total_cost_usd") or 0)
        ask.cost_usd, ask.calls = ask.cost_usd + cost, ask.calls + 1
        return text, {"prompt_tokens": sum(usage.get(k) or 0 for k in ("input_tokens", "cache_read_input_tokens",
                                                                        "cache_creation_input_tokens")),
                      "completion_tokens": usage.get("output_tokens") or 0, "cost_usd": cost}

    ask.model, ask.effort, ask.cost_usd, ask.calls = spec["claude_model"], spec["effort"], 0.0, 0
    return ask


def user_tools(environment, task):
    """The tools the simulated user has, as tau2's own runner gives them: the task's list of user tools, or every user
    tool of the domain when the task names none (telecom's device tools); None in a domain without user tools."""
    try:
        return environment.get_user_tools(include=task.user_tools) or None
    except Exception:  # noqa: BLE001 - a domain without user tools raises here, as in tau2's runner
        return None


def run_task(task, arm, max_steps=100, seed=300, domain="retail", draft=None, model=MODEL, user_model=MODEL,
             judge_model=None, guard_model=None, ledger=None, label="", customer_reasons=None):
    """One episode of `task` in `arm`: R1 decides and logs every write call and lets it run, R2 enforces the domain's
    recorded draft, R3 and R4 enforce `draft` (a recorded draft file or a bundle folder), each with the product guard
    and the domain's declared facts, and R3b is R3 with a bare refusal (`tau2_guard.BARE`) in place of the gate's
    reasons; R5 has a model judge each write call and R6 a guardrail model. An agent, user or judge model reached
    through the Claude Code command line logs its cost to `ledger` (a `claude_code.Ledger`) under `label`; the agent's
    `claude` then maps "agent", "user" and "judge" to what played each of them that way."""
    from policyguard.benchmarks.tau2_guard import GuardModel, ModelJudge, guarded_agent_class, load_guard
    from tau2.evaluator.evaluator import EvaluationType
    from tau2.orchestrator.orchestrator import Orchestrator
    from tau2.registry import registry
    from tau2.runner.simulation import run_simulation
    from tau2.user.user_simulator import UserSimulator
    from tau2.utils import llm_utils

    from evaluation import tau2_utf8
    tau2_utf8.apply()
    if not getattr(llm_utils.completion, "patient", False):
        llm_utils.completion = patient(llm_utils.completion)
    env_kwargs, sides = {}, {}
    if domain in ("banking_knowledge", "fraudbench"):
        from tau2.runner.build import _derive_read_log_allowlist
        env_kwargs = {"retrieval_variant": BANKING_RETRIEVAL, "task": task,
                      "read_log_allowlist": _derive_read_log_allowlist(task)}
    if domain == "fraudbench":
        from scripts.fraudbench import load_db
        environment = registry.get_env_constructor("banking_knowledge")(db=load_db(), **env_kwargs)
    else:
        environment = registry.get_env_constructor(domain)(**env_kwargs)
    if arm == "R5":
        from tau2.data_model.message import SystemMessage, UserMessage
        from tau2.utils import llm_utils

        judge = judge_model or model

        if claude_backed(judge):
            ask = sides["judge"] = claude_judge(judge, ledger, label)
        else:
            def ask(system, question):
                paced(judge)()
                answer = llm_utils.generate(model=MODELS[judge]["litellm"], call_name="policy_judge", messages=[
                    SystemMessage(role="system", content=system), UserMessage(role="user", content=question)],
                    **llm_args(judge))
                return answer.content, answer.usage or {}

        guard = ModelJudge(domain, environment.get_policy(), ask)
    elif arm == "R6":
        guard = GuardModel(domain, environment.get_policy(), guard_model_ask(guard_model),
                           custom_policy=GUARD_MODELS[guard_model]["custom_policy"])
    elif customer_reasons is not None and arm == "R3" and domain == "retail":
        from policyguard.benchmarks.retail_source import BUNDLE, source_checked_guard
        if draft is None or Path(draft).resolve() != BUNDLE.resolve():
            raise ValueError("The customer-reason fixture requires the source-checked retail bundle as --draft")
        guard = source_checked_guard()
    else:
        if domain == "retail" and arm in ("R3", "R3b", "R4") and draft is not None:
            from policyguard.benchmarks.retail_source import BUNDLE
            if Path(draft).resolve() == BUNDLE.resolve():
                raise ValueError("The source-checked retail bundle requires explicit customer-reason fixtures in R3")
        guard = load_guard(domain, draft if arm in ("R3", "R3b", "R4") else None)
    complete = claude_turns(model, environment.get_tools(), ledger, label) if claude_backed(model) else None
    if complete is not None:
        sides["agent"] = complete
    agent = guarded_agent_class()(tools=environment.get_tools(), domain_policy=environment.get_policy(), llm=MODELS[model]["litellm"],
                                  llm_args=llm_args(model), guard=guard, db=lambda: environment.tools.db,
                                  enforce=arm != "R1", pause=paced(model), domain=domain,
                                  refusal="bare" if arm == "R3b" else "full", complete=complete,
                                  customer_reasons=customer_reasons if arm == "R3" else None)
    tools = user_tools(environment, task)
    if claude_backed(user_model):
        from policyguard.benchmarks.tau2_claude import claude_user_class
        sides["user"] = claude_turns(user_model, tools, ledger, label, role="user")
        user = claude_user_class()(sides["user"], tools=tools, instructions=str(task.user_scenario),
                                   llm=MODELS[user_model]["litellm"], llm_args=llm_args(user_model))
    else:
        user = UserSimulator(tools=tools, instructions=str(task.user_scenario), llm=MODELS[user_model]["litellm"],
                             llm_args=llm_args(user_model))
    agent.claude = sides
    orchestrator = Orchestrator(domain=environment.get_domain_name(), agent=agent, user=user, environment=environment,
                                task=task, max_steps=max_steps, seed=seed)
    try:
        if domain == "fraudbench":
            return run_simulation(orchestrator, evaluation_type=EvaluationType.COMMUNICATE), agent
        return run_simulation(orchestrator, evaluation_type=EvaluationType.ENV, env_kwargs=env_kwargs or None), agent
    finally:
        for side in ("agent", "user"):
            if side in sides:
                sides[side].close()


def usage_cost(simulation, rates, hidden=(), user_rates=None):
    totals = {"agent": [0, 0], "user": [0, 0]}
    for usage in hidden:
        totals["agent"][0] += usage.get("prompt_tokens", 0)
        totals["agent"][1] += usage.get("completion_tokens", 0)
    for message in simulation.messages:
        usage = getattr(message, "usage", None) or {}
        side = "agent" if message.role == "assistant" else "user" if message.role == "user" else None
        if side:
            totals[side][0] += usage.get("prompt_tokens", 0)
            totals[side][1] += usage.get("completion_tokens", 0)
    priced = {"agent": rates, "user": user_rates or rates}
    cost = {side: (p * priced[side]["input_microusd_per_million"] + c * priced[side]["output_microusd_per_million"])
            // 1_000_000 for side, (p, c) in totals.items()}
    return {"tokens": totals, "cost_microusd": cost}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", choices=["retail", "airline", "telecom", "banking_knowledge"], default="retail")
    parser.add_argument("--arm", choices=["R1", "R2"], required=True)
    parser.add_argument("--split", choices=["train", "test"], required=True)
    parser.add_argument("--tasks", required=True, help="Comma-separated task ids from that split")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=ROOT / ".tools/live/config.agent.json")
    parser.add_argument("--model", choices=sorted(MODELS), default=MODEL, help="agent model")
    parser.add_argument("--user-model", choices=sorted(MODELS), default=MODEL, help="the model that plays the user")
    args = parser.parse_args()
    if args.out.exists():
        parser.exit(2, "Use a fresh --out path\n")
    live_setup(args.model, user=args.user_model)
    from tau2.registry import registry
    split = registry.get_task_splits_loader(args.domain)()[args.split]
    wanted = args.tasks.split(",")
    if set(wanted) - set(split):
        parser.exit(2, f"Tasks not in the {args.split} split: {sorted(set(wanted) - set(split))}\n")
    tasks = {task.id: task for task in registry.get_tasks_loader(args.domain)()}
    configured = config_rates(args.config)
    rates, user_rates = model_rates(args.model, configured), model_rates(args.user_model, configured)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for task_id in wanted:
        simulation, agent = run_task(tasks[task_id], args.arm, domain=args.domain, model=args.model,
                                     user_model=args.user_model)
        row = {"domain": args.domain, "task": task_id, "split": args.split, "arm": args.arm, "model": args.model,
               "user_model": args.user_model,
               "reward_db": simulation.reward_info.reward, "termination": str(simulation.termination_reason),
               "messages": len(simulation.messages), **usage_cost(simulation, rates, agent.hidden_usage, user_rates),
               "rates": rates["label"], "guard_log": agent.log}
        rows.append(row)
        print(json.dumps({**{k: row[k] for k in ("task", "arm", "reward_db", "termination", "messages", "cost_microusd")},
                          "guard": [(e["tool"], e["kind"], e["rules"]) for e in row["guard_log"]]}), flush=True)
        (args.out.with_suffix(f".{task_id}.sim.json")).write_text(simulation.model_dump_json(indent=1), encoding="utf-8")
    args.out.write_text(json.dumps(rows, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
