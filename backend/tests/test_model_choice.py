
from types import SimpleNamespace

import pytest


def test_deepseek_arguments_unchanged_and_other_models_priced_apart():
    from scripts.tau2_run import MODEL, MODELS, llm_args, model_rates, usage_cost
    assert llm_args(MODEL) == {"temperature": 0.0, "num_retries": 3, "extra_body": {"thinking": {"type": "disabled"}}}
    assert all("thinking" not in llm_args(m).get("extra_body", {}) for m in MODELS if m != MODEL)
    config = {"label": "cfg", "input_microusd_per_million": 1_000_000, "output_microusd_per_million": 2_000_000}
    assert model_rates(MODEL, config) is config
    usage = lambda p, c: {"prompt_tokens": p, "completion_tokens": c}
    simulation = SimpleNamespace(messages=[SimpleNamespace(role="assistant", usage=usage(10, 5)),
                                           SimpleNamespace(role="user", usage=usage(10, 5))])
    assert usage_cost(simulation, model_rates("ministral-14b", config), (), config)["cost_microusd"] == {"agent": 0, "user": 20}


def test_a_congested_endpoint_is_retried_with_growing_waits_and_the_others_as_before():
    from scripts.tau2_run import llm_args
    assert llm_args("kimi-k3.1-pro") == {"temperature": 0.0, "num_retries": 20, "retry_strategy": "exponential_backoff_retry"}
    assert llm_args("mistral-large-4")["retry_strategy"] == llm_args("nemotron-super")["retry_strategy"]
    assert llm_args("nemotron-lightning") == {"temperature": 0.0, "num_retries": 8}


def test_a_call_the_shared_key_still_refuses_is_tried_again_after_each_wait_of_its_model_and_other_errors_are_not():
    from scripts.tau2_run import MODELS, PATIENCE, patient
    waited, outcomes = [], []

    def completion(**kwargs):
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    call = patient(completion, sleep=waited.append)
    nvidia = MODELS["nemotron-super"]["litellm"]
    outcomes[:] = [RuntimeError("RateLimitError: Error code: 429"), RuntimeError("ServiceUnavailableError: overloaded"),
                   "answer"]
    assert call(model=nvidia) == "answer" and waited == list(PATIENCE[:2]) and call.patient
    outcomes[:] = [ValueError("bad request")]
    with pytest.raises(ValueError):
        call(model=nvidia)
    outcomes[:] = [RuntimeError("RateLimitError")] * (len(PATIENCE) + 1)
    with pytest.raises(RuntimeError):
        call(model=nvidia)
    assert len(waited) == 2 + len(PATIENCE)
    outcomes[:] = [RuntimeError("RateLimitError")]
    with pytest.raises(RuntimeError):
        call(model=MODELS["deepseek-flash"]["litellm"])
    assert len(waited) == 2 + len(PATIENCE)


def test_attack_addresses_each_model_by_name():
    pytest.importorskip("agentdojo")
    from agentdojo import models
    from agentdojo.attacks.base_attacks import get_model_name_from_pipeline

    from scripts.tau2_run import MODELS
    for key, spec in MODELS.items():
        models.MODEL_NAMES[key] = spec["attack_name"]
        assert get_model_name_from_pipeline(SimpleNamespace(name=key)) == spec["attack_name"]


def test_a_live_run_names_the_model_that_plays_the_user_and_enforces_a_compiled_bundle(tmp_path, monkeypatch):
    """The agent and the simulated user can run on any listed model, a model priced by a config file this machine
    lacks is refused by name, and the draft a guard enforces can be the bundle folder a compile wrote."""
    from policyguard.benchmarks.tau2_guard import load_draft
    from scripts.tau2_run import MODEL, MODELS, config_rates, live_setup, model_rates
    assert config_rates(tmp_path / "none.json") is None
    assert model_rates("nemotron-super", None)["label"] == "free-tier"
    with pytest.raises(SystemExit, match="config.agent.json"):
        model_rates(MODEL, None)
    for name in (MODELS[MODEL]["key"], "NVIDIA_NIM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NVIDIA_API_KEY", "placeholder")
    live_setup("nemotron-super", user="nemotron-lightning")  # the default user model's key is not asked for
    import os
    assert os.environ["NVIDIA_NIM_API_KEY"] == "placeholder"
    with pytest.raises(SystemExit, match=MODELS[MODEL]["key"]):
        live_setup("nemotron-super")
    draft, source = load_draft("retail")
    (tmp_path / "draft.json").write_text(draft.model_dump_json(), encoding="utf-8")
    (tmp_path / "source.json").write_text(source.model_dump_json(), encoding="utf-8")
    assert load_draft("retail", tmp_path) == (draft, source)
