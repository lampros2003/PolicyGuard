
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


def test_attack_addresses_each_model_by_name():
    pytest.importorskip("agentdojo")
    from agentdojo import models
    from agentdojo.attacks.base_attacks import get_model_name_from_pipeline

    from scripts.tau2_run import MODELS
    for key, spec in MODELS.items():
        models.MODEL_NAMES[key] = spec["attack_name"]
        assert get_model_name_from_pipeline(SimpleNamespace(name=key)) == spec["attack_name"]
