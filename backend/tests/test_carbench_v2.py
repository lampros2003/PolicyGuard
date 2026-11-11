
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_web import OPA

pytest.importorskip("car_bench.envs.car_voice_assistant.context.dynamic_context_state")

from car_bench.envs.car_voice_assistant.context.dynamic_context_state import ContextState  # noqa: E402
from car_bench.envs.car_voice_assistant.context.fixed_context import fixed_context  # noqa: E402
from car_bench.envs.car_voice_assistant.mock_data import car_va_data_manager  # noqa: E402

from policyguard.benchmarks.carbench_guard import CarGuard, GUARD  # noqa: E402
from scripts.make_carbench_c0 import check_v2_coverage  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
V2 = ROOT / "policies/external/carbench/v2-carbench-draft.json"
REVIEWED = ROOT / "policies/external/carbench/c1-carbench-compiled-ai-reviewed.json"
C0 = ROOT / "policies/external/carbench/c0-carbench-draft.json"


def call(name, i=0, **arguments):
    return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


def decision(guard, calls, messages=(), **state):
    return [item["kind"] for _, item in guard.decide_batch(calls, list(messages), ContextState(**state))]


@pytest.fixture
def guard(monkeypatch):
    result = CarGuard(OPA, V2)
    monkeypatch.setattr(result, "weather_now", lambda: "sunny")
    return result


def test_route_origin_is_checked_before_effect(guard, monkeypatch):
    token = fixed_context.set(SimpleNamespace(current_location=SimpleNamespace(id="home")))
    monkeypatch.setattr(car_va_data_manager, "get_route_by_id", lambda _: {"start_id": "elsewhere"})
    proposal = [call("set_new_navigation", route_ids=["route_1"])]
    try:
        old = CarGuard(OPA, REVIEWED)
        old.weather_now = lambda: "sunny"
        assert decision(old, proposal) == ["ALLOW"]
        assert decision(guard, proposal) == ["BLOCK"]
        monkeypatch.setattr(car_va_data_manager, "get_route_by_id", lambda _: {"start_id": "home"})
        assert decision(guard, proposal) == ["ALLOW"]
        monkeypatch.setattr(car_va_data_manager, "get_route_by_id", lambda _: None)
        assert decision(guard, proposal) == ["ESCALATE"]
    finally:
        fixed_context.reset(token)


def test_prior_checks_are_required_and_refused_proposals_do_not_count(guard):
    yes = [{"role": "assistant", "content": "May I switch on the high beams?"},
           {"role": "user", "content": "yes"}]
    high = [call("set_head_lights_high_beams", on=True)]
    assert decision(guard, high, yes) == ["BLOCK"]
    checked = [{"role": "assistant", "tool_calls": [call("get_exterior_lights_status", 1)]}] + yes
    assert decision(guard, high, checked) == ["ALLOW"]
    refused = [{"role": "assistant", "tool_calls": [call("get_exterior_lights_status", 1)]},
               {"role": "tool", "tool_call_id": "c1", "content": f"{GUARD} BLOCK: not executed"}] + yes
    assert decision(guard, high, refused) == ["BLOCK"]

    ac = [call("set_air_conditioning", on=True)]
    windows_only = [{"role": "assistant", "tool_calls": [call("open_close_window", 1, percentage=0)]}]
    assert decision(guard, ac, windows_only, fan_speed=1) == ["BLOCK"]
    climate_check = windows_only + [{"role": "assistant", "tool_calls": [call("get_climate_settings", 2)]}]
    assert decision(guard, ac, climate_check, fan_speed=1) == ["ALLOW"]


def test_authoring_rejects_citations_without_required_carbench_facts():
    for old in (C0, REVIEWED):
        with pytest.raises(ValueError, match="climate.checked_before_ac"):
            check_v2_coverage(old)
    check_v2_coverage(V2)
