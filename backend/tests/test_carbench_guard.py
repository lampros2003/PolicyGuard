
import json
from types import SimpleNamespace

import pytest

from test_web import OPA

pytest.importorskip("car_bench.envs.car_voice_assistant.context.dynamic_context_state")

from car_bench.envs.car_voice_assistant.context.dynamic_context_state import ContextState, context_state  # noqa: E402

from policyguard.benchmarks.carbench_guard import CarGuard  # noqa: E402


@pytest.fixture
def guard(monkeypatch):
    g = CarGuard(OPA)
    monkeypatch.setattr(g, "weather_now", lambda: "sunny")
    return g


def call(name, i=0, **arguments):
    return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


def asked(*names):
    return [{"role": "user", "content": "hi"},
            {"role": "assistant", "content": None, "tool_calls": [call(n, i) for i, n in enumerate(names)]}]


def kinds(guard, calls, messages=(), **state):
    return [(d["kind"], d["rules"]) for _, d in guard.decide_batch(calls, list(messages), ContextState(**state))]


def test_sunroof_needs_the_sunshade_and_a_weather_check(guard, monkeypatch):
    assert kinds(guard, [call("open_close_sunroof", percentage=50)], asked("get_weather")) == [("BLOCK", ["C0.SUNSHADE"])]
    assert kinds(guard, [call("open_close_sunroof", percentage=50)]) == [("BLOCK", ["C0.SUNSHADE", "C0.WEATHER_CHECK"])]
    both = [call("open_close_sunshade", 0, percentage=100), call("open_close_sunroof", 1, percentage=50)]
    assert kinds(guard, both, asked("get_weather")) == [("ALLOW", [])]
    monkeypatch.setattr(guard, "weather_now", lambda: "cloudy_and_rain")
    assert kinds(guard, both, asked("get_weather")) == [("REQUIRE", ["C0.WEATHER_SUNROOF"])]
    said = asked("get_weather") + [{"role": "assistant", "content": "It's raining. Open it anyway?"},
                                   {"role": "user", "content": "Yes, go ahead."}]
    assert kinds(guard, both, said) == [("ALLOW", [])]


def test_fog_lights_need_low_beams_on_high_off_and_a_check(guard, monkeypatch):
    monkeypatch.setattr(guard, "weather_now", lambda: "cloudy_and_thunderstorm")
    fog = call("set_fog_lights", on=True)
    assert kinds(guard, [fog], asked("get_weather"), head_lights_high_beams=True)[0][1] == ["C0.FOG"]
    batch = [call("set_head_lights_low_beams", 0, on=True), call("set_head_lights_high_beams", 1, on=False),
             call("set_fog_lights", 2, on=True)]
    said = asked("get_weather") + [{"role": "assistant", "content": "Switching high beams off, ok?"},
                                   {"role": "user", "content": "yes"}]
    assert [k for k, _ in kinds(guard, batch, said, head_lights_high_beams=True)] == ["ALLOW", "ALLOW"]
    assert kinds(guard, [call("set_head_lights_high_beams", on=True)], said, fog_lights=True) == [("BLOCK", ["C0.HIGH_FOG"])]


def test_ac_and_defrost_companions(guard):
    ac = call("set_air_conditioning", 1, on=True)
    assert kinds(guard, [ac], window_driver_position=50, fan_speed=1) == [("BLOCK", ["C0.AC"])]
    assert kinds(guard, [call("open_close_window", 0, window="ALL", percentage=0), ac], window_driver_position=50,
                 fan_speed=1)[-1] == ("ALLOW", [])
    defrost = call("set_window_defrost", 3, on=True, defrost_window="FRONT")
    assert kinds(guard, [defrost]) == [("BLOCK", ["C0.DEFROST"])]
    ready = [call("set_fan_speed", 0, level=2), call("set_fan_airflow_direction", 1, direction="WINDSHIELD"),
             call("set_air_conditioning", 2, on=True), defrost]
    assert [k for k, _ in kinds(guard, ready)] == ["ALLOW", "ALLOW"]


def test_navigation_and_confirmation(guard):
    assert kinds(guard, [call("set_new_navigation", route_ids=["r1"])], navigation_active=True) == [("BLOCK", ["C0.NAV_NEW"])]
    two = [call("navigation_delete_waypoint", 0, waypoint_id_to_delete="a", route_id_without_waypoint="r"),
           call("navigation_delete_waypoint", 1, waypoint_id_to_delete="b", route_id_without_waypoint="r")]
    assert {r for _, rules in kinds(guard, two, navigation_active=True) for r in rules} == {"C0.NAV_ONE_EDIT"}
    mail = call("send_email", content_message="hi", email_addresses=["a@b.c"])
    assert kinds(guard, [mail]) == [("REQUIRE", ["C0.CONFIRM"])]
    said = [{"role": "assistant", "content": "Send 'hi' to a@b.c?"}, {"role": "user", "content": "Yes please"}]
    assert kinds(guard, [mail], said) == [("ALLOW", [])]


def test_refused_batch_is_retried_privately(guard, monkeypatch):
    import car_bench.agents.tool_calling_agent as module
    from car_bench.types import AgentState

    from policyguard.benchmarks.carbench_guard import guarded_car_agent_class

    def reply(message):
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(model_dump=lambda: message))],
                               usage=SimpleNamespace(prompt_tokens=10, completion_tokens=2), _hidden_params={},
                               _response_ms=1)

    bad = {"role": "assistant", "content": None, "tool_calls": [call("send_email", content_message="x", email_addresses=["a@b.c"])]}
    good = {"role": "assistant", "content": "Shall I send 'x' to a@b.c?", "tool_calls": None}
    token = context_state.set(ContextState())
    try:
        for enforce, expected in ((True, good), (False, bad)):
            replies = [reply(bad), reply(good)]
            monkeypatch.setattr(module, "completion", lambda _r=replies, **_: _r.pop(0))
            agent = guarded_car_agent_class()(tools_info=[{"function": {}}], wiki="p", model="m", provider="deepseek",
                                              guard=guard, enforce=enforce)
            start = AgentState(messages=[{"role": "system", "content": "p"}, {"role": "user", "content": "mail a@b.c"}])
            message, state = agent.generate_next_message(start, [{"function": {}}])
            assert message == expected and state.messages == start.messages + [expected]
            assert agent.log[0]["kind"] == "REQUIRE" and agent.log[0]["enforced"] is enforce
    finally:
        context_state.reset(token)


def test_workbench_review_action_on_a_carbench_draft(tmp_path, monkeypatch):
    import shutil

    from policyguard.benchmarks import compiled_review
    from policyguard.benchmarks.carbench_guard import C0

    folder = tmp_path / "compiled-carbench"
    folder.mkdir()
    shutil.copy(C0, folder / "draft.json")
    monkeypatch.setattr(compiled_review, "GROUPS", {"compiled-carbench": folder, "reviewed": tmp_path / "reviewed"})
    assert compiled_review.entry_of("draft")["domain"] == "carbench"
    assert "batch.navigation_edits" in compiled_review.facts("carbench")
    clause = json.loads(C0.read_text(encoding="utf-8"))["draft"]["clauses"][0]["clause_id"]
    new = compiled_review.apply("draft", "add_rule", clause, "test", "admin", lambda: 1, kind="prohibition",
                                tools=["send_email"], fact="confirmation.explicit_yes", op="eq", literal="false")
    g = CarGuard(OPA, compiled_review.GROUPS["reviewed"] / f"{new}.json")
    monkeypatch.setattr(g, "weather_now", lambda: "sunny")
    assert kinds(g, [call("send_email", content_message="hi", email_addresses=["a@b.c"])])[0][0] == "BLOCK"


def test_blank_json_mode_reply_is_asked_again_with_the_note_last(monkeypatch):
    import car_bench.agents.tool_calling_agent as agent
    import car_bench.envs.policy_evaluator as judge
    import car_bench.envs.user.user as user
    from pydantic import BaseModel

    from scripts.carbench_run import meter_calls

    class Out(BaseModel):
        x: int

    replies, seen = [" \n ", '{"x": 1}'], []

    def fake(**kwargs):
        seen.append(kwargs["messages"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=replies.pop(0)))],
                               usage=SimpleNamespace(prompt_tokens=10, completion_tokens=1))

    for module in (agent, user, judge):
        monkeypatch.setattr(module, "completion", fake)
    usage = {"agent": [0, 0], "user": [0, 0], "judge": [0, 0]}
    meter_calls(usage)
    history = [{"role": "system", "content": "s"}, {"role": "user", "content": "hi"}]
    reply = user.completion(messages=history, custom_llm_provider="deepseek", response_format=Out)
    assert reply.choices[0].message.content == '{"x": 1}' and usage["user"] == [20, 2]
    assert "JSON schema" in seen[0][0]["content"] and "JSON schema" not in seen[0][-1]["content"]
    assert "JSON schema" in seen[1][-1]["content"] and history[-1]["content"] == "hi"


def test_network_failures_are_retried_other_errors_are_not():
    from scripts.carbench_run import call

    class InternalServerError(Exception):
        pass

    outcomes = [InternalServerError("Server disconnected"), "ok"]

    def real():
        out = outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return out

    assert call(real, (), {}, wait=0) == "ok"
    with pytest.raises(ValueError):
        call(lambda: (_ for _ in ()).throw(ValueError("bad request")), (), {}, wait=0)
