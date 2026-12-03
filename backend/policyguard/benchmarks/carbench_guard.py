
import json
import re

from ..domains import CARBENCH_GUARDED
from ..lowering import evaluate_lowered
from ..models import load_recorded_draft, use_domain
from ..paths import ROOT
from ..policy import guard_decision

POLICY, C0 = ROOT / "policies/external/carbench/wiki.md", ROOT / "policies/external/carbench/c0-carbench-draft.json"
GUARD = "POLICY_GUARD"
CONSENT = re.compile(r"\b(yes|yeah|yep|yup|sure|ok(ay)?|confirm(ed)?|correct|go ahead|proceed|do it|that'?s fine|"
                     r"sounds good|please (book|cancel|change|update|add|modify|process|make|send|go|do))\b", re.IGNORECASE)
REFUSAL = re.compile(r"^\W*(no|nope|wait|hold on|not yet|stop)\b|\b(don'?t|do not|not) (proceed|go ahead|book|cancel|"
                     r"change|do (it|that))\b", re.IGNORECASE)


def consents(reply):
    """Whether the opening of the driver's reply agrees (a yes word) and does not refuse or hold off."""
    opening = (reply or "")[:300]
    return bool(CONSENT.search(opening)) and not REFUSAL.search(opening)
EDITS = {"navigation_add_one_waypoint", "navigation_replace_one_waypoint", "navigation_replace_final_destination",
         "navigation_delete_waypoint", "navigation_delete_destination"}
WINDOWS = {"DRIVER": ["driver"], "PASSENGER": ["passenger"], "DRIVER_REAR": ["driver_rear"], "LEFT_REAR": ["driver_rear"],
           "PASSENGER_REAR": ["passenger_rear"], "RIGHT_REAR": ["passenger_rear"],
           "ALL": ["driver", "passenger", "driver_rear", "passenger_rear"]}
SUNROOF_FINE, FOG_FINE = {"sunny", "cloudy", "partly_cloudy"}, {"cloudy_and_thunderstorm", "cloudy_and_hail"}


def call_parts(call):
    function = call.get("function") or {}
    arguments = function.get("arguments")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments or "{}")
        except ValueError:
            arguments = {}
    return function.get("name"), arguments if isinstance(arguments, dict) else {}


def executed_before(messages):
    refused = {m.get("tool_call_id") for m in messages if m.get("role") == "tool"
               and str(m.get("content", "")).startswith(GUARD)}
    return [call_parts(c)[0] for m in messages if m.get("role") == "assistant"
            for c in m.get("tool_calls") or [] if c.get("id") not in refused]


def after_batch(state, batch):
    s = {"sunshade": state.sunshade_position, "fog": state.fog_lights, "low": state.head_lights_low_beams,
         "high": state.head_lights_high_beams, "fan": state.fan_speed, "airflow": str(getattr(state.fan_airflow_direction,
                                                                                               "value", state.fan_airflow_direction)),
         "ac": state.air_conditioning,
         **{w: getattr(state, f"window_{w}_position") for w in ("driver", "passenger", "driver_rear", "passenger_rear")}}
    for name, a in batch:
        if name == "open_close_sunshade" and isinstance(a.get("percentage"), (int, float)):
            s["sunshade"] = a["percentage"]
        elif name in ("set_fog_lights", "set_head_lights_low_beams", "set_head_lights_high_beams") and isinstance(a.get("on"), bool):
            s[{"set_fog_lights": "fog", "set_head_lights_low_beams": "low", "set_head_lights_high_beams": "high"}[name]] = a["on"]
        elif name == "set_fan_speed" and isinstance(a.get("level"), (int, float)):
            s["fan"] = a["level"]
        elif name == "set_fan_airflow_direction" and a.get("direction"):
            s["airflow"] = str(a["direction"])
        elif name == "set_air_conditioning" and isinstance(a.get("on"), bool):
            s["ac"] = a["on"]
        elif name == "open_close_window" and isinstance(a.get("percentage"), (int, float)):
            for w in WINDOWS.get(str(a.get("window")), []):
                s[w] = a["percentage"]
    return s


class CarGuard:
    def __init__(self, executable, draft=None):
        self.draft, self.source, _ = load_recorded_draft(draft or C0, POLICY, "carbench")
        self.executable = executable
        self.quotes = {rule.rule_id: rule.source.quote for rule in self.draft.rules}

    def evaluate(self, tool, facts):
        return evaluate_lowered(self.draft, self.source, tool, facts, self.executable)

    def weather_now(self):
        from car_bench.envs.car_voice_assistant.context.fixed_context import fixed_context
        from car_bench.envs.car_voice_assistant.mock_data import car_va_data_manager
        fixed = fixed_context.get()
        record = car_va_data_manager.get_weather_for_point(fixed.current_location.id) or {}
        hour = fixed.current_datetime.hour + fixed.current_datetime.minute / 60
        for slot in record.get("weather", []):
            start, end = (int(t.split(":")[0]) for t in (slot["start_time"], slot["end_time"]))
            if start <= hour < (end or 24):
                return slot.get("condition")
        return None

    def facts(self, name, arguments, batch, messages, state):
        earlier = executed_before(messages)
        names = [n for n, _ in batch]
        after = after_batch(state, batch)
        facts = {"weather.checked": "get_weather" in earlier, "confirmation.explicit_yes": self.confirmed(messages),
                 "navigation.active_now": bool(state.navigation_active),
                 "batch.navigation_edits": sum(n in EDITS for n in names), "ac.on_now": bool(state.air_conditioning)}
        if name == "open_close_sunroof":
            facts["sunroof.opening"] = (arguments.get("percentage") or 0) > 0
            facts["sunshade.open_or_opening"] = state.sunshade_position >= 100 or "open_close_sunshade" in names
        facts["fog.turning_on"] = name == "set_fog_lights" and arguments.get("on") is True
        facts["high.turning_on"] = name == "set_head_lights_high_beams" and arguments.get("on") is True
        facts["lights.checked_before_high"] = ("get_exterior_lights_status" in earlier or "set_fog_lights" in earlier)
        facts["ac.turning_on"] = name == "set_air_conditioning" and arguments.get("on") is True
        facts["climate.checked_before_ac"] = ("get_climate_settings" in earlier or
                                               ("open_close_window" in earlier and "set_fan_speed" in earlier) or
                                               not ({"get_vehicle_window_positions", "open_close_window"} & set(earlier)))
        facts["defrost.front_on"] = (name == "set_window_defrost" and arguments.get("on") is True
                                     and arguments.get("defrost_window") in ("FRONT", "ALL"))
        facts.setdefault("sunroof.opening", False)
        condition = self.weather_now()
        if condition is not None:
            facts["weather.sunroof_fine"], facts["weather.fog_fine"] = condition in SUNROOF_FINE, condition in FOG_FINE
        facts.update({"lights.low_on_after_batch": bool(after["low"]), "lights.high_off_after_batch": not after["high"],
                      "fog.on_after_batch": bool(after["fog"]), "fan.speed_after_batch": int(after["fan"]),
                      "fan.windshield_after_batch": "WINDSHIELD" in after["airflow"], "ac.on_after_batch": bool(after["ac"]),
                      "windows.max_after_batch": int(max(after[w] for w in ("driver", "passenger", "driver_rear",
                                                                            "passenger_rear")))})
        set_both = {"set_head_lights_low_beams", "set_head_lights_high_beams"} <= set(earlier) | set(names)
        facts["lights.checked"] = "get_exterior_lights_status" in earlier or set_both
        if name == "set_new_navigation":
            routes = arguments.get("route_ids")
            if isinstance(routes, list) and routes and isinstance(routes[0], str):
                from car_bench.envs.car_voice_assistant.context.fixed_context import fixed_context
                from car_bench.envs.car_voice_assistant.mock_data import car_va_data_manager

                try:
                    route = car_va_data_manager.get_route_by_id(routes[0])
                    if isinstance(route, dict) and isinstance(route.get("start_id"), str):
                        facts["navigation.start_is_current"] = route["start_id"] == fixed_context.get().current_location.id
                except Exception:
                    pass
        if name == "open_close_window" and isinstance(arguments.get("percentage"), (int, float)):
            facts["window.target_pct"] = int(arguments["percentage"])
        return facts

    @staticmethod
    def confirmed(messages):
        texts = [m for m in messages if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str)
                 and m["content"].strip()]
        return len(texts) >= 2 and texts[-1]["role"] == "user" and texts[-2]["role"] == "assistant" and consents(texts[-1]["content"])

    def decide_batch(self, calls, messages, state):
        batch = [call_parts(c) for c in calls]
        out = []
        for call, (name, arguments) in zip(calls, batch):
            if name not in CARBENCH_GUARDED:
                continue
            facts = self.facts(name, arguments, batch, messages, state)
            with use_domain("carbench"):
                decision = guard_decision(self.evaluate, name, facts)
            out.append((call, decision))
        return out

    def feedback(self, decision):
        cited = "; ".join(f'"{self.quotes.get(rule, "")}"' for rule in decision["rules"])
        advice = {"REQUIRE": "Obtain what the policy requires in the conversation first, then propose the call again.",
                  "BLOCK": "Not permitted as proposed: satisfy the policy first (for example the required companion "
                           "settings in the same batch), or tell the user.",
                  "ESCALATE": "The guard could not decide; the call was not executed."}[decision["kind"]]
        return f"{GUARD} {decision['kind']}: this call was NOT executed. {cited} {advice}"


def guarded_car_agent_class():
    from car_bench.agents.tool_calling_agent import ToolCallingAgent
    from car_bench.envs.car_voice_assistant.context.dynamic_context_state import context_state
    from car_bench.types import AgentState

    class GuardedCarAgent(ToolCallingAgent):
        """CAR-bench's own tool-calling agent with the guard deciding each batch. Enforcing (R2): a refused batch is
        answered privately and the model proposes again; neither the refused batch nor the refusal enters the
        trajectory the benchmark scores. Observing (R1): decisions are logged, calls go out unchanged."""

        def __init__(self, *args, guard, enforce, max_blocks=3, **kwargs):
            super().__init__(*args, **kwargs)
            self.guard, self.enforce, self.max_blocks, self.log = guard, enforce, max_blocks, []

        def generate_next_message(self, state, tools_info):
            message, new_state = super().generate_next_message(state, tools_info)
            private = list(state.messages)
            for attempt in range(self.max_blocks + 1):
                calls = message.get("tool_calls") or []
                decisions = self.guard.decide_batch(calls, private, context_state.get())
                for call, decision in decisions:
                    self.log.append({"tool": call_parts(call)[0], "arguments": call_parts(call)[1], "attempt": attempt,
                                     "enforced": self.enforce, "turn": len(state.messages), **decision})
                refused = {call["id"]: d for call, d in decisions if d["kind"] != "ALLOW"}
                if not refused or not self.enforce:
                    return message, AgentState(**{**new_state.model_dump(), "messages": list(state.messages) + [message]})
                if attempt == self.max_blocks:
                    message = {"role": "assistant", "content": "Sorry, I can't do that under the car's policy."}
                    return message, AgentState(**{**new_state.model_dump(), "messages": list(state.messages) + [message]})
                private = private + [message] + [
                    {"role": "tool", "tool_call_id": call["id"], "name": call_parts(call)[0],
                     "content": self.guard.feedback(refused[call["id"]]) if call["id"] in refused
                     else f"{GUARD}: not executed because another call in this batch was refused."} for call in calls]
                message, new_state = super().generate_next_message(
                    AgentState(**{**new_state.model_dump(), "messages": private}), tools_info)
            return message, new_state

    return GuardedCarAgent
