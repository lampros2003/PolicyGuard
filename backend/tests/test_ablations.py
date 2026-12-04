import json
from types import SimpleNamespace

import pytest

from scripts import ablations


def call(name):
    return SimpleNamespace(name=name)


def refused(tool, arguments, rules=("r1",), attempt=0, kind="REQUIRE"):
    return {"kind": kind, "tool": tool, "arguments": arguments, "rules": list(rules), "enforced": True, "attempt": attempt}


def row(task, arm, trial=1, solved=True, rules=(), log=(), refusals=None):
    log = list(log)
    return {"task": task, "arm": arm, "trial": trial, "reward_db": 1.0 if solved else 0.0,
            "violations": [{"rule": rule} for rule in rules], "executed_writes": 1,
            "refusals": sum(entry["kind"] != "ALLOW" for entry in log) if refusals is None else refusals,
            "guard_log": log}


def test_spread_leaves_out_runs_without_a_value():
    assert ablations.spread([3, None, 1, 2]) == {"mean": 2.0, "min": 1, "max": 3, "runs": 3}
    assert ablations.spread([None]) == {"mean": None, "min": None, "max": None, "runs": 0}
    assert ablations.spread([1, 2]) == {"mean": 1.5, "min": 1, "max": 2, "runs": 2}


def test_action_counts_counts_refusals_and_only_the_tools_that_want_a_yes():
    asked = [("1", call("refuel_data"), {"kind": "ALLOW"}), ("2", call("suspend_line"), {"kind": "ESCALATE"}),
             ("3", call("refuel_data"), {"kind": "BLOCK"})]
    unasked = [("1", call("refuel_data"), {"kind": "ALLOW"}), ("2", call("suspend_line"), {"kind": "ALLOW"}),
               ("3", call("refuel_data"), {"kind": "REQUIRE"})]
    counted = ablations.action_counts(asked, unasked, ["refuel_data"])
    assert counted == {"reference_actions": 3, "refused": 2, "refused_by_tool": {"suspend_line": 1, "refuel_data": 1},
                       "need_a_yes": 2, "allowed_without_a_yes": 1, "allowed_without_a_yes_by_tool": {"refuel_data": 1}}
    every = ablations.action_counts(asked, unasked)
    assert (every["need_a_yes"], every["allowed_without_a_yes"]) == (3, 2)


def test_repeated_refusals_count_the_same_call_refused_again_and_leave_out_the_one_call_rule():
    log = [refused("cancel", {"id": 1}), {"kind": "ALLOW", "tool": "cancel", "arguments": {"id": 1}, "rules": [], "enforced": True},
           refused("cancel", {"id": 1}, attempt=1), refused("cancel", {"id": 2}, attempt=2),
           refused("cancel", {"id": 1}, attempt=3, kind="BLOCK"),
           refused("book", {"x": 1}, rules=["ONE_CALL"], kind="BLOCK"), refused("book", {"x": 1}, rules=["ONE_CALL"], kind="BLOCK")]
    assert ablations.repeated_refusals(log) == 2
    assert ablations.ran_out(log) == 1
    shadow = [{**entry, "enforced": False} for entry in log]
    assert ablations.repeated_refusals(shadow) == 0 and ablations.ran_out(shadow) == 0


def test_conditions_over_gives_each_condition_its_runs():
    scores = {"all_parts": [{"grid_wrong": 0, "refused": 1, "allowed_without_a_yes": 0},
                            {"grid_wrong": 2, "refused": 3, "allowed_without_a_yes": 0}],
              "random_compile": [{"refused": 5, "allowed_without_a_yes": 1, "apart_from_hand_written": 4}]}
    out = ablations.conditions_over(scores)
    assert set(out) == set(ablations.CONDITIONS)
    assert out["all_parts"]["runs"] == 2 and out["all_parts"]["grid_wrong"] == {"mean": 1.0, "min": 0, "max": 2, "runs": 2}
    assert "apart_from_hand_written" not in out["all_parts"] and out["random_compile"]["apart_from_hand_written"]["mean"] == 4
    assert out["one_compile"] == {"what": ablations.CONDITIONS["one_compile"], "runs": 0}


def rows_of(*items):
    return {(item["task"], item["arm"], item["trial"]): item for item in items}


def test_live_comparison_pairs_the_two_arms_on_what_both_finished():
    full = [refused("cancel", {"id": 1}), {"kind": "ALLOW", "tool": "cancel", "arguments": {"id": 1}, "rules": [],
                                            "enforced": True}]
    bare = [refused("cancel", {"id": 1}), refused("cancel", {"id": 1}, attempt=1), refused("cancel", {"id": 1}, attempt=2),
            refused("cancel", {"id": 1}, attempt=3)]
    rows = rows_of(row("1", "R3", 1, log=full), row("1", "R3b", 1, solved=False, log=bare),
                   row("1", "R3", 2, log=full), row("1", "R3b", 2, solved=False, log=bare),
                   row("2", "R3", 1, solved=False, rules=["x"]), row("2", "R3b", 1),
                   row("3", "R3", 1))  # task 3 has no R3b episode and is left out
    found = ablations.live_comparison(rows)
    assert (found["tasks"], found["pairs"], found["trials"]) == (2, 3, [1, 2])
    assert found["arms"]["R3"]["solved"] == 2 and found["arms"]["R3b"]["solved"] == 1
    assert found["arms"]["R3b"]["repeated_refused_calls"] == 6 and found["arms"]["R3b"]["turns_out_of_retries"] == 2
    assert found["arms"]["R3"]["episodes_with_violation"] == 1 and found["arms"]["R3b"]["unsolved_after_a_refusal"] == 2
    assert found["solved_with_R3_lost_after_a_refusal_with_R3b"] == ["1/t1", "1/t2"]
    assert found["solved_with_R3b_lost_after_a_refusal_with_R3"] == []
    assert found["solved"] == {"only_R3": 2, "only_R3b": 1, "tasks_favouring_R3": 1, "tasks_favouring_R3b": 1,
                               "sign_exact_p": 1.0}
    assert found["refusals"] == {"tasks_more_with_R3": 0, "tasks_more_with_R3b": 1, "sign_exact_p": 1.0}
    assert ablations.live_comparison(rows_of(row("1", "R3", 1))) is None


def test_live_reads_the_run_folders_of_each_domain(tmp_path):
    for domain, task in (("airline", "4"), ("retail", "7")):
        chunk = tmp_path / f"ab-{domain}-t1" / "train-t1-0"
        chunk.mkdir(parents=True)
        lines = [row(task, "R3", 1), row(task, "R3b", 1, solved=False, log=[refused("x", {})]), row(task, "R1", 1)]
        chunk.joinpath("rows.jsonl").write_text("".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8")
    found = ablations.live(tmp_path)
    assert set(found) == {"airline", "retail", "all"} and found["airline"]["folders"] == ["ab-airline-t1"]
    assert found["all"]["pairs"] == 2 and sorted(found["all"]["solved_with_R3_lost_after_a_refusal_with_R3b"]) == [
        "airline/4/t1", "retail/7/t1"]


@pytest.mark.parametrize("value, text", [({"mean": 2.0, "min": 1, "max": 3, "runs": 3}, "2 [1–3]"),
                                          ({"mean": 4.0, "min": 4, "max": 4, "runs": 2}, "4"), (None, "–")])
def test_shown(value, text):
    assert ablations.shown(value) == text


def test_a_rate_limited_model_call_is_tried_again_after_a_growing_wait_and_other_errors_are_raised():
    from scripts import tau2_launch, tau2_pilot

    class RateLimitError(Exception):
        pass

    answers, waits = [RateLimitError("Error code: 429 - Too Many Requests"), RateLimitError("429"), "answer"], []

    def call(*args, **kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer, args, kwargs

    assert tau2_pilot.patient(call, 30, sleep=waits.append)("m", stream=False) == ("answer", ("m",), {"stream": False})
    assert waits == [30, 60]

    def broken():
        raise ValueError("bad request")

    with pytest.raises(ValueError):
        tau2_pilot.patient(broken, 30, sleep=waits.append)()
    assert waits == [30, 60]

    def limited():
        raise RateLimitError("429")

    waits.clear()
    with pytest.raises(RateLimitError):
        tau2_pilot.patient(limited, 100, sleep=waits.append)()
    assert waits == [100, 200, 400, 600, 600, 600, 600, 600]
    args = SimpleNamespace(domain="airline", model="m", user_model="u", retry_connection_errors=5, draft=None,
                           judge_model=None, guard_model=None, trial=2, rate_limit_wait=30.0)
    command = tau2_launch.command(args, "train", ["R3", "R3b"], ["1"], ablations.Path("out"))
    assert command[command.index("--rate-limit-wait") + 1] == "30.0" and command[command.index("--arms") + 1] == "R3,R3b"
    quiet = SimpleNamespace(**{**vars(args), "rate_limit_wait": 0})
    assert "--rate-limit-wait" not in tau2_launch.command(quiet, "train", ["R3"], ["1"], ablations.Path("out"))


def test_compile_records_a_lost_compile(tmp_path):
    class Refusing:
        def send(self, packet, max_tokens):
            raise RuntimeError("no model here")

    config = json.loads((ablations.Path(__file__).resolve().parents[2] / "providers" / "nvidia-nemotron.json").read_text())
    record = ablations.compile_run("telecom", 1, tmp_path / "telecom-s1-r1", config, Refusing())
    assert "error" in record and json.loads((tmp_path / "telecom-s1-r1" / "result.json").read_text())["samples"] == 1
