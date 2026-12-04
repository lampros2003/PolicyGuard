import json
import math

import pytest

from scripts import tau2_launch, tau2_results


def row(task, arm, trial=1, solved=True, rules=(), refusals=0, error=None, log=None):
    return {"task": task, "arm": arm, "trial": trial, "reward_db": 1.0 if solved else 0.0,
            "violations": [{"rule": rule} for rule in rules], "executed_writes": 1, "refusals": refusals,
            "guard_log": log if log is not None else [{"seconds": 0.05}], **({"error": error} if error else {})}


def write(folder, chunk, rows):
    (folder / chunk).mkdir(parents=True, exist_ok=True)
    with (folder / chunk / "rows.jsonl").open("a", encoding="utf-8") as handle:
        handle.writelines(json.dumps(item) + "\n" for item in rows)


def spec(folders, arms=("R1", "R3"), **more):
    return {"run": {"what": "test"}, "blocks": [{"what": "block", "folders": list(folders), "arms": list(arms), **more}]}


def plain_wilson(k, n, z=tau2_results.Z95):
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(max(0, centre - spread), 4), round(min(1, centre + spread), 4)]


def test_one_trial_per_task_gives_counts_the_wilson_interval_over_tasks_and_the_exact_mcnemar_test(tmp_path):
    rows = []
    for index in range(10):
        task = str(index)
        rows.append(row(task, "R1", solved=index < 8, rules=["CONFIRM"] if index < 4 else []))
        rows.append(row(task, "R3", solved=index != 0, refusals=1 if index == 0 else 0,
                        log=[{"seconds": 0.02}, {"seconds": 0.04}, {"seconds": 0.03}]))
    write(tmp_path / "run", "train-0", rows)
    result = tau2_results.build(spec(["run"]), tmp_path)["results"][0]
    gate, none = result["arms"]["compiled_gate"], result["arms"]["no_gate"]
    assert (result["tasks"], result["trials_per_task"]) == (10, 1)
    assert none["task_success"] == 8 and none["episodes_with_violation"] == 4 and none["violations"] == {"CONFIRM": 4}
    assert none["task_success_rate"]["interval"] == plain_wilson(8, 10) and none["violation_rate"]["effective_n"] == 10
    assert gate["decision_seconds_median"] == 0.03 and gate["refusals"] == 1 and gate["episodes_with_violation"] == 0
    paired = result["compiled_gate_vs_no_gate"]
    assert (paired["violation_episodes_only_without"], paired["violation_episodes_only_with"]) == (4, 0)
    assert paired["violation_mcnemar_exact_p"] == paired["violation_task_sign_exact_p"] == round(2 / 2 ** 4, 4)
    assert (paired["success_only_without"], paired["success_only_with"]) == (1, 2)
    assert paired["success_only_without_after_a_refusal"] == ["0"]
    assert result["per_task"]["0"]["compiled_gate"] == {"success": False, "violations": [], "refusals": 1}


def test_a_later_folder_replaces_an_episode_and_an_episode_that_ended_in_an_error_is_left_out(tmp_path):
    write(tmp_path / "first", "train-0", [row("1", "R1"), row("1", "R3", solved=False), row("2", "R1"), row("2", "R3")])
    write(tmp_path / "second", "train-0", [row("1", "R3"), row("2", "R3", error="Timeout", solved=False)])
    result = tau2_results.build(spec(["first", "second"]), tmp_path)["results"][0]
    assert result["arms"]["compiled_gate"]["task_success"] == 2 and result["arms"]["compiled_gate"]["episodes"] == 2


def test_only_the_task_and_trial_pairs_every_arm_finished_are_compared(tmp_path):
    write(tmp_path / "run", "a", [row("1", "R1"), row("1", "R3"), row("2", "R1"), row("3", "R3"),
                                  row("1", "R1", trial=2)])
    result = tau2_results.build(spec(["run"]), tmp_path)["results"][0]
    assert result["tasks"] == 1 and result["arms"]["no_gate"]["episodes"] == 1


def test_trials_of_one_task_count_as_one_unit_in_the_interval_and_in_the_paired_test(tmp_path):
    rows = []
    for index in range(6):
        for trial in (1, 2, 3):
            # three tasks the baseline always breaks and the gate never does; the others are clean everywhere
            rows += [row(str(index), "R1", trial, rules=["CONFIRM"] if index < 3 else []), row(str(index), "R3", trial)]
    write(tmp_path / "run", "train-0", rows)
    result = tau2_results.build(spec(["run"]), tmp_path)["results"][0]
    assert result["trials_per_task"] == 3 and result["trials"] == [1, 2, 3]
    rate = result["arms"]["no_gate"]["violation_rate"]
    assert (rate["count"], rate["of"], rate["rate"]) == (9, 18, 0.5)
    assert rate["effective_n"] == 6 and rate["interval"] == plain_wilson(3, 6)
    assert result["arms"]["no_gate"]["tasks_with_a_violation_in_some_trial"] == 3
    assert result["arms"]["compiled_gate"]["tasks_solved_in_every_trial"] == 6
    paired = result["compiled_gate_vs_no_gate"]
    assert paired["violation_mcnemar_exact_p"] == round(2 / 2 ** 9, 4)
    assert (paired["violation_tasks_favouring_without"], paired["violation_task_sign_exact_p"]) == (3, 0.25)
    assert result["per_task"]["0"]["no_gate"]["2"] == {"success": True, "violations": ["CONFIRM"], "refusals": 0}


def test_independent_looking_trials_get_the_interval_of_all_episodes_and_a_clean_arm_that_of_the_tasks():
    spread = tau2_results.clustered_rate([(1, 2)] * 10)
    assert spread["effective_n"] == 20 and spread["interval"] == plain_wilson(10, 20)
    clean = tau2_results.clustered_rate([(0, 3)] * 10)
    assert clean["effective_n"] == 10 and clean["interval"] == [0.0, plain_wilson(0, 10)[1]]
    assert tau2_results.clustered_rate([])["rate"] is None


def test_the_tokens_of_a_deciding_model_are_averaged_per_decision_and_arms_are_named(tmp_path):
    judged = [{"judge": {"seconds": 4.0, "usage": {"prompt_tokens": 1000, "completion_tokens": 10}}},
              {"judge": {"seconds": 6.0, "usage": {"prompt_tokens": 2000, "completion_tokens": 20}}}]
    write(tmp_path / "run", "a", [row("1", "R1"), row("1", "R6", log=judged)])
    result = tau2_results.build(spec(["run"], arms=("R1", "R6")), tmp_path)["results"][0]
    arm = result["arms"]["guard_model"]
    assert arm["judge_tokens_per_decision"] == 1515 and arm["decision_seconds_median"] == 6.0
    assert "guard_model_vs_no_gate" in result


def test_check_names_every_value_of_an_earlier_file_the_new_one_gives_differently(tmp_path, capsys):
    write(tmp_path / "run", "a", [row("1", "R1"), row("1", "R3")])
    (tmp_path / "spec.json").write_text(json.dumps(spec(["run"])), encoding="utf-8")
    built = tau2_results.main(["--spec", str(tmp_path / "spec.json"), "--runs", str(tmp_path),
                               "--out", str(tmp_path / "out.json")])
    old = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    del old["results"][0]["arms"]["no_gate"]["task_success_rate"]
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    tau2_results.main(["--spec", str(tmp_path / "spec.json"), "--runs", str(tmp_path), "--check", str(tmp_path / "old.json")])
    assert "every value repeated" in capsys.readouterr().out
    old["results"][0]["arms"]["no_gate"]["task_success"] = 0
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    with pytest.raises(SystemExit):
        tau2_results.main(["--spec", str(tmp_path / "spec.json"), "--runs", str(tmp_path), "--check", str(tmp_path / "old.json")])
    assert tau2_results.same_values(old, built)[0][0] == "/results[0]/arms/no_gate/task_success"


def test_a_block_of_one_agent_model_counts_only_that_models_episodes_and_makes_only_the_comparisons_it_names(tmp_path):
    other = [{**item, "model": "other"} for item in (row("1", "R1", solved=False), row("1", "R3", solved=False))]
    mine = [{**item, "model": "mine"} for item in (row("1", "R1"), row("1", "R3"), row("1", "R5"), row("1", "R6"))]
    write(tmp_path / "run", "a", mine + other)
    pairs = [["R3", "R1"], ["R3", "R5"], ["R3", "R6"]]
    result = tau2_results.build(spec(["run"], arms=("R1", "R3", "R5", "R6"), model="mine", domain="airline",
                                     pairs=pairs), tmp_path)["results"][0]
    assert (result["model"], result["domain"], result["arms"]["no_gate"]["task_success"]) == ("mine", "airline", 1)
    assert [key for key in result if "_vs_" in key] == [
        "compiled_gate_vs_no_gate", "compiled_gate_vs_model_judge", "compiled_gate_vs_guard_model"]
    with pytest.raises(ValueError, match="pair"):
        tau2_results.build(spec(["run"], arms=("R1", "R3"), model="mine", pairs=[["R3", "R5"]]), tmp_path)
    with pytest.raises(ValueError, match="every arm"):
        tau2_results.build(spec(["run"], model="nobody"), tmp_path)


def test_a_section_sums_its_blocks_up_per_agent_model_domain_and_arm_and_keeps_the_blocks_above_as_they_are(tmp_path):
    rows = []
    for model in ("a", "b"):
        for task in ("1", "2"):
            for trial in (1, 2):
                rows += [{**row(task, "R1", trial, rules=["CONFIRM"] if task == "1" else []), "model": model},
                         {**row(task, "R3", trial, solved=task == "1" or model == "b", refusals=1), "model": model}]
    write(tmp_path / "same", "a", rows)
    write(tmp_path / "old", "a", [row("1", "R1"), row("1", "R3")])
    blocks = [{"what": f"{model} airline", "model": model, "domain": domain, "folders": ["same"], "arms": ["R1", "R3"]}
              for model in ("a", "b") for domain in ("airline", "retail")]
    built = tau2_results.build({**spec(["old"]), "sections": [{"what": "same time", "run": {"date": "d"},
                                                               "blocks": blocks, "notes": ["n"]}]}, tmp_path)
    assert built["results"] == tau2_results.build(spec(["old"]), tmp_path)["results"]
    part = built["sections"][0]
    assert (part["what"], part["run"], part["notes"], len(part["results"])) == ("same time", {"date": "d"}, ["n"], 4)
    airline = part["by_model"]["a"]["airline"]
    assert (airline["tasks"], airline["trials"]) == (2, [1, 2])
    gate, none = airline["arms"]["compiled_gate"], airline["arms"]["no_gate"]
    assert (none["solved"], none["episodes_with_violation"], none["violations"]) == (4, 2, 2)
    assert (gate["solved"], gate["episodes_with_violation"], gate["refusals"], gate["episodes"]) == (2, 0, 4, 4)
    assert none["violation_interval"] == part["results"][0]["arms"]["no_gate"]["violation_rate"]["interval"]
    pair = airline["compiled_gate_vs_no_gate"]
    assert pair["violation_episodes_only"] == {"no_gate": 2, "compiled_gate": 0}
    assert pair["solved_only"] == {"no_gate": 2, "compiled_gate": 0}
    assert pair["solved_by_no_gate_lost_by_compiled_gate_after_a_refusal"] == 2
    assert part["by_model"]["b"]["airline"]["compiled_gate_vs_no_gate"]["solved_only"] == {"no_gate": 0, "compiled_gate": 0}
    assert list(part["by_model"]["a"]) == ["airline", "retail", "all_domains"]
    assert part["by_model"]["a"]["all_domains"]["compiled_gate"] == {
        "episodes": 8, "solved": 4, "episodes_with_violation": 0, "violations": 0, "refusals": 8}


def test_a_launch_runs_only_the_episodes_not_yet_recorded_and_groups_tasks_by_the_arms_they_miss(tmp_path):
    write(tmp_path, "train-t1-0", [row("1", "R1"), row("1", "R3"), row("2", "R1"), row("3", "R3", error="Timeout")])
    write(tmp_path, "train-t1-1", [row("4", "R1", trial=2), row("4", "R3", trial=2)])
    done = tau2_launch.recorded(tmp_path)
    assert done == {("1", "R1", 1), ("1", "R3", 1), ("2", "R1", 1), ("4", "R1", 2), ("4", "R3", 2)}
    chunks = tau2_launch.plan({"train": ["1", "2", "3", "4"], "test": ["5"]}, ["R1", "R3"], 1, 2, done)
    assert sorted((split, arms, sorted(tasks)) for split, arms, tasks in chunks) == [
        ("test", ["R1", "R3"], ["5"]), ("train", ["R1", "R3"], ["3", "4"]), ("train", ["R3"], ["2"])]
    assert tau2_launch.plan({"train": ["1"]}, ["R1", "R3"], 1, 4, done) == []


def test_a_launch_spreads_the_tasks_of_a_split_over_the_processes():
    chunks = tau2_launch.plan({"train": [str(i) for i in range(10)], "test": [str(i) for i in range(10, 14)]}, ["R1"], 1, 4)
    assert len(chunks) == 4 and max(len(tasks) for _, _, tasks in chunks) == 4
    assert sorted(task for _, _, tasks in chunks for task in tasks) == sorted(str(i) for i in range(14))


def test_a_chunk_folder_is_never_reused(tmp_path):
    (tmp_path / "train-t1-0").mkdir()
    assert tau2_launch.folder_for(tmp_path, "train", 1, 0).name == "train-t1-0r2"
    assert tau2_launch.folder_for(tmp_path, "train", 1, 1).name == "train-t1-1"


def test_a_launch_hands_each_process_the_number_of_lost_episodes_in_a_row_to_stop_at(tmp_path):
    from types import SimpleNamespace
    args = SimpleNamespace(domain="airline", trial=2, model="m", user_model="u", retry_connection_errors=5, draft=None,
                           judge_model=None, guard_model="safety-guard", stop_after_errors=4)
    command = tau2_launch.command(args, "train", ["R1", "R6"], ["1", "2"], tmp_path / "chunk")
    assert command[command.index("--stop-after-errors") + 1] == "4" and "--guard-model" in command
    assert "--stop-after-errors" not in tau2_launch.command(SimpleNamespace(**{**vars(args), "stop_after_errors": 0}),
                                                            "train", ["R1"], ["1"], tmp_path / "chunk")


def test_a_pilot_stops_when_episodes_in_a_row_are_lost_to_rate_limits_and_leaves_the_rest_to_the_next_launch(
        tmp_path, monkeypatch):
    pytest.importorskip("tau2")
    from test_web import ROOT
    if not (ROOT / ".tools" / "tau2-bench" / "data").is_dir():
        pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)")
    import sys

    from scripts import tau2_pilot
    rows = [{"error": "Timeout"}, {}, {"error": "RateLimitError: 429"}, {"error": "ServiceUnavailableError: 503"}]
    assert tau2_pilot.lost_in_a_row(rows) == 2 and tau2_pilot.lost_in_a_row([{"error": "KeyError: x"}]) == 0
    calls = []

    def lost(task, arm, **options):
        calls.append((task.id, arm))
        raise RuntimeError("RateLimitError: Error code: 429 - Too Many Requests")

    monkeypatch.setattr(tau2_pilot, "run_task", lost)
    monkeypatch.setattr(tau2_pilot, "live_setup", lambda *models, **roles: None)
    monkeypatch.setattr(sys, "argv", ["tau2_pilot", "--domain", "airline", "--split", "train", "--tasks", "0,1,3",
                                      "--arms", "R1,R5", "--trials", "1", "--model", "nemotron-super",
                                      "--user-model", "nemotron-super", "--retry-connection-errors", "5",
                                      "--stop-after-errors", "3", "--out-dir", str(tmp_path / "run")])
    tau2_pilot.main()
    written = [json.loads(line) for line in (tmp_path / "run" / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    assert calls == [("0", "R1"), ("0", "R5"), ("1", "R1")] and len(written) == 3
    assert not any(row.get("retry_of_connection_error") for row in written)


def test_a_dry_run_launch_plans_every_task_of_the_named_split_and_an_unknown_split_is_refused(tmp_path, capsys):
    pytest.importorskip("tau2")
    from test_web import ROOT
    if not (ROOT / ".tools" / "tau2-bench" / "data").is_dir():
        pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)")
    chunks = tau2_launch.main(["--domain", "telecom", "--splits", "small", "--arms", "R1,R3", "--draft", "bundle",
                               "--processes", "3", "--out", str(tmp_path / "run"), "--dry-run"])
    assert sum(len(tasks) for _, _, tasks in chunks) == 20 and len(chunks) == 3 and not (tmp_path / "run").exists()
    with pytest.raises(SystemExit):
        tau2_launch.main(["--domain", "telecom", "--splits", "nope", "--out", str(tmp_path / "run"), "--dry-run"])
    with pytest.raises(SystemExit):
        tau2_launch.main(["--domain", "airline", "--arms", "R6", "--out", str(tmp_path / "run"), "--dry-run"])
    assert "40 episodes to run in 3 chunks" in capsys.readouterr().out
