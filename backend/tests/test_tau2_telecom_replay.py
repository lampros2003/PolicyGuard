import os
from collections import Counter

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.registry import registry  # noqa: E402

from policyguard.benchmarks.tau2_guard import Tau2Guard  # noqa: E402
from policyguard.benchmarks.tau2_replay import benchmark_tasks, gold_decisions, task_environment  # noqa: E402
from policyguard.reference import evaluate_reference  # noqa: E402

BUNDLE = ROOT / "docs" / "tau2_compiled" / "telecom"


def reference_guard(draft=None):
    guard = Tau2Guard.load("telecom", None, draft)
    guard.evaluate = lambda tool, facts: evaluate_reference(guard.draft, guard.source, tool, facts)
    return guard


@pytest.fixture(scope="module")
def tasks():
    return benchmark_tasks("telecom") + benchmark_tasks("telecom", "small")


def test_the_small_telecom_split_is_loaded_from_its_own_task_set():
    small = benchmark_tasks("telecom", "small")
    base = {task.id for task in benchmark_tasks("telecom")}
    assert len(small) == 20 and not {task.id for task in small} & base
    assert [task.id for task in benchmark_tasks("telecom", "train")] == list(registry.get_task_splits_loader("telecom")()["train"])


def test_a_telecom_task_environment_starts_in_the_task_state():
    task = next(task for task in benchmark_tasks("telecom", "small") if "overdue_bill_suspension" in task.id)
    fresh, started = registry.get_env_constructor("telecom")().tools.db, task_environment("telecom", task).tools.db
    assert all(bill.bill_id != "B1234321" for bill in fresh.bills)
    assert any(bill.bill_id == "B1234321" for bill in started.bills)


def test_the_recorded_telecom_draft_allows_every_reference_write_and_holds_back_only_the_unconfirmed_refuels(tasks):
    guard = reference_guard()
    confirmed, unasked = gold_decisions(guard, tasks=tasks), gold_decisions(guard, confirmed=False, tasks=tasks)
    assert len(confirmed) == 108 and all(decision["kind"] == "ALLOW" for _, _, decision in confirmed)
    held = Counter(call.name for _, call, decision in unasked if decision["kind"] != "ALLOW")
    assert held == {"refuel_data": 51}


@pytest.mark.skipif(not BUNDLE.is_dir(), reason="no compiled telecom bundle")
def test_the_compiled_telecom_bundle_allows_every_reference_write_of_the_benchmark(tasks):
    guard = reference_guard(BUNDLE)
    decisions = gold_decisions(guard, tasks=tasks)
    assert Counter(decision["kind"] for _, _, decision in decisions) == {"ALLOW": 108}


@pytest.mark.skipif(not BUNDLE.is_dir(), reason="no compiled telecom bundle")
def test_the_compiled_telecom_bundle_and_its_lowered_rules_decide_the_reference_writes_alike(tasks):
    from test_web import OPA
    lowered = gold_decisions(Tau2Guard.load("telecom", OPA, BUNDLE), tasks=tasks[::6])
    assert lowered and all(decision["kind"] == "ALLOW" for _, _, decision in lowered)


@pytest.mark.skipif(not BUNDLE.is_dir(), reason="no compiled telecom bundle")
def test_a_bundle_is_compared_with_the_recorded_draft_on_every_input_that_separates_them(capsys):
    from scripts import compiler_eval
    report = compiler_eval.main(["--bundle", str(BUNDLE), "--against", str(ROOT / "policies/external/tau2/c0-telecom-draft.json")])
    against = report["against"]
    assert report["delivered"] is None and report["open_clauses"] == [] and against["rules"] == 6
    assert 0 < against["same"] < against["inputs"]
    assert not any(key.startswith(("disable_roaming", "refuel_data")) for key in against["apart"])
    assert report["reference_actions"]["allowed"] == report["reference_actions"]["of"] == 108
    assert report["reference_actions"]["unconfirmed"]["held_back"] == 51, "the refuels the user did not confirm"
    assert against["reference_actions"]["unconfirmed"]["held_back"] == 51
    assert "the same decision on" in capsys.readouterr().out


@pytest.mark.skipif(not BUNDLE.is_dir(), reason="no compiled telecom bundle")
def test_the_compiled_telecom_bundle_records_who_permitted_the_tool_its_policy_never_speaks_about():
    import json
    entries = json.loads((BUNDLE / "review_log.json").read_text(encoding="utf-8"))
    logged = {entry["clause_id"]: entry for entry in entries}
    roaming = logged["unspoken:disable_roaming"]
    assert (roaming["action"], roaming["why"]) == ("allowed", "the policy puts no condition on turning roaming off")
    assert roaming["sentence"] in (BUNDLE / "source.md").read_text(encoding="utf-8")
    assert {"clause_transfer_human", "clause_one_awaiting_payment", "clause_enable_roaming_travel"} < set(logged)
