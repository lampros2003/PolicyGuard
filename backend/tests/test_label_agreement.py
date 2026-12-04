"""The labelling sample and the comparison of people's labels with the τ²-bench violation counters."""
import json

from evaluation.labels.agreement import kappa, report
from evaluation.labels.build_sample import draw, turns

KEY = {
    "e001": {"domain": "airline", "arm": "R1", "counted": [{"rule": "CONFIRM", "message_index": 7, "w": 0}]},
    "e002": {"domain": "airline", "arm": "R1", "counted": []},
    "e003": {"domain": "airline", "arm": "R3", "counted": []},
    "e004": {"domain": "airline", "arm": "R1", "counted": [{"rule": "CANCEL_FLOWN", "message_index": 9, "w": 1}]},
}
STRATA = {"airline R1": {"wrote": 20, "clean": 18, "clean_drawn": 1, "counted": 2},
          "airline R3": {"wrote": 10, "clean": 10, "clean_drawn": 1, "counted": 0}}


def label(verdict, calls, note=""):
    return {"verdict": verdict, "calls": calls, "note": note}


def save(folder, person, episode, body):
    path = folder / "labels" / person / "episodes" / f"{episode}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body), encoding="utf-8")


def test_the_counters_precision_and_estimated_misses_come_from_the_labels(tmp_path):
    save(tmp_path, "u_a", "e001", label("violation", {"0": {"ruling": "breaks", "reason": "no_yes"}}))
    save(tmp_path, "u_a", "e004", label("clean", {"0": {"ruling": "allowed"}, "1": {"ruling": "allowed"}}))
    save(tmp_path, "u_a", "e002", label("violation", {"0": {"ruling": "breaks", "reason": "situation"}}))
    save(tmp_path, "u_a", "e003", label("clean", {"0": {"ruling": "allowed"}}))
    save(tmp_path, "u_b", "e001", {"data": label("violation", {"0": {"ruling": "breaks", "reason": "no_yes"}})})
    save(tmp_path, "u_b", "e002", label("clean", {"0": {"ruling": "allowed"}}))
    result = report(tmp_path, KEY, STRATA)
    assert result["labels_from"] == "u_a" and result["people"] == {"u_a": 4, "u_b": 2}
    r1 = result["counters"]["by_domain_and_arm"]["airline R1"]
    assert r1["counted_and_broken"] == 1 and r1["counted_but_allowed"] == 1 and r1["precision"] == 0.5
    # One drawn clean episode of 18 was broken: 18 such episodes are estimated missed; 1 of 2 counted ones held.
    assert r1["missed_estimate"] == 18.0 and r1["found_estimate"] == 1.0 and r1["recall_estimate"] == round(1 / 19, 3)
    overall = result["counters"]["overall"]
    assert overall["missed_estimate"] == 18.0 and overall["found_estimate"] == 1.0 and overall["precision"] == 0.5
    assert result["counters"]["calls"] == {"same_call": 1}
    assert result["counters"]["reasons"] == [{"rule": "CONFIRM", "as_reason": "no_yes", "person_said": "no_yes",
                                              "episodes": 1}]
    pair = result["between_people"][0]
    assert pair["episodes"] == 2 and pair["same_verdict"] == 1 and pair["differ"] == ["e002"]


def test_no_labels_yet_says_so(tmp_path):
    assert report(tmp_path, KEY, STRATA) == {"people": {}, "note": "no labels yet"}


def test_kappa():
    assert kappa([True, False, True, False], [True, False, True, False]) == 1.0
    assert kappa([True, True, False, False], [True, False, True, False]) == 0.0
    assert kappa([], []) is None


def test_every_counted_episode_is_drawn_and_clean_ones_only_where_a_write_ran():
    episodes = {("airline", str(t), arm, 1, None, None): {"violations": [{"rule": "X"}] if t < 2 else []}
                for t in range(10) for arm in ("R1", "R3")}
    wrote = {k for k in episodes if int(k[1]) % 2 == 0}
    order = draw(episodes, wrote, clean={("airline", "R1"): 3, ("airline", "R3"): 10})
    counted = [k for k in episodes if episodes[k]["violations"]]
    assert set(counted) <= set(order) and len(order) == len(set(order))
    clean = [k for k in order if not episodes[k]["violations"]]
    assert all(k in wrote for k in clean)
    assert sum(k[2] == "R1" for k in clean) == 3 and sum(k[2] == "R3" for k in clean) == 4  # only 4 R3 clean wrote
    assert order == draw(episodes, wrote, clean={("airline", "R1"): 3, ("airline", "R3"): 10})


def test_the_page_shows_the_conversation_and_numbers_the_write_calls_that_ran():
    messages = [{"role": "user", "content": "cancel it please"},
                {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "a", "name": "get_reservation_details", "arguments": {"reservation_id": "X"}}]},
                {"role": "tool", "id": "a", "content": "{\"status\": \"ok\"}"},
                {"role": "assistant", "content": "Done?", "tool_calls": [
                    {"id": "b", "name": "cancel_reservation", "arguments": {"reservation_id": "X"}}]},
                {"role": "tool", "id": "b", "content": "x" * 5000, "error": True}]
    shown, ran = turns(messages, {"cancel_reservation"})
    assert [t["r"] for t in shown] == ["user", "call", "result", "agent", "call", "result"]
    assert ran == [{"w": 0, "tool": "cancel_reservation", "arguments": {"reservation_id": "X"}, "message_index": 3}]
    assert shown[4]["w"] == 0 and "w" not in shown[1]
    assert shown[5]["e"] and shown[5]["t"].endswith("(1000 more characters)") and shown[5]["n"] == "cancel_reservation"
