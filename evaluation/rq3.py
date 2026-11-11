
import json
from pathlib import Path

from .metrics import wilson

TASKS = Path(__file__).with_name("rq3_tasks.json")


def answer_key(path=TASKS):
    return {task["id"]: task for task in json.loads(Path(path).read_text(encoding="utf-8"))["tasks"]}


def fixed(task, decisions):
    return all((decisions.get(probe["name"]) == "ALLOW") == (probe["expected"] == "ALLOW")
               and decisions.get(probe["name"]) is not None for probe in task["probes"])


def score(rows, key=None):
    key = key or answer_key()
    scored = [{**row, "type": key[row["task"]]["type"], "fixed": fixed(key[row["task"]], row["decisions"])} for row in rows]
    summary = {}
    for group, pick in (("condition", lambda r: r["condition"]), ("condition x type", lambda r: f"{r['condition']} / {r['type']}")):
        for label in sorted({pick(r) for r in scored}):
            part = [r for r in scored if pick(r) == label]
            times = sorted(r["minutes"] for r in part if r["minutes"] is not None)
            summary.setdefault(group, {})[label] = {
                "n": len(part),
                "found": {"k": sum(r["found"] for r in part), "ci95": wilson(sum(r["found"] for r in part), len(part))},
                "fixed": {"k": sum(r["fixed"] for r in part), "ci95": wilson(sum(r["fixed"] for r in part), len(part))},
                "median_minutes": times[len(times) // 2] if times else None,
            }
    return {"rows": scored, "summary": summary}


if __name__ == "__main__":
    key = answer_key()
    ok = {p["name"]: "ALLOW" if p["expected"] == "ALLOW" else "BLOCK" for p in key["R1"]["probes"]}
    assert fixed(key["R1"], ok) and not fixed(key["R1"], {**ok, "insured economy, booked 3 days ago": "BLOCK"})
    assert not fixed(key["R1"], {})
    result = score([{"participant": "X", "task": "R1", "condition": "evidence", "found": True, "minutes": 4.0, "decisions": ok}], key)
    assert result["summary"]["condition"]["evidence"]["fixed"]["k"] == 1
    print("ok")
