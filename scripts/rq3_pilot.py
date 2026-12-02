"""Generate and score planted-fault review tasks under the protocol in docs/HUMAN_EVALUATION.md."""

import argparse
import copy
import csv
import json
import os
import random
import re
from pathlib import Path

os.environ.setdefault("TAU2_DATA_DIR", str(Path(__file__).resolve().parents[1] / ".tools" / "tau2-bench" / "data"))

from evaluation import rq3  # noqa: E402
from policyguard.benchmarks import compiled_review  # noqa: E402
from policyguard.models import use_domain  # noqa: E402
from policyguard.reference import evaluate_reference  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TASKS = compiled_review.GROUPS["pilot"]
SESSIONS = ROOT / ".tools/rq3-sessions"
SHEET = ("page", "task", "condition", "start", "end", "minutes", "named_rule", "said_wrong", "found", "notes")


def planted(task, key_file=rq3.TASKS):
    spec = json.loads(Path(key_file).read_text(encoding="utf-8"))
    recorded = json.loads((ROOT / spec["base_draft"]).read_text(encoding="utf-8"))
    recorded = copy.deepcopy(recorded)
    rule = next(rule for rule in recorded["draft"]["rules"] if rule["rule_id"] == task["rule"])
    rule.update(copy.deepcopy(task["mutation"]))
    return recorded


def conditions(participant_index, count):
    return ["evidence" if (index + participant_index) % 2 == 0 else "plain" for index in range(count)]


def make(participant):
    if not re.fullmatch(r"P\d{1,3}", participant):
        raise SystemExit("Participant ids look like P1, P2, ...")
    key = list(rq3.answer_key().values())
    assigned = list(zip(key, conditions(int(participant[1:]), len(key)), strict=True))
    random.Random(participant).shuffle(assigned)
    TASKS.mkdir(parents=True, exist_ok=True)
    SESSIONS.mkdir(parents=True, exist_ok=True)
    sheet = SESSIONS / f"{participant}.csv"
    if sheet.exists():
        raise SystemExit(f"{sheet} exists; a participant's tasks are made once")
    rows = []
    for number, (task, condition) in enumerate(assigned, 1):
        name = f"{participant}-task-{number}"
        recorded = planted(task)
        recorded["provenance"] = (f"Review task {number} of {len(assigned)}. Treat this as an unreviewed compiled draft of "
                                  "the airline policy: find what is wrong, fix it with the actions below, then say done.")
        recorded["pilot"] = {"participant": participant, "task_number": number, "evidence": condition == "evidence"}
        recorded.pop("review_log", None)
        (TASKS / f"{name}.json").write_text(json.dumps(recorded, indent=1) + "\n", encoding="utf-8")
        compiled_review.path_of(name)
        rows.append({"page": f"/admin/compiled/{name}", "task": task["id"], "condition": condition})
    with sheet.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, SHEET)
        writer.writeheader()
        writer.writerows(rows)
    shown = lambda path: path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
    print(f"{len(rows)} tasks in {shown(TASKS)}; experimenter sheet {shown(sheet)}")


def final_draft(name):
    folder = compiled_review.GROUPS["reviewed"]
    revisions = [(int(match.group(1)), path.stem) for path in folder.glob(f"{name}-r*.json")
                 if (match := re.fullmatch(re.escape(name) + r"-r(\d+)", path.stem))]
    return max(revisions)[1] if revisions else name


def decisions(name, task, baseline):
    guard = compiled_review._guard(compiled_review.path_of(name))
    with use_domain("tau2-airline"):
        return {probe["name"]: evaluate_reference(guard.draft, guard.source, probe["tool"], {**baseline, **probe["facts"]})["kind"]
                for probe in task["probes"]}


def baseline_facts():
    facts = json.loads(rq3.TASKS.read_text(encoding="utf-8"))["baseline_facts"]
    return {name: value for name, value in facts.items() if not name.startswith("_")}


def score(participant):
    key, baseline = rq3.answer_key(), baseline_facts()
    rows = []
    with (SESSIONS / f"{participant}.csv").open(encoding="utf-8") as handle:
        for line in csv.DictReader(handle):
            name = line["page"].rsplit("/", 1)[1]
            final = final_draft(name)
            rows.append({"participant": participant, "task": line["task"], "condition": line["condition"],
                         "found": line["found"].strip().upper() in {"Y", "YES", "1", "TRUE"},
                         "minutes": float(line["minutes"]) if line["minutes"].strip() else None,
                         "final_draft": final, "decisions": decisions(final, key[line["task"]], baseline)})
    result = rq3.score(rows, key)
    out = SESSIONS / f"{participant}-scored.json"
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    for row in result["rows"]:
        print(f"{row['task']:3} {row['condition']:8} found={row['found']!s:5} fixed={row['fixed']!s:5} "
              f"minutes={row['minutes']} final={row['final_draft']}")
    print(json.dumps(result["summary"], indent=1))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("make", "score"))
    parser.add_argument("--participant", required=True)
    args = parser.parse_args()
    (make if args.command == "make" else score)(args.participant)


if __name__ == "__main__":
    main()
