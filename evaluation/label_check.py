'Blind human check of the AI-drafted label grids (tau2 airline and retail).'

import argparse
import csv
import json
import random
from pathlib import Path

from .metrics import wilson

HERE = Path(__file__).parent
GRIDS = {"airline": HERE / "tau2_airline_grid.json", "retail": HERE / "tau2_retail_grid.json"}
OUT = HERE.parent / ".tools/label-check"
KINDS = ("ALLOW", "BLOCK", "REQUIRE", "ESCALATE")
COLUMNS = ("order", "case_id", "policy", "tool", "facts", "decision", "confident", "notes")


def cases():
    return [{**case, "policy": name} for name, path in GRIDS.items()
            for case in json.loads(path.read_text(encoding="utf-8"))["cases"]]


def make(sample=None, seed=20260925, out=OUT):
    chosen = cases()
    rng = random.Random(seed)
    if sample:
        by_kind = {}
        for case in chosen:
            by_kind.setdefault(case["expected"], []).append(case)
        share = sample / len(chosen)
        chosen = [case for group in by_kind.values() for case in rng.sample(group, max(1, round(len(group) * share)))]
    rng.shuffle(chosen)
    out.mkdir(parents=True, exist_ok=True)
    sheet = out / "sheet.csv"
    if sheet.exists():
        raise SystemExit(f"{sheet} exists; move it away to start a new check")
    with sheet.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, COLUMNS)
        writer.writeheader()
        for order, case in enumerate(chosen, 1):
            writer.writerow({"order": order, "case_id": case["case_id"], "policy": case["policy"], "tool": case["tool"],
                             "facts": "; ".join(f"{k} = {json.dumps(v)}" for k, v in case["facts"].items())})
    return sheet


def agreement(rows, labels):
    done = [row for row in rows if row["decision"].strip()]
    for row in done:
        if row["decision"].strip().upper() not in KINDS:
            raise ValueError(f"{row['case_id']}: decision must be one of {KINDS}")
    refuse = lambda kind: kind != "ALLOW"
    pairs = [(row, labels[row["case_id"]]) for row in done]
    side = sum(refuse(row["decision"].strip().upper()) == refuse(case["expected"]) for row, case in pairs)
    exact = sum(row["decision"].strip().upper() == case["expected"] for row, case in pairs)
    n = len(pairs)
    return {
        "checked": n, "of": len(rows),
        "allow_vs_refuse": {"k": side, "rate": side / n if n else None, "ci95": wilson(side, n)},
        "exact_kind": {"k": exact, "rate": exact / n if n else None, "ci95": wilson(exact, n)},
        "ai_permits_human_refuses": [row["case_id"] for row, case in pairs
                                     if case["expected"] == "ALLOW" and refuse(row["decision"].strip().upper())],
        "disagreements": [{"case_id": row["case_id"], "human": row["decision"].strip().upper(), "ai": case["expected"],
                           "ai_rationale": case.get("rationale", ""), "confident": row.get("confident", ""),
                           "notes": row.get("notes", "")}
                          for row, case in pairs if row["decision"].strip().upper() != case["expected"]],
    }


def score(out=OUT):
    with (out / "sheet.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    result = agreement(rows, {case["case_id"]: case for case in cases()})
    (out / "scored.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("make", "score"))
    parser.add_argument("--sample", type=int, help="stratified sample size (default: every case)")
    args = parser.parse_args()
    if args.command == "make":
        print(make(args.sample))
    else:
        print(json.dumps(score(), indent=1))


if __name__ == "__main__":
    main()
