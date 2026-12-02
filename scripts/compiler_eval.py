"""Compile one policy several times with a live model and score every draft against a label grid.

    python -m scripts.compiler_eval --grid evaluation/tau2_airline_grid.json --config model.json --samples 5 \
        --out .tools/compiler-eval/airline-baseline

Each sample is its own authoring run (challenger once, shared; then the compiler). The report gives, per sample, whether
the compiler completed and how its decisions compare with the grid, then the same for the consensus draft: the sample
whose decisions agree most with the majority of all samples. The grids are development labels, not gold.
"""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from evaluation.pilot import score_arm
from policyguard.authoring import AuthoringRuns
from policyguard.consensus import consensus
from policyguard.models import PolicyDraft, SourceDocument, use_domain
from policyguard.paths import ROOT
from policyguard.reference import evaluate_reference
from policyguard.transport import live_attempt_from_config

RESERVED_CALLS = 4


def decisions(draft, source, cases, domain):
    """The draft's decision kind for every grid case, or None for all of them when the draft cannot be decided at all."""
    with use_domain(domain):
        try:
            return {case["case_id"]: evaluate_reference(draft, source, case["tool"], case["facts"])["kind"] for case in cases}
        except ValueError:
            return {case["case_id"]: None for case in cases}


def sample(index, source, domain, config, out, challenge):
    """One authoring run. `challenge` is the shared challenger output; None runs the challenger live."""
    runs = AuthoringRuns(out / f"run-{index}.sqlite3")
    reservation = config["reservation"]
    run_id = runs.create({"source": source.model_dump(), "model": config["model"], "domain": domain,
                          "max_calls": RESERVED_CALLS, "max_tokens": RESERVED_CALLS * reservation["tokens"],
                          "max_cost_microusd": RESERVED_CALLS * reservation["cost_microusd"], "treatment": "C3_CHALLENGE"})
    row = {"sample": index, "run_id": run_id, "status": "FAILED", "error": None}
    try:
        if challenge is None:
            result = live_attempt_from_config(runs, run_id, "challenger", config)
        else:
            call = runs.reserve(run_id, "challenger", reservation)
            result = runs.complete(run_id, call["attempt_id"], challenge, {"tokens": 0, "cost_microusd": 0})
        if result["status"] != "CONTRACT_VALID":
            return {**row, "error": f"challenger {result['status']}: {result['error']}"[:400]}
        result = live_attempt_from_config(runs, run_id, "compiler", config)
    except Exception as exc:  # one sample that fails, for any reason, is reported and the others still count
        done = runs.inspect(run_id)["attempts"]
        kept = {"challenge": done[0]["raw_output"]} if done and done[0]["status"] == "CONTRACT_VALID" else {}
        return {**row, **kept, "error": str(exc)[:400]}
    attempts = runs.inspect(run_id)["attempts"]
    compiler = attempts[1]
    telemetry = json.loads(compiler["telemetry_json"] or "{}")
    row.update(status=result["status"], error=(result["error"] or "")[:400] or None,
               contract_retries=len(telemetry.get("contract_rejections", [])), latency_ms=telemetry.get("latency_ms"),
               usage=json.loads(compiler["usage_json"] or "null"), challenge=attempts[0]["raw_output"])
    if result["status"] == "CONTRACT_VALID":
        row["draft"] = json.loads(compiler["artifact_json"])
        row["analysis"] = json.loads(compiler["regression_json"]).get("analysis")
    return row


def summarise(metrics):
    return {"matched": len(metrics["matched"]), "of": metrics["total"], "false_permits": len(metrics["false_permits"]),
            "false_denials": len(metrics["false_denials"]), "other": len(metrics["other_mismatches"]),
            "unscored": len(metrics["unscored"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grid", type=Path, required=True, help="Label grid (its document_id and source name the policy)")
    parser.add_argument("--config", type=Path, required=True, help="Provider config, as for `policyguard compile`")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.exit(2, "Use a fresh --out path\n")
    grid = json.loads(args.grid.read_text(encoding="utf-8"))
    domain, cases = grid["document_id"], grid["cases"]
    labels = {case["case_id"]: case["expected"] for case in cases}
    source = SourceDocument.from_bytes(domain, (ROOT / grid["source"]).read_bytes())
    config = json.loads(args.config.read_text(encoding="utf-8"))
    args.out.mkdir(parents=True)

    rows, challenge = [], None
    while challenge is None and len(rows) < args.samples:  # the challenger runs live until it has answered once
        rows.append(sample(len(rows), source, domain, config, args.out, None))
        challenge = rows[-1].pop("challenge", None)
    if challenge is not None and args.samples > len(rows):
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            rows += list(pool.map(lambda index: sample(index, source, domain, config, args.out, challenge),
                                  range(len(rows), args.samples)))
    with use_domain(domain):
        drafts = {row["sample"]: PolicyDraft.model_validate(row["draft"]) for row in rows if "draft" in row}
    for row in rows:
        row.pop("challenge", None)
        if row["sample"] in drafts:
            row["score"] = summarise(score_arm(labels, decisions(drafts[row["sample"]], source, cases, domain)))
            (args.out / f"sample-{row['sample']}.json").write_text(json.dumps(
                {"provenance": f"compiler_eval sample {row['sample']}, {config['model']}, unreviewed",
                 "document_id": domain, "draft": row.pop("draft")}, indent=1) + "\n", encoding="utf-8")
    report = {"grid": args.grid.as_posix(), "domain": domain, "model": config["model"], "samples": args.samples,
              "completed": len(drafts), "rows": rows, "consensus": None}
    if len(drafts) >= 2:
        with use_domain(domain):
            chosen = consensus(list(drafts.values()), source)
        index = list(drafts)[chosen["index"]]
        report["consensus"] = {"sample": index, "agreement": chosen["agreement"], "inputs": chosen["inputs"],
                               "contested": chosen["contested"],
                               "score": next(row["score"] for row in rows if row["sample"] == index)}
    (args.out / "report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"{domain} · {config['model']} · completed {len(drafts)}/{args.samples}")
    for row in rows:
        score = row.get("score")
        print(f"  sample {row['sample']}: {row['status']:<15}"
              + (f" matched {score['matched']}/{score['of']}  false permits {score['false_permits']}  false denials "
                 f"{score['false_denials']}  other {score['other']}  unscored {score['unscored']}"
                 f"  (retries {row.get('contract_retries')}, {round((row.get('latency_ms') or 0) / 1000)} s)" if score
                 else f" {row['error']}"))
    if report["consensus"]:
        chosen = report["consensus"]
        print(f"  consensus -> sample {chosen['sample']} (agrees with the majority on {chosen['agreement']:.1%} of "
              f"{chosen['inputs']} inputs): matched {chosen['score']['matched']}/{chosen['score']['of']}, "
              f"false permits {chosen['score']['false_permits']}")


if __name__ == "__main__":
    main()
