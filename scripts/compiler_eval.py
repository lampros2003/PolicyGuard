"""Compile a label grid's policy the way `policyguard compile` does, with a live model, and score what it delivers.

    python -m scripts.compiler_eval --grid evaluation/tau2_airline_grid.json --config providers/nvidia.json \
        --samples 3 --out .tools/compiler-eval/airline

The policy goes through `compile_policy`: the compiles, what they settle among themselves and the clauses asked about
again. The delivered draft then decides every case of the grid, and so does each compile's own draft, so the report
shows what the steps after the compiles added. `report.json` in `--out` holds the scores, the cases each draft got
wrong and what was settled or asked again; the bundle is in `--out/bundle` and every model call, with the model's
reasoning, in `--out/transcripts`. The grids are development labels.

For the airline and retail policies of τ²-bench, with the benchmark installed, the delivered draft also decides the
write actions of the benchmark's own solutions: each is a correct call, so each one refused is a call the gate would
have kept a working agent from making. The same actions are decided once more as if the user had never been asked:
both policies want the user's explicit yes before any change, so each one allowed then is a change the gate would
have let through unconfirmed.

    python -m scripts.compiler_eval --grid evaluation/tau2_airline_grid.json --bundle .tools/compiler-eval/airline/bundle

scores a bundle that exists, with no model call: after `policyguard resolve` it shows what the answers changed.
"""

import argparse
import json
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

from evaluation.pilot import score_arm
from policyguard.compile import compile_policy
from policyguard.models import PolicyDraft, SourceDocument, use_domain
from policyguard.paths import ROOT
from policyguard.reference import evaluate_reference


def scored(draft, source, cases):
    """How the draft decides the grid: counts, and each case it got wrong as (case, expected, decided)."""
    actual = {}
    for case in cases:
        try:
            actual[case["case_id"]] = evaluate_reference(draft, source, case["tool"], case["facts"])["kind"]
        except ValueError:
            actual[case["case_id"]] = None
    metrics = score_arm({case["case_id"]: case["expected"] for case in cases}, actual)
    return {"matched": len(metrics["matched"]), "of": metrics["total"], "false_permits": len(metrics["false_permits"]),
            "false_denials": len(metrics["false_denials"]), "other": len(metrics["other_mismatches"]),
            "unscored": len(metrics["unscored"]),
            "missed": [[case["case_id"], case["expected"], actual[case["case_id"]]] for case in cases
                       if actual[case["case_id"]] != case["expected"]]}


REPLAYED = {"tau2-airline": "airline", "tau2-retail": "retail"}


def reference_actions(document, draft, source):
    """How the draft decides the write actions of the benchmark's own solutions: how many it allows, of how many, and
    the refusals as [tool, decision, rules, count]; and under "unconfirmed" how many it holds back when the user was
    never asked, with the ones it allows as [tool, count]. None for a policy without such actions or without the
    benchmark."""
    if document not in REPLAYED:
        return None
    try:
        from loguru import logger

        from policyguard.benchmarks.tau2_guard import Tau2Guard
        from policyguard.benchmarks.tau2_replay import gold_decisions
        logger.disable("tau2")
        guard = Tau2Guard(REPLAYED[document], draft, source, None)
        guard.evaluate = lambda tool, facts: evaluate_reference(draft, source, tool, facts)
        rows, unasked = gold_decisions(guard), gold_decisions(guard, confirmed=False)
    except (ImportError, OSError):
        return None
    refused = Counter((call.name, decision["kind"], ", ".join(decision["rules"]) or "open clause")
                      for _, call, decision in rows if decision["kind"] != "ALLOW")
    through = Counter(call.name for _, call, decision in unasked if decision["kind"] == "ALLOW")
    return {"allowed": sum(decision["kind"] == "ALLOW" for _, _, decision in rows), "of": len(rows),
            "refused": [[*key, count] for key, count in refused.most_common()],
            "unconfirmed": {"held_back": len(unasked) - sum(through.values()), "of": len(unasked),
                            "allowed": [list(item) for item in through.most_common()]}}


def actions_lines(actions):
    if actions is None:
        return []
    unasked = actions["unconfirmed"]
    return [f"  correct write actions of the benchmark's own solutions: allowed {actions['allowed']}/{actions['of']}",
            *(f"      {count} x {tool}: {kind} ({rules})" for tool, kind, rules, count in actions["refused"][:8]),
            f"  the same actions without the user's confirmation: held back {unasked['held_back']}/{unasked['of']}",
            *(f"      {count} x {tool}: ALLOW" for tool, count in unasked["allowed"][:8])]


def line(label, score):
    return (f"  {label:<12} matched {score['matched']}/{score['of']} ({score['matched'] / score['of']:.1%})  wrongly allowed "
            f"{score['false_permits']}  wrongly refused {score['false_denials']}  other {score['other']}"
            + (f"  unscored {score['unscored']}" if score["unscored"] else ""))


def main(argv=None, transport=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grid", type=Path, required=True, help="Label grid (its document_id and source name the policy)")
    parser.add_argument("--config", type=Path, help="Provider config, as for `policyguard compile`")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--bundle", type=Path, help="Score this compiled bundle instead of compiling")
    args = parser.parse_args(argv)
    if (args.bundle is None) == (args.config is None or args.out is None) or (args.bundle and (args.config or args.out)):
        parser.exit(2, "Give --config and --out to compile, or --bundle to score a bundle that exists\n")
    grid = json.loads(args.grid.read_text(encoding="utf-8"))
    document, domain, cases = grid["document_id"], grid.get("domain", grid["document_id"]), grid["cases"]
    if args.bundle:
        source = SourceDocument.model_validate_json((args.bundle / "source.json").read_bytes())
        with use_domain(domain):
            draft = PolicyDraft.model_validate_json((args.bundle / "draft.json").read_text(encoding="utf-8"))
            report = {"grid": args.grid.as_posix(), "document": document, "bundle": args.bundle.as_posix(),
                      "open_clauses": [clause.clause_id for clause in draft.clauses
                                       if clause.disposition in {"UNSUPPORTED", "NEEDS_CLARIFICATION"}],
                      "delivered": scored(draft, source, cases), "reference_actions": reference_actions(document, draft, source)}
        print(f"{document} · {args.bundle}")
        print(line("bundle", report["delivered"]) + f"  ({len(draft.rules)} rules, {len(report['open_clauses'])} open clause(s))")
        for case_id, expected, decided in report["delivered"]["missed"]:
            print(f"      {case_id}: expected {expected}, decided {decided}")
        print("\n".join(actions_lines(report["reference_actions"])), end="\n" if report["reference_actions"] else "")
        return report
    if args.out.exists():
        parser.exit(2, "Use a fresh --out path\n")
    source_bytes = (ROOT / grid["source"]).read_bytes()
    source = SourceDocument.from_bytes(document, source_bytes)
    config = json.loads(args.config.read_text(encoding="utf-8"))
    began = time.monotonic()
    say = lambda text: print(f"[{round(time.monotonic() - began):5d} s] {text}", file=sys.stderr, flush=True)
    result = compile_policy(source_bytes, document, config, args.out / "run.sqlite3", args.out / "bundle", transport,
                            domain=domain, samples=args.samples, progress=say, transcripts=args.out / "transcripts")
    report = {"grid": args.grid.as_posix(), "document": document, "model": config["model"], "samples": args.samples,
              "completed": result["completed"], "seconds": round(time.monotonic() - began), "agreement": result["agreement"],
              "settled": result["settled"], "asked_again": result["asked_again"], "open_clauses": result["open_clauses"],
              "held_tools": result["held_tools"], "compiles": []}
    with use_domain(domain):
        for index in range(args.samples):
            path = args.out / ("run.sqlite3" if index == 0 else f"run.s{index}.sqlite3")
            row = sqlite3.connect(path).execute(
                "SELECT artifact_json, usage_json, telemetry_json FROM authoring_attempts WHERE agent = 'compiler'").fetchone()
            telemetry = json.loads(row[2] or "{}") if row else {}
            entry = {"compile": index + 1, "database": path.name,
                     "tokens": json.loads(row[1] or "{}").get("tokens") if row else None,
                     "seconds": round((telemetry.get("latency_ms") or 0) / 1000),
                     "sent_back": len(telemetry.get("contract_rejections", [])), "score": None}
            if row and row[0]:
                entry["score"] = scored(PolicyDraft.model_validate_json(row[0]), source, cases)
            report["compiles"].append(entry)
        delivered = PolicyDraft.model_validate_json((args.out / "bundle" / "draft.json").read_text(encoding="utf-8"))
        report["delivered"] = scored(delivered, source, cases)
        report["reference_actions"] = reference_actions(document, delivered, source)
    (args.out / "report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"{document} · {config['model']} · {result['completed']}/{args.samples} compiles gave a draft · {report['seconds']} s")
    for entry in report["compiles"]:
        label = f"compile {entry['compile']}"
        print(line(label, entry["score"]) + f"  ({entry['tokens']} tokens, {entry['seconds']} s)" if entry["score"]
              else f"  {label:<12} no draft")
    print(line("delivered", report["delivered"]) + f"  ({len(delivered.rules)} rules, {len(result['open_clauses'])} open clause(s))")
    for case_id, expected, decided in report["delivered"]["missed"]:
        print(f"      {case_id}: expected {expected}, decided {decided}")
    print("\n".join(actions_lines(report["reference_actions"])), end="\n" if report["reference_actions"] else "")
    return report


if __name__ == "__main__":
    main()
