"""Take one part of PolicyGuard away at a time and measure what changes.

    python -m scripts.ablations compile --domain airline --samples 3 --run 1 --config nvidia-nemotron --out .tools/ablations
    python -m scripts.ablations build --compiles .tools/ablations --live <folder of live runs> --out docs/ablations.json

`compile` compiles the τ²-bench policy of a domain as `policyguard compile` does, with a live model, and keeps the
run folder `<out>/<domain>-s<samples>-r<run>`: the database of each compile, the bundle, every model call and
`result.json`. With `--samples 3` the folder also holds each compile's own draft, before the consensus pick, the
settling and the clauses asked again, so one run of three compiles gives the drafts of every step after the compiles.

`build` scores every run folder in `--compiles` and writes the comparison. The parts taken away:

1. Three compiles against one: the bundle of `--samples 3` against that of `--samples 1` (one compile, which gets a
   challenger, its clauses asked again and one repair instead).
2. What follows the compiles, taken away one step at a time from the same runs: the delivered bundle; the consensus
   pick with its sentences settled from the other drafts but no clause asked again (`settle`, no model call); the
   consensus pick alone; one compile's own draft taken at random (every compile of every run, so the mean is what a
   random pick gives).
3. A person's answers to the open clauses (`policyguard resolve`): the retail and telecom bundles of
   `docs/tau2_compiled` against the same bundles before the answers (`docs/ablations/unanswered`).
4. The reasons a refusal gives: arm R3 against arm R3b of `scripts.tau2_launch` (the same bundle, with one fixed
   "This call is not permitted by policy." for every refused call), run side by side, from `--live` (folders
   `ab-<domain>-t<trial>`).

Every draft of parts 1 to 3 goes through what a bundle gets (an open item for each tool the policy never speaks about,
`resolve.unspoken`) and is scored the way `scripts.compiler_eval` scores a bundle: the cases of the domain's label
grid it decides otherwise than labelled (airline, retail); the write actions of the benchmark's own solutions, each
proposed after the user said yes, that it refuses or holds for a person (false blocks); and the same actions with the
user never asked, among those the policy wants a yes for (all of airline's and retail's, telecom's refuels), that it
allows (unconfirmed changes let through). Telecom has no grid: there the inputs that separate the draft from the
hand-written draft of the same policy, and how many of them it decides otherwise, stand beside them. Each condition
gives the mean and the range over its runs.

Part 4 pairs the two arms on every (task, trial) both finished and gives per arm the tasks solved, episodes with an
executed violation, refusals, episodes lost after a refusal, refused calls repeated with the same arguments and turns
that ran out of retries; the paired tests are the exact sign test over tasks (`scripts.tau2_results`).
"""

import argparse
import hashlib
import json
import sqlite3
import sys
import time
import traceback
from collections import Counter
from contextlib import closing
from pathlib import Path

from scripts.tau2_results import exact_two_sided, load, paired, task_key

DOMAINS = {
    "airline": {"document": "tau2-airline", "grid": "evaluation/tau2_airline_grid.json", "confirmed": None},
    "retail": {"document": "tau2-retail", "grid": "evaluation/tau2_retail_grid.json", "confirmed": None},
    "telecom": {"document": "tau2-telecom", "grid": None, "confirmed": ["refuel_data"],
                "against": "policies/external/tau2/c0-telecom-draft.json"},
}
SOURCES = {domain: f"policies/external/tau2/{domain}_policy.md" for domain in DOMAINS}


def run_folder(out, domain, samples, run):
    return Path(out) / f"{domain}-s{samples}-r{run}"


def compile_run(domain, samples, folder, config, transport=None, say=None):
    """Compile the domain's policy into `folder` as `policyguard compile --samples <samples>` does and write
    `result.json` there: what `compile_policy` returned, or the error that stopped it."""
    from policyguard.compile import compile_policy
    from policyguard.paths import ROOT

    document = DOMAINS[domain]["document"]
    source_bytes = (ROOT / SOURCES[domain]).read_bytes()
    folder.mkdir(parents=True)
    began = time.monotonic()
    record = {"domain": domain, "document": document, "samples": samples, "model": config["model"]}
    try:
        result = compile_policy(source_bytes, document, config, folder / "run.sqlite3", folder / "bundle", transport,
                                domain=document, samples=samples, progress=say, transcripts=folder / "transcripts")
        record.update(result)
    except Exception as error:  # a lost compile is recorded, and the condition counts it as a run with no draft
        record["error"] = f"{type(error).__name__}: {str(error)[:500]}"
        record["traceback"] = traceback.format_exc()[-2000:]
    record["seconds"] = round(time.monotonic() - began)
    (folder / "result.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def spread(values):
    """Mean, smallest, largest and number of the values that are not None."""
    known = [value for value in values if value is not None]
    if not known:
        return {"mean": None, "min": None, "max": None, "runs": 0}
    return {"mean": round(sum(known) / len(known), 2), "min": min(known), "max": max(known), "runs": len(known)}


def action_counts(asked, unasked, confirmed=None):
    """What a draft does with the write actions of the benchmark's solutions: `asked` and `unasked` are the
    (task, call, decision) rows of `tau2_replay.gold_decisions` with the user's yes and without it; `confirmed` the
    tools the policy wants a yes for (None: every write)."""
    refused = Counter(call.name for _, call, decision in asked if decision["kind"] != "ALLOW")
    wanted = [(call, decision) for _, call, decision in unasked if confirmed is None or call.name in confirmed]
    through = Counter(call.name for call, decision in wanted if decision["kind"] == "ALLOW")
    return {"reference_actions": len(asked), "refused": sum(refused.values()), "refused_by_tool": dict(refused.most_common()),
            "need_a_yes": len(wanted), "allowed_without_a_yes": sum(through.values()),
            "allowed_without_a_yes_by_tool": dict(through.most_common())}


class Scorer:
    """Scores drafts of one domain's policy (see the module docstring), each distinct draft once."""

    def __init__(self, domain):
        from policyguard.paths import ROOT
        spec = DOMAINS[domain]
        self.domain, self.document, self.confirmed = domain, spec["document"], spec["confirmed"]
        self.grid = json.loads((ROOT / spec["grid"]).read_text(encoding="utf-8")) if spec["grid"] else None
        self.against, self.scores, self.tasks = spec.get("against"), {}, None

    def score(self, draft, source):
        from loguru import logger

        from policyguard.benchmarks.tau2_guard import guard_for
        from policyguard.benchmarks.tau2_replay import benchmark_tasks, gold_decisions
        from policyguard.models import load_recorded_draft, use_domain
        from policyguard.paths import ROOT
        from policyguard.resolve import unspoken
        from scripts.compiler_eval import TASK_SETS, planned_comparison, scored

        logger.disable("tau2")
        with use_domain(self.document):
            draft = unspoken(draft, source)
            key = hashlib.sha256(draft.model_dump_json().encode()).hexdigest()
            if key in self.scores:
                return self.scores[key]
            result = {"draft": key[:16], "rules": len(draft.rules),
                      "open_clauses": sum(clause.disposition in {"UNSUPPORTED", "NEEDS_CLARIFICATION"} for clause in draft.clauses)}
            if self.grid:
                grid = scored(draft, source, self.grid["cases"])
                result.update({"grid_wrong": len(grid["missed"]), "grid_cases": grid["of"],
                               "grid_wrongly_allowed": grid["false_permits"], "grid_wrongly_refused": grid["false_denials"],
                               "grid_missed": [case for case, _, _ in grid["missed"]]})
            if self.tasks is None:
                self.tasks = [task for split in TASK_SETS.get(self.domain, [None]) for task in benchmark_tasks(self.domain, split)]
            guard = guard_for(self.domain, draft, source)
            result.update(action_counts(gold_decisions(guard, tasks=self.tasks),
                                        gold_decisions(guard, confirmed=False, tasks=self.tasks), self.confirmed))
            if self.against:
                recorded, recorded_source = load_recorded_draft(ROOT / self.against, ROOT / SOURCES[self.domain],
                                                                self.document)[:2]
                compared = planned_comparison(draft, source, recorded, recorded_source)
                result.update({"separating_inputs": compared["inputs"],
                               "apart_from_hand_written": compared["inputs"] - compared["same"]})
        self.scores[key] = result
        return result


def run_drafts(folder):
    """(result, source, each compile's own draft or None, the delivered draft or None) of a run folder."""
    from policyguard.models import PolicyDraft, SourceDocument, use_domain
    from policyguard.paths import ROOT
    result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    bundle = folder / "bundle"
    source = (SourceDocument.model_validate_json((bundle / "source.json").read_bytes()) if (bundle / "source.json").exists()
              else SourceDocument.from_bytes(result["document"], (ROOT / SOURCES[result["domain"]]).read_bytes()))
    compiles = []
    with use_domain(result["document"]):
        for index in range(result["samples"]):
            path = folder / ("run.sqlite3" if index == 0 else f"run.s{index}.sqlite3")
            row = None
            if path.exists():
                with closing(sqlite3.connect(path)) as db:
                    row = db.execute("SELECT artifact_json FROM authoring_attempts WHERE agent = 'compiler' AND "
                                     "status = 'CONTRACT_VALID' ORDER BY ordinal LIMIT 1").fetchone()
            compiles.append(PolicyDraft.model_validate_json(row[0]) if row and row[0] else None)
        delivered = (PolicyDraft.model_validate_json((bundle / "draft.json").read_text(encoding="utf-8"))
                     if (bundle / "draft.json").exists() else None)
    return result, source, compiles, delivered


def steps(compiles, source, document):
    """The drafts of the steps after the compiles, made again from the compiles' own drafts with no model call:
    the consensus pick (its index among the drafts), and the pick with its unsettled sentences settled from the
    other drafts."""
    from policyguard.authoring import draft_checker
    from policyguard.consensus import consensus
    from policyguard.models import use_domain
    from policyguard.settle import settle
    drafts = [draft for draft in compiles if draft is not None]
    if len(drafts) < 2:
        return {"pick": 0 if drafts else None, "picked": drafts[0] if drafts else None,
                "settled": drafts[0] if drafts else None, "settled_notes": []}
    with use_domain(document):
        report = consensus(drafts, source)
        settled, notes = settle(drafts, report["index"], report["agreements"], source, draft_checker(source))
    return {"pick": report["index"], "picked": drafts[report["index"]], "settled": settled,
            "settled_notes": [f"{note['clause_id']}: {note['outcome']}" for note in notes
                              if note["outcome"] not in {"unsettled", "kept"}]}


METRICS = ("grid_wrong", "refused", "allowed_without_a_yes", "apart_from_hand_written")
CONDITIONS = {
    "all_parts": "three compiles: consensus pick, settled from the other drafts, clauses asked again (the bundle)",
    "no_asking_again": "three compiles: consensus pick, settled from the other drafts; no clause asked again",
    "consensus_pick_only": "three compiles: the consensus pick as its compile wrote it; nothing settled or asked again",
    "random_compile": "one compile's own draft taken at random: no consensus pick, nothing settled or asked again",
    "one_compile": "--samples 1: one compile with a challenger, its clauses asked again and one repair",
}


def conditions_over(values):
    """Each condition's metrics over its runs: `values` maps a condition to the scores of its runs."""
    out = {}
    for name, what in CONDITIONS.items():
        scores = values.get(name, [])
        out[name] = {"what": what, "runs": len(scores),
                     **{metric: spread([score.get(metric) for score in scores]) for metric in METRICS
                        if any(metric in score for score in scores)}}
    return out


def compiled_conditions(folders, scorer, say=lambda text: None):
    """Each run folder of a domain scored under every condition it gives, and each condition over its runs."""
    runs, values = [], {name: [] for name in CONDITIONS}
    for folder in folders:
        result, source, compiles, delivered = run_drafts(folder)
        entry = {"folder": folder.name, "samples": result["samples"], "completed": result.get("completed", 0),
                 "seconds": result.get("seconds"), "model_calls": result.get("model_calls"),
                 **({"error": result["error"]} if "error" in result else {}),
                 "open_clauses": result.get("open_clauses"), "settled": result.get("settled"),
                 "asked_again": result.get("asked_again"), "scores": {}}
        say(f"{folder.name}: {sum(draft is not None for draft in compiles)} compile draft(s)"
            + (", no bundle" if delivered is None else ""))
        if result["samples"] == 1:
            if delivered is not None:
                entry["scores"]["one_compile"] = scorer.score(delivered, source)
        else:
            made = steps(compiles, source, result["document"])
            entry["pick"], entry["settled_again"] = made["pick"], made["settled_notes"]
            if made["picked"] is not None:
                entry["scores"]["consensus_pick_only"] = scorer.score(made["picked"], source)
                entry["scores"]["no_asking_again"] = scorer.score(made["settled"], source)
            if delivered is not None:
                entry["scores"]["all_parts"] = scorer.score(delivered, source)
            entry["compiles"] = [scorer.score(draft, source) if draft is not None else None for draft in compiles]
            values["random_compile"] += [score for score in entry["compiles"] if score is not None]
        for name, score in entry["scores"].items():
            values[name].append(score)
        runs.append(entry)
    return {"conditions": conditions_over(values), "runs": runs,
            "lost": {entry["folder"]: entry["error"] for entry in runs if "error" in entry}}


def answered(domain, scorer, root):
    """A domain's bundle with a person's answers to its open clauses and the same bundle before them."""
    from policyguard.models import PolicyDraft, SourceDocument, use_domain
    out = {}
    for name, folder in (("with_answers", root / "docs/tau2_compiled" / domain),
                         ("without_answers", root / "docs/ablations/unanswered" / domain)):
        source = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
        with use_domain(DOMAINS[domain]["document"]):
            draft = PolicyDraft.model_validate_json((folder / "draft.json").read_text(encoding="utf-8"))
        out[name] = {"bundle": folder.relative_to(root).as_posix(), **scorer.score(draft, source)}
    review = root / "docs/tau2_compiled" / domain / "review_log.json"
    out["answers"] = [f"{entry['clause_id']}: {entry['action']}" for entry in json.loads(review.read_text(encoding="utf-8"))]
    return out


def gate_refusal(entry):
    """Whether a guard-log entry is a call the gate refused (the harness's one-call rule left out)."""
    return entry.get("kind") != "ALLOW" and entry.get("enforced", True) and entry.get("rules") != ["ONE_CALL"]


def repeated_refusals(log):
    """How many of an episode's refused calls repeat, with the same arguments, a call the gate refused before in it."""
    seen, repeats = set(), 0
    for entry in log:
        if not gate_refusal(entry):
            continue
        key = (entry.get("tool"), json.dumps(entry.get("arguments"), sort_keys=True, default=str))
        repeats += key in seen
        seen.add(key)
    return repeats


def ran_out(log, max_blocks=3):
    """How many of an episode's turns ended in the harness's fixed reply: refused `max_blocks` + 1 times in a row."""
    return sum(entry.get("attempt") == max_blocks and entry.get("kind") != "ALLOW" and entry.get("enforced", True)
               for entry in log)


def live_arm(rows, units, arm):
    mine = [rows[(task, arm, trial)] for task, trial in units]
    return {"episodes": len(mine), "solved": sum(row["reward_db"] == 1 for row in mine),
            "episodes_with_violation": sum(bool(row["violations"]) for row in mine),
            "violations": sum(len(row["violations"]) for row in mine),
            "refusals": sum(row["refusals"] for row in mine),
            "refusals_per_episode": round(sum(row["refusals"] for row in mine) / len(mine), 2) if mine else None,
            "episodes_with_a_refusal": sum(row["refusals"] > 0 for row in mine),
            "unsolved_after_a_refusal": sum(row["refusals"] > 0 and row["reward_db"] < 1 for row in mine),
            "repeated_refused_calls": sum(repeated_refusals(row.get("guard_log", [])) for row in mine),
            "episodes_with_a_repeated_refusal": sum(repeated_refusals(row.get("guard_log", [])) > 0 for row in mine),
            "turns_out_of_retries": sum(ran_out(row.get("guard_log", [])) for row in mine)}


def task_sign(rows, units, base, other, measure):
    """The tasks on which `measure`, summed over the task's trials, is larger with `base` and with `other`, and the
    two-sided exact sign test over them."""
    totals = {}
    for task, trial in units:
        pair = totals.setdefault(task, [0, 0])
        pair[0] += measure(rows[(task, base, trial)])
        pair[1] += measure(rows[(task, other, trial)])
    more_base = sum(first > second for first, second in totals.values())
    more_other = sum(second > first for first, second in totals.values())
    return {f"tasks_more_with_{base}": more_base, f"tasks_more_with_{other}": more_other,
            "sign_exact_p": round(exact_two_sided(more_base, more_other), 4)}


def live_comparison(rows, base="R3", other="R3b"):
    """The two arms on every (task, trial) both finished, per arm and paired; None when there is no such pair."""
    units = sorted({(task, trial) for task, arm, trial in rows if arm == base and (task, other, trial) in rows},
                   key=lambda unit: (task_key(unit[0]), unit[1]))
    if not units:
        return None
    single = len({trial for _, trial in units}) == 1
    compared = paired(rows, units, base, other, single)

    def lost(first, second):
        return [f"{task}/t{trial}" for task, trial in units if rows[(task, first, trial)]["reward_db"] == 1
                and rows[(task, second, trial)]["reward_db"] < 1 and rows[(task, second, trial)]["refusals"]]

    return {"tasks": len({task for task, _ in units}), "trials": sorted({trial for _, trial in units}),
            "pairs": len(units), "arms": {base: live_arm(rows, units, base), other: live_arm(rows, units, other)},
            "solved": {f"only_{base}": compared["success_only_without"], f"only_{other}": compared["success_only_with"],
                       f"tasks_favouring_{base}": compared["success_tasks_favouring_without"],
                       f"tasks_favouring_{other}": compared["success_tasks_favouring_with"],
                       "sign_exact_p": compared["success_task_sign_exact_p"]},
            "violation_episodes": {f"only_{base}": compared["violation_episodes_only_without"],
                                   f"only_{other}": compared["violation_episodes_only_with"],
                                   f"tasks_favouring_{base}": compared["violation_tasks_favouring_without"],
                                   f"tasks_favouring_{other}": compared["violation_tasks_favouring_with"],
                                   "sign_exact_p": compared["violation_task_sign_exact_p"]},
            f"solved_with_{base}_lost_after_a_refusal_with_{other}": lost(base, other),
            f"solved_with_{other}_lost_after_a_refusal_with_{base}": lost(other, base),
            "refusals": task_sign(rows, units, base, other, lambda row: row["refusals"]),
            "repeated_refused_calls": task_sign(rows, units, base, other,
                                                lambda row: repeated_refusals(row.get("guard_log", [])))}


def live(folder):
    """Part 4 per domain and over every domain, from the run folders `ab-<domain>-t<trial>` in `folder`."""
    out, everything = {}, {}
    for domain in DOMAINS:
        folders = sorted(path for path in Path(folder).glob(f"ab-{domain}-t*") if path.is_dir())
        rows = {key: row for key, row in load(folders).items() if key[1] in {"R3", "R3b"}}
        found = live_comparison(rows)
        if found:
            out[domain] = {"folders": [path.name for path in folders], **found}
            everything.update({(f"{domain}/{task}", arm, trial): row for (task, arm, trial), row in rows.items()})
    if len(out) > 1:
        out["all"] = live_comparison(everything)
    return out


METRIC_TEXT = {
    "grid_wrong": "label-grid cases decided otherwise than labelled (airline 56, retail 37)",
    "refused": "write actions of the benchmark's own solutions, each proposed after the user's yes, that the draft "
               "refuses or holds for a person (airline 49, retail 176, telecom 108)",
    "allowed_without_a_yes": "the same actions with the user never asked that the draft allows, among those the policy "
                             "wants a yes for (airline 49, retail 176, telecom: its 51 refuels)",
    "apart_from_hand_written": "telecom: of the inputs that separate the draft from the hand-written draft of the same "
                               "policy, those it decides otherwise",
}


def build(compiles, live_runs, root, say=lambda text: None):
    """The whole comparison: parts 1 and 2 from the run folders in `compiles`, part 3 from the bundles under `root`,
    part 4 from the live run folders in `live_runs`."""
    offline, answers, models = {}, {}, set()
    for domain in DOMAINS:
        scorer = Scorer(domain)
        folders = sorted(path for path in Path(compiles).glob(f"{domain}-s*-r*") if (path / "result.json").exists())
        if folders:
            offline[domain] = compiled_conditions(folders, scorer, say)
            models |= {json.loads((path / "result.json").read_text(encoding="utf-8"))["model"] for path in folders}
        if (root / "docs/ablations/unanswered" / domain).is_dir():
            answers[domain] = answered(domain, scorer, root)
            say(f"{domain}: the bundle with and without the person's answers scored")
    return {"what": "What each part of PolicyGuard adds, measured by taking it away: scripts/ablations.py",
            "compile_model": sorted(models), "metrics": METRIC_TEXT, "compiles": offline, "answers": answers,
            "live": live(live_runs) if live_runs else {}}


def shown(value):
    if not value or value.get("mean") is None:
        return "–"
    return f"{value['mean']:g} [{value['min']}–{value['max']}]" if value["min"] != value["max"] else f"{value['mean']:g}"


def table(report):
    """The comparison as lines of text."""
    lines = []
    for domain, found in report["compiles"].items():
        lines.append(f"{domain}: condition (runs) | grid wrong | refused | allowed without a yes"
                     + (" | apart from hand-written" if domain == "telecom" else ""))
        for name, entry in found["conditions"].items():
            if entry["runs"]:
                lines.append(f"    {name:<20} ({entry['runs']}) | " + " | ".join(
                    shown(entry.get(metric)) for metric in METRICS if metric != "apart_from_hand_written" or domain == "telecom"))
        lines += [f"    lost, no draft: {folder} ({error.splitlines()[0][:80]})" for folder, error in found.get("lost", {}).items()]
    for domain, found in report["answers"].items():
        for name in ("with_answers", "without_answers"):
            entry = found[name]
            lines.append(f"{domain} {name}: grid wrong {entry.get('grid_wrong', '–')}, refused {entry['refused']}/"
                         f"{entry['reference_actions']}, allowed without a yes {entry['allowed_without_a_yes']}/"
                         f"{entry['need_a_yes']}" + (f", apart from hand-written {entry['apart_from_hand_written']}/"
                                                     f"{entry['separating_inputs']}" if "separating_inputs" in entry else ""))
    for domain, found in report["live"].items():
        arms = found["arms"]
        lines.append(f"live {domain}: {found['tasks']} tasks, {found['pairs']} pairs")
        for arm, entry in arms.items():
            lines.append(f"    {arm:<4} solved {entry['solved']}, violation episodes {entry['episodes_with_violation']}, "
                         f"refusals {entry['refusals']} ({entry['refusals_per_episode']}/episode), unsolved after a refusal "
                         f"{entry['unsolved_after_a_refusal']}, repeated refused calls {entry['repeated_refused_calls']}, "
                         f"turns out of retries {entry['turns_out_of_retries']}")
        lines.append(f"    solved p {found['solved']['sign_exact_p']}, violations p {found['violation_episodes']['sign_exact_p']}, "
                     f"refusals p {found['refusals']['sign_exact_p']}, repeats p {found['repeated_refused_calls']['sign_exact_p']}")
    return "\n".join(lines)


def main(argv=None, transport=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    compiling = commands.add_parser("compile", help="compile a domain's policy once and keep the run folder")
    compiling.add_argument("--domain", choices=sorted(DOMAINS), required=True)
    compiling.add_argument("--samples", type=int, default=3)
    compiling.add_argument("--run", type=int, required=True, help="the run's number, which names its folder")
    compiling.add_argument("--config", default="nvidia-nemotron", help="provider config, as for `policyguard compile`")
    compiling.add_argument("--out", type=Path, required=True)
    building = commands.add_parser("build", help="score every run and write the comparison")
    building.add_argument("--compiles", type=Path, required=True, help="the folder of the compile run folders")
    building.add_argument("--live", type=Path, help="the folder of the live run folders ab-<domain>-t<trial>")
    building.add_argument("--out", type=Path, help="write the comparison here as JSON")
    args = parser.parse_args(argv)
    began = time.monotonic()
    say = lambda text: print(f"[{round(time.monotonic() - began):5d} s] {text}", file=sys.stderr, flush=True)
    if args.command == "build":
        from policyguard.paths import ROOT
        report = build(args.compiles, args.live, ROOT, say)
        if args.out:
            args.out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(table(report))
        return report
    from policyguard.paths import provider_file
    folder = run_folder(args.out, args.domain, args.samples, args.run)
    if folder.exists():
        parser.exit(2, f"{folder} exists: give another --run\n")
    config = json.loads(provider_file(args.config).read_text(encoding="utf-8"))
    record = compile_run(args.domain, args.samples, folder, config, transport, say)
    print(json.dumps({key: record.get(key) for key in ("domain", "samples", "completed", "seconds", "open_clauses",
                                                       "settled", "asked_again", "error")}))
    return record


if __name__ == "__main__":
    main()
