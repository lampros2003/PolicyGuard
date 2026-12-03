"""Compile a written policy into a reviewable rule bundle with a live model: challenger, compiler and one repair, or
several compiles that check and settle each other."""

import itertools
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .authoring import AuthoringRuns, draft_checker
from .consensus import consensus
from .incremental import CHANGES_FILE, VOCABULARY_FILE, changes, plan, vocabulary
from .lowering import save_lowered
from .models import PolicyDraft, SourceDocument, use_domain
from .resolve import UNSPOKEN, unspoken, write_findings
from .review import compatible
from .settle import disputed, overread, settle
from .transport import (CONFIG_KEYS, HttpTransport, ProviderRefusal, call_limits, follow_up_draft, listening,
                        live_attempt_from_config)
from .witnesses import development_finding_texts


class _Reported:
    """A provider transport that says what each model call is for and what became of it, and makes at most `at_once`
    calls at a time, whoever asks: the compiles, the parts of each and the clauses asked about again."""

    def __init__(self, inner, say, at_once):
        self._inner, self._say, self._calls = inner, say, itertools.count(1)
        self._free, self.sent = threading.BoundedSemaphore(at_once), 0

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def send(self, packet, max_tokens):
        context = packet.get("context") or {}
        what = (f"clause {context['clause']['clause_id']}" if packet.get("stage") == "clause-follow-up" else
                {"compiler": "compile", "repair": "repair"}.get(packet.get("agent_id"), str(packet.get("agent_id"))))
        if isinstance(context.get("part"), dict):
            part = context["part"]
            what += (f" of {len(part['passages'])} changed passage(s)" if "passages" in part else
                     f" part {part['number']} of {part['of']}")
        with self._free:
            number = next(self._calls)
            self.sent = max(self.sent, number)
            what = f"call {number}, {what}{' (corrections)' if 'contract_feedback' in context else ''}"
            self._say(f"{what}: sent")
            started = time.monotonic()
            try:
                with listening(lambda seconds, characters, answered: self._say(
                        f"{what}: {characters} characters after {seconds} s, {answered} of them the answer")):
                    answer, usage = self._inner.send(packet, max_tokens)
            except Exception as error:
                self._say(f"{what}: no answer after {round(time.monotonic() - started)} s: {str(error)[:200]}")
                raise
            self._say(f"{what}: answered after {round(time.monotonic() - started)} s, {usage['tokens']} tokens")
            return answer, usage


def stderr_progress():
    """A `progress` for `compile_policy` that writes each line to stderr after the seconds since it was made, in one
    write: model calls report from threads."""
    began = time.monotonic()
    return lambda line: sys.stderr.write(f"[{round(time.monotonic() - began):5d} s] {line}\n") and sys.stderr.flush()


def compile_policy(source_bytes, document_id, config, database, output, transport=None, domain="refund", samples=1,
                   progress=None, transcripts=None, previous=None):
    """Run the authoring pipeline on one policy document and write the bundle to `output`.

    The bundle holds `draft.json`, `source.json`, `source.md`, the generated `policy.rego` and a manifest. It is
    unreviewed and activates nothing: a refund-domain bundle is imported and reviewed in the web application, any
    other domain's bundle is loaded with `Guard.from_bundle`.

    A clause the compiler could not turn into rules does not stop the bundle: it holds its tools, whose calls go to
    a person instead of being allowed, and the result lists it under `open_clauses` with the compiler's question.
    So does a tool of the vocabulary that the policy never speaks about, which the draft neither permits, forbids
    outright nor holds otherwise: it becomes an open item `unspoken:<tool>` with the question whether it may be used
    (`resolve.unspoken`), and its calls go to a person until `policyguard resolve` answers it.

    With `samples` above 1 the policy is compiled that many times, at once, and the draft whose decisions agree most
    with the majority is delivered, with each sentence it left unsettled settled the way the other drafts settled it
    (`settle`). Only what is still open or faulted after that is asked about again, one call per clause. The other
    compiles take the place of the challenger and the repair, which are not called.
    `consensus.json` in the bundle says how much the drafts agreed, where they differ, what was settled and what
    became of each clause asked about again. A compiler's output varies from run to run; this removes the unlucky
    drafts and the unlucky sentences without any labels. With one sample a challenger first writes test cases from
    the policy alone, the clauses are asked about again right after the compile, and the draft gets one repair pass
    over what static analysis and the challenger's cases found.

    `progress`, when given, is called with one line of text for every model call sent, answered or lost and for
    every step that follows: a compile can take many minutes, and this says where it is. `transcripts`, a folder,
    receives one file per model call with what was sent, the model's reasoning and its answer.

    `previous`, the folder of an earlier bundle of the same document over the same vocabulary, has only what changed
    compiled again (`incremental`): the clauses of unchanged sentences and their rules are kept as that bundle has
    them, with what a person decided about them, and the model is given only the changed passages to compile, with
    the rest as context, as many times as `samples` says. The host checks then run on the whole draft. An unchanged
    policy makes no model call. Another document or vocabulary is compiled in full, and the result says why.
    `changes.json` in the bundle lists the clauses and rules kept, changed, added and removed; `vocabulary.json`
    records the vocabulary for the next such compile.
    """
    began = time.monotonic()
    if Path(database).exists() or Path(output).exists():
        raise ValueError("Choose fresh database and output paths")
    if not isinstance(config, dict) or not isinstance(config.get("model"), str):
        raise ValueError("Provider config needs a model and reservation")
    reservation = config.get("reservation")
    if (not isinstance(reservation, dict) or set(reservation) != {"tokens", "cost_microusd"}
            or any(type(value) is not int or value <= 0 for value in reservation.values())):
        raise ValueError("Reservation needs positive tokens and cost_microusd")
    if set(config) - CONFIG_KEYS:
        raise ValueError(f"Unknown provider config keys: {sorted(set(config) - CONFIG_KEYS)}")
    if type(samples) is not int or not 1 <= samples <= 9:
        raise ValueError("samples is between 1 and 9")
    say = progress or (lambda line: None)
    source = SourceDocument.from_bytes(document_id, source_bytes)
    increment, full = _increment(previous, source, domain, say) if previous is not None else (None, None)
    if increment is not None and not increment["passages"]:  # nothing to compile: no model, so no key is needed
        with use_domain(domain):
            draft = draft_checker(source)(increment["kept"])
            draft, manifest, remaining, unresolved = _bundle(draft, source, source_bytes, Path(output), domain, say)
        report = _reported(increment, draft, Path(output), source, 0, began, say)
        say(f"bundle written to {output}: {len(draft.rules)} rules, {len(unresolved)} open clause(s), no model call")
        return {**manifest, "domain": domain, "run_id": None, "selected_attempt": None, "output": str(output),
                "samples": samples, "completed": 0, "agreement": None, "findings": len(remaining), "settled": [],
                "asked_again": [], "open_clauses": [clause["clause_id"] for clause in unresolved],
                "held_tools": sorted({tool for clause in unresolved for tool in clause["tools"]}), "incremental": report}
    if transport is None:
        transport = HttpTransport(config["base_url"], config["model"], config["rates"],
                                  key_env=config.get("key_env", "POLICYGUARD_API_KEY"),
                                  path=config.get("path", "/chat/completions"),
                                  timeout=config.get("timeout", 60.0), extra_body=config.get("extra_body"),
                                  structured=config.get("structured"), transcripts=transcripts)
    follow_ups, concurrency, _ = call_limits(config)
    transport = _Reported(transport, say, concurrency)
    database = Path(database)
    database.parent.mkdir(parents=True, exist_ok=True)
    settings = {"source": source.model_dump(), "model": config["model"], "domain": domain,
                "max_calls": 3, "max_tokens": 3 * reservation["tokens"],
                "max_cost_microusd": 3 * reservation["cost_microusd"], "treatment": "C3_CHALLENGE"}
    if increment is not None:
        settings["increment"] = {key: increment[key] for key in ("kept", "passages", "before")}
        config = {**config, "part_characters": 0}  # the changed passages are compiled in one call
    started, candidates, failures = [], [], []
    for index in range(samples):
        runs = AuthoringRuns(database if index == 0 else database.with_name(f"{database.stem}.s{index}{database.suffix}"))
        run_id = runs.create(settings)
        if samples > 1 or increment is not None:
            runs.unchallenged(run_id)  # the compiles check each other; a challenger's answer would go unused
        else:
            result = live_attempt_from_config(runs, run_id, "challenger", config, transport=transport)
            if result["status"] != "CONTRACT_VALID":
                raise ValueError(f"challenger {result['status']}: {result['error']}")
        started.append((index, runs, run_id))

    def compiled(job):
        """The compile of one sample: None, or why it produced no draft."""
        _, runs, run_id = job
        try:
            result = live_attempt_from_config(runs, run_id, "compiler", config, transport=transport,
                                              defer_follow_ups=samples > 1)
            if result["status"] != "CONTRACT_VALID":
                raise ValueError(f"compiler {result['status']}: {result['error']}")
        except (ValueError, ProviderRefusal) as exc:
            return exc
        return None

    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, len(started)))) as pool:
        problems = list(pool.map(compiled, started))
    for (index, runs, run_id), problem in zip(started, problems):
        if problem is None:
            candidates.append((runs, run_id))
        elif samples == 1:
            raise problem
        else:
            failures.append(f"sample {index}: {problem}"[:300])
    if not candidates:
        raise ValueError("No sample produced a valid draft: " + " | ".join(failures))
    report, settled, settlements, asked, questions, lighter, readings = None, None, [], [], {}, {}, {}
    with use_domain(domain):
        if len(candidates) > 1:
            drafts = [PolicyDraft.model_validate_json(runs.inspect(run_id)["attempts"][1]["artifact_json"])
                      for runs, run_id in candidates]
            report = consensus(drafts, source)
            runs, run_id = candidates[report["index"]]
            say(f"{len(candidates)} of {samples} compiles gave a draft; the one kept decides like the majority on "
                f"{report['agreements'][report['index']]:.0%} of the inputs they were compared on")
            for tools in report["unusable_tools"]:
                if len(tools) > len(report["unusable_tools"][report["index"]]):
                    say(f"a draft was passed over: it has rules and no permission for {', '.join(tools)}")
            settled, settlements = settle(drafts, report["index"], report["agreements"], source, runs.checker(run_id))
            for note in settlements:
                if note["outcome"] not in {"unsettled", "kept"}:
                    say(f"settled from the other drafts: clause {note['clause_id']} ({note['was']}): {note['outcome']}")
        else:
            runs, run_id = candidates[0]
        if samples > 1 and follow_ups:
            before = settled or PolicyDraft.model_validate_json(runs.inspect(run_id)["attempts"][1]["artifact_json"])
            if len(candidates) > 1:
                rest = [draft for position, draft in enumerate(drafts) if position != report["index"]]
                try:
                    questions = disputed(before, rest, source)
                    lighter, readings = overread(before, rest, source)
                except Exception as error:  # the compiles are paid for: the draft is delivered without these questions
                    say(f"the kept draft was not compared with the others sentence by sentence: {type(error).__name__}: "
                        f"{str(error)[:200]}")
                if questions:
                    say(f"another compile refuses a call this draft allows under {len(questions)} sentence(s): "
                        f"{', '.join(questions)}")
                if lighter:
                    say(f"another compile allows a call this draft refuses under {len(lighter)} sentence(s): "
                        f"{', '.join(lighter)}")
            both = {clause_id: [text for text in (questions.get(clause_id), lighter.get(clause_id)) if text]
                    for clause_id in [*questions, *(clause_id for clause_id in lighter if clause_id not in questions)]}
            text, asked = follow_up_draft(runs, run_id, before.model_dump_json(), transport, reservation,
                                          {"tokens": 0, "cost_microusd": 0},
                                          config.get("max_output_tokens", reservation["tokens"]), follow_ups, concurrency,
                                          both, readings, len(candidates))
            settled = runs.checker(run_id)(json.loads(text))
            for note in asked:
                say(f"asked again: {note.get('clause_id') or 'follow-up calls'}: {note['outcome']}")
    attempts = runs.inspect(run_id)["attempts"]
    selected = attempts[1]
    if samples == 1 and increment is None:
        regression = json.loads(attempts[1]["regression_json"])
        findings = [*(regression.get("analysis") or []), *development_finding_texts(regression["challenge_findings"])][:64]
        if findings:
            result = live_attempt_from_config(runs, run_id, "repair", config, transport=transport, findings=findings)
            if result["status"] == "CONTRACT_VALID":
                selected = runs.inspect(run_id)["attempts"][-1]
    with use_domain(domain):
        draft = settled or PolicyDraft.model_validate_json(selected["artifact_json"])
        if domain == "refund":
            compatible(draft)
        draft, manifest, remaining, unresolved = _bundle(draft, source, source_bytes, Path(output), domain, say)
    summary = _reported(increment, draft, Path(output), source, transport.sent, began, say) if increment is not None else None
    followed = [{key: note.get(key) for key in ("clause_id", "outcome", "problem")} for note in asked]
    if samples > 1:
        agreed = report or {"index": 0, "agreements": [], "inputs": None, "contested": {}}
        (Path(output) / "consensus.json").write_text(json.dumps(
            {"samples": samples, "completed": len(candidates), "failed": failures, "chosen": agreed["index"],
             "agreements": agreed["agreements"], "unusable_tools": agreed.get("unusable_tools", []),
             "inputs": agreed["inputs"], "contested": agreed["contested"],
             "settled": settlements, "disputed": list(questions), "overread": list(lighter), "follow_ups": followed},
            indent=1) + "\n", encoding="utf-8")
    say(f"bundle written to {output}: {len(draft.rules)} rules, {len(unresolved)} open clause(s)"
        + (f" holding {', '.join(sorted({tool for clause in unresolved for tool in clause['tools']}))}; answer each "
           "with `policyguard resolve`" if unresolved else ""))
    return {**manifest, "domain": domain, "run_id": run_id, "selected_attempt": selected["id"], "output": str(output),
            "samples": samples, "completed": len(candidates),
            "agreement": report["agreement"] if report else None, "findings": len(remaining),
            "settled": [f"{note['clause_id']}: {note['outcome']}" for note in settlements if note["outcome"] not in {"unsettled", "kept"}],
            "asked_again": [f"{note['clause_id']}: {note['outcome']}" for note in followed if note["clause_id"]],
            "open_clauses": [clause["clause_id"] for clause in unresolved],
            "held_tools": sorted({tool for clause in unresolved for tool in clause["tools"]}),
            **({"incremental": summary} if summary is not None else
               {"model_calls": transport.sent, "seconds": round(time.monotonic() - began),
                **({"compiled_in_full": full} if full else {})})}


def _increment(previous, source, domain, say):
    """What of the bundle in `previous` this compile keeps (`incremental.plan`) and None, or None and why the policy
    is compiled in full."""
    with use_domain(domain):
        found = plan(previous, source)
    if "full" not in found and not found["kept"]["clauses"]:
        found = {"full": "no clause of the previous bundle stands unchanged in this document"}
    if "full" in found:
        say(f"compiled in full: {found['full']}")
        return None, found["full"]
    for note in found["notes"]:
        say(note)
    reused, compiled = found["sentences"]["reused"], found["sentences"]["compiled"]
    say(f"{reused} sentence(s) unchanged: {len(found['kept']['clauses'])} clause(s) and {len(found['kept']['rules'])} "
        f"rule(s) kept; {compiled} sentence(s) to compile again in {len(found['passages'])} passage(s)"
        + (f"; {found['sentences']['removed']} sentence(s) removed" if found["sentences"]["removed"] else ""))
    return found, None


def _bundle(draft, source, source_bytes, output, domain, say):
    """Write the bundle of `draft`: draft, source, Rego, manifest, findings, open clauses and the vocabulary it was
    compiled over. A tool the policy never speaks about becomes an open item first (`resolve.unspoken`), and each is
    said; a refund-domain bundle is a restrictive overlay on the web application's own tools and gets none. (draft,
    manifest, findings, open clauses). Call it inside `use_domain(domain)`."""
    if domain != "refund":
        draft = unspoken(draft, source)
    manifest = save_lowered(draft, source, output)
    remaining, unresolved = write_findings(draft, source, output)
    (output / "source.md").write_bytes(source_bytes)
    (output / VOCABULARY_FILE).write_text(json.dumps(vocabulary(), indent=1) + "\n", encoding="utf-8")
    for clause in unresolved:
        if clause["clause_id"].startswith(UNSPOKEN):
            say(f"open item {clause['clause_id']}: {clause['question']}")
    return draft, manifest, remaining, unresolved


def _reported(increment, draft, output, source, calls, began, say):
    """What a compile of the changed passages did, said and written to `changes.json`, with the review log carried
    over: a person's decision about a clause that was compiled again is marked superseded."""
    found = changes(increment["draft"], draft)
    kept = {clause["clause_id"] for clause in increment["kept"]["clauses"]}
    log = [entry if entry["clause_id"] in kept or entry.get("superseded") else
           {**entry, "superseded": f"its sentence changed; compiled again for document {source.sha256}"}
           for entry in increment["review_log"]]
    if log:
        (output / "review_log.json").write_text(json.dumps(log, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    superseded = sorted({entry["clause_id"] for entry, was in zip(log, increment["review_log"]) if entry is not was})
    report = {"sentences": increment["sentences"], "carried": {"clauses": len(kept), "rules": len(increment["kept"]["rules"])},
              **found, "check": increment["check"], "superseded": superseded, "model_calls": calls,
              "seconds": round(time.monotonic() - began)}
    (output / CHANGES_FILE).write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    for kind in ("clauses", "rules"):
        say(f"{kind}: {found[kind]['kept']} kept, " + ", ".join(
            f"{len(found[kind][what])} {what}" + (f" ({', '.join(found[kind][what])})" if found[kind][what] else "")
            for what in ("changed", "added", "removed")))
    if increment["check"]:
        say(f"a person resolved {', '.join(increment['check'])}, which lean(s) on a changed sentence: check it")
    if superseded:
        say(f"what a person decided about {', '.join(superseded)} no longer applies: the sentence changed")
    say(f"{calls} model call(s), {report['seconds']} s")
    return report
