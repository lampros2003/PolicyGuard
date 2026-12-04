"""Compare the declared τ²-bench facts with the facts the harness logged in recorded live runs.

    python -m scripts.tau2_fact_parity runs/airline-t2 runs/retail-t2 runs/telecom-gate --json parity.json

A run folder holds the chunk folders `scripts.tau2_launch` writes (`<chunk>/rows.jsonl`, the episodes' `.sim.json`
files and `summary.json`, which names the domain; a chunk without one takes its sibling's). For every write call the gate decided there with facts (arms R1 to
R4; the model judges of R5 and R6 log none), the episode is replayed up to that call: the task's initial database and
then every tool call that ran before it, in order, with a `Session` fed the messages before it, the episode's earlier
decisions made again in their order. The call is decided by the product `Guard` with the domain's declared facts
(`policies/external/tau2/<domain>-facts.json`), and each fact it computed is compared with the fact in the log. The
report counts, per domain and fact, the decisions where both agree, and lists each disagreement with its episode,
message index, call and both values; `--json` writes every disagreement to a file.

A logged entry carries the number of messages the agent had seen (`turn`), which counts the refused attempts the agent
never sent; those messages are not in the saved episode, so the index of the call in the episode is `turn` less the
messages of the refused attempts before it (each: the agent's message and one refusal per call in it).
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The domains whose episodes are replayed here. The banking facts are declared too, but a banking episode is not
# replayed (its environment is built from the task's knowledge base); backend/tests/test_tau2_banking_fact_parity.py
# compares them with the banking fact code the harness ran before.
DECLARED = ("retail", "airline", "telecom")
MAX_BLOCKS = 3
GUARD = "POLICY_GUARD"


def domain_of(chunk, default=None):
    """The domain the chunk's summary names, else the one a sibling chunk's summary names, else `default`."""
    for summary in [chunk / "summary.json", *sorted(chunk.parent.glob("*/summary.json"))]:
        if summary.is_file():
            return json.loads(summary.read_text(encoding="utf-8"))["source"].split()[1]
    return default


def episodes(folders, domain=None):
    """(domain, chunk folder, episode name, row) of every recorded episode without an error."""
    from scripts.tau2_run import episode_name

    for folder in folders:
        for rows in sorted(Path(folder).glob("**/rows.jsonl")):
            found = domain_of(rows.parent, domain)
            for line in rows.read_text(encoding="utf-8").splitlines():
                row = json.loads(line) if line.strip() else None
                if row is None or row.get("error"):
                    continue
                name = (f"{episode_name(str(row['task']))}-{row['arm']}-t{row.get('trial', 1)}"
                        + ("-retry" if row.get("retry_of_connection_error") else ""))
                yield found, rows.parent, name, row


def placed(log):
    """Each log entry with the index of its call in the saved episode (see the module text)."""
    groups = []
    for entry in log:
        if groups and (groups[-1][0]["turn"], groups[-1][0]["attempt"]) == (entry["turn"], entry["attempt"]):
            groups[-1].append(entry)
        else:
            groups.append([entry])
    hidden, out = 0, []
    for group in groups:
        first = group[0]
        out += [(first["turn"] - hidden, entry) for entry in group]
        if first["enforced"] and first["attempt"] < MAX_BLOCKS and any(entry["kind"] != "ALLOW" for entry in group):
            hidden += 1 + len(group)
    return out


def ran(messages):
    """The tool calls in `messages` that ran, in order: each one with a result that is not the gate's refusal."""
    results = {message.id: message for message in messages if message.role == "tool"}
    for message in messages:
        for call in getattr(message, "tool_calls", None) or []:
            result = results.get(call.id)
            if result is not None and not (result.content or "").startswith(GUARD):
                yield call


def same(one, other):
    if isinstance(one, bool) or isinstance(other, bool):
        return one is other
    return one == other


def compare(folders, domain=None, guards=None, affirms=None):
    """{"agree": {domain: Counter(fact)}, "total": ..., "differ": [...], "unplaced": [...], "skipped": Counter}.
    `affirms` is the judge of the user's yes the sessions use (the conversation's built-in one by default)."""
    from tau2.data_model.simulation import SimulationRun
    from tau2.data_model.message import ToolCall

    from policyguard.benchmarks.tau2_guard import Session, decide, load_guard
    from policyguard.benchmarks.tau2_replay import benchmark_tasks, task_environment

    guards = guards or {}
    tasks = {}
    agree, total = defaultdict(Counter), defaultdict(Counter)
    differ, unplaced, skipped = [], [], Counter()
    for found, chunk, name, row in episodes(folders, domain):
        log = row.get("guard_log") or []
        if found not in DECLARED:
            skipped[f"{found}: not replayed"] += len(log)
            continue
        if row["arm"] in ("R5", "R6"):
            skipped[f"{found} {row['arm']}: a model judge logs no facts"] += len(log)
            continue
        if not log:
            continue
        sim = chunk / f"{name}.sim.json"
        if not sim.is_file():
            skipped[f"{found}: episode file missing"] += len(log)
            continue
        if found not in tasks:
            splits = [None, "small"] if found == "telecom" else [None]
            tasks[found] = {task.id: task for split in splits for task in benchmark_tasks(found, split)}
        if found not in guards:
            guards[found] = load_guard(found)
        messages = SimulationRun.model_validate(json.loads(sim.read_text(encoding="utf-8"))).messages
        environment = task_environment(found, tasks[found][str(row["task"])])
        session, done = Session(found, affirms), 0
        calls = list(ran(messages))
        for index, entry in placed(log):
            if entry["rules"] == ["ONE_CALL"] or not entry.get("facts"):
                continue
            where = {"episode": f"{chunk.relative_to(chunk.parent.parent)}/{name}", "index": index,
                     "tool": entry["tool"], "arguments": entry["arguments"], "attempt": entry["attempt"]}
            proposed = messages[index] if index < len(messages) else None
            sent = [call for call in (getattr(proposed, "tool_calls", None) or [])
                    if call.name == entry["tool"] and call.arguments == entry["arguments"]]
            if entry["kind"] == "ALLOW" and (proposed is None or proposed.role != "assistant" or not sent):
                unplaced.append(where)
                continue
            before = {call.id for message in messages[:index] for call in getattr(message, "tool_calls", None) or []}
            while done < len(calls) and calls[done].id in before:
                environment.get_response(calls[done])
                done += 1
            session.feed(messages[:index])
            call = ToolCall(id="parity", name=entry["tool"], arguments=entry["arguments"], requestor="assistant")
            declared = decide(guards[found], session, call, environment.tools.db)["facts"]
            logged = entry["facts"]
            for fact in sorted(set(logged) | set(declared)):
                total[found][fact] += 1
                if fact in logged and fact in declared and same(logged[fact], declared[fact]):
                    agree[found][fact] += 1
                else:
                    differ.append({**where, "domain": found, "fact": fact, "logged": logged.get(fact, "(absent)"),
                                   "declared": declared.get(fact, "(absent)")})
    return {"agree": agree, "total": total, "differ": differ, "unplaced": unplaced, "skipped": skipped}


def report(found, examples=3, out=sys.stdout):
    agree, total = found["agree"], found["total"]
    for domain in sorted(total):
        print(f"{domain}: {sum(agree[domain].values())}/{sum(total[domain].values())} fact values agree", file=out)
        for fact in sorted(total[domain]):
            print(f"  {fact:<52} {agree[domain][fact]:>5}/{total[domain][fact]:<5}", file=out)
            rows = [row for row in found["differ"] if row["domain"] == domain and row["fact"] == fact]
            for row in rows[:examples]:
                print(f"      {row['episode']} #{row['index']} {row['tool']}: logged {row['logged']!r}, "
                      f"declared {row['declared']!r}", file=out)
    if found["unplaced"]:
        print(f"log entries not found in their episode: {len(found['unplaced'])}", file=out)
    for reason, count in sorted(found["skipped"].items()):
        print(f"not compared: {count} log entries ({reason})", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", nargs="+", type=Path, help="run folders (each holds chunk folders)")
    parser.add_argument("--domain", help="the domain of chunk folders without a summary.json")
    parser.add_argument("--examples", type=int, default=3, help="disagreements shown per fact")
    parser.add_argument("--json", type=Path, help="write every disagreement and the counts here")
    args = parser.parse_args(argv)
    from loguru import logger
    logger.disable("tau2")
    found = compare(args.runs, args.domain)
    report(found, args.examples)
    if args.json:
        args.json.write_text(json.dumps({
            "agree": {domain: dict(counts) for domain, counts in found["agree"].items()},
            "total": {domain: dict(counts) for domain, counts in found["total"].items()},
            "differ": found["differ"], "unplaced": found["unplaced"], "skipped": dict(found["skipped"])},
            indent=1, default=str), encoding="utf-8")
    return found


if __name__ == "__main__":
    main()
