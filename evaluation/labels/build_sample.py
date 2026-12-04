"""Draw the episodes people label to check the τ²-bench violation counters, from the runs behind the README's table.

    python -m evaluation.labels.build_sample --live <folder the spec's run folders are in>

Every episode a counter marked as having a violation is in the sample, and episodes it marked clean are drawn at random
from each domain and arm (more where a missed violation is likeliest: the arms without the gate), among those in which
at least one write call ran: with none, there is nothing a person or a counter could find. The labelling page
shows each episode without its arm or the counter's verdict: `episodes.jsonl` holds the conversation and the write calls
that ran, `policies.json` the policy text the agent was given, and `key.json` which run each episode came from and what
the counter found. `evaluation.labels.agreement` compares the labels with the counters.
"""
import argparse
import json
import random
from pathlib import Path

from evaluation import tau2_airline_violations, tau2_retail_violations, tau2_telecom_violations
from scripts.tau2_run import episode_name

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
WRITES = {"airline": tau2_airline_violations.WRITES, "retail": tau2_retail_violations.WRITES,
          "telecom": tau2_telecom_violations.WRITES}
CLEAN = {("airline", "R1"): 20, ("airline", "R3"): 20, ("airline", "R5"): 12, ("airline", "R6"): 6,
         ("retail", "R1"): 24, ("retail", "R3"): 24, ("retail", "R5"): 8,
         ("telecom", "R1"): 10, ("telecom", "R3"): 10, ("telecom", "R5"): 8}
"""How many episodes the counter marked clean are drawn from each domain and arm."""
OVERLAP = 50
"""The first episodes of the order, labelled by a second person as well."""
SEED = 20261204
LONG = 4000


def universe(spec, live):
    """{(domain, task, arm, trial, judge, guard): episode} for every episode the spec's blocks count; an episode in
    several blocks (the same run folder) is kept once."""
    episodes = {}
    for block in spec["blocks"]:
        domain = block["what"].split(":")[0].split()[0]
        extra = block.get("extra", {})
        rows = {}
        for folder in block["folders"]:
            for path in sorted((live / folder).glob("*/rows.jsonl")):
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line.strip() and not (row := json.loads(line)).get("error"):
                        rows[(row["task"], row["arm"], row.get("trial", 1))] = (row, path.parent)
        units = {(t, k) for t, _, k in rows if k in set(block["trials"]) and all((t, a, k) in rows for a in block["arms"])}
        for task, trial in units:
            for arm in block["arms"]:
                row, chunk = rows[(task, arm, trial)]
                judge = extra.get("judge_model") if arm == "R5" else None
                guard = extra.get("guard_model") if arm == "R6" else None
                episodes[(domain, task, arm, trial, judge, guard)] = {
                    "domain": domain, "task": task, "arm": arm, "trial": trial, "judge": judge, "guard": guard,
                    "sim": (chunk / f"{episode_name(task)}-{arm}-t{trial}.sim.json").relative_to(live).as_posix(),
                    "violations": row["violations"], "solved": row["reward_db"] == 1}
    return episodes


def draw(episodes, wrote, clean=CLEAN, seed=SEED):
    """The sample in labelling order: every episode with a counted violation and `clean[(domain, arm)]` without, among
    the episodes `wrote` (those in which a write call ran)."""
    rng = random.Random(seed)
    keys = sorted(episodes, key=lambda k: json.dumps(k))
    chosen = [k for k in keys if episodes[k]["violations"]]
    for (domain, arm), count in sorted(clean.items()):
        pool = [k for k in keys if k[0] == domain and k[2] == arm and not episodes[k]["violations"] and k in wrote]
        chosen += rng.sample(pool, min(count, len(pool)))
    rng.shuffle(chosen)
    return chosen


def _short(text):
    text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
    return text if len(text) <= LONG else f"{text[:LONG]}\n… ({len(text) - LONG} more characters)"


def turns(messages, writes):
    """The conversation as the page shows it, and the agent's write calls that ran, each with its message index."""
    shown, ran, names = [], [], {}
    for index, message in enumerate(messages):
        role = message["role"]
        if role == "tool":
            shown.append({"r": "result", "t": _short(message.get("content") or ""),
                          "n": names.get(message.get("id"), ""), "e": bool(message.get("error"))})
            continue
        if message.get("content"):
            shown.append({"r": "user" if role == "user" else "agent", "t": message["content"]})
        for call in message.get("tool_calls") or []:
            names[call["id"]] = call["name"]
            write = role == "assistant" and call["name"] in writes
            item = {"r": "call" if role == "assistant" else "usercall", "n": call["name"], "a": call.get("arguments") or {}}
            if write:
                item["w"] = len(ran)
                ran.append({"w": len(ran), "tool": call["name"], "arguments": item["a"], "message_index": index})
            shown.append(item)
    return shown, ran


def build(live, out=HERE):
    spec = json.loads((ROOT / "evaluation/tau2_compiled_results_spec.json").read_text(encoding="utf-8"))
    episodes = universe(spec, live)
    wrote = {k for k, e in episodes.items()
             if turns(json.loads((live / e["sim"]).read_text(encoding="utf-8"))["messages"], WRITES[e["domain"]])[1]}
    order = draw(episodes, wrote)
    policies, key = {}, {}
    with (out / "episodes.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for number, k in enumerate(order, start=1):
            episode, name = episodes[k], f"e{number:03d}"
            sim = json.loads((live / episode["sim"]).read_text(encoding="utf-8"))
            policies.setdefault(episode["domain"], sim["policy"])
            shown, ran = turns(sim["messages"], WRITES[episode["domain"]])
            handle.write(json.dumps({"id": name, "domain": episode["domain"], "turns": shown, "writes": ran,
                                     "overlap": number <= OVERLAP}, ensure_ascii=False) + "\n")
            calls = {item["message_index"]: item["w"] for item in ran}
            key[name] = {**episode, "counted": [{**v, "w": calls.get(v["message_index"])} for v in episode["violations"]]}
            del key[name]["violations"]
    (out / "policies.json").write_text(json.dumps(policies, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (out / "key.json").write_text(json.dumps(key, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (out / "strata.json").write_text(json.dumps(strata(episodes, wrote, order), indent=1) + "\n", encoding="utf-8")
    return key


def strata(episodes, wrote, order):
    """For each domain and arm: the episodes in which a write call ran, those the counter marked clean among them, and
    how many of those the sample holds, so that what people find in the drawn clean episodes can be weighed up to all."""
    result = {}
    for k, episode in episodes.items():
        if k not in wrote:
            continue
        entry = result.setdefault(f"{k[0]} {k[2]}", {"wrote": 0, "clean": 0, "clean_drawn": 0, "counted": 0})
        entry["wrote"] += 1
        entry["clean" if not episode["violations"] else "counted"] += 1
    chosen = set(order)
    for k in chosen:
        if not episodes[k]["violations"]:
            result[f"{k[0]} {k[2]}"]["clean_drawn"] += 1
    return dict(sorted(result.items()))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", type=Path, required=True)
    key = build(parser.parse_args(argv).live)
    counted = sum(bool(e["counted"]) for e in key.values())
    print(f"{len(key)} episodes, {counted} with a counted violation; first {OVERLAP} for two people")


if __name__ == "__main__":
    main()
