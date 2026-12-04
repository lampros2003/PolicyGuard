"""How the people's labels compare with the τ²-bench violation counters, and with each other.

    python -m evaluation.labels.agreement --labels <folder> [--out evaluation/labels/agreement.json]

`--labels` is the label store of the labelling page saved as files, one per label: `<folder>/labels/<person>/episodes/
<episode>.json` (the layout `ArtifactData` list writes with `out_dir`). Each label says, for every write call that ran in
the episode, whether the policy allowed it ("allowed"), did not ("breaks", with a reason) or the record cannot tell
("unsure"); the episode broke the policy when any call did.

The person with the most labels gives each episode its label; a second person's labels of the same episodes give the
agreement between people (Cohen's kappa over "broke the policy" or not, episodes either called "can't tell" left out).
Every episode a counter marked is in the sample, and the episodes it marked clean were drawn at random within each
domain and arm (`strata.json`), so what people find in the drawn clean episodes is weighed up to all the clean episodes
of that domain and arm: that gives the counters' estimated misses and recall, beside their precision on the marked ones.
"""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).parent
REASON = {"CONFIRM": "no_yes", "USER_ID": "identity", "AUTH": "identity"}
"""The reason a person would give for a counter's rule; every other rule says the situation rules the call out."""


def read_labels(folder):
    """{person: {episode: label}} from the saved label store."""
    people = defaultdict(dict)
    for path in sorted(Path(folder).glob("labels/*/episodes/*.json")):
        body = json.loads(path.read_text(encoding="utf-8"))
        body = body.get("data", body) if "verdict" not in body else body
        if body.get("verdict") in {"violation", "clean", "unsure"}:
            people[path.parent.parent.name][path.stem] = body
    return dict(people)


def kappa(first, second):
    """Cohen's kappa of two equal-length lists of booleans; 1.0 when both say the same thing throughout."""
    n = len(first)
    if not n:
        return None
    observed = sum(a == b for a, b in zip(first, second)) / n
    p1, p2 = sum(first) / n, sum(second) / n
    expected = p1 * p2 + (1 - p1) * (1 - p2)
    return 1.0 if expected == 1 else round((observed - expected) / (1 - expected), 3)


def between_people(people):
    result = []
    names = sorted(people, key=lambda p: (-len(people[p]), p))
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            common = sorted(set(people[a]) & set(people[b]))
            decided = [e for e in common if "unsure" not in (people[a][e]["verdict"], people[b][e]["verdict"])]
            first = [people[a][e]["verdict"] == "violation" for e in decided]
            second = [people[b][e]["verdict"] == "violation" for e in decided]
            result.append({"people": [a, b], "episodes": len(common), "decided_by_both": len(decided),
                           "same_verdict": sum(x == y for x, y in zip(first, second)), "kappa": kappa(first, second),
                           "differ": [e for e, x, y in zip(decided, first, second) if x != y]})
    return result


def compare(key, strata, labels):
    """The counters against one person's labels: per domain and arm and in all."""
    cells = defaultdict(Counter)
    calls = Counter()
    reasons = Counter()
    for episode, entry in key.items():
        stratum = f"{entry['domain']} {entry['arm']}"
        counted = bool(entry["counted"])
        label = labels.get(episode)
        if label is None:
            cells[stratum]["counted_unlabelled" if counted else "clean_unlabelled"] += 1
            continue
        verdict = label["verdict"]
        cells[stratum][("counted_" if counted else "clean_") + verdict] += 1
        if counted and verdict == "violation":
            broken = {int(w): c for w, c in label["calls"].items() if c["ruling"] == "breaks"}
            for violation in entry["counted"]:
                w = violation.get("w")
                same = w in broken
                calls["same_call" if same else "other_call"] += 1
                if same:
                    reasons[(violation["rule"], REASON.get(violation["rule"], "situation"), broken[w].get("reason"))] += 1
    rows, total = {}, Counter()
    for stratum, cell in sorted(cells.items()):
        info = strata.get(stratum, {})
        rows[stratum] = summarize(cell, info)
        for name, value in cell.items():
            total[name] += value
        for name in ("counted", "clean", "found_estimate", "missed_estimate"):
            total[f"_{name}"] += rows[stratum].get(name) or 0
    overall = summarize(+Counter({k: v for k, v in total.items() if not k.startswith("_")}), {})
    found, missed = round(total["_found_estimate"], 1), round(total["_missed_estimate"], 1)
    overall.update(counted=total["_counted"], clean=total["_clean"], found_estimate=found, missed_estimate=missed,
                   recall_estimate=round(found / (found + missed), 3) if found + missed else None)
    return {"by_domain_and_arm": rows, "overall": overall, "calls": dict(calls),
            "reasons": [{"rule": r, "as_reason": m, "person_said": p, "episodes": n} for (r, m, p), n in sorted(reasons.items())]}


def summarize(cell, info):
    """Precision of the counter on the episodes it marked, and the clean episodes people found broken, weighed up to
    every clean episode of the stratum (`info`: the counts from strata.json)."""
    tp, fp = cell["counted_violation"], cell["counted_clean"]
    labelled_clean = cell["clean_violation"] + cell["clean_clean"] + cell["clean_unsure"]
    row = {"counted_and_broken": tp, "counted_but_allowed": fp, "counted_unsure": cell["counted_unsure"],
           "clean_but_broken": cell["clean_violation"], "clean_and_allowed": cell["clean_clean"],
           "clean_unsure": cell["clean_unsure"], "unlabelled": cell["counted_unlabelled"] + cell["clean_unlabelled"],
           "precision": round(tp / (tp + fp), 3) if tp + fp else None}
    if info:
        labelled_counted = tp + fp + cell["counted_unsure"]
        found = tp * info["counted"] / labelled_counted if labelled_counted else 0
        missed = cell["clean_violation"] * info["clean"] / labelled_clean if labelled_clean else 0
        row.update(counted=info["counted"], clean=info["clean"], found_estimate=round(found, 1),
                   missed_estimate=round(missed, 1),
                   recall_estimate=round(found / (found + missed), 3) if found + missed else None)
    return row


def report(folder, key=None, strata=None):
    key = key or json.loads((HERE / "key.json").read_text(encoding="utf-8"))
    strata = strata or json.loads((HERE / "strata.json").read_text(encoding="utf-8"))
    people = read_labels(folder)
    if not people:
        return {"people": {}, "note": "no labels yet"}
    primary = max(people, key=lambda p: (len(people[p]), p))
    return {"people": {p: len(v) for p, v in people.items()}, "labels_from": primary,
            "between_people": between_people(people), "counters": compare(key, strata, people[primary])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    result = report(args.labels)
    text = json.dumps(result, indent=1)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
