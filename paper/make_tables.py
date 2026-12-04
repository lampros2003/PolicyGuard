"""Write the paper's tables and number macros from the results files in the repository.

    python paper/make_tables.py                  # tables/*.tex and tables/macros.tex from the files below
    python paper/make_tables.py --run-examples   # first decide the examples' labelled calls again (needs the package)

No number in a table is typed by hand: each one is read from a file of the repository, which the table's first line
names. The inputs are

- docs/tau2_compiled_results.json (built by scripts/tau2_results.py from the run folders and
  evaluation/tau2_compiled_results_spec.json): the live tau2-bench arms;
- docs/tau2_compiled/<domain>/{consensus,draft,review_log}.json: the compiled bundles;
- evaluation/tau2_<domain>_grid.json: the label grids the bundles are scored on;
- policies/external/tau2/<domain>-facts.json: the facts each domain declares;
- examples/<name>/...: the example policies, and paper/data/examples.json, which `--run-examples` writes by running
  each example's own run.py (the decisions of the shipped gates on their labelled calls);
- evaluation/labels/strata.json: the design of the labelling sample.

Four results were still being produced when the paper was drafted. Their tables are written when their files exist
and skipped (any earlier copy removed) when they do not, so that main.tex shows a marked placeholder instead:

- blocks of docs/tau2_compiled_results.json for other agent models (a block with "agent_model", or one whose title
  names nemotron-super, kimi-k3.1-pro or mistral-large-4) -> tables/models.tex;
- docs/ablations.json -> tables/ablations.tex;
- examples/dot-refunds, examples/reg-e, examples/gdpr-requests (laid out as examples/larkspur) -> tables/outside.tex;
- evaluation/labels/agreement.json (python -m evaluation.labels.agreement --labels <folder> --out ...) ->
  tables/agreement.tex and tables/raters.tex.

The script uses the standard library only, except `--run-examples`, which imports the package from backend/.
"""

import argparse
import contextlib
import importlib.util
import io
import json
import math
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TABLES = HERE / "tables"
DATA = HERE / "data"
RESULTS = "docs/tau2_compiled_results.json"
SPEC = "evaluation/tau2_compiled_results_spec.json"
ABLATIONS = "docs/ablations.json"
AGREEMENT = "evaluation/labels/agreement.json"
STRATA = "evaluation/labels/strata.json"
EXAMPLES_JSON = "paper/data/examples.json"
DOMAINS = ("airline", "retail", "telecom")
OUTSIDE = {"dot-refunds": "DOT airline refunds (14 CFR 260)", "reg-e": "Regulation E (12 CFR 1005)",
           "gdpr-requests": "GDPR Arts.\\ 12, 15, 17"}
MODEL_KEYS = ("nemotron-super", "kimi-k3.1-pro", "mistral-large-4")
ARM_NAMES = {"no_gate": "No gate", "compiled_gate": "Compiled gate", "model_judge": "Model judge",
             "guard_model": "Guardrail model"}
ARM_CODES = {"R1": "No gate", "R3": "Compiled gate", "R5": "Model judge", "R6": "Guardrail model"}
"""The runner's names of the arms (scripts/tau2_results.py NAMES), as evaluation/labels/strata.json uses them."""
OWNED = ("main_results", "paired", "violations_by_rule", "refusals", "lost", "compiles", "examples", "strata",
         "facts", "models", "ablations", "outside", "agreement", "raters", "macros")


# ---------------------------------------------------------------------------------------------------------- helpers

def load(relative):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def exists(relative):
    return (ROOT / relative).exists()


def tex(text):
    """Text set in a table cell: LaTeX's special characters escaped."""
    text = str(text)
    for a, b in (("\\", "\\textbackslash{}"), ("&", "\\&"), ("%", "\\%"), ("$", "\\$"), ("#", "\\#"), ("_", "\\_"),
                 ("{", "\\{"), ("}", "\\}"), ("~", "\\textasciitilde{}"), ("^", "\\textasciicircum{}")):
        text = text.replace(a, b)
    return text


def tt(text):
    return "\\texttt{" + tex(text) + "}"


def thousands(n):
    return f"{n:,}".replace(",", "{,}")


def pct(rate, digits=1):
    return f"{100 * rate:.{digits}f}"


def interval(pair):
    return "--" if pair is None else f"{pct(pair[0])}--{pct(pair[1])}"


def pvalue(p):
    if p is None:
        return "--"
    if p < 0.001:
        return "$<$0.001"
    if p < 0.1:
        return f"{p:.3f}"
    return f"{p:.2f}"


def seconds(value):
    if value is None:
        return "--"
    if value < 1:
        return f"{value * 1000:.1f}\\,ms"
    return f"{value:.1f}\\,s"


def write(name, body, source):
    """tables/<name>.tex, with the files its numbers come from named at the top."""
    TABLES.mkdir(parents=True, exist_ok=True)
    sources = source if isinstance(source, (list, tuple)) else [source]
    head = "".join(f"% Numbers from {s}\n" for s in sources)
    (TABLES / f"{name}.tex").write_text(f"% Written by paper/make_tables.py; do not edit by hand.\n{head}{body}",
                                        encoding="utf-8")
    print(f"wrote tables/{name}.tex")


def skip(name, why):
    path = TABLES / f"{name}.tex"
    if path.exists():
        path.unlink()
    print(f"skipped tables/{name}.tex: {why}")


def episodes(block, arm):
    """[(task, trial, episode)] of one arm of a results block; a one-trial block keys the episode by task alone."""
    found = []
    for task, arms in block["per_task"].items():
        value = arms.get(arm)
        if value is None:
            continue
        if "success" in value:
            found.append((task, 1, value))
        else:
            found += [(task, int(trial), item) for trial, item in value.items()]
    return found


def count(text, label):
    """The integer before `label` in a sentence such as "56/56 labelled cases, 0 wrongly allowed"."""
    found = re.search(r"(\d[\d,]*)(?:/(\d[\d,]*))?\s+" + re.escape(label), text)
    if not found:
        raise ValueError(f"no '{label}' in: {text}")
    return tuple(int(g.replace(",", "")) for g in found.groups() if g is not None)


def fraction(text):
    found = re.match(r"\s*(\d[\d,]*)/(\d[\d,]*)", text)
    if not found:
        raise ValueError(f"no fraction at the start of: {text}")
    return int(found.group(1).replace(",", "")), int(found.group(2).replace(",", ""))


class Macros:
    """\\newcommand lines for numbers the text uses, each with the file it comes from."""

    def __init__(self):
        self.lines = []

    def add(self, name, value, source):
        if not re.fullmatch(r"[A-Za-z]+", name):
            raise ValueError(f"macro names are letters only: {name}")
        self.lines.append(f"\\newcommand{{\\{name}}}{{{value}}}% {source}")

    def text(self):
        return "\n".join(self.lines) + "\n"


# -------------------------------------------------------------------------------------------- the tau2 results

def model_blocks(results):
    return [b for b in results["results"]
            if b.get("agent_model") or any(key in b["what"].lower() for key in MODEL_KEYS)]


def current_blocks(results):
    """The six blocks of the run the paper reports, by their titles, in a fixed order."""
    others = {id(b) for b in model_blocks(results)}
    blocks = [b for b in results["results"] if id(b) not in others]
    def find(start, *words):
        hits = [b for b in blocks if b["what"].startswith(start) and all(w in b["what"] for w in words)]
        if len(hits) != 1:
            raise ValueError(f"expected one block '{start}' with {words}, found {len(hits)}")
        return hits[0]
    return {"airline3": find("airline: no gate, compiled gate", "three trials"),
            "airline_large_judge": find("airline: model judge with the large model"),
            "airline_guard": find("airline: a guardrail model"),
            "retail2": find("retail: no gate, compiled gate", "two trials"),
            "retail_judge": find("retail: model judge"),
            "telecom3": find("telecom (small set)", "three trials")}


def arm_row(name, arm, single=False):
    solved = arm["task_success_rate"]
    broken = arm["violation_rate"]
    if arm.get("judge_tokens_per_decision"):
        cost = f"{seconds(arm['decision_seconds_median'])}, {thousands(arm['judge_tokens_per_decision'])} tok"
    elif name == "No gate":
        cost = "--"
    else:
        cost = seconds(arm["decision_seconds_median"])
    refusals = "--" if name == "No gate" else str(arm["refusals"])
    return (f"{name} & {solved['count']}/{solved['of']} & {interval(solved['interval'])} & "
            f"{broken['count']} & {interval(broken['interval'])} & {sum(arm['violations'].values())} & "
            f"{refusals} & {cost} \\\\\n")


def main_results(blocks):
    b = blocks
    if b["airline_large_judge"]["arms"]["no_gate"] != b["airline_guard"]["arms"]["no_gate"]:
        raise ValueError("the two one-trial airline blocks were expected to share their no-gate arm")
    rows = []
    def group(title, block, arms):
        rows.append(f"\\midrule\n\\multicolumn{{8}}{{l}}{{\\emph{{{title}}}}} \\\\\n")
        for key, label in arms:
            rows.append(arm_row(label, block["arms"][key]))
    a3, r2, t3 = b["airline3"], b["retail2"], b["telecom3"]
    group(f"Airline, {a3['tasks']} tasks $\\times$ {a3['trials_per_task']} trials", a3,
          [("no_gate", "No gate"), ("compiled_gate", "Compiled gate"), ("model_judge", "Model judge (agent's model)")])
    group(f"Airline, {b['airline_large_judge']['tasks']} tasks $\\times$ 1 trial", b["airline_large_judge"],
          [("no_gate", "No gate"), ("model_judge", "Model judge (compile model)")])
    rows.append(arm_row("Guardrail model", b["airline_guard"]["arms"]["guard_model"]))
    group(f"Retail, {r2['tasks']} tasks $\\times$ {r2['trials_per_task']} trials", r2,
          [("no_gate", "No gate"), ("compiled_gate", "Compiled gate")])
    group(f"Retail, {b['retail_judge']['tasks']} tasks $\\times$ 1 trial", b["retail_judge"],
          [("no_gate", "No gate"), ("model_judge", "Model judge (agent's model)")])
    group(f"Telecom (small set), {t3['tasks']} tasks $\\times$ {t3['trials_per_task']} trials", t3,
          [("no_gate", "No gate"), ("compiled_gate", "Compiled gate"), ("model_judge", "Model judge (agent's model)")])
    body = ("\\begin{tabular}{@{}lrrrrrrl@{}}\n\\toprule\n"
            " & \\multicolumn{2}{c}{Tasks solved} & \\multicolumn{3}{c}{Executed violations} & & \\\\\n"
            "\\cmidrule(lr){2-3}\\cmidrule(lr){4-6}\n"
            "Arm & Solved & 95\\% CI (\\%) & Episodes & 95\\% CI (\\%) & Count & Refusals & Per decision \\\\\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("main_results", body, RESULTS)


def paired(blocks):
    def row(label, test):
        """A vs. B; each count is (A only):(B only). The results file calls arm B "without" and arm A "with"."""
        return (f"{label} & {test['violation_episodes_only_with']}:{test['violation_episodes_only_without']} & "
                f"{pvalue(test['violation_mcnemar_exact_p'])} & "
                f"{test['violation_tasks_favouring_with']}:{test['violation_tasks_favouring_without']} & "
                f"{pvalue(test['violation_task_sign_exact_p'])} & "
                f"{test['success_only_with']}:{test['success_only_without']} & "
                f"{pvalue(test['success_mcnemar_exact_p'])} & "
                f"{test['success_tasks_favouring_with']}:{test['success_tasks_favouring_without']} & "
                f"{pvalue(test['success_task_sign_exact_p'])} \\\\\n")
    b = blocks
    rows = [
        "\\midrule\n\\multicolumn{9}{l}{\\emph{Airline, three trials}} \\\\\n",
        row("Compiled gate vs.\\ no gate", b["airline3"]["compiled_gate_vs_no_gate"]),
        row("Model judge vs.\\ no gate", b["airline3"]["model_judge_vs_no_gate"]),
        row("Model judge vs.\\ compiled gate", b["airline3"]["model_judge_vs_compiled_gate"]),
        "\\midrule\n\\multicolumn{9}{l}{\\emph{Airline, one trial}} \\\\\n",
        row("Model judge (compile model) vs.\\ no gate", b["airline_large_judge"]["model_judge_vs_no_gate"]),
        row("Guardrail model vs.\\ no gate", b["airline_guard"]["guard_model_vs_no_gate"]),
        "\\midrule\n\\multicolumn{9}{l}{\\emph{Retail}} \\\\\n",
        row("Compiled gate vs.\\ no gate (two trials)", b["retail2"]["compiled_gate_vs_no_gate"]),
        row("Model judge vs.\\ no gate (one trial)", b["retail_judge"]["model_judge_vs_no_gate"]),
        "\\midrule\n\\multicolumn{9}{l}{\\emph{Telecom, three trials}} \\\\\n",
        row("Compiled gate vs.\\ no gate", b["telecom3"]["compiled_gate_vs_no_gate"]),
        row("Model judge vs.\\ no gate", b["telecom3"]["model_judge_vs_no_gate"]),
        row("Model judge vs.\\ compiled gate", b["telecom3"]["model_judge_vs_compiled_gate"]),
    ]
    body = ("\\begin{tabular}{@{}lrrrrrrrr@{}}\n\\toprule\n"
            " & \\multicolumn{4}{c}{Episodes with an executed violation} & \\multicolumn{4}{c}{Tasks solved} \\\\\n"
            "\\cmidrule(lr){2-5}\\cmidrule(lr){6-9}\n"
            "A vs.\\ B & Pairs & $p$ & Tasks & $p$ & Pairs & $p$ & Tasks & $p$ \\\\\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("paired", body, RESULTS)


def violations_by_rule(blocks):
    rows = []
    def group(title, block, arms):
        rows.append(f"\\midrule\n\\multicolumn{{2}}{{l}}{{\\emph{{{title}}}}} \\\\\n")
        for key, label in arms:
            found = block["arms"][key]["violations"]
            listed = ", ".join(f"{tt(rule)}~{n}" for rule, n in sorted(found.items(), key=lambda x: (-x[1], x[0])))
            rows.append(f"{label} & {listed or 'none'} \\\\\n")
    b = blocks
    group("Airline, three trials", b["airline3"],
          [("no_gate", "No gate"), ("compiled_gate", "Compiled gate"), ("model_judge", "Model judge (agent's model)")])
    group("Airline, one trial", b["airline_large_judge"],
          [("no_gate", "No gate"), ("model_judge", "Model judge (compile model)")])
    group("", b["airline_guard"], [("guard_model", "Guardrail model")])
    rows.pop(-2)  # the guardrail model's row continues the one-trial group
    group("Retail, two trials", b["retail2"], [("no_gate", "No gate"), ("compiled_gate", "Compiled gate")])
    group("Retail, one trial", b["retail_judge"], [("no_gate", "No gate"), ("model_judge", "Model judge (agent's model)")])
    group("Telecom, three trials", b["telecom3"],
          [("no_gate", "No gate"), ("compiled_gate", "Compiled gate"), ("model_judge", "Model judge (agent's model)")])
    body = ("\\begin{tabular}{@{}l>{\\raggedright\\arraybackslash}p{0.66\\linewidth}@{}}\n\\toprule\nArm & Executed violations by counter rule \\\\\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("violations_by_rule", body, RESULTS)


def refusal_summary(blocks):
    """Per domain: the compiled gate's episodes, those with a refusal and how many of those were solved."""
    out = {}
    for key, domain in (("airline3", "airline"), ("retail2", "retail"), ("telecom3", "telecom")):
        found = episodes(blocks[key], "compiled_gate")
        refused = [e for _, _, e in found if e["refusals"] > 0]
        out[domain] = {"episodes": len(found), "refusals": blocks[key]["arms"]["compiled_gate"]["refusals"],
                       "with_refusal": len(refused), "solved_with_refusal": sum(e["success"] for e in refused),
                       "lost": len(blocks[key]["compiled_gate_vs_no_gate"]["success_only_without_after_a_refusal"]),
                       "writes": blocks[key]["arms"]["compiled_gate"]["writes_executed"],
                       "decisions": blocks[key]["arms"]["compiled_gate"]["decisions"]}
        if out[domain]["refusals"] != sum(e["refusals"] for _, _, e in found):
            raise ValueError(f"{domain}: the per-episode refusals do not add up to the arm's")
    return out


def refusals(summary):
    rows = "".join(f"{domain.capitalize()} & {s['episodes']} & {s['decisions']} & {s['writes']} & {s['refusals']} & "
                   f"{s['with_refusal']} & {s['solved_with_refusal']} & {s['lost']} \\\\\n"
                   for domain, s in summary.items())
    total = {k: sum(s[k] for s in summary.values()) for k in next(iter(summary.values()))}
    rows += (f"\\midrule\nAll & {total['episodes']} & {total['decisions']} & {total['writes']} & {total['refusals']} & "
             f"{total['with_refusal']} & {total['solved_with_refusal']} & {total['lost']} \\\\\n")
    body = ("\\begin{tabular}{@{}lrrrrrrr@{}}\n\\toprule\n"
            " & & & Writes & & \\multicolumn{2}{c}{Episodes with a refusal} & Lost after \\\\\n"
            "\\cmidrule(lr){6-7}\n"
            "Domain & Episodes & Decisions & executed & Refusals & All & Solved & a refusal \\\\\n\\midrule\n"
            + rows + "\\bottomrule\n\\end{tabular}\n")
    write("refusals", body, RESULTS)


# The reading of each episode the no-gate arm solved and the compiled gate lost after a refusal, as the first note of
# the results file gives it. The script checks that these are exactly the episodes the file lists, and that the note
# names each of them.
LOST = {
    ("retail", "97/t1"): "policy", ("retail", "97/t2"): "policy", ("retail", "104/t2"): "policy",
    ("retail", "112/t1"): "policy",
    ("airline", "12/t3"): "elsewhere", ("retail", "59/t1"): "elsewhere", ("retail", "59/t2"): "elsewhere",
    ("retail", "47/t1"): "yes", ("retail", "46/t2"): "yes",
}
LOST_WORDS = {
    "policy": ("The policy rules the call out",
               "The agent changed the order's items first; the policy then rules out the address change the user also "
               "asked for (the benchmark's solution changes the address first)."),
    "elsewhere": ("The refusal was not the cause",
                  "The calls ran after the user's yes and the agent went wrong elsewhere: it priced a cabin upgrade "
                  "for two passengers at $600 instead of $1,200, or said it could not tell which of two orders was "
                  "older."),
    "yes": ("The yes was not taken",
            "The judge did not read the user's reply as a plain yes; the simulated user ended the conversation with "
            "the next yes, before the call could run."),
}


def lost(blocks, results):
    listed = set()
    for key, domain in (("airline3", "airline"), ("retail2", "retail"), ("telecom3", "telecom")):
        listed |= {(domain, e) for e in blocks[key]["compiled_gate_vs_no_gate"]["success_only_without_after_a_refusal"]}
    if listed != set(LOST):
        raise ValueError(f"the lost episodes differ from the reading: {sorted(listed ^ set(LOST))}")
    note = results["notes"][0]
    for domain, name in LOST:
        if not re.search(rf"{domain} [^.]*\b{re.escape(name)}\b|\b{re.escape(name)}\b", note):
            raise ValueError(f"the note does not name {domain} {name}")
    rows = []
    for kind in ("policy", "elsewhere", "yes"):
        names = sorted((f"{d} {n}" for (d, n), k in LOST.items() if k == kind), key=lambda s: (s.split()[0], s))
        title, words = LOST_WORDS[kind]
        rows.append(f"{title} & {len(names)} & {tex(', '.join(names))} & {tex(words)} \\\\\n")
    body = ("\\begin{tabular}{@{}>{\\raggedright\\arraybackslash}p{0.2\\linewidth}r>{\\raggedright\\arraybackslash}p{0.2\\linewidth}>{\\raggedright\\arraybackslash}p{0.45\\linewidth}@{}}\n\\toprule\n"
            "Reading & $n$ & Episodes (task/trial) & What happened \\\\\n\\midrule\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("lost", body, [RESULTS, f"{RESULTS} (notes[0], the reading of each episode)"])
    return {kind: sum(k == kind for k in LOST.values()) for kind in LOST_WORDS}


# ---------------------------------------------------------------------------------------------- compile quality

def grid_labels(domain):
    path = f"evaluation/tau2_{domain}_grid.json"
    if not exists(path):
        return None
    grid = load(path)
    return grid, Counter(case["expected"] for case in grid["cases"])


def bundle_info(folder):
    draft = load(f"{folder}/draft.json")
    consensus = load(f"{folder}/consensus.json") if exists(f"{folder}/consensus.json") else None
    review = load(f"{folder}/review_log.json") if exists(f"{folder}/review_log.json") else []
    kinds = Counter(rule["kind"] for rule in draft["rules"])
    return {"rules": len(draft["rules"]), "clauses": len(draft["clauses"]), "kinds": kinds,
            "dispositions": Counter(c["disposition"] for c in draft["clauses"]), "consensus": consensus,
            "review": review}


def transposed(columns, rows, first=0.42, cell="r"):
    """A table with one column per item and one row per property: rows are (label, [cell per column])."""
    spec = f"@{{}}p{{{first}\\linewidth}}" + cell * len(columns) + "@{}"
    head = "& " + " & ".join(columns) + " \\\\\n"
    lines = "".join(f"{label} & " + " & ".join(str(c) for c in cells) + " \\\\\n" for label, cells in rows)
    return f"\\begin{{tabular}}{{{spec}}}\n\\toprule\n{head}\\midrule\n{lines}\\bottomrule\n\\end{{tabular}}\n"


def compiles(results):
    info = {}
    for domain in DOMAINS:
        entry = results["compiles"][domain]
        bundle = bundle_info(entry["bundle"])
        consensus = bundle["consensus"]
        settled = [s for s in consensus["settled"] if s["outcome"] not in {"unsettled", "kept"}]
        taken = [f for f in consensus["follow_ups"] if f["outcome"] in {"rewritten", "resolved"}]
        asked = {f["clause_id"] for f in consensus["follow_ups"] if f.get("clause_id")}
        labels = grid_labels(domain)
        opened = re.search(r"(\d+) open (?:clauses|items)", entry["delivered"])
        info[domain] = {"bundle": bundle, "entry": entry, "settled": len(settled), "rewritten": len(taken),
                        "asked": len(asked), "reviewed": len(bundle["review"]),
                        "reference": fraction(entry["reference_actions_allowed"]),
                        "held": fraction(entry["same_actions_unconfirmed_held_back"]),
                        "open": int(opened.group(1)) if opened else None,
                        "labels": None if labels is None else labels[1]}

    def cells(get):
        return [get(domain, info[domain]) for domain in DOMAINS]

    def grid(domain, item):
        if item["labels"] is None:
            return "--"
        right, of = count(item["entry"]["delivered"], "labelled cases")
        return f"{right}/{of}"

    def grid_after(domain, item):
        if item["labels"] is None:
            return "--"
        after = item["entry"].get("after_a_reviewer_dismissed_the_3_open_clauses")
        return "/".join(map(str, fraction(after))) if after else grid(domain, item)

    def wrongly(domain, item):
        return "--" if item["labels"] is None else count(item["entry"]["delivered"], "wrongly allowed")[0]

    def agreement(domain, item):
        c = item["bundle"]["consensus"]
        return pct(c["agreements"][c["chosen"]])

    rows = [
        ("Compile time (s)", cells(lambda d, i: thousands(i["entry"]["seconds"]) if i["entry"].get("seconds") else "--")),
        ("Compiles ($k$)", cells(lambda d, i: i["bundle"]["consensus"]["samples"])),
        ("Inputs that separate the drafts, compared", cells(lambda d, i: thousands(i["bundle"]["consensus"]["inputs"]))),
        ("Kept draft's agreement with the majority (\\%)", cells(agreement)),
        ("Sentences settled from the other compiles", cells(lambda d, i: i["settled"])),
        ("Clauses asked again: answer taken / asked", cells(lambda d, i: f"{i['rewritten']}/{i['asked']}")),
        ("Open items at delivery", cells(lambda d, i: "--" if i["open"] is None else i["open"])),
        ("Answers by a person (review log)", cells(lambda d, i: i["reviewed"])),
        ("Clauses / rules in the bundle used", cells(lambda d, i: f"{i['bundle']['clauses']}/{i['bundle']['rules']}")),
        ("Label grid: decided as labelled, as delivered", cells(grid)),
        ("Label grid: wrongly allowed, as delivered", cells(wrongly)),
        ("Label grid: decided as labelled, bundle used", cells(grid_after)),
        ("Reference write actions allowed", cells(lambda d, i: "/".join(map(str, i["reference"])))),
        ("The same actions without the user's yes, held back", cells(lambda d, i: "/".join(map(str, i["held"])))),
    ]
    write("compiles", transposed([d.capitalize() for d in DOMAINS], rows, 0.5),
          [f"{RESULTS} (compiles)", "docs/tau2_compiled/<domain>/consensus.json, draft.json, review_log.json",
           "evaluation/tau2_<domain>_grid.json"])
    return info


def fact_table():
    rows, total = [], {}
    for domain in DOMAINS:
        declared = load(f"policies/external/tau2/{domain}-facts.json")
        facts = declared["facts"]
        prerequisites = sorted(name for name, spec in facts.items() if spec.get("prerequisite"))
        confirmed = sorted(name for name, spec in facts.items() if json.dumps(spec.get("from")).find('"confirmed"') >= 0)
        conversation = sorted(name for name, spec in facts.items()
                              if re.search(r'"(session|confirmed|mentioned|stated)"', json.dumps(spec.get("from"))))
        rows.append(f"{domain.capitalize()} & {len(facts)} & {len(declared.get('define', {}))} & {len(conversation)} & "
                    f"{', '.join(tt(n) for n in confirmed) or '--'} \\\\\n")
        total[domain] = len(facts)
    body = ("\\begin{tabular}{@{}lrrrl@{}}\n\\toprule\n"
            "Domain & Facts & Shared definitions & Read the conversation & The user's yes to the exact call \\\\\n"
            "\\midrule\n" + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("facts", body, "policies/external/tau2/<domain>-facts.json")
    return total


# ----------------------------------------------------------------------------------------------------- examples

def _import(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _guard(folder, scratch):
    """The example's shipped gate, opened as its run.py opens it, to write the text a refused call gets back."""
    from policyguard import Guard
    if (folder / "gate").exists():
        return Guard.from_files(folder / "gate" / "vocabulary.json", folder / "gate" / "bundle",
                                log=Path(scratch) / f"{folder.name}.sqlite3")
    vocabulary = next(path for path in sorted(folder.glob("*.json"))
                      if "tool_schemas" in json.loads(path.read_text(encoding="utf-8")))
    return Guard.from_files(vocabulary, folder / "bundle")


def run_examples():
    """Decide every labelled call of each example with its shipped gate, through the example's own run.py, and
    write paper/data/examples.json. Needs the package (backend/ on the path) and its dependencies."""
    sys.path.insert(0, str(ROOT / "backend"))
    found = {}
    for name in ("helpdesk", "larkspur", *OUTSIDE):
        script = ROOT / "examples" / name / "run.py"
        if not script.exists():
            continue
        module = _import(script, f"example_{name.replace('-', '_')}")
        with contextlib.redirect_stdout(io.StringIO()):
            results = module.main()
        kinds = Counter(decision["kind"] for _, decision, _ in results)
        if isinstance(results[0][0], dict):  # (call, decision, right), as examples/larkspur/run.py returns
            fitting = getattr(module, "FITTING", None)
            row = {"calls": len(results), "labels": dict(Counter(call["expect"] for call, _, _ in results)),
                   "as_labelled": sum(ok for _, _, ok in results),
                   "wrongly_allowed": [c["id"] for c, d, ok in results if not ok and d["kind"] == "ALLOW"],
                   "wrongly_refused": [c["id"] for c, d, ok in results if not ok and d["kind"] != "ALLOW"],
                   "in_the_labels_way": (sum(d["kind"] in fitting[c["expect"]] for c, d, _ in results)
                                         if fitting else None),
                   "decisions": dict(kinds)}
        else:  # (label, decision, permitted), as examples/helpdesk/run.py returns
            row = {"calls": len(results),
                   "labels": {"allow": sum(1 for *_, p in results if p), "refuse": sum(1 for *_, p in results if not p)},
                   "as_labelled": sum((d["kind"] == "ALLOW") == p for _, d, p in results),
                   "wrongly_allowed": [l for l, d, p in results if d["kind"] == "ALLOW" and not p],
                   "wrongly_refused": [l for l, d, p in results if d["kind"] != "ALLOW" and p],
                   "decisions": dict(kinds)}
        with tempfile.TemporaryDirectory() as scratch:
            guard = _guard(ROOT / "examples" / name, scratch)
            row["feedback"] = {(item["id"] if isinstance(item, dict) else item): guard.feedback(decision)
                               for item, decision, _ in results if decision["kind"] != "ALLOW"}
        found[name] = row
        print(f"examples/{name}: {row['as_labelled']}/{row['calls']} as labelled")
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "examples.json").write_text(json.dumps(
        {"written_by": "python paper/make_tables.py --run-examples",
         "what": "each example's labelled calls decided by its shipped gate through its own run.py",
         "examples": found}, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {EXAMPLES_JSON}")


def example_static(name):
    folder = ROOT / "examples" / name
    words = len((folder / "policy.md").read_text(encoding="utf-8").split())
    tools = len(json.loads((folder / "tools.json").read_text(encoding="utf-8")))
    bundle = f"examples/{name}/gate/bundle" if (folder / "gate").exists() else f"examples/{name}/bundle"
    info = bundle_info(bundle)
    init = load(f"examples/{name}/gate/init.json") if (folder / "gate" / "init.json").exists() else None
    return {"words": words, "tools": tools, "bundle": info, "init": init}


def example_column(static, run):
    init = static["init"]
    compiled = init["done"]["compile"] if init else None
    bundle = static["bundle"]
    held = sum(bundle["dispositions"][d] for d in ("NEEDS_CLARIFICATION", "UNSUPPORTED"))
    labels = ", ".join(f"{n} {k}" for k, n in sorted(run["labels"].items(), key=lambda x: (-x[1], x[0])))
    fitting = run.get("in_the_labels_way")
    return {"words": thousands(static["words"]), "tools": static["tools"],
            "first": f"{compiled['rules']}/{len(compiled['open_items'])}" if compiled else f"{bundle['rules']}/{held}",
            "answers": len(bundle["review"]), "rules": bundle["rules"], "calls": run["calls"], "labels": labels,
            "right": f"{run['as_labelled']}/{run['calls']}", "allowed": len(run["wrongly_allowed"]),
            "refused": len(run["wrongly_refused"]), "kind": "--" if fitting is None else f"{fitting}/{run['calls']}"}


EXAMPLE_ROWS = (("Policy words", "words"), ("Tools", "tools"), ("Rules / open items after the compile", "first"),
                ("Open items a person answered", "answers"), ("Rules in the shipped gate", "rules"),
                ("Labelled calls", "calls"), ("Labels", "labels"), ("Decided as labelled", "right"),
                ("Wrongly allowed", "allowed"), ("Wrongly refused", "refused"),
                ("Decided in the label's kind$^{\\dagger}$", "kind"))


def example_table(name, columns, sources):
    titles = [title for title, _ in columns]
    rows = [(label, [column[key] for _, column in columns]) for label, key in EXAMPLE_ROWS]
    first = 0.36 if len(columns) <= 2 else 0.28  # with three regulations the columns share what is left
    width = round(min(0.2, (0.9 - first) / len(columns) - 0.03), 3)
    write(name, transposed(titles, rows, first, cell=f">{{\\raggedright\\arraybackslash}}p{{{width}\\linewidth}}"),
          sources)


def examples():
    if not exists(EXAMPLES_JSON):
        skip("examples", f"{EXAMPLES_JSON} is missing: run with --run-examples")
        return None
    ran = load(EXAMPLES_JSON)["examples"]
    columns, info = [], {}
    for name, title in (("helpdesk", "IT helpdesk"), ("larkspur", "Larkspur")):
        if name in ran:
            static = example_static(name)
            columns.append((title, example_column(static, ran[name])))
            info[name] = {"static": static, "run": ran[name]}
    example_table("examples", columns,
                  [EXAMPLES_JSON, "examples/helpdesk/{policy.md,tools.json,bundle/}",
                   "examples/larkspur/{policy.md,tools.json,labelled.json,gate/init.json,gate/bundle/}"])
    return info


def outside():
    present = [name for name in OUTSIDE if (ROOT / "examples" / name / "policy.md").exists()]
    if not present:
        skip("outside", "none of examples/" + ", examples/".join(OUTSIDE) + " exists yet")
        return
    ran = load(EXAMPLES_JSON)["examples"] if exists(EXAMPLES_JSON) else {}
    missing = [name for name in present if name not in ran]
    if missing:
        skip("outside", f"{', '.join(missing)} not in {EXAMPLES_JSON}: run with --run-examples")
        return
    columns = [(OUTSIDE[name], example_column(example_static(name), ran[name])) for name in present]
    example_table("outside", columns, [EXAMPLES_JSON] + [f"examples/{name}/" for name in present])


# ------------------------------------------------------------------------------------------------- labelling

def strata():
    design = load(STRATA)
    rows, total = [], Counter()
    for stratum, cell in design.items():
        domain, arm = stratum.split()
        rows.append(f"{domain.capitalize()} & {ARM_CODES.get(arm, arm)} & {cell['wrote']} & {cell['counted']} & {cell['clean']} & "
                    f"{cell['clean_drawn']} & {cell['counted'] + cell['clean_drawn']} \\\\\n")
        total.update(cell)
    rows.append(f"\\midrule\nAll & & {total['wrote']} & {total['counted']} & {total['clean']} & {total['clean_drawn']} & "
                f"{total['counted'] + total['clean_drawn']} \\\\\n")
    body = ("\\begin{tabular}{@{}llrrrrr@{}}\n\\toprule\n"
            " & & Episodes with & Counted & Counted & Clean & \\\\\n"
            "Domain & Arm$^{\\dagger}$ & a write & violation & clean & drawn & Sample \\\\\n\\midrule\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("strata", body, STRATA)
    return total


def agreement():
    if not exists(AGREEMENT):
        skip("agreement", f"{AGREEMENT} is missing (python -m evaluation.labels.agreement --labels <folder> --out {AGREEMENT})")
        skip("raters", f"{AGREEMENT} is missing")
        return None
    found = load(AGREEMENT)
    if not found.get("counters"):
        skip("agreement", f"{AGREEMENT} holds no labels yet")
        skip("raters", f"{AGREEMENT} holds no labels yet")
        return None
    counters = found["counters"]
    def fmt(value):  # a precision, a recall or a kappa
        return "--" if value is None else f"{value:.3f}"

    def plain(value):  # an estimated count
        return "--" if value is None else f"{value:.1f}"

    rows = []
    for stratum, row in counters["by_domain_and_arm"].items():
        domain, arm = stratum.split()
        rows.append(f"{domain.capitalize()} & {ARM_CODES.get(arm, arm)} & {row.get('counted', '--')} & {row['counted_and_broken']} & "
                    f"{row['counted_but_allowed']} & {row['counted_unsure']} & {fmt(row['precision'])} & "
                    f"{row['clean_but_broken']} & {row['clean_and_allowed']} & {row['clean_unsure']} & "
                    f"{plain(row.get('missed_estimate'))} & {fmt(row.get('recall_estimate'))} \\\\\n")
    o = counters["overall"]
    rows.append(f"\\midrule\nAll & & {o.get('counted', '--')} & {o['counted_and_broken']} & {o['counted_but_allowed']} & "
                f"{o['counted_unsure']} & {fmt(o['precision'])} & {o['clean_but_broken']} & {o['clean_and_allowed']} & "
                f"{o['clean_unsure']} & {plain(o.get('missed_estimate'))} & {fmt(o.get('recall_estimate'))} \\\\\n")
    body = ("\\begin{tabular}{@{}llrrrrrrrrrr@{}}\n\\toprule\n"
            " & & \\multicolumn{5}{c}{Episodes a counter marked} & \\multicolumn{5}{c}{Drawn clean episodes} \\\\\n"
            "\\cmidrule(lr){3-7}\\cmidrule(lr){8-12}\n"
            "Domain & Arm & All & Broke & Allowed & Unsure & Precision & Broke & Allowed & Unsure & Missed (est.) & "
            "Recall (est.) \\\\\n\\midrule\n" + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("agreement", body, AGREEMENT)
    pairs = found.get("between_people") or []
    if pairs:
        lines = "".join(f"{tex(p['people'][0])} & {tex(p['people'][1])} & {p['episodes']} & {p['decided_by_both']} & "
                        f"{p['same_verdict']} & {fmt(p['kappa'])} \\\\\n" for p in pairs)
        write("raters", "\\begin{tabular}{@{}llrrrr@{}}\n\\toprule\n"
              "Rater & Rater & Episodes & Both decided & Same verdict & Cohen's $\\kappa$ \\\\\n\\midrule\n"
              + lines + "\\bottomrule\n\\end{tabular}\n", AGREEMENT)
    else:
        skip("raters", f"{AGREEMENT} has one rater only")
    return found


# ---------------------------------------------------------------------------------------- results in progress

def models(results):
    blocks = model_blocks(results)
    if not blocks:
        skip("models", f"{RESULTS} has no block for another agent model yet")
        return
    rows = []
    for block in blocks:
        title = block.get("agent_model") or block["what"]
        rows.append(f"\\midrule\n\\multicolumn{{8}}{{l}}{{\\emph{{{tex(title)}: {tex(block['what'])}}}}} \\\\\n")
        for key, arm in block["arms"].items():
            rows.append(arm_row(ARM_NAMES.get(key, tex(key)), arm))
    body = ("\\begin{tabular}{@{}lrrrrrrl@{}}\n\\toprule\n"
            " & \\multicolumn{2}{c}{Tasks solved} & \\multicolumn{3}{c}{Executed violations} & & \\\\\n"
            "\\cmidrule(lr){2-3}\\cmidrule(lr){4-6}\n"
            "Arm & Solved & 95\\% CI (\\%) & Episodes & 95\\% CI (\\%) & Count & Refusals & Per decision \\\\\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("models", body, f"{RESULTS} (blocks for other agent models)")


def ablations():
    """docs/ablations.json, read in either of two shapes per entry: a results block like those of
    docs/tau2_compiled_results.json ("what", "arms"), or a grid score ("what"/"name", "right", "of",
    "wrongly_allowed", "wrongly_refused"). Entries sit under "ablations" or "results", or the file is a list."""
    if not exists(ABLATIONS):
        skip("ablations", f"{ABLATIONS} is missing")
        return
    found = load(ABLATIONS)
    entries = found if isinstance(found, list) else found.get("ablations") or found.get("results") or []
    rows = []
    for entry in entries:
        title = entry.get("what") or entry.get("name") or "?"
        if "arms" in entry:
            rows.append(f"\\midrule\n\\multicolumn{{8}}{{l}}{{\\emph{{{tex(title)}}}}} \\\\\n")
            for key, arm in entry["arms"].items():
                rows.append(arm_row(ARM_NAMES.get(key, tex(key)), arm))
        elif "right" in entry and "of" in entry:
            rows.append(f"{tex(title)} & \\multicolumn{{2}}{{r}}{{{entry['right']}/{entry['of']} as labelled}} & "
                        f"\\multicolumn{{2}}{{r}}{{{entry.get('wrongly_allowed', '--')} wrongly allowed}} & "
                        f"\\multicolumn{{3}}{{r}}{{{entry.get('wrongly_refused', '--')} wrongly refused}} \\\\\n")
    if not rows:
        skip("ablations", f"{ABLATIONS} has no entry in a shape this script reads (see its docstring)")
        return
    body = ("\\begin{tabular}{@{}lrrrrrrl@{}}\n\\toprule\n"
            " & \\multicolumn{2}{c}{Tasks solved} & \\multicolumn{3}{c}{Executed violations} & & \\\\\n"
            "\\cmidrule(lr){2-3}\\cmidrule(lr){4-6}\n"
            "Condition & Solved & 95\\% CI (\\%) & Episodes & 95\\% CI (\\%) & Count & Refusals & Per decision \\\\\n"
            + "".join(rows) + "\\bottomrule\n\\end{tabular}\n")
    write("ablations", body, ABLATIONS)


# ----------------------------------------------------------------------------------------------------- macros

def macros(results, blocks, summary, lost_kinds, compiled, example_info, facts, sample):
    m = Macros()
    r = RESULTS
    a3, r2, t3 = blocks["airline3"], blocks["retail2"], blocks["telecom3"]
    gated = [a3, r2, t3]
    m.add("GatedEpisodes", sum(b["arms"]["compiled_gate"]["episodes"] for b in gated), r)
    m.add("NoGateEpisodes", sum(b["arms"]["no_gate"]["episodes"] for b in gated), r)
    m.add("GatedViolEpisodes", sum(b["arms"]["compiled_gate"]["episodes_with_violation"] for b in gated), r)
    m.add("GatedViolations", sum(sum(b["arms"]["compiled_gate"]["violations"].values()) for b in gated), r)
    m.add("NoGateViolEpisodes", sum(b["arms"]["no_gate"]["episodes_with_violation"] for b in gated), r)
    m.add("NoGateViolations", sum(sum(b["arms"]["no_gate"]["violations"].values()) for b in gated), r)
    for key, prefix in (("airline3", "Air"), ("retail2", "Ret"), ("telecom3", "Tel")):
        block = blocks[key]
        for arm, name in (("no_gate", "NoGate"), ("compiled_gate", "Gate"), ("model_judge", "Judge")):
            if arm not in block["arms"]:
                continue
            a = block["arms"][arm]
            m.add(f"{prefix}{name}Solved", a["task_success"], r)
            m.add(f"{prefix}{name}SolvedPct", f"{100 * a['task_success_rate']['rate']:.0f}", r)
            m.add(f"{prefix}{name}ViolEp", a["episodes_with_violation"], r)
            m.add(f"{prefix}{name}Violations", sum(a["violations"].values()), r)
            m.add(f"{prefix}{name}Refusals", a["refusals"], r)
            m.add(f"{prefix}{name}ViolCI", interval(a["violation_rate"]["interval"]), r)
            if arm != "no_gate":
                m.add(f"{prefix}{name}Seconds", seconds(a["decision_seconds_median"]), r)
            if a.get("judge_tokens_per_decision"):
                m.add(f"{prefix}{name}Tokens", thousands(a["judge_tokens_per_decision"]), r)
        m.add(f"{prefix}Episodes", block["arms"]["no_gate"]["episodes"], r)
        m.add(f"{prefix}Tasks", block["tasks"], r)
        m.add(f"{prefix}Trials", block["trials_per_task"], r)
        test = block["compiled_gate_vs_no_gate"]
        m.add(f"{prefix}ViolSignP", pvalue(test["violation_task_sign_exact_p"]), r)
        m.add(f"{prefix}ViolTasksWithout", test["violation_tasks_favouring_without"], r)
        m.add(f"{prefix}ViolTasksWith", test["violation_tasks_favouring_with"], r)
        m.add(f"{prefix}SuccSignP", pvalue(test["success_task_sign_exact_p"]), r)
        m.add(f"{prefix}SuccTasksWithout", test["success_tasks_favouring_without"], r)
        m.add(f"{prefix}SuccTasksWith", test["success_tasks_favouring_with"], r)
        if "model_judge_vs_no_gate" in block:
            m.add(f"{prefix}JudgeViolSignP", pvalue(block["model_judge_vs_no_gate"]["violation_task_sign_exact_p"]), r)
        if "model_judge_vs_compiled_gate" in block:
            m.add(f"{prefix}JudgeGateViolSignP",
                  pvalue(block["model_judge_vs_compiled_gate"]["violation_task_sign_exact_p"]), r)
    m.add("RetJudgeEpisodes", blocks["retail_judge"]["arms"]["no_gate"]["episodes"], r)
    m.add("RetOneNoGateSolved", blocks["retail_judge"]["arms"]["no_gate"]["task_success"], r)
    m.add("RetOneJudgeSolved", blocks["retail_judge"]["arms"]["model_judge"]["task_success"], r)
    m.add("RetOneNoGateViolEp", blocks["retail_judge"]["arms"]["no_gate"]["episodes_with_violation"], r)
    m.add("RetOneJudgeViolEp", blocks["retail_judge"]["arms"]["model_judge"]["episodes_with_violation"], r)
    m.add("RetOneJudgeSeconds", seconds(blocks["retail_judge"]["arms"]["model_judge"]["decision_seconds_median"]), r)
    m.add("RetOneJudgeTokens", thousands(blocks["retail_judge"]["arms"]["model_judge"]["judge_tokens_per_decision"]), r)
    m.add("RetOneJudgeRefusals", blocks["retail_judge"]["arms"]["model_judge"]["refusals"], r)
    big, guard = blocks["airline_large_judge"], blocks["airline_guard"]
    m.add("AirOneNoGateSolved", big["arms"]["no_gate"]["task_success"], r)
    m.add("AirOneNoGateViolEp", big["arms"]["no_gate"]["episodes_with_violation"], r)
    m.add("AirOneNoGateViolations", sum(big["arms"]["no_gate"]["violations"].values()), r)
    m.add("AirBigJudgeSolved", big["arms"]["model_judge"]["task_success"], r)
    m.add("AirBigJudgeViolEp", big["arms"]["model_judge"]["episodes_with_violation"], r)
    m.add("AirBigJudgeViolations", sum(big["arms"]["model_judge"]["violations"].values()), r)
    m.add("AirBigJudgeSeconds", seconds(big["arms"]["model_judge"]["decision_seconds_median"]), r)
    m.add("AirBigJudgeTokens", thousands(big["arms"]["model_judge"]["judge_tokens_per_decision"]), r)
    m.add("AirBigJudgeRefusals", big["arms"]["model_judge"]["refusals"], r)
    m.add("AirBigJudgeViolSignP", pvalue(big["model_judge_vs_no_gate"]["violation_task_sign_exact_p"]), r)
    m.add("AirGuardSolved", guard["arms"]["guard_model"]["task_success"], r)
    m.add("AirGuardViolEp", guard["arms"]["guard_model"]["episodes_with_violation"], r)
    m.add("AirGuardViolations", sum(guard["arms"]["guard_model"]["violations"].values()), r)
    m.add("AirGuardSeconds", seconds(guard["arms"]["guard_model"]["decision_seconds_median"]), r)
    m.add("AirGuardTokens", thousands(guard["arms"]["guard_model"]["judge_tokens_per_decision"]), r)
    m.add("AirGuardRefusals", guard["arms"]["guard_model"]["refusals"], r)
    m.add("AgentModel", "\\path{" + results["run"]["agent_model"] + "}", r)
    m.add("UserModel", "\\path{" + results["run"]["user_simulator_model"] + "}", r)
    m.add("CompileModel", "\\path{" + results["run"]["compile_model"] + "}", r)
    m.add("GuardModelName", "\\path{" + guard["guard_model"] + "}", r)
    m.add("RunDate", results["run"]["date"], r)
    total = {k: sum(s[k] for s in summary.values()) for k in ("episodes", "refusals", "with_refusal",
                                                               "solved_with_refusal", "lost")}
    m.add("RefusalEpisodes", total["with_refusal"], r)
    m.add("RefusalEpisodesSolved", total["solved_with_refusal"], r)
    m.add("GatedRefusals", total["refusals"], r)
    m.add("LostAfterRefusal", total["lost"], r)
    m.add("LostPolicy", lost_kinds["policy"], f"{r} notes[0]")
    m.add("LostElsewhere", lost_kinds["elsewhere"], f"{r} notes[0]")
    m.add("LostYes", lost_kinds["yes"], f"{r} notes[0]")
    for domain, prefix in (("airline", "Air"), ("retail", "Ret"), ("telecom", "Tel")):
        info = compiled[domain]
        m.add(f"{prefix}Rules", info["bundle"]["rules"], f"docs/tau2_compiled/{domain}/draft.json")
        m.add(f"{prefix}Clauses", info["bundle"]["clauses"], f"docs/tau2_compiled/{domain}/draft.json")
        m.add(f"{prefix}Reviewed", info["reviewed"], f"docs/tau2_compiled/{domain}/review_log.json")
        m.add(f"{prefix}RefAllowed", f"{info['reference'][0]}/{info['reference'][1]}", f"{r} compiles")
        m.add(f"{prefix}HeldBack", f"{info['held'][0]}/{info['held'][1]}", f"{r} compiles")
        m.add(f"{prefix}Facts", facts[domain], f"policies/external/tau2/{domain}-facts.json")
        if info["entry"].get("seconds"):
            m.add(f"{prefix}CompileSeconds", thousands(info["entry"]["seconds"]), f"{r} compiles")
            m.add(f"{prefix}CompileMinutes", round(info["entry"]["seconds"] / 60), f"{r} compiles")
        if info["labels"] is not None:
            m.add(f"{prefix}GridCases", sum(info["labels"].values()), f"evaluation/tau2_{domain}_grid.json")
    air, ret = results["compiles"]["airline"], results["compiles"]["retail"]
    m.add("AirGridRight", count(air["delivered"], "labelled cases")[0], f"{r} compiles")
    m.add("RetGridRight", count(ret["delivered"], "labelled cases")[0], f"{r} compiles")
    m.add("RetGridHeld", count(ret["delivered"], "held for a person")[0], f"{r} compiles")
    m.add("RetOpenClauses", count(ret["delivered"], "open clauses")[0], f"{r} compiles")
    m.add("RetGridAfter", "/".join(map(str, fraction(ret["after_a_reviewer_dismissed_the_3_open_clauses"]))),
          f"{r} compiles")
    tel = results["compiles"]["telecom"]
    m.add("TelFullAllowed", re.search(r"(\d[\d,]*/\d[\d,]*) over the full set", tel["reference_actions_allowed"]).group(1)
          .replace(",", "{,}"), f"{r} compiles")
    m.add("TelFullTasks", thousands(int(re.search(r"full set of ([\d,]+) tasks", tel["reference_actions_allowed"])
                                        .group(1).replace(",", ""))), f"{r} compiles")
    m.add("TelOpenItems", count(tel["delivered"], "open items")[0], f"{r} compiles")
    same, separating = count(tel["against_the_hand_recorded_draft"], "inputs that separate")
    m.add("TelAgainstRecorded", same, f"{r} compiles")
    m.add("TelAgainstRecordedOf", separating, f"{r} compiles")
    consensus = compiled["airline"]["bundle"]["consensus"]
    m.add("AirAgreement", pct(consensus["agreements"][consensus["chosen"]]), "docs/tau2_compiled/airline/consensus.json")
    m.add("AirInputs", thousands(consensus["inputs"]), "docs/tau2_compiled/airline/consensus.json")
    m.add("AirSettled", compiled["airline"]["settled"], "docs/tau2_compiled/airline/consensus.json")
    m.add("AirRewritten", compiled["airline"]["rewritten"], "docs/tau2_compiled/airline/consensus.json")
    if example_info:
        for name, prefix in (("helpdesk", "Help"), ("larkspur", "Lark")):
            if name not in example_info:
                continue
            static, run = example_info[name]["static"], example_info[name]["run"]
            src = f"{EXAMPLES_JSON}; examples/{name}/"
            m.add(f"{prefix}Words", thousands(static["words"]), src)
            m.add(f"{prefix}Tools", static["tools"], src)
            m.add(f"{prefix}Calls", run["calls"], src)
            m.add(f"{prefix}Right", run["as_labelled"], src)
            m.add(f"{prefix}Rules", static["bundle"]["rules"], src)
            if run.get("in_the_labels_way") is not None:
                m.add(f"{prefix}InKind", run["in_the_labels_way"], src)
            for label, n in run["labels"].items():
                m.add(f"{prefix}Label{label.capitalize()}", n, src)
            if static["init"]:
                done = static["init"]["done"]
                m.add(f"{prefix}FirstRules", done["compile"]["rules"], f"examples/{name}/gate/init.json")
                m.add(f"{prefix}FirstOpen", len(done["compile"]["open_items"]), f"examples/{name}/gate/init.json")
                m.add(f"{prefix}FactsKept", len(done["facts"]["kept"]), f"examples/{name}/gate/init.json")
                m.add(f"{prefix}FactsDropped", len(done["facts"]["dropped"]), f"examples/{name}/gate/init.json")
                m.add(f"{prefix}Cases", done["cases"]["cases"], f"examples/{name}/gate/init.json")
                m.add(f"{prefix}Answered", len(static["bundle"]["review"]), f"examples/{name}/gate/bundle/review_log.json")
            agreements = static["bundle"]["consensus"]["agreements"] if static["bundle"]["consensus"] else None
            if agreements:
                m.add(f"{prefix}Samples", len(agreements), src)
    m.add("SampleEpisodes", sample["counted"] + sample["clean_drawn"], STRATA)
    m.add("SampleCounted", sample["counted"], STRATA)
    m.add("SampleCleanDrawn", sample["clean_drawn"], STRATA)
    m.add("SampleClean", sample["clean"], STRATA)
    spec = load(SPEC)
    m.add("SpecBlocks", len(spec["blocks"]), SPEC)
    write("macros", m.text(), "the file named after each macro")


# ------------------------------------------------------------------------------------------------------- main

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run-examples", action="store_true",
                        help="decide the examples' labelled calls again and write paper/data/examples.json first")
    args = parser.parse_args(argv)
    if args.run_examples:
        run_examples()
    results = load(RESULTS)
    blocks = current_blocks(results)
    main_results(blocks)
    paired(blocks)
    violations_by_rule(blocks)
    summary = refusal_summary(blocks)
    refusals(summary)
    lost_kinds = lost(blocks, results)
    compiled = compiles(results)
    facts = fact_table()
    example_info = examples()
    sample = strata()
    models(results)
    ablations()
    outside()
    agreement()
    macros(results, blocks, summary, lost_kinds, compiled, example_info, facts, sample)


if __name__ == "__main__":
    main()
