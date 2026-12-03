"""Calls for a reviewer to sign off, written from a bundle's rules and run again on every recompile.

    guard = load_bundle("helpdesk", "bundle")               # or reference_guard(domain, draft, source)
    cases = cases_for(guard)                                # the few calls that show what each rule does
    report = check_cases(guard, signed_cases)               # every signed call decided again; report["ok"]
    changes = diff_bundles("helpdesk", old, old_source, new, new_source)

A case is one call (a tool and its facts, or the arguments, state and session of an example call) with the decision
the bundle gives it, the policy sentences behind that decision and one line in plain words. A reviewer reads the
lines, corrects `expected` where the bundle contradicts the policy and signs; from then on `check` decides every
signed case against each recompiled bundle and reports the ones it decides differently. Every decision is made in
this process by the reference evaluator, through the guard's own decision wrapper, so a case says what the guard says.
"""

import hashlib
import itertools
import json
import math
import time
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from .analysis import MAX_INPUTS_PER_TOOL, SAMPLED_INPUTS, _combine, _facts_of, _outcome, _rows, _sample
from .domains import EXTERNAL_DOMAINS
from .facts import Bindings, load_vocabulary
from .guard import Guard
from .models import (DOMAINS, PolicyDraft, RuleIR, SourceDocument, active_domain, carried_facts, fact_types,
                     use_domain)
from .policy import FIRING
from .reference import checked_draft, decide
from .witnesses import _calculated_values, _calculations, joint_plan

FORMAT = "policyguard-cases/1"
KINDS = ("ALLOW", "REQUIRE", "BLOCK", "ESCALATE")
STOPS = {"prohibition": "BLOCK", "requirement": "REQUIRE", "permission": "PERMIT"}
MAX_CASES = 120
"""Cases drawn from the rules, at most (example calls come on top)."""
SEARCH = 20_000
"""Combinations of the values of the facts one rule (or two rules that meet) reads that are tried."""
MEETINGS_PER_TOOL = 3
PIECES = 6
UNLISTED = {"unlisted-value", "other-unlisted-value"}
QUOTE = 180

Choices = list[list[Any]]


class _ReferenceGuard(Guard):
    """The guard, deciding in this process with the reference evaluator instead of OPA."""

    _checked: tuple[PolicyDraft, set[str]] | None = None

    def _evaluate(self, tool: str, facts: dict[str, Any]) -> dict[str, Any]:
        if self._checked is None:
            self._checked = checked_draft(self.draft, self.source)
        return dict(decide(*self._checked, tool, facts))


def reference_guard(domain: str, draft: PolicyDraft, source: SourceDocument, bindings: Bindings | None = None) -> Guard:
    """A guard for the draft that decides with the reference evaluator: no OPA, the same decisions and wrapper."""
    return _ReferenceGuard(domain, draft, source, server=False, bindings=bindings)


def load_bundle(domain: str, folder: str | Path, bindings: Bindings | None = None) -> Guard:
    """`reference_guard` for the folder `policyguard compile` wrote."""
    return _ReferenceGuard.from_bundle(domain, folder, server=False, bindings=bindings)


# ---- the inputs of a tool ----------------------------------------------------------------------------------------


def _preferred(values: Iterable[Any], listed: Sequence[str] = ()) -> list[Any]:
    """Values in the order a person would try them: no before yes, positive numbers upwards, then zero and below,
    text in the vocabulary's order of its values, then the others named in rules, then an unnamed value."""
    def key(value: Any) -> tuple[Any, ...]:
        if isinstance(value, bool):
            return (0, value)
        if isinstance(value, int):
            return (1, value <= 0, abs(value))
        return (2, value in UNLISTED, listed.index(value) if value in listed else len(listed), value)
    return sorted(values, key=key)


def _plan(drafts: Sequence[PolicyDraft]) -> list[tuple[str, list[str], Choices]]:
    """Per tool of the drafts: the facts their rules read and, per fact, the known values that matter (`joint_plan`),
    in the order of `_preferred`. A text fact with listed values takes exactly those; a fact no call of the tool
    carries takes only None. A whole-number fact multiplied in a calculation takes 2 first, so a limit "per member"
    shows for a team of two, with the values on both sides of it."""
    listed: dict[str, list[str]] = DOMAINS[active_domain()].get("values", {})
    types = fact_types()
    plan = []
    for tool, names, options in joint_plan(drafts, types):
        carried = carried_facts(tool)
        values: dict[str, set[Any]] = {}
        for name, choice in zip(names, options):
            if carried is not None and name not in carried:
                continue
            values[name] = set(listed[name]) if name in listed else {value for value in choice if value is not None}
        lines = _calculations(drafts, tool)
        scaled = {name for weights, _, _ in lines for name, weight in weights.items()
                  if name in values and abs(weight) != 1}
        for name in scaled:
            values[name].add(2)
        for name, met in _calculated_values(lines, values).items():
            if name in values:
                values[name] |= met
        choices = [_preferred(values[name], listed.get(name, ())) if name in values else [None] for name in names]
        plan.append((tool, names, [[2, *(value for value in choice if value != 2)] if name in scaled else choice
                                   for name, choice in zip(names, choices)]))
    return plan


def _parts(rule: RuleIR) -> list[Any]:
    return [rule.when] if rule.requirement is None else [rule.when, rule.requirement]


def _clean(facts: Mapping[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in sorted(facts.items()) if value is not None}


def _kind(row: Sequence[str], held: bool) -> str:
    """The decision for the rules' outcomes, as `reference.decide` combines them (a held tool is never allowed)."""
    kind = _combine(Counter(row))
    if held and (kind == "ALLOW" or (kind == "BLOCK" and "BLOCK" not in row)):
        return "ESCALATE"
    return kind


class _Space:
    """One tool's inputs under one draft: the facts its rules read, the values worth trying, the rules' outcomes."""

    def __init__(self, tool: str, names: list[str], choices: Choices, draft: PolicyDraft, held: set[str]) -> None:
        self.tool, self.names, self.choices = tool, names, choices
        self.values = dict(zip(names, choices))
        self.rules = [rule for rule in draft.rules if tool in rule.tools]
        self.held = tool in held
        self.contents = [_content(rule) for rule in self.rules]
        self.read = [_facts_of(_parts(rule)) for rule in self.rules]
        self.known: list[dict[tuple[Any, ...], str]] = [{} for _ in self.rules]

    def row(self, facts: Mapping[str, Any]) -> tuple[str, ...]:
        """Each rule's outcome for the input, worked out once per combination of the values of the facts it reads."""
        row = []
        for rule, reads, known in zip(self.rules, self.read, self.known):
            key = tuple([facts.get(name) for name in reads])
            outcome = known.get(key)
            if outcome is None:
                outcome = known[key] = _outcome(rule, _clean(dict(zip(reads, key))))
            row.append(outcome)
        return tuple(row)

    def kind(self, row: Sequence[str]) -> str:
        return _kind(row, self.held)

    def reads(self, *rules: RuleIR) -> list[str]:
        """The facts the rules read that a call of the tool can carry."""
        mentioned = set(_facts_of([part for rule in rules for part in _parts(rule)]))
        return [name for name in self.names if name in mentioned and self.values[name] != [None]]

    def base(self) -> dict[str, Any]:
        """An allowed input with every fact known, the first in the order of `_preferred`; when the tool has none, the
        input nearest to one that a few single changes reach."""
        first = {name: choice[0] for name, choice in zip(self.names, self.choices)}
        if math.prod(len(choice) for choice in self.choices) <= MAX_INPUTS_PER_TOOL:
            for picked, row in _rows(self.rules, self.names, self.choices):
                if self.kind(row) == "ALLOW":
                    return {name: choice[index] for name, choice, index in zip(self.names, self.choices, picked)}
            return first
        badness = lambda row: (row.count("BLOCK"), row.count("UNKNOWN") + row.count("ERROR"), "PERMIT" not in row,
                               row.count("REQUIRE"))
        current = first
        for _ in range(4 * len(self.names)):
            row = self.row(current)
            if self.kind(row) == "ALLOW":
                return current
            trials = ({**current, name: value} for name, choice in zip(self.names, self.choices)
                      for value in choice if value != current[name])
            best = min(trials, key=lambda trial: badness(self.row(trial)), default=None)
            if best is None or badness(self.row(best)) >= badness(row):
                break
            current = best
        for facts in _sample(self.tool, self.names, self.choices):
            if self.kind(self.row(facts)) == "ALLOW":
                return {name: facts.get(name) for name in self.names}
        return current

    def nearby(self, facts: Mapping[str, Any], names: Sequence[str]) -> Iterator[tuple[int, str, Any]]:
        """Single changes of the facts, nearest first: for a number the values next to it, then further ones."""
        for name in names:
            choice = self.values[name]
            if facts[name] not in choice:
                continue
            if type(facts[name]) is int:
                ordered = sorted(choice)
                here = ordered.index(facts[name])
                yield from ((abs(position - here), name, value) for position, value in enumerate(ordered)
                            if position != here)
            else:
                yield from ((1, name, value) for value in choice if value != facts[name])


# ---- choosing the cases --------------------------------------------------------------------------------------------


Pick = tuple[int, int, str, dict[str, Any], str]
"""(tier, order, tool, facts, what the case shows): lower tiers are kept first when the cases are capped."""


def _edge(space: _Space, rule: RuleIR, base: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], str] | None:
    """A call the rule stops (for a permission: one it lets through) and the nearest call it does not, one fact
    apart; preferably a call this rule alone stops, a neighbour that is allowed (for a permission: refused) and, for
    a number, the two whole numbers on either side of the limit."""
    read = space.reads(rule)
    if not read:
        return None
    position = space.rules.index(rule)
    stop = STOPS[rule.kind]
    found = []
    for values in itertools.islice(itertools.product(*(space.values[name] for name in read)), SEARCH):
        facts = {**base, **dict(zip(read, values))}
        row = space.row(facts)
        if row[position] != stop:
            continue
        others = row[:position] + row[position + 1:]
        kind = space.kind(row)
        alone = (kind == "ALLOW" and "PERMIT" not in others) if stop == "PERMIT" else (
            kind == stop and not FIRING.intersection(others))
        found.append(((not alone, sum(facts[name] != base[name] for name in read)), facts))
    best = None
    for (lonely, changed), facts in sorted(found, key=lambda item: item[0])[:20]:
        for distance, name, value in space.nearby(facts, read):
            near = {**facts, name: value}
            row = space.row(near)
            if row[position] == stop:
                continue
            missed = (space.kind(row) == "ALLOW") == (stop == "PERMIT")
            beside = type(value) is int and abs(value - facts[name]) == 1  # both sides of a limit
            odd = sum(type(shown) is int and shown <= 0 for shown in (value, *(facts[name] for name in read)))
            score = (lonely, missed, not beside, odd, changed, distance)
            if best is None or score < best[0]:
                best = (score, facts, near, name)
    return None if best is None else best[1:]


def _meetings(space: _Space, base: dict[str, Any]) -> Iterator[tuple[RuleIR, RuleIR, dict[str, Any]]]:
    """Calls where two rules both apply, at least one of them to stop the call: which one wins is what the case
    shows. Rules that read a common fact first; among them permission against prohibition, then requirement against
    prohibition."""
    order = {"permission prohibition": 0, "prohibition requirement": 1, "requirement requirement": 2,
             "prohibition prohibition": 3}
    kinds = lambda one, two: " ".join(sorted((one.kind, two.kind)))
    pairs = [(not set(space.reads(one)) & set(space.reads(two)), order[kinds(one, two)], one, two)
             for one, two in itertools.combinations(space.rules, 2)
             if kinds(one, two) in order and space.reads(one) and space.reads(two)]
    shown = 0
    for _, _, one, two in sorted(pairs, key=lambda pair: pair[:2]):
        read = space.reads(one, two)
        places = space.rules.index(one), space.rules.index(two)
        best = None
        for values in itertools.islice(itertools.product(*(space.values[name] for name in read)), SEARCH):
            facts = {**base, **dict(zip(read, values))}
            row = space.row(facts)
            if all(row[place] == STOPS[rule.kind] for place, rule in zip(places, (one, two))):
                changed = sum(facts[name] != base[name] for name in read)
                if best is None or changed < best[0]:
                    best = (changed, facts)
        if best is not None:
            yield one, two, best[1]
            shown += 1
            if shown == MEETINGS_PER_TOOL:
                return


def _unknown(space: _Space, rule: RuleIR, base: dict[str, Any]) -> tuple[dict[str, Any], str] | None:
    """The allowed call with one fact the rule needs left unknown, when that sends the call to a person."""
    for name in space.reads(rule):
        facts = {**base, name: None}
        row = space.row(facts)
        if row[space.rules.index(rule)] in {"UNKNOWN", "ERROR"} and space.kind(row) == "ESCALATE":
            return facts, name
    return None


def _picks(draft: PolicyDraft, source: SourceDocument, domain: str) -> list[Pick]:
    """Every case worth showing for the draft, with its tier."""
    _, held = checked_draft(draft, source)
    picks: list[Pick] = []
    order = itertools.count()
    show = lambda tier, tool, facts, text: picks.append((tier, next(order), tool, _clean(facts), text))
    planned = set()
    for tool, names, choices in _plan((draft,)):
        planned.add(tool)
        space = _Space(tool, names, choices, draft, held)
        base = space.base()
        show(0, tool, base, f"an ordinary call of {tool}")
        for rule in space.rules:
            if not space.reads(rule):
                if rule.kind != "permission" and space.row(base)[space.rules.index(rule)] == STOPS[rule.kind]:
                    show(1, tool, base, f"{rule.rule_id} stops every call of {tool}")
                continue
            edge = _edge(space, rule, base)
            if edge is not None:
                stopped, near, changed = edge
                verb = "lets through" if rule.kind == "permission" else "stops"
                show(1, tool, stopped, f"a call {rule.rule_id} {verb}")
                show(2, tool, near, f"the nearest call {rule.rule_id} no longer {verb}: only {changed} differs")
            missing = _unknown(space, rule, base)
            if missing is not None:
                show(4, tool, missing[0], f"{missing[1]} unknown: {rule.rule_id} cannot be decided")
        for one, two, facts in _meetings(space, base):
            show(3, tool, facts, f"{one.rule_id} ({one.kind}) and {two.rule_id} ({two.kind}) both apply")
    for tool in sorted(set(DOMAINS[domain]["tools"]) - planned):
        show(0, tool, {}, f"{tool}: no rule mentions it")
    return picks


def _case_id(parts: Mapping[str, Any]) -> str:
    return "c-" + hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:10]


def _digest(case: Mapping[str, Any]) -> str:
    """What a signature covers: the call (for an example, its arguments, state and session, from which the facts are
    computed again) and the expected decision."""
    parts = ("arguments", "state", "session") if case.get("arguments") is not None else ("facts",)
    signed = {key: case.get(key) for key in ("tool", *parts, "expected")}
    return hashlib.sha256(json.dumps(signed, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# ---- words ---------------------------------------------------------------------------------------------------------


def _meaning(name: str) -> str:
    described = EXTERNAL_DOMAINS.get(active_domain(), {}).get("facts", {}).get(name)
    return described[1].strip().rstrip(".") if described else name


def _subject(name: str) -> str:
    """A fact's meaning as the subject of a statement: "Whether the order is paid" reads "the order is paid"."""
    meaning = _meaning(name)
    return meaning[len("Whether "):] if meaning.startswith("Whether ") else meaning


def _fact(name: str, value: Any) -> str:
    """One fact in words: "the requester has passed identity verification: yes", "Number of resets today = 3"."""
    if type(value) is bool or (value is None and fact_types().get(name) == "bool"):
        return f"{_subject(name)}: {_value(value)}"
    return f"{_meaning(name)} = {_value(value)}"


def _value(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, str):
        return "another value" if value in UNLISTED else json.dumps(value, ensure_ascii=False)
    return str(value)


def _quote(text: str) -> str:
    text = " ".join(text.split())
    return f'"{text if len(text) <= QUOTE else text[:QUOTE - 1] + "…"}"'


def _reason(kind: str, rules: Sequence[Mapping[str, Any]], decision: Mapping[str, Any]) -> str:
    """Why the decision is what it is, in words, from the rules that decided it and their sentences."""
    quoted = " and ".join(dict.fromkeys(_quote(rule["sentence"]) for rule in rules))
    if kind == "ALLOW":
        return f", because {quoted}" if rules else ""
    if kind == "ESCALATE":
        if decision.get("open_clauses"):
            unsettled = " and ".join(map(_quote, decision["open_clauses"]))
            return f", a person decides: the sentence {unsettled} is not settled"
        if decision.get("unknown"):
            return (f", a person decides: not known: {'; '.join(_subject(name) for name in decision['unknown'])}"
                    + (f" (for {quoted})" if rules else ""))
        if decision.get("error"):
            return f", a person decides: the facts could not be decided ({decision['error']})"
        return f", a person decides, because {quoted}" if rules else ", a person decides"
    if not rules:
        return f", because {decision['error']}" if decision.get("error") else ", because no rule permits this call"
    return f", because {quoted}"


def _line(tool: str, facts: Mapping[str, Any], decision: Mapping[str, Any], arguments: Any = None) -> str:
    """The case in words, with the meanings of the facts in the active vocabulary (a fact that only repeats an
    argument of the call is left out)."""
    named = "; ".join(_fact(name, value) for name, value in facts.items()
                      if not (isinstance(arguments, Mapping) and arguments.get(name, None) == value))
    call = f"{tool}({json.dumps(arguments, ensure_ascii=False)[1:-1]})" if arguments is not None else tool
    shown = f"{call} with {named}" if named else f"{call}, any call"
    return f"{shown}: {_verdict(decision)}"


def _verdict(decision: Mapping[str, Any]) -> str:
    kind = decision["kind"]
    return kind + _reason(kind, decision["rules"] or (decision.get("permitted_by") or [])[:1], decision)


def _brief(case: Mapping[str, Any], ordinary: Mapping[str, Any]) -> str:
    """The case as a change of the tool's ordinary call: only the facts that differ, the rest as there."""
    changed = "; ".join(_fact(name, case["facts"].get(name)) for name in sorted({*case["facts"], *ordinary["facts"]})
                        if case["facts"].get(name) != ordinary["facts"].get(name))
    return f"{case['tool']} as the ordinary call {ordinary['id']}, but {changed}: {_verdict(case['decision'])}"


def _decision(guard: Guard, tool: str, facts: dict[str, Any]) -> dict[str, Any]:
    """The guard's decision with each rule's sentence; for an allowed call the permissions that allow it, for a call
    that goes to a person the facts it waits for."""
    made = guard.decide(tool, dict(facts))
    rules = {rule.rule_id: rule for rule in guard.draft.rules}
    decision: dict[str, Any] = {"kind": made["kind"], "rules": [
        {"rule_id": rule_id, "sentence": guard.quotes[rule_id]} for rule_id in made["rules"]]}
    if made["kind"] == "ALLOW":
        with use_domain(guard.domain):
            rows = guard._evaluate(tool, dict(facts))["rules"]
        permits = [row["rule_id"] for row in rows if row["outcome"] == "PERMIT"]
        with use_domain(guard.domain):  # a permission with a condition says more than one without
            permits.sort(key=lambda rule_id: not _facts_of([rules[rule_id].when]))
        decision["permitted_by"] = [{"rule_id": rule_id, "sentence": guard.quotes[rule_id]} for rule_id in permits]
    if made["kind"] == "ESCALATE":
        with use_domain(guard.domain):
            waiting = sorted({name for rule_id in made["rules"] for name in _facts_of(_parts(rules[rule_id]))}
                             - set(facts))
        if waiting:
            decision["unknown"] = waiting
    if made.get("open_clauses"):
        quotes = {clause["clause_id"]: clause["quote"] for clause in guard.open_clauses}
        decision["open_clauses"] = [quotes[clause] for clause in made["open_clauses"]]
    if made.get("error"):
        decision["error"] = made["error"]
    return decision


def _case(guard: Guard, tool: str, facts: dict[str, Any], shows: list[str], example: Mapping[str, Any] | None = None
          ) -> dict[str, Any]:
    decision = _decision(guard, tool, facts)
    case: dict[str, Any] = {"id": "", "tool": tool, "facts": facts}
    if example is not None:
        call = {"tool": tool, **{key: example.get(key) for key in ("arguments", "state", "session")}}
        case.update(call, id=_case_id(call))
    else:
        case["id"] = _case_id({"tool": tool, "facts": facts})
    case.update(shows=shows, decision=decision, line=_line(tool, facts, decision, case.get("arguments")),
                expected=decision["kind"], why=None, signature=None)
    return case


def cases_for(guard: Guard, examples: Sequence[Mapping[str, Any]] | None = None, limit: int = MAX_CASES
              ) -> list[dict[str, Any]]:
    """The calls a reviewer should look at for the guard's draft: each example call decided as it would be live, then
    from the rules, per tool, an allowed call; per rule a call it stops and the nearest call it does not (one fact
    apart: for a number, the values on both sides of its limit, a calculated one included); calls where two rules
    meet; and calls where a fact a rule needs is unknown. At most `limit` come from the rules, in that order of
    importance; the same draft always gives the same cases, and the same call the same id."""
    with use_domain(guard.domain):
        picks = _picks(guard.draft, guard.source, guard.domain)
        first: dict[str, int] = {}
        for _, order, tool, facts, _ in picks:
            first.setdefault(_case_id({"tool": tool, "facts": facts}), order)
        chosen: dict[str, list[Any]] = {}
        for _, _, tool, facts, text in sorted(picks):
            key = _case_id({"tool": tool, "facts": facts})
            if key in chosen:
                chosen[key][3].append(text)
            elif len(chosen) < limit:
                chosen[key] = [tool, facts, first[key], [text]]
        tools = {tool: position for position, tool in enumerate(DOMAINS[guard.domain]["tools"])}
        found: list[tuple[int, int, dict[str, Any]]] = []
        for number, example in enumerate(examples or ()):
            if guard.bindings is None:
                raise ValueError("Example calls need a vocabulary made from tool schemas (a --domain-file with "
                                 "tool_schemas): its bindings compute the facts of each call")
            tool = example["tool"]
            facts = _clean(guard.bindings.compute(tool, example.get("arguments") or {}, example.get("state"),
                                                  example.get("session")))
            case = _case(guard, tool, facts, ["an example call"], example)
            if all(case["id"] != other["id"] for _, _, other in found):
                found.append((tools.get(tool, len(tools)), number - len(examples or ()), case))
        made = [(tools.get(tool, len(tools)), order, _case(guard, tool, facts, shows))
                for tool, facts, order, shows in chosen.values()]
        ordinary = {case["tool"]: case for _, _, case in made if any(shown.startswith("an ordinary call")
                                                                       for shown in case["shows"])}
        for _, _, case in made:
            if case["tool"] in ordinary and case is not ordinary[case["tool"]]:
                case["brief"] = _brief(case, ordinary[case["tool"]])
        found += made
    return [case for _, _, case in sorted(found, key=lambda item: item[:2])]


# ---- the cases file ------------------------------------------------------------------------------------------------


def _read(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValueError(f"{path} is not a cases file; write one with `policyguard cases`")
    return data


def _write(path: str | Path, data: Mapping[str, Any]) -> None:
    Path(path).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def write_cases(guard: Guard, output: str | Path, examples: Sequence[Mapping[str, Any]] | None = None,
                limit: int = MAX_CASES, sheet: str | Path | None = None) -> dict[str, Any]:
    """Write the cases for the guard's draft to `output` (and the review sheet to `sheet`). A signed case already in
    `output` stays, with what was signed; the decision and line of every case are the draft's."""
    cases = cases_for(guard, examples, limit)
    with use_domain(guard.domain):
        kept = _keep_signed(guard, cases, output)
    data = {"format": FORMAT, "domain": guard.domain, "document_id": guard.source.document_id,
            "draft_hash": guard.draft_hash, "cases": cases}
    _write(output, data)
    if sheet is not None:
        Path(sheet).write_text(review_sheet(data, str(output)), encoding="utf-8")
    return {"cases": len(cases), "from_examples": sum(case.get("arguments") is not None for case in cases),
            "kept_signed": kept, "decisions": dict(sorted(Counter(case["decision"]["kind"] for case in cases).items())),
            "draft_hash": guard.draft_hash, "output": str(output), "sheet": str(sheet) if sheet else None}


def _keep_signed(guard: Guard, cases: list[dict[str, Any]], output: str | Path) -> int:
    """Carry the signed cases of an earlier cases file over: what was signed stays, the decision is the draft's."""
    kept = 0
    if Path(output).exists():
        old = {case["id"]: case for case in _read(output)["cases"] if case.get("signature")}
        for case in cases:
            if case["id"] in old:
                earlier = old.pop(case["id"])
                case.update({key: earlier[key] for key in ("expected", "why", "signature")})
                kept += 1
        for case in old.values():
            facts = case["facts"]
            if case.get("arguments") is not None and guard.bindings is not None:
                facts = _clean(guard.bindings.compute(case["tool"], case["arguments"], case.get("state"),
                                                      case.get("session")))
            if set(facts) <= set(DOMAINS[guard.domain]["facts"]):
                fresh = _case(guard, case["tool"], facts, case["shows"], case if "arguments" in case else None)
                case.update(decision=fresh["decision"], line=fresh["line"])
                case.pop("brief", None)
            cases.append(case)
            kept += 1
    return kept


def review_sheet(data: Mapping[str, Any], path: str = "cases.json") -> str:
    """The cases as a page a person reads top to bottom, one line per call, grouped by tool."""
    lines = [f"# Cases to review: {data['document_id']}", "",
             f"Rules of draft `{data['draft_hash'][:12]}` (vocabulary `{data['domain']}`), {len(data['cases'])} calls. "
             "Read each line against the policy. Where the decision is wrong, record what the policy says:", "",
             f"    policyguard cases-sign --cases {path} --by NAME --case ID --expect KIND --why \"...\"", "",
             "then sign the rest:", "", f"    policyguard cases-sign --cases {path} --by NAME", ""]
    tool = None
    for number, case in enumerate(data["cases"], 1):
        if case["tool"] != tool:
            tool = case["tool"]
            lines += [f"## {tool}", ""]
        notes = [", ".join(case["shows"])]
        if case["expected"] != case["decision"]["kind"]:
            notes.append(f"**expected {case['expected']}**" + (f": {case['why']}" if case.get("why") else ""))
        if case.get("signature"):
            notes.append(f"signed by {case['signature']['by']}")
        lines += [f"{number}. `{case['id']}` {case.get('brief') or case['line']}", f"   ({'; '.join(notes)})", ""]
    return "\n".join(lines)


def sign_cases(path: str | Path, by: str, ids: Sequence[str] | None = None, expect: str | None = None,
               why: str | None = None) -> dict[str, Any]:
    """Sign cases as reviewed: the named ones (with `expect`, after setting their expected decision), or else every
    case not signed yet. A signature records who, when, the bundle's draft hash and what was signed."""
    if not by.strip():
        raise ValueError("--by names the person who signs")
    if expect is not None and expect not in KINDS:
        raise ValueError(f"--expect is one of {', '.join(KINDS)}")
    if expect is not None and not ids:
        raise ValueError("--expect goes with --case: name the cases whose expected decision you set")
    data = _read(path)
    cases = {case["id"]: case for case in data["cases"]}
    missing = sorted(set(ids or ()) - set(cases))
    if missing:
        raise ValueError(f"No such case: {', '.join(missing)}")
    chosen = ([cases[case_id] for case_id in ids] if ids
              else [case for case in data["cases"] if not case.get("signature")])
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for case in chosen:
        if case["expected"] not in KINDS:
            raise ValueError(f"Case {case['id']}: expected is one of {', '.join(KINDS)}")
        if expect is not None:
            case["expected"], case["why"] = expect, why
        case["signature"] = {"by": by, "at": at, "draft_hash": data["draft_hash"], "decision": case["decision"],
                             "digest": _digest(case)}
    _write(path, data)
    return {"signed": len(chosen), "unsigned": sum(not case.get("signature") for case in data["cases"]),
            "disagreements": [{"id": case["id"], "line": case["line"], "expected": case["expected"],
                               "why": case.get("why")} for case in data["cases"]
                              if case["expected"] != case["decision"]["kind"]]}


# ---- checking ------------------------------------------------------------------------------------------------------


def check_cases(guard: Guard, cases: Sequence[Mapping[str, Any]] | Mapping[str, Any]) -> dict[str, Any]:
    """Decide every signed case against the guard's draft. `ok` is false when a signed case is decided otherwise than
    expected, speaks of a tool or fact the vocabulary no longer has, or was changed after it was signed; a case
    nobody signed is listed as unsigned and checks nothing."""
    listed: Sequence[Mapping[str, Any]] = cases["cases"] if isinstance(cases, Mapping) else cases
    with use_domain(guard.domain):
        return _check(guard, listed)


def _check(guard: Guard, cases: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    known = set(DOMAINS[guard.domain]["facts"])
    tools = set(DOMAINS[guard.domain]["tools"])
    report: dict[str, Any] = {"draft_hash": guard.draft_hash, "cases": len(cases), "passed": 0, "differs": [],
                              "unsigned": [], "changed_after_signing": [], "not_in_vocabulary": []}
    for case in cases:
        gone = sorted(set(case["facts"]) - known) + ([case["tool"]] if case["tool"] not in tools else [])
        signature = case.get("signature")
        if gone:
            report["not_in_vocabulary"].append({"id": case["id"], "line": case["line"], "missing": gone})
        elif not signature:
            report["unsigned"].append(case["id"])
        elif signature.get("digest") != _digest(case):
            report["changed_after_signing"].append(case["id"])
        else:
            facts = dict(case["facts"])
            if case.get("arguments") is not None and guard.bindings is not None:
                facts = _clean(guard.bindings.compute(case["tool"], case["arguments"], case.get("state"),
                                                      case.get("session")))
            now = _decision(guard, case["tool"], facts)
            if now["kind"] == case["expected"]:
                report["passed"] += 1
                continue
            signed = signature["decision"]
            report["differs"].append({
                "id": case["id"], "tool": case["tool"], "facts": facts, "signed_by": signature["by"],
                "expected": {"kind": case["expected"], "why": case.get("why"),
                             "rules": signed["rules"] if signed["kind"] == case["expected"] else []},
                "now": {"kind": now["kind"], "rules": now["rules"]},
                "line": f"expected {case['expected']}, now {_line(case['tool'], facts, now, case.get('arguments'))}"})
    report["ok"] = not (report["differs"] or report["not_in_vocabulary"] or report["changed_after_signing"])
    return report


def check_bundle(domain: str, folder: str | Path, cases_file: str | Path, bindings: Bindings | None = None
                 ) -> dict[str, Any]:
    """`check_cases` for a compiled bundle folder and a cases file."""
    return check_cases(load_bundle(domain, folder, bindings), _read(cases_file))


# ---- two bundles ---------------------------------------------------------------------------------------------------


def _decided(one: _Space, two: _Space) -> tuple[Iterator[tuple[tuple[Any, ...], tuple[str, ...], tuple[str, ...]]],
                                                 str, int, Choices]:
    """The inputs compared for a tool, each with the outcomes of both sides' rules: all of them with every fact
    also unknown when they are few enough, else all with every fact known, else the analysis's fixed sample. Also
    says how they were chosen, how many inputs there are with every fact known and the values each fact took."""
    names, choices = one.names, one.choices
    known = math.prod(len(choice) for choice in choices)
    unknown = [choice if choice == [None] else [*choice, None] for choice in choices]
    for options, how in ((unknown, "every input, each fact also unknown"),
                         (choices, "every input with every fact known")):
        if math.prod(len(choice) for choice in options) <= MAX_INPUTS_PER_TOOL:
            pairs = zip(_rows(one.rules, names, options), _rows(two.rules, names, options))
            return ((tuple(choice[index] for choice, index in zip(options, picked)), row, other)
                    for (picked, row), (_, other) in pairs), how, known, options
    sampled = ((tuple(facts.get(name) for name in names), one.row(facts), two.row(facts))
               for facts in _sample(one.tool, names, choices))
    return sampled, f"a fixed sample of {SAMPLED_INPUTS} inputs with every fact known", known, choices


def _span(values: set[Any], choice: list[Any]) -> str:
    """Values of a fact in words; a run of whole numbers with nothing between them as "a to b"."""
    ordered = sorted((value for value in values if value is not None), key=lambda value: (str(type(value)), value))
    text = [_value(value) for value in ordered]
    numbers = sorted(value for value in choice if type(value) is int)
    if len(ordered) > 2 and all(type(value) is int for value in ordered):
        run = numbers[numbers.index(ordered[0]):numbers.index(ordered[-1]) + 1]
        if run == ordered:
            text = [f"{ordered[0]} to {ordered[-1]}"]
    return " or ".join(text + (["unknown"] if None in values else []))


def _pieces(points: set[tuple[Any, ...]]) -> list[list[set[Any]]]:
    """The points as a few boxes (a set of values per fact) that together hold exactly them: split on the fact with
    the fewest values until each piece is a whole box. When that takes more than PIECES boxes, the one box around
    them all."""
    box = [{point[place] for point in points} for place in range(len(next(iter(points))))] if points else []
    if math.prod(len(values) for values in box) == len(points):
        return [box]
    place = min((place for place, values in enumerate(box) if len(values) > 1),
                key=lambda place: (len(box[place]), place))
    pieces = [piece for value in sorted(box[place], key=repr)
              for piece in _pieces({point for point in points if point[place] == value})]
    return pieces if len(pieces) <= PIECES else [box]


def _content(rule: RuleIR) -> str:
    """What a rule does, apart from its id and its quote: two rules with the same content decide alike."""
    return json.dumps([rule.kind, rule.when.model_dump(mode="json"),
                       rule.requirement.model_dump(mode="json") if rule.requirement is not None else None],
                      sort_keys=True)


QUIET = {"IRRELEVANT", "SATISFIED"}
"""Outcomes that change no decision: a rule with one of them might as well be absent."""


def _differing(space: _Space, row: Sequence[str], other: Mapping[str, str]) -> tuple[str, ...]:
    """The rules of `space` that act on the input (not QUIET) where no rule of the same content on the other side
    acts the same way."""
    return tuple(rule.rule_id for rule, content, outcome in zip(space.rules, space.contents, row)
                 if outcome not in QUIET and other.get(content) != outcome)


def _side(kind: str, fired: Sequence[str], quotes: Mapping[str, str]) -> dict[str, Any]:
    return {"kind": kind, "rules": [{"rule_id": rule_id, "sentence": quotes[rule_id]} for rule_id in fired]}


def diff_bundles(domain: str, draft: PolicyDraft, source: SourceDocument, against: PolicyDraft,
                 against_source: SourceDocument) -> dict[str, Any]:
    """Where two drafts of the same vocabulary decide differently. Per tool, the inputs that tell them apart
    (`witnesses.joint_plan` over both) are decided by both. The differing ones are grouped by their cause: the rules
    that act on the input on one side and have no rule of the same content acting alike on the other. A group is
    described by the facts those rules read and the values they take in it (the facts that matter), with each pair
    of decisions it holds, the rules and sentences behind each side and an example input."""
    with use_domain(domain):
        _, held = checked_draft(draft, source)
        _, held_against = checked_draft(against, against_source)
        quotes = {rule.rule_id: rule.source.quote for rule in draft.rules}
        quotes_against = {rule.rule_id: rule.source.quote for rule in against.rules}
        rules = {rule.rule_id: rule for rule in draft.rules} | {rule.rule_id: rule for rule in against.rules}
        tools, compared = [], 0
        for tool, names, choices in _plan((draft, against)):
            one, two = _Space(tool, names, choices, draft, held), _Space(tool, names, choices, against, held_against)
            decided, how, size, options = _decided(one, two)
            groups: dict[tuple[tuple[str, ...], tuple[str, ...]],
                         tuple[dict[tuple[str, str], list[Any]], list[int], set[tuple[Any, ...]]]] = {}
            count = 0
            for item, row, other in decided:
                count += 1
                kind, kind_against = one.kind(row), two.kind(other)
                if kind == kind_against:
                    continue
                cause = (_differing(one, row, dict(zip(two.contents, other))),
                         _differing(two, other, dict(zip(one.contents, row))))
                if cause not in groups:
                    matter = set(_facts_of([part for rule_id in (*cause[0], *cause[1])
                                            for part in _parts(rules[rule_id])]))
                    groups[cause] = ({}, [place for place, name in enumerate(names) if name in matter], set())
                pairs, places, points = groups[cause]
                pairs.setdefault((kind, kind_against), [0, row, other, dict(zip(names, item))])[0] += 1
                points.add(tuple(item[place] for place in places))
            compared += count
            found = []
            for (here, there), (pairs, places, points) in groups.items():
                where = [{names[place]: _span(values, choices[place]) for place, values in zip(places, piece)
                          if values != set(options[place])} for piece in _pieces(points)]
                decisions = [{"count": count, "example": _clean(facts),
                              "draft": _side(kind, [rule.rule_id for rule, outcome in zip(one.rules, row)
                                                    if outcome in FIRING], quotes),
                              "against": _side(kind_against, [rule.rule_id for rule, outcome in zip(two.rules, other)
                                                              if outcome in FIRING], quotes_against)}
                             for (kind, kind_against), (count, row, other, facts) in
                             sorted(pairs.items(), key=lambda entry: -entry[1][0])]
                named = lambda ids, said: " and ".join(f"{rule_id} {_quote(said[rule_id])}"
                                                       for rule_id in ids) or "none"
                described = ", or ".join(" and ".join(f"{name} = {text}" for name, text in piece.items()) or "any input"
                                         for piece in where)
                found.append({
                    "count": sum(decision["count"] for decision in decisions), "where": where,
                    "rules": {"draft": _side("", here, quotes)["rules"],
                              "against": _side("", there, quotes_against)["rules"]},
                    "decisions": decisions,
                    "line": f"{tool} where {described}: " + ", ".join(
                        f"{decision['draft']['kind']} here and {decision['against']['kind']} there "
                        f"({decision['count']})" for decision in decisions)
                    + f". Rules that act here only: {named(here, quotes)}; there only: {named(there, quotes_against)}"})
            found.sort(key=lambda group: -group["count"])
            tools.append({"tool": tool, "compared": count, "inputs_with_every_fact_known": size, "how": how,
                          "differing": sum(group["count"] for group in found), "groups": found})
    return {"domain": domain, "compared": compared, "same": not any(tool["groups"] for tool in tools),
            "tools": [tool for tool in tools if tool["groups"]],
            "tools_compared": [{key: tool[key] for key in ("tool", "compared", "how")} for tool in tools]}


def diff_folders(domain: str, folder: str | Path, against: str | Path) -> dict[str, Any]:
    """`diff_bundles` for two compiled bundle folders."""
    first, second = load_bundle(domain, folder), load_bundle(domain, against)
    return {"draft": first.draft_hash, "against": second.draft_hash,
            **diff_bundles(domain, first.draft, first.source, second.draft, second.source)}


# ---- command line --------------------------------------------------------------------------------------------------


def _bindings(args: Any) -> Bindings | None:
    """The bindings of the --domain-file, when it is made from tool schemas (loading it again changes nothing)."""
    return load_vocabulary(args.domain_file)[1] if getattr(args, "domain_file", None) else None


def _folder(path: Path) -> Path:
    if not path.is_dir():
        raise ValueError(f"{path} is not a bundle folder: give the folder `policyguard compile` wrote")
    return path


def _draft_command(args: Any, domain: str) -> dict[str, Any]:
    guard = load_bundle(domain, _folder(args.draft), _bindings(args))
    examples = json.loads(args.examples.read_text(encoding="utf-8")) if args.examples else None
    began = time.monotonic()
    summary = write_cases(guard, args.output, examples, args.max, args.sheet)
    return {**summary, "seconds": round(time.monotonic() - began, 2)}


def _sign_command(args: Any, domain: str) -> dict[str, Any]:
    return sign_cases(args.cases, args.by, args.case, args.expect, args.why)


def _check_command(args: Any, domain: str) -> None:
    report = check_bundle(domain, _folder(args.draft), args.cases, _bindings(args))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not report["ok"]:
        raise SystemExit(1)


def _diff_command(args: Any, domain: str) -> dict[str, Any]:
    return diff_folders(domain, _folder(args.draft), _folder(args.against))


def add_commands(commands: Any, with_vocabulary: Any) -> dict[str, Any]:
    """This module's commands for the command line: {command name: handler(args, domain)}."""
    drafting = commands.add_parser("cases", help="Write the calls a reviewer should sign off, from a bundle's rules "
                                                 "and from example calls")
    drafting.add_argument("--draft", type=Path, required=True, help="The compiled bundle folder")
    drafting.add_argument("--output", type=Path, required=True, help="The cases file; signed cases in it are kept")
    drafting.add_argument("--examples", type=Path, help="JSON list of real calls {tool, arguments, state, session}")
    drafting.add_argument("--max", type=int, default=MAX_CASES, help="At most this many cases from the rules")
    drafting.add_argument("--sheet", type=Path, help="Also write the cases as a review sheet (Markdown)")
    signing = commands.add_parser("cases-sign", help="Sign reviewed cases; set the expected decision where it is wrong")
    signing.add_argument("--cases", type=Path, required=True)
    signing.add_argument("--by", required=True, help="Who signs")
    signing.add_argument("--case", action="append",
                         help="Sign only this case (repeatable); default: every unsigned one")
    signing.add_argument("--expect", choices=KINDS, help="With --case: the decision the policy calls for")
    signing.add_argument("--why", help="With --expect: the reason, in words")
    checking = commands.add_parser("check", help="Decide every signed case against a bundle; exit 1 if any differs")
    checking.add_argument("--cases", type=Path, required=True)
    checking.add_argument("--draft", type=Path, required=True, help="The compiled bundle folder")
    diffing = commands.add_parser("diff", help="Where two bundles of the same vocabulary decide differently")
    diffing.add_argument("--draft", type=Path, required=True, help="A compiled bundle folder")
    diffing.add_argument("--against", type=Path, required=True, help="The bundle folder to compare it with")
    for command in (drafting, checking, diffing):
        with_vocabulary(command)
    return {"cases": _draft_command, "cases-sign": _sign_command, "check": _check_command, "diff": _diff_command}
