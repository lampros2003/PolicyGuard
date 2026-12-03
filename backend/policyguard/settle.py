"""Settle what one compile left unsettled by how the other compiles of the same policy read the same sentence.

Independent compiles of one policy rarely go wrong on the same sentence. The consensus pick is the draft closest to
the majority as a whole, yet it has unlucky sentences of its own: a clause left open, a rule that reads a fact its
tool does not carry, a rule that forbids a tool outright where the sentence forbids one case, a restriction it did not
write. Each such sentence is found in the other drafts by its place in the policy text and settled as they settled it:

- a clause left open, or whose rules static analysis faulted, takes the rules another compile wrote for the sentence;
- a clause most compiles found to restrict no tool call is dismissed;
- a rule that refuses every call of a permitted tool is replaced when most compiles do not read the sentence so;
- a sentence most compiles restrict and this draft does not gets their refusing rules;
- a tool most compiles restrict under a sentence, and this draft restricts only other tools under it, gets their
  refusing rules for that tool;
- a tool one compile makes wait for something the conversation can still supply (the user's yes), under a sentence
  where this draft asks the same of other tools, waits for it here too;
- a clause whose rules refuse a call that most compiles allow takes another compile's rules for the sentence, when
  every call this lets through is one that most compiles allow.

Nothing here is a model call, and every change passes the checks a follow-up answer passes (`followup.take`): the
draft stays valid and gains no error, and rules taken on one other compile's word still refuse every call the old
ones refused. Only what most compiles agree on may dismiss a sentence or make a rule refuse less, and only a
requirement the conversation can meet is taken from one compile alone.

What is left is a sentence this draft and another compile read differently. `disputed` finds a call the other's
rule refuses and this draft allows, `overread` a call this draft's clause stands in the way of and the other allows,
each for the clause's own follow-up call to decide.
"""

import json
from collections import Counter
from collections.abc import Sequence
from typing import Any

from .agents import UNRESOLVED
from .analysis import BAN, _facts_of, analyse, derived, outright
from .consensus import _inputs
from .followup import REWRITE, RULE_FIELDS, Validated, take
from .models import PolicyDraft, RuleIR, SourceDocument, prerequisite_facts
from .reference import checked_draft, decide, describe

FROM_ANOTHER = "Host: this compile left the clause {was}; its rule(s) are those another compile of the same policy wrote for the sentence."
NO_RESTRICTION = "Host: most compiles of this policy found that this sentence restricts no tool call."
MOST_RESTRICT = "Host: most compiles of this policy restrict this sentence; its refusing rule(s) are taken from one of them."
MOST_RESTRICT_TOOL = ("Host: most compiles of this policy apply this sentence to {tools} as well; the rule(s) for "
                      "{them} are taken from one of them.")
ASKED_OF_TOOL = ("Host: another compile of this policy asks the same of {tools} under this sentence. What the "
                 "conversation can still supply is asked of every tool a compile asks it of; the rule(s) for {them} are "
                 "taken from that compile.")
MOST_ALLOW = ("Host: this clause's rule(s) refused calls that most compiles of this policy allow; its rule(s) are "
              "those another compile wrote for the sentence.")
MOST_ALLOW_NONE = ("Host: this clause's rule(s) refused calls that most compiles of this policy allow; most of them "
                   "found that the sentence restricts no tool call.")
STRICTER = "refusing a call most compiles allow"
WAS = {"open": "open", "faulted": "with rules static analysis faulted", "banning": "refusing every call of a permitted tool"}
DISPUTE_INPUTS = 20_000


def _same(start: int, end: int, other_start: int, other_end: int) -> bool:
    """Whether two spans of the policy text are the same sentence: they share at least half of what they cover."""
    shared = min(end, other_end) - max(start, other_start)
    return shared > 0 and shared * 2 >= max(end, other_end) - min(start, other_start)


def _same_rule(one: RuleIR, other: RuleIR) -> bool:
    """Whether two rules say the same of the calls they apply to, whatever tools each names."""
    said = lambda rule: (rule.kind, rule.when.model_dump(mode="json"),
                         rule.requirement.model_dump(mode="json") if rule.requirement is not None else None)
    return said(one) == said(other)


def _reading(start: int, end: int, draft: PolicyDraft) -> tuple[str, list[RuleIR], list[str]]:
    """How a draft reads the sentence at a span: "absent", "open", "dismissed", "grants", "restricts" or "bans", with
    the rules it wrote for it and the ids of its clauses there."""
    ids = [clause.clause_id for clause in draft.clauses if _same(start, end, clause.source.start, clause.source.end)]
    if not ids:
        return "absent", [], []
    rules = [rule for rule in draft.rules if rule.clause_id in ids]
    if any(clause.clause_id in ids and (clause.disposition in UNRESOLVED or not clause.scope_known) for clause in draft.clauses):
        return "open", [], ids
    if not rules:
        return "dismissed", [], ids
    if any(outright(rule) for rule in rules):
        return "bans", rules, ids
    return ("restricts" if any(rule.kind != "permission" for rule in rules) else "grants"), rules, ids


def _settled(start: int, end: int, draft: PolicyDraft) -> set[str] | None:
    """The clauses of a draft that has made up its mind about the sentence at a span: they cover at least half of it
    and none of them is open. None when the draft has not. A call none of their rules refuses is one this draft's
    reading of the sentence does not refuse."""
    over = [clause for clause in draft.clauses if min(end, clause.source.end) > max(start, clause.source.start)]
    covered = sum(min(end, clause.source.end) - max(start, clause.source.start) for clause in over)
    if covered * 2 < end - start or any(clause.disposition in UNRESOLVED or not clause.scope_known for clause in over):
        return None
    return {clause.clause_id for clause in over}


def _answer(rules: Sequence[RuleIR | dict[str, Any]]) -> str:
    written = [rule if isinstance(rule, dict) else rule.model_dump(mode="json") for rule in rules]
    return json.dumps({"disposition": "SUPPORTED", "affected_tools": [], "clarification": None,
                       "rules": [{key: rule[key] for key in RULE_FIELDS} for rule in written]})


def settle(drafts: Sequence[PolicyDraft], index: int, agreements: Sequence[float], source: SourceDocument,
           validated: Validated) -> tuple[PolicyDraft, list[dict[str, Any]]]:
    """`drafts[index]` with its unsettled sentences settled as the other drafts settled them, and what was done to
    each: clause, sentence, what it was, the outcome, the draft it came from and how the others read it.

    `agreements` orders the other drafts (the consensus report's): the one closest to the majority is asked first.
    `validated` is the host's check of a whole draft. Call it inside `use_domain(...)` for the drafts' domain.
    """
    chosen = drafts[index]
    others = sorted((position for position in range(len(drafts)) if position != index),
                    key=lambda position: (-agreements[position], position))
    base: dict[str, Any] = chosen.model_dump(mode="json")
    notes: list[dict[str, Any]] = []
    if not others:
        return chosen, notes
    total = len(drafts)
    prerequisites = prerequisite_facts()
    owner = {rule.rule_id: rule.clause_id for rule in chosen.rules}
    found = analyse(chosen, source)
    faulted = {owner[finding.subject] for finding in found if finding.code in REWRITE and finding.subject in owner}
    banning = {owner[finding.subject] for finding in found if finding.code == BAN and finding.subject in owner}

    def note(clause_id: str, quote: str, was: str, outcome: str, origin: int | None, kinds: Counter[str]) -> None:
        notes.append({"clause_id": clause_id, "sentence": " ".join(quote.split())[:200], "was": was, "outcome": outcome,
                      "from_sample": origin, "other_compiles": dict(kinds)})

    for clause in sorted(chosen.clauses, key=lambda clause: clause.source.start):
        identifier = clause.clause_id
        was = ("open" if clause.disposition in UNRESOLVED and clause.affected_tools else
               "banning" if identifier in banning else "faulted" if identifier in faulted else None)
        if was is None:
            continue
        readings = [(position, *_reading(clause.source.start, clause.source.end, drafts[position])[:2]) for position in others]
        kinds = Counter(kind for _, kind, _ in readings)
        unrestricted = (kinds["dismissed"] + kinds["grants"]) * 2 > total
        lighter = (kinds["dismissed"] + kinds["grants"] + kinds["restricts"]) * 2 > total
        if was == "banning" and not lighter:
            note(identifier, clause.source.quote, was, "kept", None, kinds)
            continue
        outcome, origin = "unsettled", None
        for wanted in ("restricts", "grants"):
            for position, kind, rules in readings:
                agreed = (was == "banning") or (kind == "grants" and unrestricted)
                if kind != wanted or outcome != "unsettled" or (was == "banning" and kind == "grants" and not unrestricted):
                    continue
                taken, _, _ = take(source, base, identifier, _answer(rules), validated, agreed=agreed,
                                   why=FROM_ANOTHER.format(was=WAS[was]))
                if taken is not None:
                    base, outcome, origin = taken, "rules adopted", position
        if outcome == "unsettled" and (unrestricted or (was == "faulted" and kinds["dismissed"])):
            gone = json.dumps({"disposition": "NON_NORMATIVE", "affected_tools": [], "clarification": None, "rules": []})
            taken, _, _ = take(source, base, identifier, gone, validated, agreed=unrestricted, why=NO_RESTRICTION)
            if taken is not None:
                base, outcome = taken, "dismissed"
        note(identifier, clause.source.quote, was, outcome, origin, kinds)

    for position in others:
        for clause in sorted(drafts[position].clauses, key=lambda clause: clause.source.start):
            span = (clause.source.start, clause.source.end)
            refusing = [rule for rule in drafts[position].rules
                        if rule.clause_id == clause.clause_id and rule.kind != "permission" and not outright(rule)]
            if not refusing:
                continue
            current = PolicyDraft.model_validate(base)
            mine, _, ids = _reading(*span, current)
            if mine not in {"absent", "dismissed", "grants"}:
                continue
            votes = Counter(_reading(*span, drafts[other])[0] for other in others)
            if (votes["restricts"] + votes["bans"]) * 2 <= total:
                continue
            restricted = {item.clause_id for item in current.clauses
                          if any(rule.clause_id == item.clause_id and rule.kind != "permission" for rule in current.rules)}
            covered = sum(max(0, min(span[1], item.source.end) - max(span[0], item.source.start))
                          for item in current.clauses if item.clause_id in restricted)
            if covered * 2 >= span[1] - span[0]:
                continue  # this draft restricts the sentence already, inside a clause that covers more
            trial, identifier, kept = base, ids[0] if ids else clause.clause_id, []
            if ids:
                kept = [rule for rule in base["rules"] if rule["clause_id"] == identifier]
            else:
                used = {item["clause_id"] for item in base["clauses"]}
                identifier = next(name for name in (clause.clause_id, *(f"{clause.clause_id}.{count}" for count in range(2, 99)))
                                  if name not in used)
                waiting = {**clause.model_dump(mode="json"), "clause_id": identifier, "disposition": "NEEDS_CLARIFICATION",
                           "scope_known": True, "affected_tools": sorted({tool for rule in refusing for tool in rule.tools})[:16],
                           "clarification": MOST_RESTRICT}
                trial = {**base, "clauses": [*base["clauses"], waiting]}
            taken, _, _ = take(source, trial, identifier, _answer([*kept, *refusing]), validated, why=MOST_RESTRICT)
            if taken is not None:
                base = taken
                note(identifier, clause.source.quote, "unrestricted" if ids else "not covered", "restriction added", position, votes)

    def restricting(draft: PolicyDraft, span: tuple[int, int]) -> list[RuleIR]:
        return [rule for rule in _reading(*span, draft)[1] if rule.kind != "permission"]

    for position in others:
        for clause in sorted(drafts[position].clauses, key=lambda clause: clause.source.start):
            span = (clause.source.start, clause.source.end)
            refusing = [rule for rule in drafts[position].rules
                        if rule.clause_id == clause.clause_id and rule.kind != "permission" and not outright(rule)]
            current = PolicyDraft.model_validate(base)
            mine, _, ids = _reading(*span, current)
            if not refusing or mine != "restricts" or len(ids) != 1:
                continue
            here = restricting(current, span)
            covered = {tool for rule in here for tool in rule.tools}
            wanted = {tool for rule in refusing for tool in rule.tools} - covered
            most = {tool for tool in wanted if sum(any(tool in rule.tools for rule in restricting(drafts[other], span))
                                                   for other in others) * 2 > total}
            # A requirement that only waits for what the conversation can still supply, which this draft writes for
            # the sentence too and another compile asks of one more tool. One compile is enough: asked for nothing,
            # the requirement costs the agent a question, and left out, it lets the call go unasked.
            waiting = [rule for rule in refusing if rule.kind == "requirement" and rule.requirement is not None
                       and set(_facts_of([rule.requirement])) <= prerequisites
                       and any(_same_rule(rule, mine_rule) for mine_rule in here)]
            also = {tool for rule in waiting for tool in rule.tools if tool in wanted} - most
            missing = sorted(most | also)
            if not missing:
                continue
            kept = [rule for rule in base["rules"] if rule["clause_id"] == ids[0]]
            extra = [{**rule.model_dump(mode="json"), "rule_id": f"{ids[0]}.also{count}", "tools": tools}
                     for count, (rule, tools) in enumerate(
                         ((rule, [tool for tool in rule.tools if tool in most or (tool in also and rule in waiting)])
                          for rule in refusing), 1) if tools]
            reason = (MOST_RESTRICT_TOOL if set(missing) <= most else ASKED_OF_TOOL).format(
                tools=", ".join(missing), them="them" if len(missing) > 1 else "it")
            taken, _, _ = take(source, base, ids[0], _answer([*kept, *extra]), validated, why=reason)
            if taken is None:
                continue
            added = ({rule["rule_id"] for rule in taken["rules"] if rule["clause_id"] == ids[0]}
                     - {rule["rule_id"] for rule in kept})
            idle = {finding.subject for finding in analyse(PolicyDraft.model_validate(taken), source)
                    if finding.code == "rule-has-no-effect"}
            if added and not added <= idle:  # another clause of this draft may restrict the tool the same way already
                base = taken
                votes = Counter(_reading(*span, drafts[other])[0] for other in others)
                note(ids[0], clause.source.quote, "not applied to " + ", ".join(missing), "restriction added", position, votes)

    # A clause whose rules refuse a call that most compiles allow. A tool an open clause holds is decided as if
    # released, in every draft: the hold would hide what the rules themselves say.
    current = PolicyDraft.model_validate(base)
    inputs = _inputs([current, *(drafts[position] for position in others)], DISPUTE_INPUTS)
    Rows = list[tuple[bool, set[str]]]

    def decided(draft: PolicyDraft) -> Rows:
        """Per input: whether the draft allows it, and the clauses whose rules refuse it."""
        checked, _ = checked_draft(draft, source)
        home = {rule.rule_id: rule.clause_id for rule in checked.rules}
        rows = []
        for tool, facts in inputs:
            got = decide(checked, set(), tool, facts)
            rows.append((got["kind"] == "ALLOW", {home[row["rule_id"]] for row in got["rules"]
                                                  if row["outcome"] in {"BLOCK", "REQUIRE"} and row["rule_id"] in home}))
        return rows

    theirs = {position: decided(drafts[position]) for position in others}
    now = decided(current)
    for clause in sorted(current.clauses, key=lambda clause: clause.source.start):
        identifier, span = clause.clause_id, (clause.source.start, clause.source.end)
        if clause.disposition != "SUPPORTED" or not any(identifier in refusing for _, refusing in now):
            continue
        readers = {position: over for position in others
                   if (over := _settled(*span, drafts[position])) is not None}
        # most compiles allow the call; most compiles' reading of this sentence does not refuse it
        allowed = [sum(theirs[position][index][0] for position in readers) * 2 > total for index in range(len(inputs))]
        lighter = [sum(not theirs[position][index][1] & over for position, over in readers.items()) * 2 > total
                   for index in range(len(inputs))]

        def excess(rows: Rows, allowed: list[bool] = allowed, identifier: str = identifier) -> int:
            return sum(1 for index, (_, refusing) in enumerate(rows) if allowed[index] and identifier in refusing)

        if not excess(now):
            continue
        readings = [(position, *_reading(*span, drafts[position])[:2]) for position in readers]
        kinds = Counter(kind for _, kind, _ in readings)
        outcome, origin = "kept", None
        for wanted in ("restricts", "grants", "dismissed"):
            for position, kind, rules in readings:
                if kind != wanted or outcome != "kept":
                    continue
                answer = _answer(rules) if rules else json.dumps(
                    {"disposition": "NON_NORMATIVE", "affected_tools": [], "clarification": None, "rules": []})
                taken, _, _ = take(source, base, identifier, answer, validated, agreed=True,
                                   why=MOST_ALLOW if rules else MOST_ALLOW_NONE)
                if taken is None:
                    continue
                then = decided(PolicyDraft.model_validate(taken))
                # Fewer such refusals remain. Every call the clause stops refusing is one most compiles do not refuse
                # under the sentence. No call becomes refused, and a call that becomes allowed is allowed by most
                # compiles, this one counted as changed.
                if excess(then) < excess(now) and all(
                        lighter[index] for index in range(len(inputs))
                        if identifier in now[index][1] and identifier not in then[index][1]) and all(
                        was == new or (new and (1 + sum(theirs[other][index][0] for other in others)) * 2 > total)
                        for index, ((was, _), (new, _)) in enumerate(zip(now, then))):
                    base, now, outcome, origin = taken, then, "rules adopted" if rules else "dismissed", position
        note(identifier, clause.source.quote, STRICTER, outcome, origin, kinds)
    return PolicyDraft.model_validate(base), notes


def disputed(kept: PolicyDraft, others: Sequence[PolicyDraft], source: SourceDocument,
             limit: int = DISPUTE_INPUTS) -> dict[str, str]:
    """The sentences of `kept` another compile reads more strictly: clause id to the question whether the sentence
    refuses a call that the other draft's rule for it refuses and `kept` allows.

    Independent compiles go wrong on different sentences, and a rule that refuses too little shows in no check of one
    draft alone: "A must hold. B must hold." written as "refuse when neither holds" is a valid rule. Beside another
    compile it shows as a call the other refuses under the same sentence. Which of the two is right the host cannot
    tell, so the clause is asked about again, with the other rule and the call that most of the other drafts refuse;
    the answer may only add refusals (`followup.take`). The call is shown by the facts the two readings of the
    sentence use. A tool an open clause of `kept` holds is decided here as if released: the hold would hide what its
    rules allow. Call it inside `use_domain(...)` for the drafts' domain.
    """
    if not others:
        return {}
    mine, _ = checked_draft(kept, source)
    asked = {clause.clause_id for clause in kept.clauses if clause.disposition == "SUPPORTED"
             and any(rule.clause_id == clause.clause_id for rule in kept.rules)}
    allowed = [(tool, facts) for tool, facts in _inputs([kept, *others], limit)
               if decide(mine, set(), tool, facts)["kind"] == "ALLOW"]

    def read(rule: RuleIR) -> set[str]:
        return set(_facts_of([rule.when, *([rule.requirement] if rule.requirement is not None else [])]))

    own: dict[str, set[str]] = {}
    for rule in kept.rules:
        own.setdefault(rule.clause_id, set()).update(read(rule))
    calls: dict[str, dict[tuple[str, str], dict[int, RuleIR]]] = {}
    for position, other in enumerate(others):
        theirs, _ = checked_draft(other, source)
        rules = {rule.rule_id: rule for rule in theirs.rules}
        spans = {clause.clause_id: (clause.source.start, clause.source.end) for clause in theirs.clauses}
        home: dict[str, str | None] = {}
        for tool, facts in allowed:
            refusing: dict[str, RuleIR] = {}
            for row in decide(theirs, set(), tool, facts)["rules"]:
                rule = rules[row["rule_id"]]
                if row["outcome"] not in {"BLOCK", "REQUIRE"} or rule.clause_id not in spans:
                    continue
                if rule.clause_id not in home:
                    home[rule.clause_id] = next((name for name in _reading(*spans[rule.clause_id], kept)[2] if name in asked), None)
                clause_id = home[rule.clause_id]
                if clause_id is not None:
                    refusing.setdefault(clause_id, rule)
            for clause_id, rule in refusing.items():
                shown = {name: value for name, value in facts.items() if name in own[clause_id] | read(rule)}
                calls.setdefault(clause_id, {}).setdefault((tool, json.dumps(shown, sort_keys=True)), {}).setdefault(position, rule)
    questions: dict[str, str] = {}
    for clause_id, refused in calls.items():
        # the call most of the other drafts refuse; among those the plainest: fewest facts, lowest values
        (tool, facts), refusers = min(refused.items(), key=lambda item: (-len(item[1]), len(item[0][1]), item[0]))
        rule = refusers[min(refusers)]
        asks = f", requiring {describe(rule.requirement)}" if rule.requirement is not None else ""
        questions[clause_id] = (
            f"QUESTION another-reading: another compile of this policy wrote this rule for the sentence: {rule.kind} on "
            f"{', '.join(rule.tools)} when {describe(rule.when)}{asks}. It refuses a call of {tool} with {facts}, and the "
            "draft's rules allow that call when no other sentence refuses it. Read the sentence again and decide "
            "whether it refuses that call. If it does, write the clause's rules so that they refuse it; if it does "
            "not, keep the rules as they are. Change nothing else about the rules: the same tools, and every call "
            "they refuse now stays refused. Answer SUPPORTED with all of the clause's rules either way.")
    return questions


def overread(kept: PolicyDraft, others: Sequence[PolicyDraft], source: SourceDocument,
             limit: int = DISPUTE_INPUTS) -> tuple[dict[str, str], dict[str, list[list[RuleIR]]]]:
    """The sentences of `kept` another compile reads less strictly: clause id to the question whether the sentence
    refuses a call that this draft's clause stands in the way of and the other draft allows; and, for the same
    clauses, the rules every other compile that settled the sentence wrote for it.

    The mirror of `disputed`. A rule that refuses too much is as valid as one that refuses too little ("basic economy
    flights cannot be modified" as a ban on every change to such a reservation, "$100 times the number of passengers"
    as exactly $100), and beside another compile it shows as a call the other allows. A clause stands in the way of
    such a call when a rule the compile wrote for it refuses the call, or when the other compile's rules for the
    sentence permit the call and this clause's permissions do not. Which reading is right the host cannot tell, so
    the clause is asked about again with that call. The answer may let through only what, with it counted as this
    compile's reading, most compiles' rules for the sentence let through: `followup.take` with the readings
    returned here. A compile that wrote no rule for the sentence that applies to the tool is not asked about: it
    left the tool out, and a tool is added to a sentence on such evidence (`left_out`), never dropped from one. A
    tool an open clause holds is decided as if released, in both drafts. Call it inside `use_domain(...)` for the
    drafts' domain.
    """
    if not others:
        return {}, {}
    mine, _ = checked_draft(kept, source)
    asked = {clause.clause_id for clause in kept.clauses if clause.disposition == "SUPPORTED"
             and any(rule.clause_id == clause.clause_id for rule in kept.rules)}
    spans = {clause.clause_id: (clause.source.start, clause.source.end) for clause in kept.clauses}
    written = {rule.rule_id: rule for rule in mine.rules}
    refused = []
    for tool, facts in _inputs([kept, *others], limit):
        got = decide(mine, set(), tool, facts)
        if got["kind"] != "ALLOW":
            refused.append((tool, facts, {row["rule_id"]: row["outcome"] for row in got["rules"]}))

    def read(rules: Sequence[RuleIR]) -> set[str]:
        return {fact for rule in rules
                for fact in _facts_of([rule.when, *([rule.requirement] if rule.requirement is not None else [])])}

    own: dict[str, list[RuleIR]] = {}
    for rule in mine.rules:
        own.setdefault(rule.clause_id, []).append(rule)
    sentence: dict[tuple[int, str], list[RuleIR] | None] = {}

    def reading(position: int, clause_id: str) -> list[RuleIR] | None:
        """The rules another compile has for the sentence of a clause of `kept`: those of its clauses there, and the
        opposite cases the host derived for the tools they permit, under whichever clause those are kept. None when
        the compile has not settled the sentence."""
        if (position, clause_id) not in sentence:
            over = _settled(*spans[clause_id], others[position])
            rules = [rule for rule in others[position].rules if over is not None and rule.clause_id in over]
            granted = {tool for rule in rules if rule.kind == "permission" for tool in rule.tools}
            sentence[position, clause_id] = None if over is None else rules + [
                rule for rule in others[position].rules
                if derived(rule) and rule.clause_id not in over and granted.intersection(rule.tools)]
        return sentence[position, clause_id]

    calls: dict[str, dict[tuple[str, str], dict[int, str]]] = {}
    for position, other in enumerate(others):
        theirs, _ = checked_draft(other, source)
        rules = {rule.rule_id: rule for rule in theirs.rules}
        places = {clause.clause_id: (clause.source.start, clause.source.end) for clause in theirs.clauses}
        home: dict[str, list[str]] = {}
        for tool, facts, outcomes in refused:
            got = decide(theirs, set(), tool, facts)
            if got["kind"] != "ALLOW":
                continue
            blamed: dict[str, str] = {}
            for row in got["rules"]:  # the other compile's rules for a sentence permit the call; this clause's do not
                rule = rules.get(row["rule_id"])
                if row["outcome"] != "PERMIT" or rule is None or rule.clause_id not in places:
                    continue
                if rule.clause_id not in home:
                    home[rule.clause_id] = [name for name in _reading(*places[rule.clause_id], kept)[2] if name in asked]
                for clause_id in home[rule.clause_id]:
                    grants = [item for item in own.get(clause_id, []) if item.kind == "permission" and tool in item.tools]
                    if grants and not any(outcomes.get(item.rule_id) == "PERMIT" for item in grants):
                        blamed[clause_id] = "this clause's permission does not cover"
            for rule_id, outcome in outcomes.items():  # a rule the compile wrote refuses the call
                mine_rule = written.get(rule_id)
                if (mine_rule is not None and outcome in {"BLOCK", "REQUIRE"} and not derived(mine_rule)
                        and mine_rule.clause_id in asked):
                    blamed[mine_rule.clause_id] = f"this clause's rule {rule_id} refuses"
            for clause_id, how in blamed.items():
                wrote = reading(position, clause_id)
                # A compile with no rule for the sentence that applies to the tool has left the tool out, which is
                # the commoner mistake and no reading to weigh against this one.
                if wrote is None or not any(tool in rule.tools and not derived(rule) for rule in wrote):
                    continue
                shown = {name: value for name, value in facts.items() if name in read(
                    [rule for rule in [*own.get(clause_id, []), *wrote] if not derived(rule)])}
                calls.setdefault(clause_id, {}).setdefault((tool, json.dumps(shown, sort_keys=True)), {}).setdefault(position, how)
    questions: dict[str, str] = {}
    readings: dict[str, list[list[RuleIR]]] = {}
    for clause_id, stopped in calls.items():
        # the call most of the other drafts allow; among those the plainest: fewest facts, lowest values
        (tool, facts), allowing = min(stopped.items(), key=lambda item: (-len(item[1]), len(item[0][1]), item[0]))
        wrote = [rule for rule in reading(min(allowing), clause_id) or [] if tool in rule.tools and not derived(rule)][:3]
        theirs_text = "; ".join(
            f"{rule.kind} on {', '.join(rule.tools)} when {describe(rule.when)}"
            + (f", requiring {describe(rule.requirement)}" if rule.requirement is not None else "") for rule in wrote)
        questions[clause_id] = (
            f"QUESTION stricter-reading: {allowing[min(allowing)]} a call of {tool} with "
            f"{'none of the facts its rules read known' if facts == '{}' else facts}, and another compile "
            f"of this policy allows that call. For this sentence the other compile wrote: {theirs_text}. "
            "Read the sentence again and decide whether it refuses that call. If it does not, write the clause's "
            "rules so that they let that call through and still refuse every call the sentence does refuse; if it "
            "does, keep the rules as they are. Answer SUPPORTED with all of the clause's rules either way.")
        readings[clause_id] = [rules for position in range(len(others))
                               if (rules := reading(position, clause_id)) is not None]
    return questions, readings
