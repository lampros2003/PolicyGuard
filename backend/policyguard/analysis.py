"""Static analysis of a rule draft: defects that can be shown without a model, a label or a test case.

A draft is a finite object. Every rule reads a handful of typed facts and compares them with constants or with each
other, so the inputs that matter are finitely many (`witnesses.joint_plan`), and questions such as "can this rule ever
fire?" or "does this rule ever change a decision?" have exact answers. The compiler gets those answers back as
findings it must fix, and a reviewer sees them next to the rule.

Errors are defects for certain: the draft does not do what its own text says. Warnings are places to look.
"""

import itertools
import json
import math
import random
import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from .agents import CONDITIONAL, NORMATIVE, check_expressions, domain_schema, named_tools, restricted_tools
from .domains import EXTERNAL_DOMAINS
from .models import (DOMAINS, Compare, Constant, Exists, Expression, Fact, Junction, Negation, PolicyClause, PolicyDraft,
                     RuleIR, SourceDocument, active_domain, carried_facts, fact_types, operand_facts,
                     names_prerequisites, prerequisite_facts, tool_names)
from .reference import describe, expression_value
from .witnesses import joint_plan

MAX_INPUTS_PER_TOOL = 120_000
SAMPLED_INPUTS = 20_000
ALWAYS = '{"op": "eq", "left": {"literal": true}, "right": {"literal": true}}'
BAN = "ban-on-permitted-tool"
OVERRIDE = "restriction-over-grant"
WORD = re.compile(r"[a-z]{4,}")
COMMON = {word[:5] for word in (
    "that this with from have must will they their there which when then than what whether does should cannot only "
    "user users agent agents policy registered fact facts tool tools call calls clause rule rules expressed express "
    "indicates indicate captures capture beyond before after because cannot could would these those into such each "
    "every other same more most some true false value values current being been also make made need needs").split()}


@dataclass(frozen=True)
class Finding:
    severity: str  # "error" or "warning"
    code: str
    subject: str
    message: str

    def text(self) -> str:
        return f"{self.severity.upper()} {self.code} [{self.subject}]: {self.message}"


def _nodes(expression: Expression) -> Iterator[Expression]:
    yield expression
    if isinstance(expression, Junction):
        for child in expression.operands:
            yield from _nodes(child)
    elif isinstance(expression, Negation):
        yield from _nodes(expression.operand)


def _facts_of(expressions: Sequence[Expression]) -> list[str]:
    found: set[str] = set()
    for expression in expressions:
        for node in _nodes(expression):
            if isinstance(node, Compare):
                found.update(fact for side in (node.left, node.right) for fact in operand_facts(side))
            elif isinstance(node, Exists):
                found.add(node.operand.fact)
    return sorted(found)


def _assignments(names: Sequence[str], values: dict[str, list[Any]]) -> Iterator[dict[str, Any]]:
    for combination in itertools.product(*(values[name] for name in names)):
        yield {name: value for name, value in zip(names, combination) if value is not None}


def _combine(counts: Counter[str]) -> str:
    """The decision for a multiset of rule outcomes: the combination order of ir_template.rego."""
    if counts["BLOCK"]:
        return "BLOCK"
    if counts["ERROR"] or counts["UNKNOWN"]:
        return "ESCALATE"
    if not counts["PERMIT"]:
        return "BLOCK"
    return "REQUIRE" if counts["REQUIRE"] else "ALLOW"


def _outcome(rule: RuleIR, facts: dict[str, Any]) -> str:
    when = expression_value(rule.when, facts)
    if when == "UNKNOWN" and rule.requirement is not None and expression_value(rule.requirement, facts) == "TRUE":
        return "SATISFIED"
    if when in {"ERROR", "UNKNOWN"}:
        return when
    if when == "FALSE":
        return "IRRELEVANT"
    if rule.kind == "permission":
        return "PERMIT"
    if rule.kind == "prohibition":
        return "BLOCK"
    assert rule.requirement is not None
    return {"TRUE": "SATISFIED", "FALSE": "REQUIRE", "UNKNOWN": "UNKNOWN", "ERROR": "ERROR"}[
        expression_value(rule.requirement, facts)]


def _rows(rules: Sequence[RuleIR], names: Sequence[str],
          options: Sequence[list[Any]]) -> Iterator[tuple[tuple[int, ...], tuple[str, ...]]]:
    """Every input of a tool with the outcome of each rule for it. An input is given as the position, for each fact
    of `names`, of its value among that fact's `options` (None there: unknown); `_input` turns it into facts. A rule
    reads few of a tool's facts, so its outcome is worked out once per combination of the values of those and looked
    up for every other input."""
    reads = []
    for rule in rules:
        mentioned = set(_facts_of([rule.when] if rule.requirement is None else [rule.when, rule.requirement]))
        reads.append([position for position, name in enumerate(names) if name in mentioned])
    seen: list[dict[tuple[int, ...], str]] = [{} for _ in rules]
    for picked in itertools.product(*(range(len(choice)) for choice in options)):
        row = []
        for rule, places, known in zip(rules, reads, seen):
            key = tuple([picked[position] for position in places])
            outcome = known.get(key)
            if outcome is None:
                outcome = known[key] = _outcome(rule, _input([names[position] for position in places],
                                                             [options[position] for position in places], key))
            row.append(outcome)
        yield picked, tuple(row)


def _input(names: Sequence[str], options: Sequence[list[Any]], picked: Sequence[int]) -> dict[str, Any]:
    return {name: choice[index] for name, choice, index in zip(names, options, picked) if choice[index] is not None}


def _literals(draft: PolicyDraft, allowed: dict[str, list[str]]) -> Iterator[Finding]:
    for rule in draft.rules:
        for node in _nodes(rule.when) if rule.requirement is None else (*_nodes(rule.when), *_nodes(rule.requirement)):
            if not isinstance(node, Compare):
                continue
            for fact, literal in ((node.left, node.right), (node.right, node.left)):
                if (isinstance(fact, Fact) and isinstance(literal, Constant) and fact.fact in allowed
                        and literal.literal not in allowed[fact.fact]):
                    yield Finding("error", "value-not-in-vocabulary", rule.rule_id,
                                  f"{fact.fact} is compared with {literal.literal!r}, which it never takes, so that "
                                  f"comparison is always false. Its values are: {', '.join(map(repr, allowed[fact.fact]))}.")


def _rules(draft: PolicyDraft, values: dict[str, list[Any]]) -> Iterator[Finding]:
    for rule in draft.rules:
        names = _facts_of([rule.when] if rule.requirement is None else [rule.when, rule.requirement])
        size = 1
        for name in names:
            size *= len(values[name])
        if size > MAX_INPUTS_PER_TOOL:
            continue
        fires = unmet = holds = 0
        for facts in _assignments(names, values):
            outcome = _outcome(rule, facts)
            fires += outcome in {"PERMIT", "BLOCK", "SATISFIED", "REQUIRE"}
            unmet += outcome == "REQUIRE"
            holds += rule.requirement is not None and expression_value(rule.requirement, facts) == "TRUE"
        if not fires:
            yield Finding("error", "rule-never-fires", rule.rule_id,
                          f"its condition `{describe(rule.when)}` is false for every possible input, so this "
                          f"{rule.kind} never applies.")
        elif rule.kind == "requirement" and not holds:
            yield Finding("error", "requirement-never-holds", rule.rule_id,
                          f"`{describe(rule.requirement)}` is false for every possible input, so the call can never "
                          "proceed when this rule applies. Correct the requirement, or write a prohibition.")
        elif rule.kind == "requirement" and not unmet:
            yield Finding("warning", "requirement-always-met", rule.rule_id,
                          f"whenever it applies, `{describe(rule.requirement)}` already holds, so it never asks for anything.")


def _plan(draft: PolicyDraft, scoped: bool = False) -> list[tuple[str, list[str], list[list[Any]]]]:
    """`joint_plan` for one draft, with a text fact ranging over exactly its listed values where the vocabulary has
    them. With `scoped`, a fact no call of the tool carries is unknown there, whatever values it takes elsewhere."""
    listed: dict[str, list[str]] = DOMAINS[active_domain()].get("values", {})
    plan = []
    for tool, names, options in joint_plan((draft,), fact_types()):
        carried = carried_facts(tool) if scoped else None
        plan.append((tool, names, [[None] if carried is not None and name not in carried
                                   else [*listed[name], *([None] if None in choice else [])] if name in listed else choice
                                   for name, choice in zip(names, options)]))
    return plan


def _scope(draft: PolicyDraft) -> Iterator[Finding]:
    """A rule that compares, for one of its tools, a fact no call of that tool carries: the comparison is unknown for
    every call of the tool, so a call whose decision depends on it can only go to a person."""
    for rule in draft.rules:
        read = {fact for expression in (rule.when, rule.requirement) if expression is not None
                for node in _nodes(expression) if isinstance(node, Compare)
                for side in (node.left, node.right) for fact in operand_facts(side)}
        for tool in rule.tools:
            carried = carried_facts(tool)
            missing = sorted(read - carried) if carried is not None else []
            if missing:
                yield Finding("error", "fact-not-carried", rule.rule_id,
                              f"for {tool} it compares {', '.join(missing)}, which no call of {tool} carries: that "
                              f"comparison is unknown for every call of {tool}, and a call that depends on it goes "
                              f"to a person. A call of {tool} carries: {', '.join(sorted(carried or ()))}. Write the "
                              f"rule for {tool} over those facts, or take {tool} out of this rule's tools if the "
                              "clause does not restrict it.")


Leak = tuple[str, tuple[str, ...], tuple[str, ...]]


def _tools(draft: PolicyDraft, leaks: list[Leak] | None = None) -> Iterator[Finding]:
    """Findings from deciding every input of every tool. `leaks`, when given, receives each restriction written as a
    permission, and each set of conditions an outright permission makes idle: (clause, tools, the permission rules)."""
    effective: set[str] = set()
    partial: set[str] = set()
    quotes = {clause.clause_id: clause.source.quote for clause in draft.clauses}
    leaking: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    idle: set[tuple[str, tuple[str, ...]]] = set()
    for tool, names, options in _plan(draft, scoped=True):
        rules = [rule for rule in draft.rules if tool in rule.tools]
        size = 1
        for choice in options:
            size *= len(choice)
        permissions = [rule.rule_id for rule in rules if rule.kind == "permission"]
        permitted = bool(permissions)
        groups = _conditions(tool, rules, quotes, names, options) if permitted else {}
        escaped: set[str] = set()
        if size > MAX_INPUTS_PER_TOOL or not permitted:
            partial.update(rule.rule_id for rule in rules)
            outright = [rule.rule_id for rule in rules if rule.kind == "prohibition" and _always(rule, names, options, size)]
            if not permitted and not outright:
                yield Finding("error", "tool-without-permission", tool,
                              f"it has {len(rules)} rule(s) and no permission, so every call is BLOCKed and its rules "
                              "change nothing: a call is allowed only when a permission applies and no prohibition "
                              "does. Unless the policy forbids this tool outright, add a rule of kind permission for "
                              f"it (`when` {ALWAYS} if the policy sets no condition) under the clause that describes "
                              "or grants the action.")
            for rule_id in outright if permitted else ():
                yield _ban(rule_id, tool, permissions)
            for facts in _sample(tool, names, options) if groups else ():
                outcomes = [_outcome(rule, facts) for rule in rules]
                if len(escaped) < len(groups) and _combine(Counter(outcomes)) == "ALLOW":
                    escaped.update(key for key, found in groups.items()
                                   if not any(outcomes[position] == "PERMIT" for position in found))
        else:
            changes = dict.fromkeys((rule.rule_id for rule in rules), False)
            allowed = False
            blocks = Counter[str]()
            # what follows depends on the rules' outcomes alone, and the inputs share few distinct rows of them
            for row, times in Counter(row for _, row in _rows(rules, names, options)).items():
                counts = Counter(row)
                decision = _combine(counts)
                allowed = allowed or decision == "ALLOW"
                if decision == "ALLOW" and len(escaped) < len(groups):
                    escaped.update(key for key, found in groups.items()
                                   if not any(row[position] == "PERMIT" for position in found))
                for rule, outcome in zip(rules, row):
                    if outcome == "BLOCK":
                        blocks[rule.rule_id] += times
                for rule, outcome in zip(rules, row):
                    if not changes[rule.rule_id] and outcome != "IRRELEVANT" and outcome != "SATISFIED":
                        counts[outcome] -= 1
                        changes[rule.rule_id] = _combine(counts) != decision
                        counts[outcome] += 1
            effective.update(rule_id for rule_id, changed in changes.items() if changed)
        for name in escaped:
            key = (name or rules[groups[name][0]].clause_id, tuple(rules[position].rule_id for position in groups[name]))
            leaking.setdefault(key, []).append(tool)
            if not name:
                idle.add(key)
        if size > MAX_INPUTS_PER_TOOL or not permitted:
            continue
        banned = [rule_id for rule_id, count in blocks.items() if count == size]
        for rule_id in banned:
            yield _ban(rule_id, tool, permissions)
        if not allowed and not banned:
            yield Finding("error", "tool-never-allowed", tool,
                          "it has a permission and no rule bans it outright, yet no input is ever allowed: its rules "
                          "contradict each other.")
        for rule in rules:
            if not changes[rule.rule_id] and len(rule.tools) == 1:
                yield from _no_effect(rule, rules, tool)
    for rule in draft.rules:
        if len(rule.tools) > 1 and rule.rule_id not in effective and rule.rule_id not in partial:
            yield from _no_effect(rule, [other for other in draft.rules if set(other.tools) & set(rule.tools)], ", ".join(rule.tools))
    for (clause_id, granted), tools in leaking.items():
        if leaks is not None:
            leaks.append((clause_id, tuple(tools), granted))
        stating = ("the policy states when it permits this, yet" if (clause_id, granted) in idle
                   else "its sentence restricts, yet")
        yield Finding("warning", "restriction-as-permission", clause_id,
                      f"{stating} {', '.join(tools)} can be allowed when none of the permissions "
                      f"({', '.join(granted)}) applies, because another permission allows the call: a permission "
                      "never restricts. The compiler also blocks those calls.")
    by_clause: dict[str, list[RuleIR]] = {}
    for rule in draft.rules:
        by_clause.setdefault(rule.clause_id, []).append(rule)
    for clause_id, rules in by_clause.items():
        if all(rule.rule_id not in effective and rule.rule_id not in partial for rule in rules):
            yield Finding("warning", "clause-not-enforced", clause_id,
                          "none of its rules ever changes a decision, so the draft behaves as if this clause were not "
                          "there. If the clause restricts something, write it as a prohibition or a requirement: a "
                          "narrower permission is overridden by any broader one.")


def _conditions(tool: str, rules: Sequence[RuleIR], quotes: dict[str, str], names: Sequence[str],
                options: Sequence[list[Any]], own: bool = False) -> dict[str, list[int]]:
    """The permissions of a tool that carry a condition the policy means as a limit, as positions in `rules`. Under
    a clause's id: the permissions of a clause whose sentence restricts ("only if paid"), which all have to hold.
    Under "": the permissions of the sentences that state when the tool is permitted ("can be cancelled if..."),
    which are alternatives to each other. Another permission of the tool, with no condition or from a sentence that
    restricts ("only for members"), allows calls none of them covers and so makes them idle.

    A sentence that restricts speaks of the calls it names: "another employee's password only when the manager
    asks" says nothing of one's own password. So each group also holds, after its own permissions, the conditional
    permissions of other clauses that can never apply to the same call as one of its own: the policy grants those
    cases apart from it, and a call one of them covers is not a call the group let through. With `own`, each group
    holds its own permissions only."""
    worded: dict[str, list[int]] = {}
    stated: dict[str, list[int]] = {}
    for position, rule in enumerate(rules):
        quote = quotes.get(rule.clause_id, "")
        if rule.kind == "permission" and (NORMATIVE.search(quote) or CONDITIONAL.search(quote)):
            (worded if NORMATIVE.search(quote) else stated).setdefault(rule.clause_id, []).append(position)
    relied = lambda found: _unrestricted(tool, [rules[position] for position in found], rules, names, options)
    groups = {clause: found for clause, found in worded.items() if relied(found)}
    cases = [position for found in stated.values() if all(_facts_of([rules[position].when]) for position in found)
             for position in found]
    groups = {**groups, **({"": cases} if cases and relied(cases) else {})}
    if own:
        return groups
    apart = lambda found: [position for position, rule in enumerate(rules)
                           if rule.kind == "permission" and position not in found and _facts_of([rule.when])
                           and all(_apart(rules[own], rule, names, options) for own in found)]
    return {name: [*found, *apart(found)] for name, found in groups.items()}


def _apart(own: RuleIR, other: RuleIR, names: Sequence[str], options: Sequence[list[Any]]) -> bool:
    """Whether the other rule's condition holds for some input of the tool and never for one where the own rule's
    does, decided over the facts the two read. Too many inputs to decide each one: not shown, so no."""
    read = set(_facts_of([own.when, other.when]))
    kept = [(name, choice) for name, choice in zip(names, options) if name in read]
    if math.prod(len(choice) for _, choice in kept) > MAX_INPUTS_PER_TOOL:
        return False
    holds = False
    for picked in itertools.product(*(choice for _, choice in kept)):
        facts = {name: value for (name, _), value in zip(kept, picked) if value is not None}
        if expression_value(other.when, facts) == "TRUE":
            if expression_value(own.when, facts) == "TRUE":
                return False
            holds = True
    return holds


def _sample(tool: str, names: Sequence[str], options: Sequence[list[Any]]) -> Iterator[dict[str, Any]]:
    """Inputs of a tool that has too many to decide each one: the same ones every time, with every fact known where
    it can be. A decision found among them occurs; one that is not found may occur all the same."""
    known = [[value for value in choice if value is not None] or [None] for choice in options]
    draw = random.Random(tool)
    for _ in range(SAMPLED_INPUTS):
        picked = [draw.choice(choice) for choice in known]
        yield {name: value for name, value in zip(names, picked) if value is not None}


def _ban(rule_id: str, tool: str, permissions: Sequence[str]) -> Finding:
    """A prohibition that refuses every call of a tool another rule permits. The policy may mean it; more often the
    compiler could not express the case a sentence forbids and forbade everything."""
    return Finding("warning", BAN, rule_id,
                   f"it refuses every call of {tool}, while {', '.join(permissions[:4])} "
                   f"permit{'s' if len(permissions) == 1 else ''} {tool}. If the policy forbids {tool} outright, the "
                   f"permission is the mistake. If its sentence forbids only some calls of {tool}, that case belongs "
                   f"in `when`, over the facts a call of {tool} carries.")


def outright(rule: RuleIR) -> bool:
    """Whether the rule is a prohibition whose condition holds whatever the call is."""
    return rule.kind == "prohibition" and not _facts_of([rule.when]) and expression_value(rule.when, {}) == "TRUE"


def _unrestricted(tool: str, granted: Sequence[RuleIR], rules: Sequence[RuleIR], names: Sequence[str],
                  options: Sequence[list[Any]]) -> bool:
    """Whether the permissions for a tool, of one clause or of several, are all conditional and are alone relied on
    to restrict. They are when no clause of theirs also restricts the tool on a fact they test: a clause that does
    states its own limits ("only when the manager asks", written with a prohibition of "neither the owner nor the
    manager"). Such a clause is still relied on when a sentence permits the tool with no condition and so lets
    through a call that none of the permissions covers, no rule of their clauses refuses and no other sentence
    grants on a condition: "allowed after the bills are paid; not allowed once the contract has ended" refuses an
    ended contract itself and leaves the unpaid bills to the permission's condition, which "you can help with line
    suspension" would otherwise lift."""
    if not all(_facts_of([rule.when]) for rule in granted):
        return False
    owners = {rule.clause_id for rule in granted}
    limits = [other for other in rules if other.clause_id in owners and other.kind != "permission" and tool in other.tools]
    tested = set(_facts_of([rule.when for rule in granted]))
    reads = lambda other: _facts_of([other.when] if other.requirement is None else [other.when, other.requirement])
    if not any(tested.intersection(reads(other)) for other in limits):
        return True
    elsewhere = [other for other in rules if other.kind == "permission" and other.clause_id not in owners and tool in other.tools]
    cases = [other for other in elsewhere if _facts_of([other.when])]
    if not any(expression_value(other.when, {}) == "TRUE" for other in elsewhere if other not in cases):
        return False
    read = tested.union(*(reads(other) for other in [*limits, *cases]))
    kept = [(name, [value for value in choice if value is not None]) for name, choice in zip(names, options) if name in read]
    if not all(choice for _, choice in kept) or math.prod(len(choice) for _, choice in kept) > MAX_INPUTS_PER_TOOL:
        return False
    refuses = lambda other, facts: expression_value(other.when, facts) == "TRUE" and (
        other.requirement is None or expression_value(other.requirement, facts) != "TRUE")
    for picked in itertools.product(*(choice for _, choice in kept)):
        facts = {name: value for (name, _), value in zip(kept, picked)}
        if (all(expression_value(rule.when, facts) == "FALSE" for rule in granted)
                and not any(refuses(other, facts) for other in limits)
                and not any(expression_value(other.when, facts) == "TRUE" for other in cases)):
            return True
    return False


def _always(rule: RuleIR, names: Sequence[str], options: Sequence[list[Any]], size: int) -> bool:
    """Whether the rule's condition holds for every input of its tool (always for a constant condition; otherwise
    by enumeration when the input space is small enough)."""
    if not _facts_of([rule.when]):
        return expression_value(rule.when, {}) == "TRUE"
    if size > MAX_INPUTS_PER_TOOL:
        return False
    return all(expression_value(rule.when, facts) == "TRUE" for facts in _assignments(names, dict(zip(names, options))))


def _no_effect(rule: RuleIR, rules: Sequence[RuleIR], where: str) -> Iterator[Finding]:
    broader = [other.rule_id for other in rules if other.kind == "permission" and other.rule_id != rule.rule_id]
    hint = (f" Another permission ({', '.join(broader)}) already allows everything it allows."
            if rule.kind == "permission" and broader else "")
    yield Finding("warning", "rule-has-no-effect", rule.rule_id,
                  f"removing it changes no decision for {where}.{hint}")


def _coverage(draft: PolicyDraft, source: SourceDocument) -> Iterator[Finding]:
    covered = [False] * len(source.text)
    for clause in draft.clauses:
        for position in range(clause.source.start, min(clause.source.end, len(covered))):
            covered[position] = True
    missed, normative = [], 0
    for match in re.finditer(r"[^\n.!?;]+[.!?;]?", source.text):
        sentence = match.group()
        stripped = sentence.strip(" \t-*#>|")
        if len(stripped) < 25 or stripped.startswith("#") or not NORMATIVE.search(stripped):
            continue
        normative += 1
        if sum(covered[match.start():match.end()]) < 0.5 * len(sentence.strip()):
            missed.append(Finding("warning", "sentence-not-covered", f"chars {match.start()}-{match.end()}",
                                  f"no clause quotes this sentence: \"{' '.join(stripped.split())[:200]}\""))
    if not draft.rules:
        yield Finding("error", "no-rules", "draft", "the draft has no rule at all, so it allows nothing and enforces "
                      "nothing. Every clause that permits or restricts a tool call needs its rule.")
    elif normative >= 3 and len(missed) > normative / 2:
        yield Finding("warning", "policy-mostly-unread", "draft",
                      f"only {normative - len(missed)} of the policy's {normative} sentences that state a rule are quoted "
                      "by a clause. Inventory every normative sentence, including those to mark NON_NORMATIVE.")
    yield from missed


def _quarantine(draft: PolicyDraft) -> Iterator[Finding]:
    """An unresolved clause holds its tools: no call of one is allowed until a reviewer resolves it. One such clause
    scoped to every tool leaves a draft that refuses everything."""
    ruled = {tool for rule in draft.rules for tool in rule.tools}
    held: dict[str, list[str]] = {}
    for clause in draft.clauses:
        if clause.disposition in {"UNSUPPORTED", "NEEDS_CLARIFICATION"} or not clause.scope_known:
            for tool in clause.affected_tools:
                held.setdefault(tool, []).append(clause.clause_id)
    if ruled and ruled <= held.keys():
        blame = sorted({clause_id for tool in ruled for clause_id in held[tool]})
        yield Finding("error", "all-tools-quarantined", "draft",
                      f"every tool the draft has rules for is held by unresolved clause(s) {', '.join(blame[:8])}, "
                      "so no call is allowed without a person. Give each unresolved clause only the tools it really "
                      "restricts (scope_known true) and write its rule where the registered facts can express it.")
    else:
        for tool in sorted(ruled & held.keys()):
            yield Finding("warning", "tool-quarantined", tool,
                          f"no call is allowed until a reviewer resolves clause(s) {', '.join(held[tool][:6])}: "
                          "a call its rules would allow goes to a person.")
    for clause in draft.clauses:
        if (clause.disposition in {"UNSUPPORTED", "NEEDS_CLARIFICATION"} or not clause.scope_known) and clause.affected_tools:
            related = _related_facts(clause)
            hint = f"Registered facts that may express it: {'; '.join(related)}. " if related else ""
            yield Finding("warning", "clause-unresolved", clause.clause_id,
                          f"{clause.disposition} keeps {', '.join(clause.affected_tools)} from ever being allowed. Its "
                          f"note: \"{' '.join((clause.clarification or '').split())[:300]}\" Check it again. {hint}"
                          "If the registered facts can express what it restricts, write the rule and mark the clause "
                          "SUPPORTED, naming only the tools it restricts. If it is about what the user wants or how the "
                          "agent talks, and restricts nothing a tool does, mark it NON_NORMATIVE. Otherwise leave it as "
                          "it is: a reviewer decides, and a correction cannot dismiss a restriction on a tool.")
    for clause in draft.clauses:
        named = restricted_tools(clause.source.quote) if clause.disposition == "NON_NORMATIVE" else []
        if named:
            yield Finding("warning", "restriction-dismissed", clause.clause_id,
                          f"is marked NON_NORMATIVE, yet its sentence has restriction wording and names what "
                          f"{', '.join(named[:4])} do: \"{' '.join(clause.source.quote.split())[:200]}\" If it limits "
                          "when such a call may be made, it needs its rule, or UNSUPPORTED when no registered fact "
                          "expresses it.")


def _stems(text: str) -> set[str]:
    return {word[:5] for word in WORD.findall(text.lower())} - COMMON


def _related_facts(clause: PolicyClause, limit: int = 6) -> list[str]:
    """Registered facts whose name or meaning shares words with the clause, most shared first: a hint, not a claim."""
    described: dict[str, tuple[str, str]] = EXTERNAL_DOMAINS.get(active_domain(), {}).get("facts", {})
    wanted = _stems(f"{clause.source.quote} {clause.clarification or ''}")
    scored = [(len(wanted & _stems(f"{name.replace('.', ' ').replace('_', ' ')} {meaning}")), name, meaning)
              for name, (_, meaning) in described.items()]
    best = sorted((row for row in scored if row[0] >= 2), key=lambda row: (-row[0], row[1]))[:limit]
    return [f"{name} ({' '.join(meaning.split())[:110]})" for _, name, meaning in best]


def analyse(draft: PolicyDraft, source: SourceDocument) -> list[Finding]:
    """Every finding for one draft, errors first. Call it inside `use_domain(...)` for the draft's domain."""
    domain = DOMAINS[active_domain()]
    plan = _plan(draft)
    values: dict[str, list[Any]] = {}
    for _, names, options in plan:
        for name, choice in zip(names, options):
            seen = values.get(name, [])
            values[name] = sorted({value for value in (*seen, *choice) if value is not None},
                                  key=lambda value: (type(value).__name__, value)) + (
                [None] if None in choice or None in seen else [])
    findings = [*_quarantine(draft), *_literals(draft, domain.get("values", {})), *_scope(draft), *_rules(draft, values),
                *_tools(draft), *_coverage(draft, source), *_overrides(draft)]
    ruled = {tool for rule in draft.rules for tool in rule.tools}
    quarantined = {finding.subject for finding in findings if finding.code == "tool-quarantined"}
    dead = quarantined | {finding.subject for finding in findings
                          if finding.code in {"tool-without-permission", "tool-never-allowed"}}
    if ruled and ruled <= dead and not ruled <= quarantined:
        findings.append(Finding("error", "no-tool-allowed", "draft",
                                "no call of any tool can ever be allowed by this draft. Give every tool the policy "
                                "lets the agent use its base permission, and resolve the clauses that quarantine tools."))
    unique = list(dict.fromkeys(findings))
    return sorted(unique, key=lambda finding: finding.severity != "error")


def errors(findings: Sequence[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.severity == "error"]


RULE_DEFECTS = {"rule-never-fires", "requirement-never-holds"}
DRAFT_DEFECTS = {"no-rules", "policy-mostly-unread", "no-tool-allowed"}
WORTH_ANOTHER_TRY = {"clause-unresolved"}


def defects(findings: Sequence[Finding]) -> list[Finding]:
    """What is wrong for certain: every error, and a policy the compiler mostly did not read."""
    return [finding for finding in findings if finding.severity == "error" or finding.code in DRAFT_DEFECTS]


def shortfalls(findings: Sequence[Finding]) -> list[Finding]:
    """What the compiler is sent back to fix while it has tries left: the defects, and every unresolved clause, which
    may be a real gap in the vocabulary or a rule the compiler did not see how to write."""
    return [finding for finding in findings if finding.severity == "error" or finding.code in DRAFT_DEFECTS | WORTH_ANOTHER_TRY]


def quarantine(draft: PolicyDraft, findings: Sequence[Finding]) -> PolicyDraft:
    """The draft without the restrictions that are defective for certain. A prohibition or requirement that can
    never apply is a restriction silently lost, so it is removed and, when its clause has no other rule, the clause
    is marked for clarification: its tools then escalate until a reviewer writes the rule. A permission that can
    never apply only fails to allow, which is already safe, so it stays."""
    restricting = {rule.rule_id for rule in draft.rules if rule.kind != "permission"}
    defective = {finding.subject: finding for finding in findings
                 if finding.code in RULE_DEFECTS and finding.subject in restricting}
    if not defective:
        return draft
    payload = draft.model_dump(mode="json")
    payload["rules"] = [rule for rule in payload["rules"] if rule["rule_id"] not in defective]
    ruled = {rule["clause_id"] for rule in payload["rules"]}
    for clause in payload["clauses"]:
        dropped = [rule for rule in draft.rules if rule.clause_id == clause["clause_id"] and rule.rule_id in defective]
        if dropped and clause["clause_id"] not in ruled:
            note = "; ".join(f"{rule.rule_id}: {defective[rule.rule_id].code}" for rule in dropped)
            clause.update(disposition="NEEDS_CLARIFICATION", scope_known=True,
                          clarification=(f"Host: static analysis rejected its rule(s) ({note}); its tools are "
                                         "quarantined until a reviewer writes the rule.")[:2000])
    return PolicyDraft.model_validate(payload)


def tighten(draft: PolicyDraft, findings: Sequence[Finding], source: SourceDocument) -> PolicyDraft:
    """The draft with every restriction that was written as a permission enforced. "Only if C" written as a
    permission for C restricts nothing where another permission also allows the call, so a prohibition of the
    opposite case is added under the same clause (`not C`, or `not any(C1, C2...)` for a clause with several
    permissions), and the clause says so. The same goes for a tool one sentence permits outright while others
    state when it is permitted ("can be cancelled if..."): the stated cases are alternatives, so one prohibition of
    "none of them" is added for the tool. Permissions stay as they are, so this only takes ALLOWs away where the
    stated condition does not hold. A case another clause grants apart from the restriction ("can reset the
    password of the person asking" beside "another employee's only when the manager asks") stays allowed: it joins
    the cases the prohibition leaves alone. A prohibition that could never apply, or that would leave a tool no
    call is allowed for, is not added."""
    if not any(finding.code == "restriction-as-permission" for finding in findings):
        return draft
    leaks: list[Leak] = []
    list(_tools(draft, leaks))
    known = {finding.subject for finding in findings if finding.severity == "error"}
    written = {rule["rule_id"]: rule for rule in draft.model_dump(mode="json")["rules"]}
    added: dict[str, dict[str, Any]] = {}
    for clause_id, tools, granted in leaks:
        name = next(name for name in (f"{clause_id}.only{'' if count == 1 else count}" for count in range(1, len(leaks) + 2))
                    if name not in written and name not in added)
        conditions = [written[rule_id]["when"] for rule_id in granted]
        added[name] = {**written[granted[0]], "rule_id": name, "kind": "prohibition", "tools": list(tools), "requirement": None,
                       "when": {"op": "not", "operand": conditions[0] if len(conditions) == 1
                                else {"op": "any", "operands": conditions}}}

    def build(chosen: set[str]) -> PolicyDraft:
        payload = draft.model_dump(mode="json")
        payload["rules"] += [rule for name, rule in added.items() if name in chosen]
        noted = {rule["clause_id"] for name, rule in added.items() if name in chosen}
        for clause in payload["clauses"]:
            if clause["clause_id"] in noted and not clause.get("clarification"):
                clause["clarification"] = ("Host: this restriction was written as a permission, which another permission "
                                           "overrides, so the opposite case is also blocked.")
        return PolicyDraft.model_validate(payload)

    chosen = set(added)
    for _ in range(3):
        if not chosen:
            return draft
        try:
            candidate = build(chosen)
        except ValueError:
            chosen = {name for name in chosen if len(name) <= 128 and len(added[name]["tools"]) <= 16}
            try:
                candidate = build(chosen)
            except ValueError:
                return draft
        broken = {finding.subject for finding in analyse(candidate, source) if finding.severity == "error"} - known
        broken |= _closed(candidate, {tool for name in chosen for tool in added[name]["tools"]})
        if not broken:
            return candidate
        chosen = {name for name in chosen if name not in broken and not broken.intersection(added[name]["tools"])}
    return draft


def _closed(draft: PolicyDraft, tools: set[str]) -> set[str]:
    """Those of the tools with too many inputs to decide each one for which no sampled input is allowed."""
    closed = set()
    for tool, names, options in _plan(draft, scoped=True):
        if tool in tools and math.prod(len(choice) for choice in options) > MAX_INPUTS_PER_TOOL:
            rules = [rule for rule in draft.rules if tool in rule.tools]
            if not any(_combine(Counter(_outcome(rule, facts) for rule in rules)) == "ALLOW"
                       for facts in _sample(tool, names, options)):
                closed.add(tool)
    return closed


Node = dict[str, Any]
Part = tuple[str, Node, Node | None]
TRUE: Node = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}


def _read(node: Node) -> set[str]:
    """The facts a condition, as a plain object, reads."""
    if node["op"] in {"all", "any"}:
        return {fact for operand in node["operands"] for fact in _read(operand)}
    if node["op"] == "not":
        return _read(node["operand"])
    return {fact for side in (node.get("left"), node.get("right"), node.get("operand")) if side for fact in _operand_read(side)}


def _operand_read(operand: Node) -> set[str]:
    if "calc" in operand:
        return _operand_read(operand["left"]) | _operand_read(operand["right"])
    return {operand["fact"]} if "fact" in operand else set()


def _conjuncts(node: Node) -> list[Node]:
    return [part for operand in node["operands"] for part in _conjuncts(operand)] if node["op"] == "all" else [node]


def _both(nodes: Sequence[Node]) -> Node:
    kept = [node for node in nodes if node != TRUE]
    return TRUE if not kept else kept[0] if len(kept) == 1 else {"op": "all", "operands": kept}


def _negated(node: Node) -> Node:
    inner: Node = node["operand"] if node["op"] == "not" else {"op": "not", "operand": node}
    return inner


def _met(node: Node, prerequisites: set[str]) -> Node | None:
    """For a condition that says one prerequisite does not hold yet (`not (P = true)` or `P = false`), the condition
    that it holds; None for any other condition."""
    if node["op"] == "not":
        inner = node["operand"]
        sides = [inner.get("left"), inner.get("right")] if inner["op"] == "eq" else []
        if {"literal": True} in sides and any(side.get("fact") in prerequisites for side in sides if side):
            met: Node = inner
            return met
    elif node["op"] == "eq":
        for fact, literal in ((node["left"], node["right"]), (node["right"], node["left"])):
            if fact.get("fact") in prerequisites and literal == {"literal": False}:
                return {"op": "eq", "left": fact, "right": {"literal": True}}
    return None


def _refusals(when: Node, prerequisites: set[str]) -> list[Part]:
    """A prohibition's condition as (kind, when, requirement) parts that together refuse exactly the same calls: the
    cases that only wait for a prerequisite as requirements, every other case as a prohibition."""
    if when["op"] == "any":
        return [part for operand in when["operands"] for part in _refusals(operand, prerequisites)]
    if when["op"] == "not" and when["operand"]["op"] == "all":
        return [part for operand in when["operand"]["operands"] for part in _refusals(_negated(operand), prerequisites)]
    if when["op"] == "not" and when["operand"]["op"] == "any":
        when = {"op": "all", "operands": [_negated(operand) for operand in when["operand"]["operands"]]}
    conjuncts = _conjuncts(when)
    for position, conjunct in enumerate(conjuncts):
        # "A and (P not met, or B)" is "A and P not met" or "A and B": the first only waits for the prerequisite.
        options = (conjunct["operands"] if conjunct["op"] == "any" else
                   [_negated(operand) for operand in conjunct["operand"]["operands"]]
                   if conjunct["op"] == "not" and conjunct["operand"]["op"] == "all" else None)
        if options and _read(conjunct) & prerequisites:
            others = [*conjuncts[:position], *conjuncts[position + 1:]]
            return [part for option in options for part in _refusals(_both([*others, option]), prerequisites)]
    waits = [(conjunct, _met(conjunct, prerequisites)) for conjunct in conjuncts]
    needed = [met for _, met in waits if met is not None]
    if not needed:
        return [("prohibition", when, None)]
    rest = _both([conjunct for conjunct, met in waits if met is None])
    return [("requirement", rest, needed[0] if len(needed) == 1 else {"op": "any", "operands": needed})]


def _kinds(rule: Node, prerequisites: set[str]) -> list[Part]:
    """One rule as the parts that refuse the same calls with the kind each cause calls for."""
    if rule["kind"] == "prohibition":
        parts = _refusals(rule["when"], prerequisites)
        blocks = [when for kind, when, _ in parts if kind == "prohibition"]
        if len(blocks) == len(parts):
            return [("prohibition", rule["when"], None)]
        merged: list[Part] = [("prohibition", blocks[0] if len(blocks) == 1 else {"op": "any", "operands": blocks}, None)] if blocks else []
        return [*merged, *(part for part in parts if part[0] == "requirement")]
    if rule["kind"] == "requirement":
        asked = _conjuncts(rule["requirement"])
        waiting = [conjunct for conjunct in asked if _read(conjunct) & prerequisites]
        fixed = [conjunct for conjunct in asked if not _read(conjunct) & prerequisites]
        if not fixed:
            return [("requirement", rule["when"], rule["requirement"])]
        block: Part = ("prohibition", _both([rule["when"], {"op": "not", "operand": _both(fixed)}]), None)
        return [block, *([("requirement", rule["when"], _both(waiting))] if waiting else [])]
    return [(rule["kind"], rule["when"], rule.get("requirement"))]


def refusal_kinds(draft: PolicyDraft) -> PolicyDraft:
    """The draft with every refusal given the kind its cause calls for, where the vocabulary names its prerequisites:
    the facts the agent or user can still make true in the conversation. A call refused only because such a fact does
    not hold yet gets REQUIRE, and a call refused for any other reason gets BLOCK, whichever way the compiler wrote
    the rule; a vocabulary that names none gets BLOCK for every refusal. Exactly the same calls are refused as before. A rule whose parts would not fit the draft's limits is
    left as it was written."""
    if not names_prerequisites():
        return draft
    prerequisites = prerequisite_facts()
    payload = draft.model_dump(mode="json")
    taken = {rule["rule_id"] for rule in payload["rules"]}
    room = 100 - len(payload["rules"])
    rules: list[Node] = []
    for rule in payload["rules"]:
        parts = _kinds(rule, prerequisites)
        if parts == [(rule["kind"], rule["when"], rule.get("requirement"))]:
            rules.append(rule)
            continue
        seen: Counter[str] = Counter()
        names = []
        for kind, _, _ in parts:
            seen[kind] += 1
            names.append(rule["rule_id"] if len(parts) == 1 else
                         f"{rule['rule_id']}.{'need' if kind == 'requirement' else 'block'}{'' if seen[kind] == 1 else seen[kind]}")
        split = [{**rule, "rule_id": name, "kind": kind, "when": when, "requirement": requirement}
                 for name, (kind, when, requirement) in zip(names, parts)]
        try:
            for part in split:
                check_expressions(RuleIR.model_validate(part))
        except ValueError:  # a part deeper or larger than the expression limits
            split = []
        if not split or (set(names) - {rule["rule_id"]}) & taken or len(parts) - 1 > room:
            rules.append(rule)
            continue
        room -= len(parts) - 1
        taken.update(names)
        rules += split
    return draft if rules == payload["rules"] else PolicyDraft.model_validate({**payload, "rules": rules})


def _excluded(node: Node) -> tuple[str, Any] | None:
    """For a condition `not (F = value)` on a fact that takes more than two values, (F, value); None otherwise."""
    inner = node.get("operand") if node["op"] == "not" else None
    if not inner or inner["op"] != "eq":
        return None
    for fact, literal in ((inner["left"], inner["right"]), (inner["right"], inner["left"])):
        if "fact" in fact and "literal" in literal and fact_types().get(fact["fact"]) in {"str", "int"}:
            return fact["fact"], literal["literal"]
    return None


def _remaining(fact: str, values: set[Any]) -> bool:
    """Whether the fact can take a value outside `values`."""
    listed = DOMAINS[active_domain()].get("values", {}).get(fact)
    return listed is None or bool(set(listed) - values)


def _neither(node: Node) -> Node:
    """The condition with every "not A or not B" over one fact read as "neither A nor B"."""
    if node["op"] == "not":
        return {**node, "operand": _neither(node["operand"])}
    if node["op"] not in {"all", "any"}:
        return node
    operands = [_neither(operand) for operand in node["operands"]]
    excluded = [_excluded(operand) for operand in operands]
    if (node["op"] == "any" and all(excluded) and len({pair[0] for pair in excluded if pair}) == 1
            and len({json.dumps(pair[1]) for pair in excluded if pair}) > 1
            and _remaining(excluded[0][0], {pair[1] for pair in excluded if pair})):  # type: ignore[index]
        return {"op": "all", "operands": operands}
    return {**node, "operands": operands}


ALTERNATIVES = ("Host: this clause's rule(s) said \"not A or not B\" of one fact, which holds for every call; they are "
                "read as \"neither A nor B\", the only reading under which some call passes.")


def alternatives(draft: PolicyDraft) -> PolicyDraft:
    """The draft with one slip of logic undone. "Only for reason A or B" means refuse when the reason is neither.
    Written as `not A or not B`, or as two prohibitions `not A` and `not B`, it refuses every call, because one fact
    cannot have two values at once. Such a condition, and such prohibitions of one clause for the same tools that
    differ in nothing else, are read as one prohibition of `not A and not B`. Only a fact that can take a third value
    is treated so; nothing else about the draft changes."""
    payload = draft.model_dump(mode="json")
    rules: list[Node] = []
    groups: dict[tuple[str, str, str, str], list[int]] = {}
    for rule in payload["rules"]:
        when = _neither(rule["when"]) if rule["kind"] == "prohibition" else rule["when"]
        rules.append(rule if when == rule["when"] else {**rule, "when": when})
        parts = _conjuncts(when)
        single = [index for index, part in enumerate(parts) if _excluded(part)]
        if rule["kind"] == "prohibition" and len(single) == 1:
            rest = sorted(json.dumps(part, sort_keys=True) for index, part in enumerate(parts) if index != single[0])
            fact = _excluded(parts[single[0]])[0]  # type: ignore[index]
            groups.setdefault((rule["clause_id"], json.dumps(sorted(rule["tools"])), json.dumps(rest), fact), []).append(len(rules) - 1)
    dropped: set[int] = set()
    for (_, _, _, fact), members in groups.items():
        conditions = [next(part for part in _conjuncts(rules[index]["when"]) if _excluded(part)) for index in members]
        values = {json.dumps(_excluded(part)[1]) for part in conditions}  # type: ignore[index]
        if len(values) < 2 or not _remaining(fact, {_excluded(part)[1] for part in conditions}):  # type: ignore[index]
            continue
        first = rules[members[0]]
        others = [part for part in _conjuncts(first["when"]) if not _excluded(part)]
        merged = {**first, "when": _both([*others, *{json.dumps(part, sort_keys=True): part for part in conditions}.values()])}
        try:
            check_expressions(RuleIR.model_validate(merged))
        except ValueError:
            continue
        rules[members[0]] = merged
        dropped.update(members[1:])
    kept = [rule for index, rule in enumerate(rules) if index not in dropped]
    if kept == payload["rules"]:
        return draft
    changed = {rule["clause_id"] for rule, before in zip(rules, payload["rules"]) if rule != before} | {
        rules[index]["clause_id"] for index in dropped}
    for clause in payload["clauses"]:
        if clause["clause_id"] in changed and not clause.get("clarification"):
            clause["clarification"] = ALTERNATIVES
    return PolicyDraft.model_validate({**payload, "rules": kept})


ITEM = re.compile(r"[ \t]*(?:[-*+]|\d+[.)])[ \t]+")
POINTS_BACK = re.compile(r"(?:to do (?:so|this|that)|for (?:this|that)|in (?:this|that) case|then)\b", re.IGNORECASE)
SENTENCE_END = re.compile(r"[.!?][\"')\]]*\s+")
STEP_QUESTION = ("Host: the policy gives steps for {tool}, and the step \"{step}\" asks for what {fact} records "
                 "({meaning}). Calls of {tool} carry {fact}, yet no rule makes them wait for it, so a call could skip "
                 "this step. "
                 "Write the rule the step sets for {tool}: a requirement that {fact} holds, for the calls that have to "
                 "wait for it. If the step restricts no call of {tool}, say so.")


def procedures(text: str) -> Iterator[tuple[int, int, list[tuple[int, int]]]]:
    """The procedures of a policy: a sentence ending with a colon that introduces list items, as the (start, end) of
    that sentence and of each item without its marker. Items indented under an item belong to the list; it ends at
    the first line that is not one of its items."""
    lines = [(match.start(), match.group()) for match in re.finditer(r"[^\n]+", text)]
    for position, (start, line) in enumerate(lines):
        if not line.rstrip().endswith(":"):
            continue
        marker = ITEM.match(line)
        indent = len(line) - len(line.lstrip()) if marker else -1
        items = []
        for begin, item in lines[position + 1:]:
            found = ITEM.match(item)
            if not found or len(item) - len(item.lstrip()) <= indent:
                break
            items.append((begin + found.end(), begin + len(item.rstrip())))
        cuts = [match.end() for match in SENTENCE_END.finditer(line.rstrip()[:-1])]
        lead = start + max([marker.end() if marker else len(line) - len(line.lstrip()), *cuts])
        if items:
            yield lead, start + len(line.rstrip()), items


def _before(text: str, start: int) -> str:
    """The sentence of the same paragraph right before the one at `start`, or ""."""
    paragraph = text[:start].rsplit("\n\n", 1)[-1].strip()
    return SENTENCE_END.split(paragraph)[-1] if paragraph else ""


def unasked_steps(draft: PolicyDraft, source: SourceDocument) -> list[tuple[str, str, int, int, str]]:
    """The steps of a procedure that ask for a prerequisite no rule asks for: (tool, fact, start, end, step).

    A procedure for a tool is a sentence that names the tool and introduces steps ("To refuel data you should:"),
    or one that points back ("To do so...") at a sentence naming it. A step asks for a prerequisite fact of the
    vocabulary when it shares a word with the fact's name that no tool's name has ("Confirm the price" and
    confirmation.explicit_yes). It is left out when the tool is permitted, its calls carry the fact and no rule for
    the tool reads the fact: the draft lets the call skip the step. `start`..`end` runs from the procedure's
    sentence to the end of the step."""
    prerequisites = prerequisite_facts()
    if not prerequisites:
        return []
    permitted = {tool for rule in draft.rules if rule.kind == "permission" for tool in rule.tools}
    read = {(tool, fact) for rule in draft.rules for tool in rule.tools
            for fact in _facts_of([rule.when, *([rule.requirement] if rule.requirement is not None else [])])}
    tooled = {stem for tool in tool_names() for stem in _stems(tool.replace("_", " "))}
    wanted = {fact: _stems(fact.replace(".", " ").replace("_", " ")) - tooled for fact in sorted(prerequisites)}
    found: dict[tuple[str, str], tuple[str, str, int, int, str]] = {}
    for lead, end, items in procedures(source.text):
        sentence = source.text[lead:end]
        before = named_tools(_before(source.text, lead)) if POINTS_BACK.match(sentence) else []
        tools = named_tools(sentence) or before
        for start, stop in items:
            step = source.text[start:stop]
            for tool in (tool for tool in tools if tool in permitted):
                carried = carried_facts(tool)
                for fact, stems in wanted.items():
                    if ((tool, fact) not in found and (tool, fact) not in read and stems & _stems(step)
                            and (carried is None or fact in carried)):
                        found[tool, fact] = (tool, fact, lead, stop, step)
    return list(found.values())


def ask_steps(draft: PolicyDraft, source: SourceDocument) -> PolicyDraft:
    """The draft with each step of a procedure that no rule compiles (`unasked_steps`) held open as a clause of its
    own: its tool's calls go to a person until the step has its rule, and the clause is asked about in a call of its
    own like any open clause. A clause the draft already has for the step, open or settled, stays as it is."""
    present = {clause.clause_id for clause in draft.clauses}
    meanings = domain_schema().get("fact_descriptions") or {}
    added = []
    for tool, fact, start, end, step in unasked_steps(draft, source):
        clause_id = re.sub(r"[^A-Za-z0-9_.:-]", "_", f"step:{tool}:{fact}")[:128]
        if clause_id in present:
            continue
        added.append({"clause_id": clause_id, "mechanisms": ["WORKFLOW_OBLIGATION"],
                      "disposition": "NEEDS_CLARIFICATION",
                      "affected_tools": [tool], "scope_known": True,
                      "source": {"document_id": source.document_id, "document_sha256": source.sha256, "start": start,
                                 "end": end, "quote": source.text[start:end]},
                      "clarification": STEP_QUESTION.format(
                          tool=tool, fact=fact, step=" ".join(step.split())[:300],
                          meaning=" ".join(str(meanings.get(fact, fact)).split())[:300])})
    if not added:
        return draft
    payload = draft.model_dump(mode="json")
    try:
        return PolicyDraft.model_validate({**payload, "clauses": [*payload["clauses"], *added]})
    except ValueError:
        return draft


def derived(rule: RuleIR) -> bool:
    """Whether `tighten` added the rule: the opposite case of the conditions some permissions state."""
    return rule.rule_id.startswith(f"{rule.clause_id}.only")


def overridden(draft: PolicyDraft, clause_id: str | None = None) -> list[tuple[RuleIR, str, RuleIR, dict[str, Any]]]:
    """Where a restriction the host derived from a sentence's permissions (`tighten`) refuses a call that another
    sentence's conditional permission grants: (the derived rule, the tool, the other permission, the call's facts),
    for the derived rules of `clause_id` or of every clause.

    "It can reset another employee's password only when the person asking is that employee's manager", written as a
    permission for the manager, has the host refuse every call by someone who is not the manager, which includes the
    person resetting their own password that "The agent can reset the password of the person asking" grants. Whether
    the restricting sentence covers that call or speaks only of other calls the host cannot tell; it is a conflict
    between two sentences to ask about, with that call. A permission that can never apply to a call the derived rule
    refuses is no conflict: `tighten` leaves its cases alone already."""
    plans = {tool: (names, options) for tool, names, options in _plan(draft, scoped=True)}
    quotes = {clause.clause_id: clause.source.quote for clause in draft.clauses}
    limits: dict[str, set[str]] = {}
    for tool, (names, options) in plans.items():
        written = [rule for rule in draft.rules if tool in rule.tools and not derived(rule)]
        limits[tool] = {written[position].rule_id for found in _conditions(
            tool, written, quotes, names, options, own=True).values() for position in found}
    found = []
    for rule in draft.rules:
        if not derived(rule) or (clause_id is not None and rule.clause_id != clause_id):
            continue
        for tool in rule.tools:
            names, options = plans.get(tool, ([], []))
            for other in draft.rules:
                if (other.kind != "permission" or other.clause_id == rule.clause_id or tool not in other.tools
                        or derived(other) or not _facts_of([other.when]) or other.rule_id in limits.get(tool, ())):
                    continue  # a permission the host reads as a condition limits calls; it grants none
                read = set(_facts_of([rule.when, other.when, *([rule.requirement] if rule.requirement else [])]))
                kept = [(name, choice) for name, choice in zip(names, options) if name in read]
                if math.prod(len(choice) for _, choice in kept) > MAX_INPUTS_PER_TOOL:
                    continue
                for picked in itertools.product(*(choice for _, choice in kept)):
                    facts = {name: value for (name, _), value in zip(kept, picked) if value is not None}
                    if (expression_value(other.when, facts) == "TRUE"
                            and _outcome(rule, facts) in {"BLOCK", "REQUIRE"}):
                        found.append((rule, tool, other, facts))
                        break
    return found


def _overrides(draft: PolicyDraft) -> Iterator[Finding]:
    quotes = {clause.clause_id: " ".join(clause.source.quote.split())[:240] for clause in draft.clauses}
    for rule, tool, other, facts in overridden(draft):
        shown = ", ".join(f"{name}={value!r}" for name, value in sorted(facts.items()))
        yield Finding("warning", OVERRIDE, rule.clause_id,
                      f"the host refuses every call of {tool} outside this sentence's permission ({rule.rule_id}: "
                      f"refused when {describe(rule.when)}). That refuses a call of {tool} with {shown}, which another "
                      f"sentence grants: \"{quotes.get(other.clause_id, '')}\" ({other.rule_id}: permitted when "
                      f"{describe(other.when)}). The two sentences may speak of different calls.")


def weakening(clause: PolicyClause, before: Sequence[RuleIR], after: Sequence[RuleIR],
              readings: Sequence[Sequence[RuleIR]] = (), compiles: int = 0,
              granted: Sequence[RuleIR] = ()) -> str | None:
    """A call that one clause's rules `before` refuse (BLOCK or REQUIRE) and its rules `after` let through: the first
    one found, described, or None. The clause is looked at on its own, once as the tool's only clause and once next to
    another permission, so what is reported is a restriction this clause stops enforcing whatever the rest of the
    draft does. A call the old rules sent to a person, for a fact they could not know, may be decided either way.

    `readings` are the rules other compiles of the same policy wrote for the sentence, one list per compile, out of
    `compiles` compiles in all. A call is then not reported when, with `after` counted as this compile's reading,
    most compiles' rules for the sentence let it through: none of them refuses it and, where the compile wrote a
    permission for the tool under the sentence, one of those covers it. A sentence that grants ("can ... if C")
    lets through what it grants, not everything it does not mention, and a compile with no rule for the tool under
    the sentence left the tool out and lets nothing through.

    `granted` are permissions of other sentences whose calls the clause's derived restriction refused
    (`overridden`): a call one of them permits is not reported, as the answer may leave it to that sentence."""
    renamed = [rule.model_copy(update={"rule_id": f"after:{position}"}) for position, rule in enumerate(after)]
    theirs = [[rule.model_copy(update={"rule_id": f"other:{number}:{position}", "clause_id": clause.clause_id})
               for position, rule in enumerate(rules)] for number, rules in enumerate(readings)]
    elsewhere = [rule.model_copy(update={"rule_id": f"granted:{position}", "clause_id": clause.clause_id})
                 for position, rule in enumerate(granted)]
    probe = PolicyDraft(clauses=[clause], rules=[*before, *renamed, *(rule for rules in theirs for rule in rules),
                                                 *elsewhere], change_rationale=None)
    for tool, names, options in _plan(probe, scoped=True):
        if math.prod(len(choice) for choice in options) > MAX_INPUTS_PER_TOOL:
            return f"the rules for {tool} have too many cases to compare with the old ones"
        old, new = ([rule for rule in rules if tool in rule.tools] for rules in (before, after))
        others = [[rule for rule in rules if tool in rule.tools] for rules in theirs]
        grants = [rule for rule in elsewhere if tool in rule.tools]
        if not old and any(rule.kind == "permission" for rule in new):
            return (f"these rules give {tool} a permission, and the clause's old rules did not cover {tool}: a call of "
                    f"it that was refused could now be allowed. If the sentence restricts {tool}, add {tool} to the "
                    "rules that refuse (a prohibition or a requirement) and leave every permission's tools as they were.")
        ends = list(itertools.accumulate(len(rules) for rules in (old, new, *others)))
        weighed = [(start, end, any(rule.kind == "permission" for rule in rules))
                   for start, end, rules in zip(ends[1:], ends[2:], others) if any(not derived(rule) for rule in rules)]
        found: dict[tuple[str, ...], str | None] = {}
        for picked, row in _rows([*old, *new, *(rule for rules in others for rule in rules), *grants], names, options):
            if "PERMIT" in row[ends[-1]:]:
                continue  # another sentence grants the call
            if row not in found:  # what the old rules gave such a call that the new ones let through, if it counts
                was, now = Counter(row[:ends[0]]), Counter(row[ends[0]:ends[1]])
                found[row] = None
                for permitted in (0, 1):
                    extra = Counter({"PERMIT": permitted})
                    gave = _combine(was + extra)
                    if gave not in {"BLOCK", "REQUIRE"} or _combine(now + extra) != "ALLOW":
                        continue
                    through = sum(_combine(Counter(row[start:end]) + (Counter() if grants else extra)) == "ALLOW"
                                  for start, end, grants in weighed)
                    if not readings or (1 + through) * 2 <= compiles:
                        found[row] = gave
                        break
            refused = found[row]
            if refused is not None:
                facts = _input(names, options, picked)
                shown = ", ".join(f"{name}={value!r}" for name, value in facts.items()) or "any input"
                return (f"for {tool} with {shown}, the old rules gave {refused} and these allow the call" + (
                    ", which no other compile's rules for the sentence let through. Corrected rules may let through "
                    "the call the question is about and what follows from the sentence with it; every other call "
                    "the old ones refused stays refused." if readings else
                    ". Corrected rules must still refuse every call the old ones refused."))
    return None


def feedback(findings: Sequence[Finding], limit: int = 40) -> list[str]:
    """Findings as the lines the compiler is shown: every error, then the warnings, bounded."""
    return [finding.text()[:1900] for finding in findings][:limit]
