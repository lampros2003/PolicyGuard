"""Draft fact bindings with a model, then keep only what survives checking.

The model reads the tool schemas, a description of the host's state and either a vocabulary to bind or the policy
text to propose a vocabulary for. Its output is data in the binding language of `facts.py`. Nothing it writes is
trusted: every binding is parsed, run on real examples, and dropped when it is malformed, has the wrong type, or
never resolves. The model gets the rejections back once. Drafting several times and keeping, per fact, the binding
that computes what the majority computes removes the bindings that are wrong by accident, and names the facts the
drafts disagreed on. A person reviews what remains, as with rules.
"""

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .transport import ProviderRefusal
from .facts import (COMPARISONS, OPERANDS, OPERATORS, UNARY, Binding, Bindings, argument_bindings,
                    check_bindings)

INSTRUCTIONS = """
You write fact bindings for a policy gate that decides tool calls of an AI agent. A fact is a typed value (bool, int
or str) the gate reads when the agent proposes a call. A binding says how the trusted host computes the fact. It may
read only three things: `args` (the arguments of the proposed call), `state` (the host's own records, described by
the state schema) and `session` (values the host established about this conversation, listed under session_fields).
Never rely on anything else, and never use what the agent or a user merely claims.

A binding is one JSON expression. Every node is an object with exactly one operator:
  {"arg": "name"}                         an argument of the proposed call
  {"session": "name"}                     a session field
  {"state": "name"}                       a top-level collection or field of the state
  {"tool": "name"}                        the name of the tool the call is for
  {"const": value}                        a literal bool, int or string, or a list of them
  {"get": X, "key": K}                    a field, map entry or list item of X; K is a name, an index, or an expression
  {"len": X}                              number of items in a list or map
  {"count": X, "where": "field", "is": V} number of items of X whose field equals V (omit where/is to count all)
  {"sum": X, "field": "name"}             sum of a numeric field over the items of X
  {"scale": X, "by": 100}                 a number times an integer, rounded: use it to turn money or decimals into
                                          an int (there are no floats: an int fact holds cents or hundredths)
  {"add"|"max"|"min": [X, Y, ...]}        the numbers added up, the largest, the smallest
  {"sub": [X, Y]}                         X less Y
  {"duration": [X, Y], "unit": "days"}    whole minutes, hours, days, weekdays or years from the date or time X to Y
  {"first": [X, Y, ...]}                  the first operand that resolves (for a fact found differently per tool)
  {"list": [X, ...]}                      a list of the operands' values
  {"zip": [X, Y]}                         lists side by side, as pairs
  {"map": X, "as": "item", "to": Y}       a list of Y for each item of X; Y reads the item as {"var": "item"}
  {"filter": X, "as": "item", "where": C} the items of X for which the condition C holds
  {"distinct": X}                         the items of X without repeats
  {"let": {"name": X, ...}, "in": Y}      Y, reading each X as {"var": "name"} (for a value used more than once)
  {"var": "name"}                         a name bound by map, filter or let around it
  {"if": C, "then": X, "else": Y}         X when the condition C holds, Y when it does not
  {"eq"|"ne"|"lt"|"le"|"gt"|"ge": [X, Y]} comparison, gives a bool
  {"in": [X, Y]}                          X is an item of list Y or a key of map Y
  {"all"|"any": [X, ...]}, {"not": X}     over bools
  {"text": X}                             X as text: a text as it is, a number in digits (an id that may come as a
                                          number, compared with one that is a text)
  {"lower": X}                            the text X in lower case
  {"split": X, "on": ","}                 the parts of the text X between commas (omit on: between runs of spaces)
  {"join": X, "with": " "}                the texts of the list X one after another, with `with` between them
  {"history": "tool", "same": ["argument", ...], "hours": 24}
                                          how many calls of that tool have already run with the same values of these
                                          arguments as this call, in the last `hours` (omit hours: ever). The gate
                                          keeps this log itself: use it for "at most N per day" or "only once per
                                          order" when the state holds no such counter. Add "with": {"argument":
                                          value} to count only the earlier calls whose argument held that value (a
                                          message of one kind): for "before X, the agent must send notice Y"
  {"confirmed": "call"}                   whether the user confirmed exactly this call: this tool with these
                                          arguments. Use it for "explicit confirmation before ...": a yes to other
                                          values (another total) is not a yes to this call
  {"session": "called.<tool>"}            whether that tool already ran in this conversation (the conversation keeps
                                          it, whatever the session fields list): use it for "before X, the agent
                                          must do Y in the same chat"
  {"mentioned": X}                        whether the user wrote the value X (an id, an amount) in their messages;
                                          with "as": "text" anywhere in their words (an email address), "digits"
                                          its digits however punctuated (a phone number), "date" in a usual spelling
  {"stated": {"category": ["phrase", ...], ...}}
                                          the category of the user's latest message that uses one of its phrases
                                          (the reason they gave); a `*` in a word stands for any letters
The last five are unknown when the host runs without a log or a conversation, never false. `mentioned` and `stated`
read only the user's own words: use them for what the policy takes from the user (the reason they give, whether
they gave their id themselves), never for a fact about the world.
Nest `get` to walk into the state. Two examples, for a state with a map `orders` from order id to a record:
  the status of the order the call names:
    {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "status"}
  whether the call's payment method is the first entry of that order's payment history:
    {"eq": [{"arg": "payment_method_id"},
            {"get": {"get": {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "payment_history"},
                     "key": 0}, "key": "payment_method_id"}]}
There is no arithmetic besides sum, scale, add, sub, max and min, no assignment and no function calls; map and
filter walk a list, and an expression has at most 64 operators. If part of an expression does not
resolve (a missing argument, an unknown key), the whole fact is unknown for that call, which is the safe outcome: do
not invent a default.

Return {"facts": {name: {"type": "bool"|"int"|"str", "meaning": one sentence, "from": expression,
"values": [the values a str fact can take, when the schemas list them] or omit, "tools": [tools the fact applies
to] or omit for all}}}. When a vocabulary is supplied, bind exactly those facts, keeping each name and type. When
only the policy is supplied, propose the facts its rules need: prefer facts that are simple to verify, name them
like `order.status` or `payment.is_original`, and do not propose a fact the state and arguments cannot establish.
If a requested fact cannot be expressed in this language, leave it out rather than approximating it. Reply with the
JSON object only.
"""

READINGS = """
Every scalar argument of a tool is already a fact, listed under argument_facts with its binding: do not bind one
again, under its name or another; propose only the facts the arguments alone do not give.

Each fact you propose for the policy is a reading, not a verdict. A reading is what the call, the state or the
session hold: an amount, a count, a number of days, a status, an identifier, who someone is to someone (the
requester is the account's manager), a yes/no the host itself recorded. The policy's numbers and conditions stay
out of the facts. Rules are compiled from the policy next, and each rule quotes the sentence it enforces: it
compares readings with the policy's numbers, multiplies ({"calc": "mul", "left": {"fact": "team.member_count"},
"right": {"literal": 500}}) and combines conditions with and/or/not. A fact that already decides (total_within_limit,
eligible, under_daily_limit) hides the number and the condition from the reviewer who reads the rules, and from the
rules themselves. So, in a binding:
- `const` only says where to read: a key inside `get`, or the `is` of `count`. Never compare a reading with a
  constant: instead of status == "left", bind the status as a str fact listing its `values`; instead of
  kind == "access", bind the kind.
- no lt, le, gt, ge: instead of total <= limit, bind the total and what the limit is made of (the member count) as
  int facts; instead of days >= 30, bind the days.
- no all, any or not: bind each condition's readings as their own facts (the level, the system, the employment
  type) and let the rules combine them.
- `scale` only converts a unit (by 100 for cents, by 60 for minutes), never multiplies by a number the policy states.
- a date or time is not a reading a rule can use, as rules compare numbers: for "within 30 days of payment" or "in the
  last 30 days before renewal", bind the whole days between the two dates ({"duration": [X, Y], "unit": "days"}) as
  an int, and leave the 30 to the rule.
- a window of time is where to count, as the hours of `history` are: for "at most two credits in any 30-day period"
  over records the state keeps, count the records of the window, {"len": {"filter": X, "as": "c", "where": {"le":
  [{"duration": [{"get": {"var": "c"}, "key": "issued_on"}, {"session": "today"}], "unit": "days"}, {"const": 30}]}}},
  and the rule compares the count with two. A filter's condition may compare such a duration with the window, and
  nothing else with a constant.
- records picked by more than one condition are picked one condition at a time, not with all: for "the open tickets
  of the customer the call names", filter by the relation and count by the field, {"count": {"filter": X, "as": "t",
  "where": {"eq": [{"get": {"var": "t"}, "key": "customer_id"}, {"arg": "customer_id"}]}}, "where": "status", "is":
  {"const": "open"}}, and the rule compares the count with zero.
- an approval a person gives outside the chat ("needs the approval of a manager", a sign-off) is a yes/no the host
  records in the session once it is given: bind it as {"session": "<field>"} even though no session field lists it
  yet, and do not mark it a prerequisite, as nothing said in the chat gives it. Until the host records it, a call
  whose rules need it goes to a person to decide.
- eq or ne between two readings, and `in`, relate readings and are fine: whether the requester is the account's
  owner, whether a card is one of the user's cards.
Mark a fact "prerequisite": true when it is a yes/no the agent or the user can still make true in this
conversation: an explicit confirmation ({"confirmed": "call"}), an identity check the host records in the session,
a step the agent must take first in the same chat ({"session": "called.<tool>"}).
Only a bool that reads a session field or `confirmed` can be one. A fact about the world (a status, a number of
days, a count, who someone is) is never one: nothing said in the conversation changes it.
"""

NEEDED = """
`needed` is set: the policy was compiled over the facts in `needed.facts` (and the argument facts), and the compiler
could not write the rules of one sentence, `needed.sentence`, because a fact was missing; `needed.missing` is the
compiler's own words for it. Propose only the facts that sentence needs that `needed.facts` and the argument facts do
not already give, each under a new name. The compiler's wording suggests a name and a shape; the rules above still
hold: propose the readings the condition is made of, not a fact that decides it.
"""


def packet(tools: Iterable[Mapping[str, Any]], state_schema: Any, session_fields: Mapping[str, str],
           vocabulary: Mapping[str, tuple[Any, ...]] | None = None, policy: str | None = None,
           needed: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The request for bindings: of the facts a `vocabulary` names, or of the facts a `policy` needs. With `needed`
    ({"sentence", "missing", "facts": {name: meaning}}) only the facts one sentence of the policy still lacks."""
    if (vocabulary is None) == (policy is None):
        raise ValueError("Give either the vocabulary to bind or the policy to propose facts for")
    if needed is not None and policy is None:
        raise ValueError("The facts a sentence still needs are drafted from the policy it is in")
    context: dict[str, Any] = {"tools": [tool.get("function", tool) for tool in tools], "state_schema": state_schema,
                               "session_fields": dict(session_fields)}
    if vocabulary is not None:
        context["vocabulary"] = {name: {"type": described[0], "meaning": described[1]} for name, described in vocabulary.items()}
    else:
        context["policy"] = policy
        context["argument_facts"] = {name: binding.source for name, binding in argument_bindings(tools)[1].facts.items()}
        if needed is not None:
            context["needed"] = {"sentence": needed["sentence"], "missing": needed["missing"],
                                 "facts": dict(needed["facts"])}
    instructions = (INSTRUCTIONS.strip() + ("\n\n" + READINGS.strip() if policy is not None else "")
                    + ("\n\n" + NEEDED.strip() if needed is not None else ""))
    return {"instructions": instructions, "context": context,
            "output_schema": {"type": "object", "required": ["facts"], "properties": {"facts": {"type": "object"}}}}


UNIT_FACTORS = frozenset({10, 100, 1000, 10_000, 100_000, 1_000_000, 60, 24, 3600, 1440, 86400})
RULES_SAY = "The policy's numbers and conditions go in the rules, where each one quotes its sentence."


def verdict(node: Mapping[str, Any], within: str | None = None) -> str | None:
    """Why a binding decides instead of reading, or None for a reading.

    The principle: whatever weighs a reading against a standard (a constant, an order, a factor) or combines
    conditions is a condition the policy states, so a binding may only locate data, count, add up, convert units and
    relate two readings by equality or membership. A constant is allowed only where it says where to read: a key of
    `get`, the `is` of `count`. Choosing among readings (first, if, max, min), walking a list (map, filter, distinct,
    zip), naming a value (let), subtracting one reading from another and the time between two (duration) read; what
    the user wrote (mentioned, stated) is a reading of the conversation. Every part of a node is checked, the
    condition and both branches of `if` and the body of `map`, `filter` and `let` included. The text says what to bind
    instead."""
    operator = next(key for key in node if key in OPERATORS)
    value = node[operator]
    if within == "filter" and _window(node):
        return verdict(value[0], "duration")
    if operator == "const":
        if within in COMPARISONS or within == "in":
            return (f"it compares a reading with the constant {value!r}: bind the reading itself (a str fact listing its "
                    f"values, an int, a bool) and the rule compares it with {value!r}. {RULES_SAY}")
        return (f"it holds the constant {value!r} as a value: a fact is what the call, the state or the session hold, "
                "and one that does not resolve is unknown. Drop the constant")
    if operator in {"lt", "le", "gt", "ge"}:
        return (f"it compares two values with {operator}: bind each side as its own int fact (the amount, the count, "
                f"the days; for a limit per unit, the number of units) and the rule compares them. {RULES_SAY}")
    if operator == "all" and within == "filter":
        return ('it picks items by several conditions with all: pick them one condition at a time, filtering by the '
                'relation and counting by the field, {"count": {"filter": X, "as": "item", "where": {"eq": [...]}}, '
                f'"where": "status", "is": {{"const": "open"}}}}, and the rule compares the count. {RULES_SAY}')
    if operator in {"all", "any", "not"}:
        return (f"it combines conditions with {operator}: bind what each condition reads as its own fact (a status, a "
                f"level, a type) and the rule combines them. {RULES_SAY}")
    if operator == "scale" and node["by"] not in UNIT_FACTORS:
        return (f"it multiplies by {node['by']}, which converts no unit: bind the number before multiplying and the "
                f'rule writes {{"calc": "mul", ..., "right": {{"literal": {node["by"]}}}}}. {RULES_SAY}')
    for child, place in _placed(node, operator):
        if place in {"key", "is"} and "const" in child:
            continue
        found = verdict(child, place)
        if found:
            return found
    return None


def _window(node: Mapping[str, Any]) -> bool:
    """Whether a filter's condition keeps the items of a window of time: the time from an item's date (a duration)
    within a constant number of units, as `history` counts the calls of the last hours."""
    operator = next((key for key in node if key in {"lt", "le"}), None)
    if operator is None or not isinstance(node[operator], list) or len(node[operator]) != 2:
        return False
    time, window = node[operator]
    return (isinstance(time, dict) and "duration" in time and isinstance(window, dict) and set(window) == {"const"}
            and type(window["const"]) is int and window["const"] > 0)


def _placed(node: Mapping[str, Any], operator: str) -> list[tuple[dict[str, Any], str]]:
    """The expressions inside a node, each with where it sits: "key" or "is" for those parts, else the operator."""
    value = node[operator]
    if operator == "let":
        inner = [*value.values(), node["in"]]
    elif operator in OPERANDS:
        inner = list(value)
    elif operator in UNARY:
        inner = [value, *(node[part] for part in ("to", "where", "then", "else") if part in node)]
    else:
        inner = []
    placed = [(child, operator) for child in inner if isinstance(child, dict)]
    return placed + [(node[part], part) for part in ("key", "is") if isinstance(node.get(part), dict)]


def _normal(node: Any) -> Any:
    """Spelling-level repairs of what models commonly write: a key beside its source instead of a `get` around it,
    and comparison operands as an object instead of a list. Nothing about meaning is guessed."""
    if isinstance(node, list):
        return [_normal(item) for item in node]
    if not isinstance(node, dict):
        return node
    node = {key: _normal(value) for key, value in node.items()}
    for source in ("state", "arg", "session"):
        if source in node and "key" in node and len(node) == 2:
            return {"get": {source: node[source]}, "key": node["key"]}
    for operator in (*COMPARISONS, "in"):
        operands = node.get(operator)
        if isinstance(operands, dict) and set(operands) in ({"left", "right"}, {"a", "b"}):
            return {**node, operator: [operands.get("left", operands.get("a")), operands.get("right", operands.get("b"))]}
    return _picked(node)


def _picked(node: dict[str, Any]) -> dict[str, Any]:
    """Records picked by several conditions at once, rewritten into the same pick one condition at a time: a filter
    by all of its conditions is the filters one inside the other, the one that compares an item's field with a
    constant outermost; and the number of items of a filter by such a comparison is a count by that field, whose
    `is` says where to read. The same items, so nothing about meaning is guessed, and what the rewrite gives is
    checked like any binding (a second comparison with a constant stays one)."""
    where = node.get("where") if "filter" in node and set(node) <= {"filter", "as", "where"} else None
    conditions = where.get("all") if isinstance(where, dict) and len(where) == 1 else None
    if isinstance(conditions, list) and len(conditions) > 1:
        name, inner = node.get("as", "item"), node["filter"]
        for condition in sorted(conditions, key=lambda condition: _selects(condition, name) is not None):
            inner = {"filter": inner, **({"as": node["as"]} if "as" in node else {}), "where": condition}
        node = inner
    counted = node.get("len", node.get("count")) if len(node) == 1 else None
    if isinstance(counted, dict) and "filter" in counted and set(counted) <= {"filter", "as", "where"}:
        selects = _selects(counted.get("where"), counted.get("as", "item"))
        if selects is not None:
            return {"count": counted["filter"], "where": selects[0], "is": selects[1]}
    return node


def _selects(condition: Any, name: str) -> tuple[str, dict[str, Any]] | None:
    """The field and the constant of a condition that keeps the items whose field equals a constant."""
    operands = condition.get("eq") if isinstance(condition, dict) and len(condition) == 1 else None
    if not isinstance(operands, list) or len(operands) != 2:
        return None
    for item, constant in (operands, operands[::-1]):
        if (isinstance(item, dict) and set(item) == {"get", "key"} and item["get"] == {"var": name}
                and isinstance(item["key"], str) and isinstance(constant, dict) and set(constant) == {"const"}):
            return item["key"], constant
    return None


def _nested(proposed: Mapping[str, Any]) -> dict[str, Any]:
    """The facts of an answer with two nesting slips of a deep expression put back, as `_normal` repairs spelling: the
    last `key` of a `get` closed too early, which lands beside `from` and is read as that `get`'s key; and the "values"
    or "tools" of a binding closed too early, written after it as a fact of its own, which go back to the fact written
    just before (values only to a text fact). A list is no binding, so neither can be a fact of its own; whatever the
    repair gives is checked like any other binding."""
    facts: dict[str, Any] = {}
    last: str | None = None
    for name, spec in proposed.items():
        if (name in {"values", "tools"} and isinstance(spec, list) and last is not None and name not in facts[last]
                and (name == "tools" or facts[last].get("type") == "str")):
            facts[last] = {**facts[last], name: spec}
            continue
        if isinstance(spec, dict) and isinstance(spec.get("from"), dict) and isinstance(spec.get("key"), (str, int, dict)):
            spec = {**{field: value for field, value in spec.items() if field != "key"},
                    "from": {"get": spec["from"], "key": spec["key"]}}
        facts[name] = spec
        last = name if isinstance(spec, dict) else None
    return facts


DATE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?")
DATE_AS_TEXT = ('reads a date as text, and a rule cannot measure text against a number of days: bind the whole days '
                'between this date and the one it is measured from ({"duration": [X, Y], "unit": "days"}) as an int')


def _accept(raw: str, vocabulary: Mapping[str, tuple[Any, ...]] | None,
            examples: Callable[[], Iterable[Mapping[str, Any]]] | None, given: Bindings | None = None,
            session_fields: Mapping[str, Any] | None = None,
            ) -> tuple[dict[str, Binding], dict[str, str], dict[str, str], dict[str, int]]:
    """The bindings that parse, have the requested type and resolve on the examples; why each other one was dropped;
    what is incomplete about a kept one (tools it never resolves for); and on how many examples each kept one resolved.
    With the `session_fields` of a policy's draft, a yes/no the host records later (`recorded_later`) is kept although
    no example carries it."""
    try:
        proposed = json.loads(raw)["facts"]
        if not isinstance(proposed, dict):
            raise ValueError("facts must be an object")
    except (ValueError, KeyError, TypeError) as exc:
        return {}, {"(output)": f"not a JSON object with facts: {exc}"[:300]}, {}, {}
    proposed = _nested(proposed)
    kept: dict[str, Binding] = {}
    dropped: dict[str, str] = {}
    incomplete: dict[str, str] = {}
    resolved: dict[str, int] = {}
    for name, spec in proposed.items():
        if vocabulary is not None and name not in vocabulary:
            dropped[name] = "not a fact of the vocabulary"
            continue
        try:
            if isinstance(spec, dict) and "from" in spec:
                spec = {**spec, "from": _normal(spec["from"])}
            binding = Bindings.model_validate({"facts": {name: spec}}).facts[name]
        except ValueError as exc:
            dropped[name] = " ".join(str(exc).split())[:400]
            continue
        if vocabulary is not None and binding.type != vocabulary[name][0]:
            dropped[name] = f"type {binding.type}, the vocabulary says {vocabulary[name][0]}"
            continue
        judged = verdict(binding.source) if vocabulary is None else None
        if judged:
            dropped[name] = f"a verdict, not a reading: {judged}"
            continue
        same = [fact for fact, argument in (given.facts.items() if given else ()) if fact == name or argument.source == binding.source]
        if same:
            dropped[name] = f"the tool schemas already give the fact {same[0]}: use it and leave this one out"
            continue
        kept[name] = binding
    if kept and examples is not None:
        report = check_bindings(Bindings(facts=kept), list(examples()))
        for name, row in report.items():
            resolved[name] = row["resolved"]
            if row["applicable"] and not row["resolved"] and recorded_later(kept[name], session_fields):
                continue
            if row["applicable"] and not row["resolved"]:
                dropped[name] = (f"never resolved on {row['applicable']} real calls: a field, key or argument it reads "
                                 "does not exist as written, or its type differs from the declared one")
                del kept[name]
            elif row["outside_values"]:
                dropped[name] = f"real calls gave values outside its listed values: {row['outside_values'][:6]}"
                del kept[name]
            elif vocabulary is None and kept[name].type == "str" and row["values"] and all(
                    isinstance(value, str) and DATE.fullmatch(value) for value in row["values"]):
                dropped[name] = DATE_AS_TEXT
                del kept[name]
            elif row["never_for"]:
                incomplete[name] = _partial(row)
    for name in vocabulary or {}:
        if name not in kept and name not in dropped:
            dropped[name] = "left out"
    return kept, dropped, incomplete, resolved


def recorded_later(binding: Binding, session_fields: Mapping[str, Any] | None) -> str | None:
    """The session field a fact reads when it is a yes/no the host records once a person outside the chat gives it (a
    manager's approval, a sign-off), so that no example call carries it: a plain read of a field the session does not
    list, not a prerequisite, since nothing said in the chat gives it. Until the host records it, a call whose rules
    need it is unknown to them and goes to a person; once recorded, it decides."""
    field = binding.source.get("session") if set(binding.source) == {"session"} else None
    if (session_fields is None or binding.type != "bool" or binding.prerequisite or not isinstance(field, str)
            or field.startswith("called.") or field in session_fields):
        return None
    return field


def _partial(row: Mapping[str, Any]) -> str:
    return (f"resolved on {row['resolved']} of {row['applicable']} real calls and never for {', '.join(row['never_for'])}: "
            "those tools name the argument differently or reach the record another way. Cover them with "
            '{"first": [...]}, one operand per way, or set `tools` to the tools the fact is meant for')


def draft_bindings(transport: Any, tools: Iterable[Mapping[str, Any]], state_schema: Any, session_fields: Mapping[str, str],
                   vocabulary: Mapping[str, tuple[Any, ...]] | None = None, policy: str | None = None,
                   examples: Callable[[], Iterable[Mapping[str, Any]]] | None = None, max_tokens: int = 8000,
                   retries: int = 1, samples: int = 1, concurrency: int = 1,
                   needed: Mapping[str, Any] | None = None) -> tuple[Bindings | None, dict[str, Any]]:
    """Ask the model for bindings and return those that pass every check, with a report of the rest.

    `examples` is a function giving real calls ({"tool", "arguments", "state", "session"}); with it, a binding that
    never resolves is rejected. The model is told once what was rejected and may answer again; its accepted
    bindings from both rounds are kept. With `samples` above one the model drafts that many times, `concurrency` at
    once, and `agree_bindings` keeps, per fact, the binding the drafts agree on. For a vocabulary (which needs
    examples) that settles each named fact. For a policy, one draft can miss whole records the policy speaks of (an
    invoice, a member's role) that another draft reads: every fact a draft found that passes the checks is kept, a
    fact two drafts wrote with the same binding under different names once, and the report says how many drafts
    proposed each (`agreement`). `needed` asks only for the facts one sentence of the policy still lacks (`packet`).
    """
    tools = list(tools)
    if samples == 1:
        return _draft_once(transport, tools, state_schema, session_fields, vocabulary, policy, examples, max_tokens,
                           retries, needed)
    if vocabulary is not None and examples is None:
        raise ValueError("Several samples of a vocabulary need examples to compare the drafts on")
    def draft(_: int) -> tuple[Bindings | None, dict[str, Any]] | ProviderRefusal:
        try:
            return _draft_once(transport, tools, state_schema, session_fields, vocabulary, policy, examples, max_tokens,
                               retries, needed)
        except ProviderRefusal as error:  # a lost draft leaves the others
            return error

    with ThreadPoolExecutor(max_workers=max(1, min(samples, concurrency))) as pool:
        answered = list(pool.map(draft, range(samples)))
    results = [result for result in answered if not isinstance(result, ProviderRefusal)]
    if not results:
        raise next(result for result in answered if isinstance(result, ProviderRefusal))
    drafts = [bindings for bindings, _ in results if bindings is not None]
    reports = [report for _, report in results]
    usage = {key: sum(report["usage"][key] for report in reports) for key in ("tokens", "cost_microusd")}
    rows = list(examples()) if examples is not None else []
    chosen, agreement = agree_bindings(drafts, rows)
    if chosen is not None and vocabulary is None:
        chosen, written = _distinct(chosen, drafts)
        agreement = {name: {**agreement[name], "drafts": written[name]} for name in chosen.facts}
    kept = sorted(chosen.facts) if chosen else []
    checked = check_bindings(chosen, rows) if chosen and rows else {}
    if vocabulary is not None:
        rejected = {name: "no draft gave a binding that passed" for name in vocabulary if name not in kept}
    else:
        rejected = {name: why for report in reversed(reports) for name, why in report["rejected"].items()
                    if name not in kept}
    return chosen, {"accepted": kept, "rejected": rejected,
                    "incomplete": {name: _partial(row) for name, row in checked.items() if row["never_for"]},
                    "rounds": sum(report["rounds"] for report in reports), "usage": usage, "samples": len(results),
                    "agreement": agreement}


def _reading(binding: Binding) -> str:
    return json.dumps([binding.type, binding.source], sort_keys=True)


def _distinct(bindings: Bindings, drafts: Sequence[Bindings]) -> tuple[Bindings, dict[str, int]]:
    """The facts with each reading once, and how many `drafts` wrote each, under any name.

    Drafts write the same reading (type and expression) under different names, for different tools, one marking it
    a prerequisite and another not. It is one fact: under the name most drafts gave it (the earliest on a tie), for
    every tool any of them names (every tool when one names none), a prerequisite when any marks it, listing every
    value any lists. Shown once per name, it would be kept or dropped once per name, and the compile would see two
    names for one thing, one of them perhaps not a prerequisite the conversation can meet."""
    groups: dict[str, list[str]] = {}
    for name, binding in bindings.facts.items():
        groups.setdefault(_reading(binding), []).append(name)
    every: dict[str, list[Binding]] = {}
    for draft in [bindings, *drafts]:
        for binding in draft.facts.values():
            every.setdefault(_reading(binding), []).append(binding)
    written = [{_reading(binding) for binding in draft.facts.values()} for draft in drafts]
    kept: dict[str, Binding] = {}
    counts: dict[str, int] = {}
    for reading, names in groups.items():
        named = {name: sum(name in draft.facts for draft in drafts) for name in names}
        name = max(names, key=lambda candidate: (named[candidate], -names.index(candidate)))
        same = every[reading]
        tools = (None if any(binding.tools is None for binding in same)
                 else list(dict.fromkeys(tool for binding in same for tool in binding.tools or [])))
        values = list(dict.fromkeys(value for binding in same for value in binding.values or []))[:64] or None
        kept[name] = bindings.facts[name].model_copy(update={
            "tools": tools, "values": values, "prerequisite": any(binding.prerequisite for binding in same)})
        counts[name] = max(sum(reading in found for found in written), named[name])
    return Bindings(facts=kept), counts


def agree_bindings(candidates: Sequence[Bindings], examples: Sequence[Mapping[str, Any]]) -> tuple[Bindings | None, dict[str, Any]]:
    """Per fact, the candidate binding that computes what the majority of the candidates compute.

    Every candidate for a fact is run on every example. The value most candidates give for an example (unknown
    counts as a value) is the reference there, and the binding kept is the one that matches the reference on the
    most examples; the earliest wins a tie. The report gives, per fact, which draft it came from, each candidate's
    share of examples matching the reference, and on how many examples the candidates differed: a fact with
    differences is one a person should look at first.
    """
    unknown = object()
    kept: dict[str, Binding] = {}
    report: dict[str, Any] = {}
    for name in dict.fromkeys(name for bindings in candidates for name in bindings.facts):
        proposed = [(index, bindings.facts[name]) for index, bindings in enumerate(candidates) if name in bindings.facts]
        rows = []
        for _, binding in proposed:
            one = Bindings(facts={name: binding})
            rows.append([one.compute(example["tool"], example.get("arguments") or {}, example.get("state"),
                                     example.get("session")).get(name, unknown) for example in examples])
        reference = [Counter(map(_key, column)).most_common(1)[0][0] for column in zip(*rows)] if examples else []
        matches = [sum(_key(value) == wanted for value, wanted in zip(row, reference)) for row in rows]
        best = max(range(len(proposed)), key=lambda position: (matches[position], -position))
        kept[name] = proposed[best][1]
        report[name] = {"from_draft": proposed[best][0], "drafts": len(proposed),
                        "agreement": [round(count / len(examples), 4) if examples else 1.0 for count in matches],
                        "examples_differing": sum(len(set(map(_key, column))) > 1 for column in zip(*rows))}
    return (Bindings(facts=kept) if kept else None), report


def _key(value: Any) -> str:
    return "unknown" if type(value) is object else f"{type(value).__name__}:{value!r}"


def _draft_once(transport: Any, tools: list[Mapping[str, Any]], state_schema: Any, session_fields: Mapping[str, str],
                vocabulary: Mapping[str, tuple[Any, ...]] | None, policy: str | None,
                examples: Callable[[], Iterable[Mapping[str, Any]]] | None, max_tokens: int,
                retries: int, needed: Mapping[str, Any] | None = None) -> tuple[Bindings | None, dict[str, Any]]:
    request = packet(tools, state_schema, session_fields, vocabulary, policy, needed)
    given = argument_bindings(tools)[1] if policy is not None else None
    kept: dict[str, Binding] = {}
    dropped: dict[str, str] = {}
    incomplete: dict[str, str] = {}
    resolved: dict[str, int] = {}
    usage = {"tokens": 0, "cost_microusd": 0}
    rounds = 0
    for attempt in range(retries + 1):
        try:
            raw, spent = transport.send(request, max_tokens)
        except ProviderRefusal:
            if not attempt:
                raise
            break  # the second answer was lost: what the first one got right stands
        rounds += 1
        usage = {key: usage[key] + spent[key] for key in usage}
        accepted, rejected, partial, counts = _accept(raw, vocabulary, examples, given,
                                                      session_fields if policy is not None else None)
        for name, binding in accepted.items():
            if name not in kept or counts.get(name, 0) > resolved.get(name, 0):  # a second answer must resolve more often
                kept[name] = binding
                resolved[name] = counts.get(name, 0)
                incomplete.pop(name, None)
                if name in partial:
                    incomplete[name] = partial[name]
        rejected = {name: dropped[name] if reason == "left out" and name in dropped else reason
                    for name, reason in rejected.items()}
        dropped = {name: reason for name, reason in {**dropped, **rejected}.items() if name not in kept}
        if not (dropped or incomplete) or attempt == retries:
            break
        request = {**request, "context": {**request["context"], "feedback": {
            "accepted": sorted(set(kept) - set(incomplete)), "rejected": dict(dropped), "incomplete": dict(incomplete),
            "instruction": "Return only the rejected facts, corrected, and the incomplete facts, extended. Leave out "
                           "any that this language cannot express."}}}
    return (Bindings(facts=kept) if kept else None), {"accepted": sorted(kept), "rejected": dropped,
                                                      "incomplete": incomplete, "rounds": rounds, "usage": usage}
