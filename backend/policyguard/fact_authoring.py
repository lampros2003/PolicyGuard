"""Draft fact bindings with a model, then keep only what survives checking.

The model reads the tool schemas, a description of the host's state and either a vocabulary to bind or the policy
text to propose a vocabulary for. Its output is data in the binding language of `facts.py`. Nothing it writes is
trusted: every binding is parsed, run on real examples, and dropped when it is malformed, has the wrong type, or
never resolves. The model gets the rejections back once. Drafting several times and keeping, per fact, the binding
that computes what the majority computes removes the bindings that are wrong by accident, and names the facts the
drafts disagreed on. A person reviews what remains, as with rules.
"""

import json
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from .facts import COMPARISONS, Binding, Bindings, check_bindings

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
  {"const": value}                        a literal bool, int or string
  {"get": X, "key": K}                    a field, map entry or list item of X; K is a name, an index, or an expression
  {"len": X}                              number of items in a list or map
  {"count": X, "where": "field", "is": V} number of items of X whose field equals V (omit where/is to count all)
  {"sum": X, "field": "name"}             sum of a numeric field over the items of X
  {"scale": X, "by": 100}                 a number times an integer, rounded: use it to turn money or decimals into
                                          an int (there are no floats: an int fact holds cents or hundredths)
  {"first": [X, Y, ...]}                  the first operand that resolves (for a fact found differently per tool)
  {"eq"|"ne"|"lt"|"le"|"gt"|"ge": [X, Y]} comparison, gives a bool
  {"in": [X, Y]}                          X is an item of list Y or a key of map Y
  {"all"|"any": [X, ...]}, {"not": X}     over bools
Nest `get` to walk into the state. Two examples, for a state with a map `orders` from order id to a record:
  the status of the order the call names:
    {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "status"}
  whether the call's payment method is the first entry of that order's payment history:
    {"eq": [{"arg": "payment_method_id"},
            {"get": {"get": {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "payment_history"},
                     "key": 0}, "key": "payment_method_id"}]}
There is no arithmetic besides sum and scale, no loops and no function calls. If part of an expression does not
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


def packet(tools: Iterable[Mapping[str, Any]], state_schema: Any, session_fields: Mapping[str, str],
           vocabulary: Mapping[str, tuple[Any, ...]] | None = None, policy: str | None = None) -> dict[str, Any]:
    if (vocabulary is None) == (policy is None):
        raise ValueError("Give either the vocabulary to bind or the policy to propose facts for")
    context: dict[str, Any] = {"tools": [tool.get("function", tool) for tool in tools], "state_schema": state_schema,
                               "session_fields": dict(session_fields)}
    if vocabulary is not None:
        context["vocabulary"] = {name: {"type": described[0], "meaning": described[1]} for name, described in vocabulary.items()}
    else:
        context["policy"] = policy
    return {"instructions": INSTRUCTIONS.strip(), "context": context,
            "output_schema": {"type": "object", "required": ["facts"], "properties": {"facts": {"type": "object"}}}}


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
    return node


def _accept(raw: str, vocabulary: Mapping[str, tuple[Any, ...]] | None,
            examples: Callable[[], Iterable[Mapping[str, Any]]] | None,
            ) -> tuple[dict[str, Binding], dict[str, str], dict[str, str], dict[str, int]]:
    """The bindings that parse, have the requested type and resolve on the examples; why each other one was dropped;
    what is incomplete about a kept one (tools it never resolves for); and on how many examples each kept one resolved."""
    try:
        proposed = json.loads(raw)["facts"]
        if not isinstance(proposed, dict):
            raise ValueError("facts must be an object")
    except (ValueError, KeyError, TypeError) as exc:
        return {}, {"(output)": f"not a JSON object with facts: {exc}"[:300]}, {}, {}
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
        kept[name] = binding
    if kept and examples is not None:
        report = check_bindings(Bindings(facts=kept), list(examples()))
        for name, row in report.items():
            resolved[name] = row["resolved"]
            if row["applicable"] and not row["resolved"]:
                dropped[name] = (f"never resolved on {row['applicable']} real calls: a field, key or argument it reads "
                                 "does not exist as written, or its type differs from the declared one")
                del kept[name]
            elif row["outside_values"]:
                dropped[name] = f"real calls gave values outside its listed values: {row['outside_values'][:6]}"
                del kept[name]
            elif row["never_for"]:
                incomplete[name] = _partial(row)
    for name in vocabulary or {}:
        if name not in kept and name not in dropped:
            dropped[name] = "left out"
    return kept, dropped, incomplete, resolved


def _partial(row: Mapping[str, Any]) -> str:
    return (f"resolved on {row['resolved']} of {row['applicable']} real calls and never for {', '.join(row['never_for'])}: "
            "those tools name the argument differently or reach the record another way. Cover them with "
            '{"first": [...]}, one operand per way, or set `tools` to the tools the fact is meant for')


def draft_bindings(transport: Any, tools: Iterable[Mapping[str, Any]], state_schema: Any, session_fields: Mapping[str, str],
                   vocabulary: Mapping[str, tuple[Any, ...]] | None = None, policy: str | None = None,
                   examples: Callable[[], Iterable[Mapping[str, Any]]] | None = None, max_tokens: int = 8000,
                   retries: int = 1, samples: int = 1) -> tuple[Bindings | None, dict[str, Any]]:
    """Ask the model for bindings and return those that pass every check, with a report of the rest.

    `examples` is a function giving real calls ({"tool", "arguments", "state", "session"}); with it, a binding that
    never resolves is rejected. The model is told once what was rejected and may answer again; its accepted
    bindings from both rounds are kept. With `samples` above one (it needs a vocabulary and examples) the model
    drafts that many times and `agree_bindings` keeps, per fact, the binding the drafts agree on.
    """
    tools = list(tools)
    if samples == 1:
        return _draft_once(transport, tools, state_schema, session_fields, vocabulary, policy, examples, max_tokens, retries)
    if vocabulary is None or examples is None:
        raise ValueError("Several samples need a vocabulary to bind and examples to compare the drafts on")
    drafts, reports = [], []
    for _ in range(samples):
        bindings, report = _draft_once(transport, tools, state_schema, session_fields, vocabulary, None, examples,
                                       max_tokens, retries)
        reports.append(report)
        if bindings is not None:
            drafts.append(bindings)
    usage = {key: sum(report["usage"][key] for report in reports) for key in ("tokens", "cost_microusd")}
    rows = list(examples())
    chosen, agreement = agree_bindings(drafts, rows)
    kept = sorted(chosen.facts) if chosen else []
    checked = check_bindings(chosen, rows) if chosen else {}
    return chosen, {"accepted": kept, "rejected": {name: "no draft gave a binding that passed" for name in vocabulary
                                                   if name not in kept},
                    "incomplete": {name: _partial(row) for name, row in checked.items() if row["never_for"]},
                    "rounds": sum(report["rounds"] for report in reports), "usage": usage, "samples": samples,
                    "agreement": agreement}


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
                retries: int) -> tuple[Bindings | None, dict[str, Any]]:
    request = packet(tools, state_schema, session_fields, vocabulary, policy)
    kept: dict[str, Binding] = {}
    dropped: dict[str, str] = {}
    incomplete: dict[str, str] = {}
    resolved: dict[str, int] = {}
    usage = {"tokens": 0, "cost_microusd": 0}
    rounds = 0
    for attempt in range(retries + 1):
        raw, spent = transport.send(request, max_tokens)
        rounds += 1
        usage = {key: usage[key] + spent[key] for key in usage}
        accepted, rejected, partial, counts = _accept(raw, vocabulary, examples)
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
