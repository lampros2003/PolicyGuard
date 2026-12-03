"""Facts as data: where each fact of a vocabulary comes from, without host code per fact.

Most facts a policy needs are one of two things: an argument of the proposed call (the refund amount, the cancellation
reason), or a value looked up in the system's own state by one of those arguments (the status of the order being
changed). Both can be declared instead of programmed:

- `domain_from_tools` derives the argument facts straight from the tool schemas an agent already has.
- A binding declares any other fact as a small expression over `args` (the proposed call), `state` (what the host
  trusts: its database, its records) and `session` (what the host established about this conversation). The
  operators are arg, session, state, const, get (field, key or index), len, count, sum, scale, first (the first
  operand that resolves), in, eq/ne/lt/le/gt/ge, all, any and not. The language only reads: it has no assignment,
  no calls and no loops. A model can draft bindings and
  `check_bindings` runs them against real examples before anyone relies on them.

A binding that cannot be resolved yields no value: the fact is then unknown, and an unknown fact never allows.
"""

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from .models import Identifier, ShortText, StrictModel, register_domain

MISSING: Any = object()
COMPARISONS = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "lt": lambda a, b: a < b,
               "le": lambda a, b: a <= b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b}
OPERATORS = {"arg", "session", "state", "const", "get", "len", "in", "all", "any", "not", "scale", "count", "sum", "first",
             "history", "confirmed", *COMPARISONS}
CONVERSATION = {"session", "confirmed"}  # what can still change while the agent talks with the user
MAX_DEPTH, MAX_NODES = 12, 64


class Binding(StrictModel):
    """One fact: its type and meaning (what the compiler reads) and the expression that computes it."""

    type: Literal["bool", "int", "str"]
    meaning: ShortText
    source: Annotated[dict[str, Any], Field(alias="from")]
    values: Annotated[list[str], Field(min_length=1, max_length=64)] | None = None
    tools: Annotated[list[Identifier], Field(min_length=1, max_length=64)] | None = None
    prerequisite: bool = False

    model_config = {**StrictModel.model_config, "populate_by_name": True}

    @model_validator(mode="after")
    def well_formed(self) -> "Binding":
        if self.values is not None and self.type != "str":
            raise ValueError("Only a text fact lists its values")
        _check_expression(self.source)
        if self.prerequisite and (self.type != "bool" or not operators(self.source) & CONVERSATION):
            raise ValueError("A prerequisite is a yes/no fact the conversation can still make true: a bool that reads a "
                             'session field or {"confirmed": "call"}. A fact read only from the arguments, the state or '
                             'the log of earlier calls is not one; drop "prerequisite" from it')
        return self


class Bindings(StrictModel):
    facts: Annotated[dict[Identifier, Binding], Field(min_length=1, max_length=256)]
    provenance: ShortText | None = None

    @classmethod
    def load(cls, path: str | Path) -> "Bindings":
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))

    def merged(self, other: "Bindings") -> "Bindings":
        clash = sorted(set(self.facts) & set(other.facts))
        if clash:
            raise ValueError(f"Facts bound twice: {', '.join(clash)}")
        return Bindings(facts={**self.facts, **other.facts})

    def vocabulary(self) -> dict[str, tuple[Any, ...]]:
        """The facts in the form `register_domain` takes."""
        return {name: (binding.type, binding.meaning, binding.values) if binding.values else (binding.type, binding.meaning)
                for name, binding in self.facts.items()}

    def prerequisites(self) -> list[str]:
        """The facts marked as prerequisites, in the form `register_domain` takes."""
        return sorted(name for name, binding in self.facts.items() if binding.prerequisite)

    def fact_tools(self) -> dict[str, list[str]]:
        """The facts only some tools' calls carry, in the form `register_domain` takes."""
        return {name: list(binding.tools) for name, binding in self.facts.items() if binding.tools is not None}

    def compute(self, tool: str, arguments: Mapping[str, Any], state: Any = None,
                session: Mapping[str, Any] | None = None, history: Any = None) -> dict[str, Any]:
        """The facts for one proposed call. A fact that does not resolve to its declared type is left out (unknown).
        `history` is the guard's log of the calls that ran (`Journal`); without it a fact about earlier calls is
        unknown."""
        scope = {"tool": tool, "args": arguments, "state": state, "session": {} if session is None else session,
                 "history": history}
        facts: dict[str, Any] = {}
        for name, binding in self.facts.items():
            if binding.tools is not None and tool not in binding.tools:
                continue
            value = _typed(evaluate(binding.source, scope), binding.type)
            if value is not MISSING:
                facts[name] = value
        return facts


def operators(node: Any) -> set[str]:
    """The operators a well-formed binding expression uses, at any depth."""
    if isinstance(node, list):
        return {found for item in node for found in operators(item)}
    if not isinstance(node, dict):
        return set()
    operator = next(key for key in node if key in OPERATORS)
    return {operator, *operators(node[operator]), *operators(node.get("key")), *operators(node.get("is"))}


def _check_expression(node: Any, depth: int = 1, count: list[int] | None = None) -> None:
    count = [0] if count is None else count
    count[0] += 1
    if depth > MAX_DEPTH or count[0] > MAX_NODES:
        raise ValueError(f"A binding has at most {MAX_NODES} nodes and depth {MAX_DEPTH}")
    if not isinstance(node, dict) or not node:
        raise ValueError(f"A binding node is an object with one operator, got {node!r}")
    operator = next((key for key in node if key in OPERATORS), None)
    if operator is None:
        raise ValueError(f"Unknown binding operator in {sorted(node)}; use one of {sorted(OPERATORS)}")
    extra = set(node) - {operator} - {"get": {"key"}, "scale": {"by"}, "count": {"where", "is"},
                                      "sum": {"field"}, "history": {"same", "hours"}}.get(operator, set())
    if extra:
        raise ValueError(f"Unexpected keys {sorted(extra)} beside '{operator}'")
    value = node[operator]
    if operator in {"arg", "session", "state"}:
        if not isinstance(value, str) or not value:
            raise ValueError(f"'{operator}' names a field")
    elif operator == "history":
        # {"history": "<tool>", "same": ["<argument>", ...], "hours": 24}: how many calls of that tool have run with
        # the same values of those arguments as this call, in the last so many hours (no hours: ever).
        same, hours = node.get("same", []), node.get("hours")
        if not isinstance(value, str) or not value:
            raise ValueError("'history' names the tool whose earlier calls are counted")
        if not isinstance(same, list) or not all(isinstance(name, str) and name for name in same):
            raise ValueError("'same' lists the arguments an earlier call shares with this one")
        if hours is not None and (type(hours) not in (int, float) or hours <= 0):
            raise ValueError("'hours' is a positive number")
    elif operator == "confirmed":
        # {"confirmed": "call"}: whether the user confirmed exactly this call (this tool with these arguments).
        if value != "call":
            raise ValueError("'confirmed' takes \"call\": the user's confirmation of exactly this call")
    elif operator == "const":
        if type(value) not in (bool, int, str):
            raise ValueError("'const' is a bool, an int or a text")
    elif operator in {"get", "len", "not", "scale", "count", "sum"}:
        _check_expression(value, depth + 1, count)
        if operator == "sum" and not isinstance(node.get("field"), str):
            raise ValueError("'sum' needs a 'field' to add up over the items")
        if operator == "get":
            if "key" not in node:
                raise ValueError("'get' needs a 'key'")
            if isinstance(node["key"], dict):
                _check_expression(node["key"], depth + 1, count)
            elif type(node["key"]) not in (str, int):
                raise ValueError("'key' is a field name, an index or an expression")
        if operator == "scale" and type(node.get("by")) is not int:
            raise ValueError("'scale' needs an integer 'by'")
        if operator == "count" and ("where" in node) != ("is" in node):
            raise ValueError("'count' takes 'where' (a field name) together with 'is' (the value to match)")
        if operator == "count" and "where" in node:
            if not isinstance(node["where"], str):
                raise ValueError("'where' names a field of each item")
            _check_expression(node["is"], depth + 1, count)
    else:
        if not isinstance(value, list) or (operator in COMPARISONS or operator == "in") and len(value) != 2 or not value:
            raise ValueError(f"'{operator}' takes a list of operands" + (" (two)" if operator not in {"all", "any", "first"} else ""))
        for operand in value:
            _check_expression(operand, depth + 1, count)


def _field(container: Any, key: Any) -> Any:
    if container is MISSING or container is None or key is MISSING or key is None:
        return MISSING
    if isinstance(container, Mapping):
        return container.get(key, container.get(str(key), MISSING)) if not isinstance(key, bool) else MISSING
    if isinstance(container, Sequence) and not isinstance(container, (str, bytes)):
        return container[key] if type(key) is int and -len(container) <= key < len(container) else MISSING
    if isinstance(key, str) and not key.startswith("_"):
        data = getattr(container, "__dict__", None)
        if isinstance(data, dict) and key in data:
            return data[key]
        fields = getattr(type(container), "model_fields", None)
        if isinstance(fields, dict) and key in fields:
            return getattr(container, key, MISSING)
    return MISSING


def _plain(value: Any) -> Any:
    """Enumerations compare and report as their value."""
    return getattr(value, "value", value) if hasattr(type(value), "__members__") else value


def evaluate(node: Mapping[str, Any], scope: Mapping[str, Any]) -> Any:
    """The value of a binding expression, or MISSING when any part of it does not resolve. Never raises."""
    try:
        return _evaluate(node, scope)
    except (TypeError, ValueError, KeyError, IndexError, AttributeError, OverflowError, RecursionError):
        return MISSING


def _evaluate(node: Mapping[str, Any], scope: Mapping[str, Any]) -> Any:
    operator = next(key for key in node if key in OPERATORS)
    value = node[operator]
    if operator == "arg":
        return _plain(_field(scope["args"], value))
    if operator == "session":
        return _plain(_field(scope["session"], value))
    if operator == "state":
        return _field(scope["state"], value)
    if operator == "const":
        return value
    if operator == "history":
        if scope.get("history") is None:
            return MISSING
        same = {name: _plain(_field(scope["args"], name)) for name in node.get("same", [])}
        return MISSING if MISSING in same.values() else scope["history"].count(value, same, node.get("hours"))
    if operator == "confirmed":
        confirmed = getattr(scope["session"], "confirmed", None)
        return confirmed(scope["tool"], scope["args"]) if callable(confirmed) else MISSING
    if operator == "get":
        key = _evaluate(node["key"], scope) if isinstance(node["key"], dict) else node["key"]
        return _plain(_field(_evaluate(value, scope), key))
    if operator == "len":
        container = _evaluate(value, scope)
        return len(container) if isinstance(container, (Mapping, Sequence)) and not isinstance(container, (str, bytes)) else MISSING
    if operator == "count":
        container = _evaluate(value, scope)
        if isinstance(container, Mapping):
            container = list(container.values())
        if not isinstance(container, Sequence) or isinstance(container, (str, bytes)):
            return MISSING
        if "where" not in node:
            return len(container)
        wanted = _evaluate(node["is"], scope)
        return MISSING if wanted is MISSING else sum(_plain(_field(item, node["where"])) == wanted for item in container)
    if operator == "sum":
        container = _evaluate(value, scope)
        if isinstance(container, Mapping):
            container = list(container.values())
        if not isinstance(container, Sequence) or isinstance(container, (str, bytes)):
            return MISSING
        numbers = [_field(item, node["field"]) for item in container]
        return sum(numbers) if all(type(number) in (int, float) for number in numbers) else MISSING
    if operator == "first":
        return next((found for found in (_evaluate(operand, scope) for operand in value) if found is not MISSING), MISSING)
    if operator == "scale":
        number = _evaluate(value, scope)
        return round(number * node["by"]) if type(number) in (int, float) else MISSING
    if operator == "not":
        inner = _evaluate(value, scope)
        return (not inner) if type(inner) is bool else MISSING
    operands = [_evaluate(operand, scope) for operand in value]
    if operator in {"all", "any"}:
        decisive = operator == "any"
        if any(operand is decisive for operand in operands):
            return decisive
        return MISSING if any(type(operand) is not bool for operand in operands) else not decisive
    left, right = operands
    if left is MISSING or right is MISSING:
        return MISSING
    if operator == "in":
        if isinstance(right, Mapping) or (isinstance(right, Sequence) and not isinstance(right, (str, bytes))):
            return left in right
        return MISSING
    if operator not in {"eq", "ne"} and (type(left) not in (int, float) or type(right) not in (int, float)):
        return MISSING
    return bool(COMPARISONS[operator](left, right))


def _typed(value: Any, kind: str) -> Any:
    if value is MISSING or value is None:
        return MISSING
    if kind == "int" and type(value) is float and value.is_integer():
        return int(value)
    return value if type(value).__name__ == kind else MISSING


def _properties(schema: Any) -> dict[str, Any]:
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    return dict(properties) if isinstance(properties, Mapping) else {}


def _kind(schema: Any) -> str | None:
    kind = schema.get("type") if isinstance(schema, Mapping) else None
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), None)
    if kind is None and isinstance(schema, Mapping) and isinstance(schema.get("anyOf"), list):
        return next((found for found in map(_kind, schema["anyOf"]) if found and found != "null"), None)
    return kind if isinstance(kind, str) else None


def argument_bindings(tools: Iterable[Mapping[str, Any]]) -> tuple[dict[str, str], Bindings]:
    """Tool descriptions and one binding per scalar argument, read off function-calling tool schemas.

    Each tool is {"name", "description", "parameters": JSON Schema}, bare or wrapped as {"type": "function",
    "function": {...}}. An integer, boolean or text argument becomes a fact named after it; a number becomes
    `<name>_x100` (hundredths, the rule language has integers only); a list becomes `<name>.count`. An argument that
    different tools declare with different types gets one fact per tool, named `<tool>.<name>`.
    """
    described: dict[str, str] = {}
    found: dict[str, list[tuple[str, str, dict[str, Any], list[str] | None, str]]] = {}
    for tool in tools:
        spec = tool.get("function", tool) if isinstance(tool, Mapping) else {}
        name = spec.get("name")
        if not isinstance(name, str):
            raise ValueError("Every tool needs a name")
        described[name] = str(spec.get("description") or f"The {name} tool.")[:2000]
        for argument, schema in _properties(spec.get("parameters")).items():
            kind, text = _kind(schema), str(schema.get("description") or f"The {argument} argument of the call.")
            entry: tuple[str, str, dict[str, Any], list[str] | None, str]
            if kind == "integer":
                entry = (argument, "int", {"arg": argument}, None, text)
            elif kind == "boolean":
                entry = (argument, "bool", {"arg": argument}, None, text)
            elif kind == "string":
                enum = schema.get("enum")
                values = [value for value in enum if isinstance(value, str)] if isinstance(enum, list) else None
                entry = (argument, "str", {"arg": argument}, values or None, text)
            elif kind == "number":
                entry = (f"{argument}_x100", "int", {"scale": {"arg": argument}, "by": 100}, None, f"{text} In hundredths.")
            elif kind == "array":
                entry = (f"{argument}.count", "int", {"len": {"arg": argument}}, None, f"How many items the call gives in {argument}.")
            else:
                continue
            found.setdefault(entry[0], []).append((name, entry[1], entry[2], entry[3], entry[4]))
    facts: dict[str, Binding] = {}
    for fact, uses in found.items():
        shared = len({(kind, tuple(values or ())) for _, kind, _, values, _ in uses}) == 1
        for owner, kind, source, values, text in uses:
            name = fact if shared else f"{owner}.{fact}"
            if name in facts:
                facts[name] = facts[name].model_copy(update={"tools": [*(facts[name].tools or []), owner]})
            else:
                facts[name] = Binding.model_validate({"type": kind, "meaning": text[:2000], "from": source,
                                                      "values": values, "tools": [owner]})
    return described, Bindings(facts=facts)


def domain_from_tools(name: str, tools: Iterable[Mapping[str, Any]], more: Bindings | None = None) -> Bindings:
    """Register a vocabulary derived from tool schemas (plus any further bindings) and return its bindings.

    With this a policy over what a call asks for needs no host code at all: compile the policy for the domain, then
    let `Guard.decide_call` compute the facts from the proposed arguments.

    The bindings marked `"prerequisite": true` are the vocabulary's prerequisites, and its refusals always get the
    kind their cause calls for: REQUIRE for a call that only waits for a prerequisite, BLOCK for every other one
    (every one, when none is marked).
    """
    described, bindings = argument_bindings(tools)
    if more is not None:
        bindings = bindings.merged(more)
    register_domain(name, bindings.vocabulary(), described, fact_tools=bindings.fact_tools(),
                    prerequisites=bindings.prerequisites())
    return bindings


def load_vocabulary(path: str | Path) -> tuple[str, Bindings | None]:
    """Register the vocabulary in a JSON file; return its name and, when it is made from tool schemas, its bindings.

    Either {"name", "facts": {name: [type, meaning] or [type, meaning, values]}, "tools": {name: text}} with an
    optional "fact_tools": {fact: [the tools whose calls carry it]} for facts that not every call has and an optional
    "prerequisites": [the yes/no facts the agent or user can still make true in the conversation], or
    {"name", "tool_schemas": [function-calling tool schemas], "bindings": {"facts": {...}} (optional)}: then every
    scalar argument of every tool is a fact, plus the bound ones, and the bindings compute them for a call; a bound
    fact with "prerequisite": true is one of the vocabulary's prerequisites.
    """
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(spec, dict) or "name" not in spec:
        raise ValueError("A domain file needs a name")
    if "tool_schemas" in spec:
        if set(spec) - {"name", "tool_schemas", "bindings"}:
            raise ValueError("With tool_schemas a domain file holds name, tool_schemas and optionally bindings")
        more = Bindings.model_validate(spec["bindings"]) if spec.get("bindings") else None
        return spec["name"], domain_from_tools(spec["name"], spec["tool_schemas"], more)
    if set(spec) - {"name", "facts", "tools", "platform_constraints", "fact_tools", "prerequisites"}:
        raise ValueError("A domain file holds name, facts, tools and optionally platform_constraints, fact_tools "
                         "and prerequisites")
    register_domain(spec["name"], {fact: tuple(described) for fact, described in spec["facts"].items()},
                    spec["tools"], spec.get("platform_constraints"), spec.get("fact_tools"), spec.get("prerequisites"))
    return spec["name"], None


class _Fresh(dict[str, Any]):
    """The session and the log of an example: what it holds, no confirmation and no earlier call."""

    def confirmed(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        return False

    def count(self, tool: str, same: Mapping[str, Any], hours: float | None = None) -> int:
        return 0


def check_bindings(bindings: Bindings, examples: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Run every binding on real examples ({"tool", "arguments", "state", "session"}) and report per fact how often
    it resolved (overall and per tool), the values seen, and whether it ever resolved at all. A binding that never
    resolves on realistic examples is wrong or unreachable; one that resolves for some tools and never for others
    (`never_for`) is worth a look, since the fact is then unknown for every call of those tools.

    Each example is the first call of a fresh conversation: no call ran before it (a `history` count is 0) and the
    user confirmed nothing (`confirmed` is false), unless its session answers `confirmed` itself. So a binding over
    the guard's own log or the user's confirmations is checked like any other: it resolves when the arguments it
    names exist."""
    report: dict[str, dict[str, Any]] = {name: {"applicable": 0, "resolved": 0, "values": set(), "by_tool": {}}
                                         for name in bindings.facts}
    for example in examples:
        tool = example["tool"]
        session = example.get("session")
        if not callable(getattr(session, "confirmed", None)):
            session = _Fresh(session or {})
        facts = bindings.compute(tool, example.get("arguments") or {}, example.get("state"), session, history=_Fresh({}))
        for name, binding in bindings.facts.items():
            if binding.tools is None or tool in binding.tools:
                row = report[name]
                row["applicable"] += 1
                counts = row["by_tool"].setdefault(tool, [0, 0])
                counts[1] += 1
                if name in facts:
                    row["resolved"] += 1
                    counts[0] += 1
                    if len(row["values"]) < 12:
                        row["values"].add(facts[name])
    for name, row in report.items():
        row["values"] = sorted(row["values"], key=repr)
        row["ok"] = row["resolved"] > 0
        row["never_for"] = sorted(tool for tool, (resolved, _) in row["by_tool"].items() if not resolved and row["resolved"])
        listed = bindings.facts[name].values
        row["outside_values"] = sorted(value for value in row["values"] if listed and value not in listed)
    return report
