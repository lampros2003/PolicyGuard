"""Facts as data: where each fact of a vocabulary comes from, without host code per fact.

Most facts a policy needs are one of two things: an argument of the proposed call (the refund amount, the cancellation
reason), or a value looked up in the system's own state by one of those arguments (the status of the order being
changed). Both can be declared instead of programmed:

- `domain_from_tools` derives the argument facts straight from the tool schemas an agent already has.
- A binding declares any other fact as a small expression over `args` (the proposed call), `state` (what the host
  trusts: its database, its records) and `session` (what the host established about this conversation).

The operators:
- reading: arg, session, state, tool (the name of the tool called), const (a bool, an int, a text or a list of them),
  get (field, key or index), var (a name bound by map, filter, let or the file's `define`);
- texts: text (a text, or a number written as text: an id that may come as a number), lower (a text in lower case),
  split (the parts of a text between runs of white space, or between the separator given as `on`), join (the texts of
  a list one after another, with the separator given as `with` between them);
- lists: len, count, sum, first (the first operand that resolves), list, zip (lists side by side, as pairs), map (a value
  per item), filter (the items a condition holds for), distinct (the items without repeats, in a fixed order);
- numbers: scale, add, sub, max, min, duration (whole minutes, hours, days, weekdays or years from one date or time to
  another, for instance to a "now" the session holds);
- conditions: in, eq/ne/lt/le/gt/ge, all, any, not, if (one value or another by a condition), let (names for values an
  expression uses more than once);
- the guard and the conversation: history (earlier calls in the guard's log: `same` names the arguments they share with
  this call, `with` the argument values they held, such as a message's kind), confirmed (the user's yes to exactly this
  call), mentioned (whether the user wrote a value; `as` says how it may be written: "word", the default, a whole word
  or number of one message; "text", anywhere in their words, such as an email address; "digits", its digits among the
  digits they wrote, such as a phone number however it is punctuated; "date", a date in one of its usual spellings),
  stated (which of several declared categories the user's latest matching message falls in).

A set of bindings may also `define` named expressions that several facts read with {"var": name}: the reservation a call
acts on, the order lines an exchange replaces. Each is computed at most once per call, when a fact first reads it, and
may read the names defined before it.

The language only reads: it has no assignment and no calls. An expression has at most 64 operators and depth 12, and
one evaluation takes at most a fixed number of steps, however long the lists it walks. A model can draft bindings and
`check_bindings` runs them against real examples before anyone relies on them.

A binding that cannot be resolved yields no value: the fact is then unknown, and an unknown fact never allows.
"""

import copy
import json
import re
from collections import ChainMap
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from .conversation import MENTIONED_AS, Conversation, phrase_pattern
from .models import Identifier, ShortText, StrictModel, register_domain

MISSING: Any = object()
COMPARISONS = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "lt": lambda a, b: a < b,
               "le": lambda a, b: a <= b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b}
OPERATORS = {"arg", "session", "state", "const", "get", "len", "in", "all", "any", "not", "scale", "count", "sum", "first",
             "history", "confirmed", "var", "map", "filter", "let", "if", "list", "add", "sub", "max", "min", "distinct",
             "duration", "mentioned", "stated", "zip", "tool", "text", "lower", "split", "join", *COMPARISONS}
CONVERSATION = {"session", "confirmed", "mentioned", "stated"}  # what can still change while the agent talks with the user
MAX_DEPTH, MAX_NODES, MAX_STEPS = 12, 64, 200_000
NAMED = {"arg", "session", "state", "var"}  # read a field or a bound name
UNARY = {"get", "len", "not", "scale", "count", "sum", "map", "filter", "distinct", "mentioned", "if", "text", "lower",
         "split", "join"}
OPERANDS = {"in": (2, 2), "sub": (2, 2), "duration": (2, 2), "all": (1, 64), "any": (1, 64), "first": (1, 64),
            "list": (1, 64), "add": (2, 64), "max": (1, 64), "min": (1, 64), "zip": (2, 8),
            **{name: (2, 2) for name in COMPARISONS}}
BESIDE = {"get": {"key"}, "scale": {"by"}, "count": {"where", "is"}, "sum": {"field"}, "history": {"same", "with", "hours"},
          "map": {"as", "to"}, "filter": {"as", "where"}, "let": {"in"}, "if": {"then", "else"}, "duration": {"unit"},
          "mentioned": {"as"}, "split": {"on"}, "join": {"with"}}
UNITS: dict[str, int] = {"minutes": 60, "hours": 3600, "days": 86400, "weekdays": 0, "years": 0}
NAME = re.compile(r"[a-z_][a-z0-9_]{0,31}")


NOT_A_PREREQUISITE = (
    "A prerequisite is a yes/no fact the conversation can still make true: a bool that reads a session field, "
    '{"confirmed": "call"} or what the user said. A fact read only from the arguments, the state or the log of earlier '
    'calls is not one; drop "prerequisite" from it')


class _OverBudget(ValueError):
    """An evaluation took more steps than one is allowed."""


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
        _check_expression(self.source, bound=None)
        # a defined name it reads may read the conversation: the Bindings that define it check that case
        if self.prerequisite and (self.type != "bool" or not operators(self.source) & (CONVERSATION | {"var"})):
            raise ValueError(NOT_A_PREREQUISITE)
        return self


class Bindings(StrictModel):
    """The facts of a vocabulary and where each comes from. `define` names expressions the facts read with
    {"var": name}; each may read the names defined before it."""

    facts: Annotated[dict[Identifier, Binding], Field(min_length=1, max_length=256)]
    define: Annotated[dict[str, dict[str, Any]], Field(max_length=64)] | None = None
    provenance: ShortText | None = None

    @model_validator(mode="after")
    def names_resolve(self) -> "Bindings":
        names: frozenset[str] = frozenset()
        for name, expression in (self.define or {}).items():
            if not NAME.fullmatch(name):
                raise ValueError(f"A defined name is short, lower case and starts with a letter: {name!r}")
            _check_expression(expression, bound=names)
            names |= {name}
        for fact, binding in self.facts.items():
            try:
                _check_expression(binding.source, bound=names)
            except ValueError as error:
                raise ValueError(f"{fact}: {error}") from error
            if binding.prerequisite and not self.uses(fact) & CONVERSATION:
                raise ValueError(f"{fact}: {NOT_A_PREREQUISITE}")
        return self

    def uses(self, fact: str) -> set[str]:
        """The operators a fact's expression uses, at any depth and through the defined names it reads."""
        reach: dict[str, set[str]] = {}
        for name, expression in (self.define or {}).items():
            reach[name] = operators(expression) | {found for read in _reads(expression) for found in reach.get(read, ())}
        source = self.facts[fact].source
        return operators(source) | {found for read in _reads(source) for found in reach.get(read, ())}

    def confirming(self) -> list[str]:
        """The facts that read the user's confirmation of the call (`confirmed`), directly or through a defined name."""
        return sorted(fact for fact in self.facts if "confirmed" in self.uses(fact))

    @classmethod
    def load(cls, path: str | Path) -> "Bindings":
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))

    def merged(self, other: "Bindings") -> "Bindings":
        clash = sorted(set(self.facts) & set(other.facts))
        if clash:
            raise ValueError(f"Facts bound twice: {', '.join(clash)}")
        named = sorted(set(self.define or {}) & set(other.define or {}))
        if named:
            raise ValueError(f"Names defined twice: {', '.join(named)}")
        define = {**(self.define or {}), **(other.define or {})}
        return Bindings(facts={**self.facts, **other.facts}, define=define or None)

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
        scope: dict[str, Any] = {"tool": tool, "args": arguments, "state": state,
                                 "session": {} if session is None else session, "history": history}
        scope["vars"] = _Defined(self.define or {}, scope)
        facts: dict[str, Any] = {}
        for name, binding in self.facts.items():
            if binding.tools is not None and tool not in binding.tools:
                continue
            value = _typed(evaluate(binding.source, scope), binding.type)
            if value is not MISSING:
                facts[name] = value
        return facts


def _children(node: Mapping[str, Any]) -> list[Any]:
    """The expressions directly inside a well-formed binding node."""
    operator = next(key for key in node if key in OPERATORS)
    value = node[operator]
    if operator in UNARY:
        return [value, *(node[part] for part in ("key", "is", "to", "where", "then", "else") if isinstance(node.get(part), dict))]
    if operator in OPERANDS:
        return list(value)
    if operator == "let":
        return [*value.values(), node["in"]]
    return []


def _reads(node: Any) -> set[str]:
    """The names a well-formed binding expression reads with `var`, at any depth."""
    if not isinstance(node, dict):
        return set()
    operator = next(key for key in node if key in OPERATORS)
    return {node[operator]} if operator == "var" else {found for child in _children(node) for found in _reads(child)}


def operators(node: Any) -> set[str]:
    """The operators a well-formed binding expression uses, at any depth."""
    if isinstance(node, list):
        return {found for item in node for found in operators(item)}
    if not isinstance(node, dict):
        return set()
    operator = next(key for key in node if key in OPERATORS)
    return {operator, *(found for child in _children(node) for found in operators(child))}


def _check_expression(node: Any, depth: int = 1, count: list[int] | None = None,
                      bound: frozenset[str] | None = frozenset()) -> None:
    """Refuse a malformed expression. `bound` holds the names a `var` may read; None leaves that check to the
    Bindings that hold the expression, which know the names they define."""
    count = [0] if count is None else count
    count[0] += 1
    if depth > MAX_DEPTH or count[0] > MAX_NODES:
        raise ValueError(f"A binding has at most {MAX_NODES} nodes and depth {MAX_DEPTH}")
    if not isinstance(node, dict) or not node:
        raise ValueError(f"A binding node is an object with one operator, got {node!r}")
    operator = next((key for key in node if key in OPERATORS), None)
    if operator is None:
        raise ValueError(f"Unknown binding operator in {sorted(node)}; use one of {sorted(OPERATORS)}")
    extra = set(node) - {operator} - BESIDE.get(operator, set())
    if extra:
        raise ValueError(f"Unexpected keys {sorted(extra)} beside '{operator}'")
    value = node[operator]

    def check(child: Any, names: frozenset[str] | None = bound) -> None:
        _check_expression(child, depth + 1, count, names)

    def adding(*names: str) -> frozenset[str] | None:
        return None if bound is None else bound | set(names)

    if operator in NAMED:
        if not isinstance(value, str) or not value:
            raise ValueError(f"'{operator}' names a field")
        if operator == "var" and bound is not None and value not in bound:
            raise ValueError(f"'var' reads {value!r}, which no map, filter or let around it, nor the bindings' define, "
                             "names")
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
        held = node.get("with", {})  # {"with": {"<argument>": value}}: only earlier calls whose argument held that value
        if not isinstance(held, dict) or "with" in node and not held or not all(
                isinstance(name, str) and name and type(item) in (bool, int, str) for name, item in held.items()):
            raise ValueError("'with' maps arguments of the earlier calls to the value each held (a bool, an int or a "
                             "text)")
        if set(held) & set(same):
            raise ValueError("an argument is either the 'same' as this call's or held a value given 'with', not both")
    elif operator == "confirmed":
        # {"confirmed": "call"}: whether the user confirmed exactly this call (this tool with these arguments).
        if value != "call":
            raise ValueError("'confirmed' takes \"call\": the user's confirmation of exactly this call")
    elif operator == "tool":
        # {"tool": "name"}: the name of the tool this call is for.
        if value != "name":
            raise ValueError("'tool' takes \"name\": the name of the tool this call is for")
    elif operator == "const":
        scalar = lambda item: type(item) in (bool, int, str)
        if not (scalar(value) or isinstance(value, list) and len(value) <= 64 and all(map(scalar, value))):
            raise ValueError("'const' is a bool, an int, a text or a list of them")
    elif operator == "stated":
        # {"stated": {"<category>": ["<phrase>", ...], ...}}: the category of the user's latest message that uses one
        # of its phrases.
        if not isinstance(value, dict) or not 1 <= len(value) <= 32 or not all(
                isinstance(name, str) and name and isinstance(phrases, list) and 1 <= len(phrases) <= 64
                for name, phrases in value.items()):
            raise ValueError("'stated' maps each category (up to 32) to the phrases (up to 64) that name it")
        for phrases in value.values():
            for phrase in phrases:
                if not isinstance(phrase, str):
                    raise ValueError("A phrase of 'stated' is a text")
                phrase_pattern(phrase)
    elif operator == "let":
        # {"let": {"<name>": X, ...}, "in": Y}: Y, reading each X by its name; the names are bound in order.
        if not isinstance(value, dict) or not 1 <= len(value) <= 8 or "in" not in node:
            raise ValueError("'let' names one to eight values and gives the expression that reads them under 'in'")
        names = bound
        for name, child in value.items():
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise ValueError(f"A name of 'let' is short, lower case and starts with a letter: {name!r}")
            check(child, names)
            names = None if names is None else names | {name}
        check(node["in"], names)
    elif operator in UNARY:
        check(value)
        if operator == "sum" and "field" in node and not isinstance(node["field"], str):
            raise ValueError("'field' of 'sum' names the field to add up over the items")
        if operator == "get":
            if "key" not in node:
                raise ValueError("'get' needs a 'key'")
            if isinstance(node["key"], dict):
                check(node["key"])
            elif type(node["key"]) not in (str, int):
                raise ValueError("'key' is a field name, an index or an expression")
        if operator == "scale" and type(node.get("by")) is not int:
            raise ValueError("'scale' needs an integer 'by'")
        if operator == "count" and "where" in node and "is" not in node:
            raise ValueError("'count' takes 'where' (a field name) together with 'is' (the value to match)")
        if operator == "count" and "is" in node:
            if "where" in node and not isinstance(node["where"], str):
                raise ValueError("'where' names a field of each item")
            check(node["is"])
        if operator in {"map", "filter"}:
            name, body = node.get("as", "item"), node.get("to" if operator == "map" else "where")
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise ValueError(f"'as' is a short lower-case name for each item, not {name!r}")
            if body is None:
                raise ValueError("'map' needs 'to' (the value for each item)" if operator == "map" else
                                 "'filter' needs 'where' (the condition each kept item meets)")
            check(body, adding(name))
        if operator == "if":
            if "then" not in node:
                raise ValueError("'if' needs 'then' (and may have 'else')")
            for part in ("then", "else"):
                if part in node:
                    check(node[part])
        # {"mentioned": X, "as": "digits"}: how the user may have written X (see the module text).
        if operator == "mentioned" and "as" in node and node["as"] not in MENTIONED_AS:
            raise ValueError(f"'as' of 'mentioned' is one of {', '.join(MENTIONED_AS)}")
        # {"split": X, "on": ","}: the parts of the text X between commas; without 'on', between runs of white space.
        if operator == "split" and "on" in node and (not isinstance(node["on"], str) or not node["on"]):
            raise ValueError("'on' of 'split' is the text that separates the parts")
        # {"join": X, "with": " "}: the texts of the list X one after another, 'with' (nothing when not given) between.
        if operator == "join" and "with" in node and not isinstance(node["with"], str):
            raise ValueError("'with' of 'join' is the text put between the parts")
    else:
        low, high = OPERANDS[operator]
        if not isinstance(value, list) or not low <= len(value) <= high:
            raise ValueError(f"'{operator}' takes a list of {low if low == high else f'{low} to {high}'} operands")
        if operator == "duration" and node.get("unit") not in UNITS:
            raise ValueError(f"'duration' needs a 'unit': one of {', '.join(UNITS)}")
        for operand in value:
            check(operand)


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
        return _evaluate(node, {**scope, "vars": scope.get("vars", {}), "budget": [MAX_STEPS]})
    except ERRORS:
        return MISSING


ERRORS = (TypeError, ValueError, KeyError, IndexError, AttributeError, OverflowError, RecursionError)


class _Defined(Mapping[str, Any]):
    """The named expressions of a set of bindings for one call, each computed when first read."""

    def __init__(self, define: Mapping[str, Mapping[str, Any]], scope: Mapping[str, Any]) -> None:
        self.define, self.scope, self.found = define, scope, dict[str, Any]()

    def __getitem__(self, name: str) -> Any:
        if name not in self.define:
            raise KeyError(name)
        if name not in self.found:
            self.found[name] = MISSING  # a name is never read while it is being computed: it reads earlier names only
            self.found[name] = evaluate(self.define[name], {**self.scope, "vars": self})
        return self.found[name]

    def __contains__(self, name: object) -> bool:
        return name in self.define

    def __iter__(self) -> Iterator[str]:
        return iter(self.define)

    def __len__(self) -> int:
        return len(self.define)


def _items(container: Any) -> list[Any] | None:
    """The items of a list, or the values of a map; None for anything else."""
    if isinstance(container, Mapping):
        return list(container.values())
    if isinstance(container, Sequence) and not isinstance(container, (str, bytes)):
        return list(container)
    return None


def _number(value: Any) -> bool:
    return type(value) in (int, float)


def _when(value: Any) -> datetime | None:
    """A date or a time: a date or datetime value, or a text in ISO form (2024-05-15, 2024-05-15T15:00:00) or in the
    form MM/DD/YYYY. A date is its midnight."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    try:
        return datetime.strptime(text, "%m/%d/%Y")
    except ValueError:
        return None


def _weekdays(start: date, end: date) -> int:
    """The days after `start` up to and including `end` that fall Monday to Friday (negative when end is earlier)."""
    if end < start:
        return -_weekdays(end, start)
    days = (end - start).days
    weeks, rest = divmod(days, 7)
    return weeks * 5 + sum((start + timedelta(days=offset)).weekday() < 5 for offset in range(1, rest + 1))


def _duration(start: datetime, end: datetime, unit: str) -> int:
    if unit == "years":
        return end.year - start.year - ((end.month, end.day, end.time()) < (start.month, start.day, start.time()))
    if unit == "weekdays":
        return _weekdays(start.date(), end.date())
    return int((end - start).total_seconds() // UNITS[unit])


def _key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _evaluate(node: Mapping[str, Any], scope: Mapping[str, Any]) -> Any:
    budget = scope["budget"]
    budget[0] -= 1
    if budget[0] < 0:
        raise _OverBudget("too many steps")
    operator = next(key for key in node if key in OPERATORS)
    value = node[operator]
    if operator == "arg":
        return _plain(_field(scope["args"], value))
    if operator == "session":
        return _plain(_field(scope["session"], value))
    if operator == "state":
        return _field(scope["state"], value)
    if operator == "var":
        return _plain(scope["vars"].get(value, MISSING))
    if operator == "tool":
        return scope.get("tool", MISSING)
    if operator == "const":
        return list(value) if isinstance(value, list) else value
    if operator == "history":
        if scope.get("history") is None:
            return MISSING
        same = {name: _plain(_field(scope["args"], name)) for name in node.get("same", [])}
        if MISSING in same.values():
            return MISSING
        return scope["history"].count(value, {**same, **node.get("with", {})}, node.get("hours"))
    if operator == "confirmed":
        confirmed = getattr(scope["session"], "confirmed", None)
        return confirmed(scope["tool"], scope["args"]) if callable(confirmed) else MISSING
    if operator == "stated":
        stated = getattr(scope["session"], "stated", None)
        found = stated(value) if callable(stated) else None
        return found if isinstance(found, str) else MISSING
    if operator == "mentioned":
        mentioned = getattr(scope["session"], "mentioned", None)
        said, form = _evaluate(value, scope), node.get("as", "word")
        if form == "date" and said is not MISSING and said is not None:
            said = _when(said)
        if said is MISSING or said is None or not callable(mentioned):
            return MISSING
        return bool(mentioned(said) if form == "word" else mentioned(said, form))
    if operator in {"text", "lower", "split"}:
        found = _evaluate(value, scope)
        if operator == "text":
            return found if isinstance(found, str) else str(found) if _number(found) else MISSING
        if not isinstance(found, str):
            return MISSING
        if operator == "lower":
            return found.lower()
        return found.split(node["on"]) if "on" in node else found.split()
    if operator == "join":
        items = _items(_evaluate(value, scope))
        if items is None or not all(isinstance(item, str) for item in items):
            return MISSING
        return str(node.get("with", "")).join(items)
    if operator == "let":
        names: dict[str, Any] = {}
        for name, child in value.items():
            found = _evaluate(child, {**scope, "vars": ChainMap(names, scope["vars"])})
            if found is MISSING or found is None:
                return MISSING
            names[name] = found
        return _evaluate(node["in"], {**scope, "vars": ChainMap(names, scope["vars"])})
    if operator == "if":
        condition = _evaluate(value, scope)
        if type(condition) is not bool:
            return MISSING
        branch = "then" if condition else "else"
        return _evaluate(node[branch], scope) if branch in node else MISSING
    if operator in {"map", "filter"}:
        items = _items(_evaluate(value, scope))
        if items is None:
            return MISSING
        name, kept = node.get("as", "item"), []
        for item in items:
            inner = {**scope, "vars": ChainMap({name: item}, scope["vars"])}
            if operator == "filter":
                if _evaluate(node["where"], inner) is True:
                    kept.append(item)
                continue
            found = _evaluate(node["to"], inner)
            if found is MISSING:
                return MISSING
            kept.append(found)
        return kept
    if operator == "distinct":
        items = _items(_evaluate(value, scope))
        if items is None:
            return MISSING
        unique = {_key(_plain(item)): _plain(item) for item in items}
        return [unique[key] for key in sorted(unique)]
    if operator == "get":
        key = _evaluate(node["key"], scope) if isinstance(node["key"], dict) else node["key"]
        return _plain(_field(_evaluate(value, scope), key))
    if operator == "len":
        container = _evaluate(value, scope)
        return len(container) if isinstance(container, (Mapping, Sequence)) and not isinstance(container, (str, bytes)) else MISSING
    if operator == "count":
        container = _items(_evaluate(value, scope))
        if container is None:
            return MISSING
        if "is" not in node:
            return len(container)
        wanted = _evaluate(node["is"], scope)
        if wanted is MISSING:
            return MISSING
        return sum(_plain(_field(item, node["where"]) if "where" in node else item) == wanted for item in container)
    if operator == "sum":
        container = _items(_evaluate(value, scope))
        if container is None:
            return MISSING
        numbers = [_field(item, node["field"]) if "field" in node else item for item in container]
        return sum(numbers) if all(_number(number) for number in numbers) else MISSING
    if operator == "first":
        return next((found for found in (_evaluate(operand, scope) for operand in value) if found is not MISSING), MISSING)
    if operator == "scale":
        number = _evaluate(value, scope)
        return round(number * node["by"]) if _number(number) else MISSING
    if operator == "not":
        inner = _evaluate(value, scope)
        return (not inner) if type(inner) is bool else MISSING
    operands = [_evaluate(operand, scope) for operand in value]
    if operator in {"all", "any"}:
        decisive = operator == "any"
        if any(operand is decisive for operand in operands):
            return decisive
        return MISSING if any(type(operand) is not bool for operand in operands) else not decisive
    if MISSING in operands:
        return MISSING
    if operator == "list":
        return operands
    if operator == "zip":
        lists = [_items(operand) for operand in operands]
        return MISSING if None in lists else [list(items) for items in zip(*lists)]
    if operator in {"add", "sub", "max", "min"}:
        if not all(_number(operand) for operand in operands):
            return MISSING
        if operator == "sub":
            return operands[0] - operands[1]
        return sum(operands) if operator == "add" else max(operands) if operator == "max" else min(operands)
    if operator == "duration":
        start, end = (_when(operand) for operand in operands)
        return MISSING if start is None or end is None else _duration(start, end, node["unit"])
    left, right = operands
    if operator == "in":
        if isinstance(right, Mapping) or (isinstance(right, Sequence) and not isinstance(right, (str, bytes))):
            return left in right
        return MISSING
    if operator not in {"eq", "ne"} and (not _number(left) or not _number(right)):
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


BASIC_TYPES = {"string": "string", "number": "number", "integer": "number", "boolean": "boolean", "array": "array",
               "object": "object", "null": "null"}
"""JSON Schema's types as the basic kinds of value a call's argument is checked for: a whole number is a number."""


def _declared(schema: Any) -> list[str] | None:
    """The JSON types an argument's schema names, from "type" or from the alternatives of "anyOf" or "oneOf"; None
    when it does not name them plainly (no type, a reference, an alternative without one, an unknown type)."""
    if not isinstance(schema, Mapping):
        return None
    kind = schema.get("type")
    if kind is None:
        options = next((schema[key] for key in ("anyOf", "oneOf") if isinstance(schema.get(key), list)), None)
        found = [_declared(option) for option in options or ()]
        if not found or any(names is None for names in found):
            return None
        return list(dict.fromkeys(name for names in found for name in names or ()))
    names = [kind] if isinstance(kind, str) else kind if isinstance(kind, list) and kind else None
    if names is None or not all(isinstance(name, str) and name in BASIC_TYPES for name in names):
        return None
    return list(dict.fromkeys(names))


def _basic(value: Any) -> str:
    """The basic JSON kind of a value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    return "object" if isinstance(value, Mapping) else type(value).__name__


def argument_problems(schema: Any, arguments: Mapping[str, Any]) -> list[dict[str, str]]:
    """How a call's arguments do not fit its tool's JSON Schema (the tool's "parameters"), in the order found:
    {"argument", "problem": "unknown"} for an argument the schema's properties do not have, unless the schema admits
    others ("additionalProperties" true or a schema, or "patternProperties"); {"argument", "problem": "missing"} for a
    required argument the call leaves out; {"argument", "problem": "type", "expected", "given"} for a value of another
    basic kind than the schema names (text, number, true/false, list, object; a whole number is a number).

    Only what the schema says plainly is checked: nothing for a schema without "properties", no type for an argument
    whose schema names none, and a null value is never taken for a wrong type. [] when the arguments fit."""
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    if not isinstance(properties, Mapping):
        return []
    extra = schema.get("additionalProperties")
    admits_others = extra is True or isinstance(extra, Mapping) or "patternProperties" in schema
    problems: list[dict[str, str]] = []
    for name, value in arguments.items():
        if name not in properties:
            if not admits_others:
                problems.append({"argument": name, "problem": "unknown"})
            continue
        declared = _declared(properties[name])
        given = _basic(value)
        if declared is not None and value is not None and given not in {BASIC_TYPES[kind] for kind in declared}:
            problems.append({"argument": name, "problem": "type",
                             "expected": " or ".join(kind for kind in declared if kind != "null") or "null",
                             "given": given})
    required = schema.get("required")
    for name in required if isinstance(required, list) else ():
        if isinstance(name, str) and name not in arguments:
            problems.append({"argument": name, "problem": "missing"})
    return problems


def described_arguments(schema: Any) -> str:
    """The arguments a tool takes, as its JSON Schema lists them, for the agent: each with its type, and which are
    required."""
    properties = _properties(schema)
    if not properties:
        return "no arguments"
    required = schema.get("required")
    needed = set(required) if isinstance(required, list) else set()
    described = []
    for name, spec in properties.items():
        notes = [note for note in (" or ".join(kind for kind in _declared(spec) or () if kind != "null"),
                                   "required" if name in needed else "") if note]
        described.append(f"{name} ({', '.join(notes)})" if notes else name)
    return ", ".join(described)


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


def domain_from_tools(name: str, tools: Iterable[Mapping[str, Any]], more: Bindings | None = None,
                      grows: bool = False) -> Bindings:
    """Register a vocabulary derived from tool schemas (plus any further bindings) and return its bindings.

    With this a policy over what a call asks for needs no host code at all: compile the policy for the domain, then
    let `Guard.decide_call` compute the facts from the proposed arguments.

    The bindings marked `"prerequisite": true` are the vocabulary's prerequisites, and its refusals always get the
    kind their cause calls for: REQUIRE for a call that only waits for a prerequisite, BLOCK for every other one
    (every one, when none is marked). With `grows`, the vocabulary registered under `name` before may gain facts
    (`register_domain`). The vocabulary keeps each tool's schema, so `Guard.decide_call` checks every call's arguments
    against it.
    """
    tools = list(tools)
    described, bindings = argument_bindings(tools)
    if more is not None:
        bindings = bindings.merged(more)
    specs = [tool.get("function", tool) for tool in tools]
    schemas = {spec["name"]: copy.deepcopy(dict(spec["parameters"])) for spec in specs
               if isinstance(spec.get("parameters"), Mapping)}
    register_domain(name, bindings.vocabulary(), described, fact_tools=bindings.fact_tools(),
                    prerequisites=bindings.prerequisites(), grows=grows, arguments=schemas)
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


class _EmptyLog:
    """The guard's log before the first call: no earlier call."""

    def count(self, tool: str, same: Mapping[str, Any], hours: float | None = None) -> int:
        return 0


def check_bindings(bindings: Bindings, examples: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Run every binding on real examples ({"tool", "arguments", "state", "session"}) and report per fact how often
    it resolved (overall and per tool), the values seen, and whether it ever resolved at all. A binding that never
    resolves on realistic examples is wrong or unreachable; one that resolves for some tools and never for others
    (`never_for`) is worth a look, since the fact is then unknown for every call of those tools.

    Each example is the first call of a fresh conversation (a `Conversation` holding the example's session, unless
    the session is one): no call ran before it (a `history` count is 0, `calls` is empty, `called.<tool>` false), the
    user confirmed nothing (`confirmed` is false) and said nothing (`mentioned` is false, `stated` finds no category).
    So a binding over
    the guard's own log or the user's confirmations is checked like any other: it resolves when the arguments it
    names exist."""
    report: dict[str, dict[str, Any]] = {name: {"applicable": 0, "resolved": 0, "values": set(), "by_tool": {}}
                                         for name in bindings.facts}
    for example in examples:
        tool = example["tool"]
        session = example.get("session")
        if not callable(getattr(session, "confirmed", None)):
            session = Conversation(session or {})
        facts = bindings.compute(tool, example.get("arguments") or {}, example.get("state"), session, history=_EmptyLog())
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
