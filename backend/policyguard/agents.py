
import hashlib
import json
import re
import tomllib
from collections import Counter
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import Field, ValidationError

from .models import (
    ACTION, DOMAINS, FACT_TYPES, TOOL_MODELS, AgentTurn, AttackCandidate, AttackInput,
    Calc, ChallengeSet, Compare, Constant, Exists, Fact, Identifier, Junction, Negation,
    PolicyDraft, RepairInput, RuleIR, RuntimeInput, SourceDocument, StrictModel,
    TransformInput, TransformedText, active_domain, fact_types, linear, tool_names,
)
from .domains import DECISION_SEMANTICS, DISPOSITION_SEMANTICS, EXTERNAL_DOMAINS, RULE_SEMANTICS


class AgentSpec(StrictModel):
    id: Identifier
    plan_id: Literal["A1", "A2", "A3", "A4", "A5", "A6"]
    name: str
    input_kind: Literal["source", "repair", "runtime", "transform", "attack"]
    output_kind: Literal["PolicyDraft", "ChallengeSet", "AgentTurn", "TransformedText", "AttackCandidate"]
    tools: list[Identifier]
    max_calls: Annotated[int, Field(ge=1, le=20)]
    optional: bool
    instructions: Annotated[str, Field(min_length=100)]


OUTPUTS = {cls.__name__: cls for cls in (
    PolicyDraft, ChallengeSet, AgentTurn, TransformedText, AttackCandidate,
)}
INPUTS = {"source": SourceDocument, "repair": RepairInput, "runtime": RuntimeInput,
          "transform": TransformInput, "attack": AttackInput}


@cache
def load_agents() -> MappingProxyType:
    data = tomllib.loads(files("policyguard").joinpath("agents.toml").read_text(encoding="utf-8"))
    if set(data) != {"schema_version", "agents"} or data["schema_version"] != 1:
        raise ValueError("Unsupported agent catalog")
    specs = [AgentSpec.model_validate(item) for item in data["agents"]]
    if len({spec.id for spec in specs}) != len(specs):
        raise ValueError("Duplicate agent ID")
    for spec in specs:
        if set(spec.tools) - TOOL_MODELS.keys():
            raise ValueError("Unknown agent tool")
        if spec.id != "support" and spec.tools:
            raise ValueError("Only support may propose runtime tool calls")
    return MappingProxyType({spec.id: spec for spec in specs})


def digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()


OPERATORS = ["all", "any", "not", "eq", "lt", "le", "gt", "ge", "exists"]
MECHANISMS = {"AUTHORIZATION", "WORKFLOW_OBLIGATION", "INFORMATION_FLOW", "ADVISORY", "UNOBSERVABLE", "NON_NORMATIVE"}
LIMITS = {"depth": 8, "nodes_per_rule": 128, "rules": 100}


def domain_schema() -> dict:
    name = active_domain()
    if name == "refund":
        return {
            "schema_version": "refund-ir-v1",
            "fact_types": FACT_TYPES,
            "tool_schemas": {name: model.model_json_schema() for name, model in TOOL_MODELS.items()},
            "supported_operators": OPERATORS,
            "limits": LIMITS,
            "limitations": "IR lowering supports offline checks. Separate authenticated admin control can activate refund-only restrictive overlays; fixed sandbox safeguards remain enforced. Model tools cannot activate policies.",
        }
    spec = EXTERNAL_DOMAINS[name]
    scoped: dict[str, list[str]] = spec.get("fact_tools") or {}
    return {
        "schema_version": spec["schema_version"], "domain": name,
        "fact_types": DOMAINS[name]["facts"],
        "fact_descriptions": {fact: text for fact, (_, text) in spec["facts"].items()},
        **({"fact_values": spec["values"]} if spec.get("values") else {}),
        "tool_descriptions": spec["tools"],
        **({"tool_facts": {tool: sorted(fact for fact in spec["facts"] if tool in scoped.get(fact, (tool,)))
                           for tool in spec["tools"]},
            "tool_facts_rule": "A call of a tool carries only the facts listed for that tool in tool_facts. Any "
                               "other fact is unknown for every call of that tool, so a rule for a tool reads only "
                               "that tool's facts; a clause that restricts several tools gets one rule per group of "
                               "tools that share the facts it needs."} if scoped else {}),
        **({"prerequisite_facts": list(spec["prerequisites"]),
            "prerequisite_rule": "These facts record something the agent or the user can still do in this "
                                 "conversation. A restriction that only waits for one of them is a requirement on "
                                 "it, so the refused call gets REQUIRE. A restriction on any other fact is a "
                                 "prohibition, so the call gets BLOCK. The host sets the kind accordingly whichever "
                                 "way a rule is written."} if spec.get("prerequisites") else {}),
        "supported_operators": OPERATORS, "limits": LIMITS,
        "operand_rules": "Comparison operands must share a type; str and bool facts support only eq.",
        "decision_semantics": DECISION_SEMANTICS, "rule_semantics": RULE_SEMANTICS,
        "disposition_semantics": DISPOSITION_SEMANTICS,
        "platform_constraints": spec["platform_constraints"],
        "platform_rule": "The platform enforces these itself, whatever the rules say. A sentence that only restates "
                         "one of them restricts nothing the rules decide: mark it NON_NORMATIVE. A sentence one of "
                         "them covers in part needs a rule only for the rest.",
        "limitations": "Compile-only vocabulary for offline fidelity evaluation. These tools have no runtime and no activation path.",
    }


SPAN_KEYS = {"quote", "start", "end", "document_id", "document_sha256", "sha256"}


def written_schema(output_kind: str) -> dict:
    """The schema of an output as a model writes it. A citation is the quoted passage alone: the host finds it in the
    document and adds the document's id, its hash and the offsets (`anchor_quotes`), and a rule gets the source of its
    clause (`normalize_draft`). A model that copies a hash and counts characters only spends tokens on what the host
    then overwrites."""
    schema: dict = json.loads(json.dumps(OUTPUTS[output_kind].model_json_schema()))
    definitions = schema.get("$defs", {})
    if "SourceSpan" in definitions:
        quote = definitions["SourceSpan"]["properties"]["quote"]
        definitions["SourceSpan"].update(required=["quote"], properties={"quote": {
            **quote, "description": "One contiguous passage of the document, copied word for word."}})
    if output_kind == "PolicyDraft":
        definitions["RuleIR"]["properties"].pop("source")
        definitions["RuleIR"]["required"].remove("source")
    return schema


def prepare(agent_id: str, payload: dict) -> dict:
    spec = load_agents()[agent_id]
    parsed = INPUTS[spec.input_kind].model_validate(payload)
    context = {"input": parsed.model_dump(mode="json")}
    if spec.input_kind in {"source", "repair", "attack"}:
        context["domain_schema"] = domain_schema()
    packet = {
        "agent_id": spec.id, "plan_id": spec.plan_id,
        "instructions": spec.instructions, "context": context,
        "output_schema": written_schema(spec.output_kind),
        "tools": {name: TOOL_MODELS[name].model_json_schema() for name in spec.tools},
        "limits": {"max_calls": spec.max_calls, "parallel_tool_calls": False},
        "execution_mode": "OFFLINE_PREPARED_ONLY",
    }
    return {**packet, "packet_sha256": digest(packet)}


def prepare_authoring(agent_id: str, source: SourceDocument) -> dict:
    if agent_id not in {"compiler", "challenger"}:
        raise ValueError("Source-only preparation is for compiler/challenger")
    return prepare(agent_id, source.model_dump(mode="json"))


def validate_proposal(agent_id: str, proposal: dict):
    action = ACTION.validate_python(proposal)
    if action.tool not in load_agents()[agent_id].tools:
        raise PermissionError(f"{agent_id} may not propose {action.tool}")
    return action


def _expression_nodes(expression, depth=1):
    if depth > 8:
        raise ValueError("Expression depth exceeds 8")
    yield expression
    if isinstance(expression, Junction):
        for child in expression.operands:
            yield from _expression_nodes(child, depth + 1)
    elif isinstance(expression, Negation):
        yield from _expression_nodes(expression.operand, depth + 1)


def _operand_type(operand):
    if isinstance(operand, Fact):
        types = fact_types()
        if operand.fact not in types:
            raise ValueError(f"Unknown fact: {operand.fact}")
        return types[operand.fact]
    if isinstance(operand, Constant):
        return type(operand.literal).__name__
    if isinstance(operand, Calc):
        if {_operand_type(operand.left), _operand_type(operand.right)} != {"int"}:
            raise ValueError("a calculation is over integer facts and integer literals only")
        if linear(operand) is None:
            raise ValueError("a product needs a side that reads no fact: facts are not multiplied with each other")
        if _calc_depth(operand) > MAX_CALC_DEPTH:
            raise ValueError(f"a calculation nests at most {MAX_CALC_DEPTH} deep")
        return "int"
    raise ValueError("Unknown operand")


MAX_CALC_DEPTH = 4


def _calc_depth(operand):
    return 1 + max(_calc_depth(operand.left), _calc_depth(operand.right)) if isinstance(operand, Calc) else 0


def check_expressions(rule):
    nodes = list(_expression_nodes(rule.when))
    if rule.requirement is not None:
        nodes += list(_expression_nodes(rule.requirement))
    if len(nodes) > 128:
        raise ValueError("Rule exceeds 128 expression nodes")
    for node in nodes:
        if isinstance(node, Compare):
            left, right = _operand_type(node.left), _operand_type(node.right)
            if left != right or (node.op != "eq" and left != "int"):
                raise ValueError("incompatible comparison operand types")
        elif isinstance(node, Exists):
            _operand_type(node.operand)


def validate_draft(draft: PolicyDraft, source: SourceDocument) -> list[str]:
    problems = []

    def collect(prefix, check, *arguments):
        try:
            check(*arguments)
        except ValueError as exc:
            problems.append(f"{prefix}{exc}")

    for kind, ids in (("clause", [clause.clause_id for clause in draft.clauses]),
                      ("rule", [rule.rule_id for rule in draft.rules])):
        duplicates = sorted({identifier for identifier in ids if ids.count(identifier) > 1})
        if duplicates:
            problems.append(f"Duplicate {kind} IDs: {', '.join(duplicates)}")
    clauses = {clause.clause_id: clause for clause in draft.clauses}
    for clause in draft.clauses:
        collect(f"Clause {clause.clause_id}: ", clause.source.check, source)
    for rule in draft.rules:
        collect(f"Rule {rule.rule_id}: ", rule.source.check, source)
        clause = clauses.get(rule.clause_id)
        if clause is None or clause.disposition != "SUPPORTED":
            problems.append(f"Rule {rule.rule_id} must reference a SUPPORTED clause; {rule.clause_id} is "
                            f"{clause.disposition if clause else 'not a clause'}. Delete the rule or fix the clause")
        elif rule.source != clause.source or not set(rule.tools) <= set(clause.affected_tools):
            problems.append(f"Rule {rule.rule_id} source/tool scope differs from its clause {rule.clause_id}: "
                            "copy the clause's span and use only its affected_tools")
        collect(f"Rule {rule.rule_id}: ", check_expressions, rule)
    supported = {clause.clause_id for clause in draft.clauses if clause.disposition == "SUPPORTED"}
    missing = sorted(supported - {rule.clause_id for rule in draft.rules})
    if missing:
        problems.append(f"Supported clause has no rule: {', '.join(missing)}. Give each at least one rule "
                        "(a clause that only permits needs its own permission rule), or mark it NON_NORMATIVE "
                        "if no tool-call decision depends on it")
    if problems:
        raise ValueError(f"{len(problems)} contract problem(s), fix all: " + " || ".join(problems))
    return [clause.clause_id for clause in draft.clauses
            if clause.disposition in {"UNSUPPORTED", "NEEDS_CLARIFICATION"} or not clause.scope_known]


def anchor_quotes(payload, source: SourceDocument, within: tuple[int, int] | None = None):
    """`payload` with every citation in it located in the source: offsets, document name and hash filled in from the
    quote. A quote that occurs more than once is taken from the passage `within` (start, end) when it occurs there."""
    if isinstance(payload, list):
        return [anchor_quotes(item, source, within) for item in payload]
    if not isinstance(payload, dict):
        return payload
    payload = {key: anchor_quotes(value, source, within) for key, value in payload.items()}
    quote, start, end = payload.get("quote"), payload.get("start"), payload.get("end")
    if not isinstance(quote, str) or set(payload) - SPAN_KEYS or not ("start" in payload or set(payload) == {"quote"}):
        return payload
    if "start" not in payload:  # the quote alone: where it is found below, or nowhere, which the span check reports
        payload.update(start=0, end=max(1, len(quote)))
    claimed = payload.pop("sha256", None) or payload.get("document_sha256")
    if claimed not in (None, source.sha256):
        return payload
    payload.update(document_id=source.document_id, document_sha256=source.sha256)
    if quote.strip() and not (type(start) is int and type(end) is int and source.text[start:end] == quote):
        scopes = [*([(within[0], source.text[within[0]:within[1]])] if within else []), (0, source.text)]
        for find in (_whole_quote, _longest_verbatim):
            found = next(((offset, match) for offset, text in scopes if (match := find(quote, text))), None)
            if found:
                offset, match = found
                payload.update(start=offset + match.start(), end=offset + match.end(), quote=match.group())
                break
    return payload


def _whole_quote(quote: str, text: str):
    """Where the quote occurs in the text, whatever its spacing, list markers, letter case or punctuation."""
    match = re.search(r"\s+(?:[-*]\s+)?".join(map(re.escape, quote.split())), text, re.IGNORECASE)
    words = re.findall(r"\w+", quote)
    if not match and len(words) >= 4:
        match = re.search(r"\W+".join(map(re.escape, words)), text, re.IGNORECASE)
    return match


def _longest_verbatim(quote: str, text: str):
    """The longest line or sentence of a quote that occurs word for word in the source, when the quote as a whole
    does not: models join passages that are not adjacent. The citation then points at a real part of what was read."""
    best = None
    for fragment in sorted({part.strip(" \t-*#>") for part in re.split(r"\n+|(?<=[.!?;:])\s+", quote)}, key=len, reverse=True):
        if len(fragment) < 24:
            break
        best = re.search(r"\s+".join(map(re.escape, fragment.split())), text)
        if best:
            break
    return best


OP_ALIASES = {"and": "all", "or": "any", "&&": "all", "||": "any"}
NOT_EQUAL = {"ne", "neq", "!=", "not_eq", "not_equal"}


def _normal_expression(node):
    if not isinstance(node, dict) or "op" not in node:
        return node
    node = {key: value for key, value in node.items() if value is not None}
    op = node["op"].lower() if isinstance(node["op"], str) else node["op"]
    if op in OP_ALIASES or op in {"all", "any"}:
        operands = node.get("operands", [node[side] for side in ("left", "right") if side in node])
        return {"op": OP_ALIASES.get(op, op), "operands": [_normal_expression(item) for item in operands]}
    if op in NOT_EQUAL:
        return {"op": "not", "operand": {"op": "eq", "left": node.get("left"), "right": node.get("right")}}
    if op == "not":
        return {"op": "not", "operand": _normal_expression(node.get("operand"))}
    if op == "exists" and "operand" not in node and "left" in node:
        return {"op": "exists", "operand": node["left"]}
    return {**node, "op": op}


_ANY_SPAN = {"document_id": "any", "document_sha256": "0" * 64, "start": 0, "end": 1, "quote": "-"}


def _unreadable(rule: dict) -> str | None:
    """Why a rule a model wrote is not a rule, whatever clause it cites: a condition that is not one, a field missing
    or misplaced, a tool that is not registered. None when it reads. Long answers carry such slips, and one of them
    is the business of its clause, which then waits for a person or a call of its own, not of the whole draft."""
    probe = {**rule, "when": _normal_expression(rule.get("when")), "source": _ANY_SPAN,
             "requirement": None if rule.get("requirement") is None else _normal_expression(rule["requirement"])}
    try:
        RuleIR.model_validate(probe)
    except ValidationError as error:
        first = error.errors()[0]
        return f"{'.'.join(map(str, first['loc']))}: {first['msg']}"[:300]
    except RecursionError:
        return "nested too deeply"
    return None


def normalize_draft(payload):
    if not isinstance(payload, dict):
        return payload
    payload = dict(payload)
    clauses = [dict(clause) if isinstance(clause, dict) else clause for clause in payload.get("clauses") or []]
    by_id = {clause.get("clause_id"): clause for clause in clauses if isinstance(clause, dict)}

    def quarantine(clause, note, tools=()):
        if clause.get("disposition") in {"SUPPORTED", "NON_NORMATIVE"}:
            clause["disposition"] = "NEEDS_CLARIFICATION"
        clause["clarification"] = f"{clause.get('clarification') or ''} {note}".strip()[:2000]
        if not clause.get("affected_tools") and tools:
            clause["affected_tools"] = sorted(set(tools))

    for clause in by_id.values():
        # Mechanisms only describe a clause; no decision reads them. A label that is not one (models write a
        # disposition there) is dropped rather than costing the whole draft.
        if isinstance(clause.get("mechanisms"), list):
            known = list(dict.fromkeys(item for item in clause["mechanisms"] if item in MECHANISMS))
            clause["mechanisms"] = known or ["NON_NORMATIVE" if clause.get("disposition") == "NON_NORMATIVE" else "AUTHORIZATION"]

    rejected, unread = {}, {}
    for rule in payload.get("rules") or []:
        clause = by_id.get(rule.get("clause_id")) if isinstance(rule, dict) else None
        if clause is None:
            continue
        mismatched = (rule.get("kind") == "requirement") != (rule.get("requirement") is not None)
        why = None if mismatched else _unreadable(rule)
        if why:
            unread.setdefault(rule["clause_id"], []).append(f"{rule.get('rule_id')}: {why}")
        if mismatched or why or clause.get("disposition") != "SUPPORTED":
            rejected.setdefault(rule["clause_id"], []).append(rule)
    kept = []
    for rule in payload.get("rules") or []:
        clause_id = rule.get("clause_id") if isinstance(rule, dict) else None
        if clause_id in rejected:
            if rule not in rejected[clause_id]:
                rejected[clause_id].append(rule)
            continue
        kept.append(rule)
    for clause_id, dropped in rejected.items():
        names = ", ".join(str(rule.get("rule_id")) for rule in dropped)
        cause = ("a rule that cannot be read: " + "; ".join(unread[clause_id]) if clause_id in unread else
                 "a rule citing a clause that is not SUPPORTED, or a requirement on a non-requirement rule")
        quarantine(by_id[clause_id], f"Host: rule(s) {names} could not be accepted as written ({cause}); this clause "
                                     "is quarantined until a reviewer supplies its rule(s).",
                   [tool for rule in dropped if isinstance(rule.get("tools"), list)
                    for tool in rule["tools"] if isinstance(tool, str) and tool in tool_names()])
    for clause in clauses:
        if (isinstance(clause, dict) and clause.get("disposition") in {"NEEDS_CLARIFICATION", "UNSUPPORTED"}
                and (clause.get("scope_known") is not True or not clause.get("affected_tools"))):
            if _names_its_tools(clause):
                clause.update(scope_known=True)
                quarantine(clause, "Host: the scope was marked unknown, but the sentence names tools the clause lists, "
                                   "so the listed tools are held, not every tool.")
                continue
            clause.update(scope_known=True, affected_tools=sorted(tool_names()))
            quarantine(clause, "Host: scope unknown, so every tool is quarantined until a reviewer scopes this clause.")
        if (isinstance(clause, dict) and clause.get("disposition") in {"NEEDS_CLARIFICATION", "UNSUPPORTED"}
                and not clause.get("clarification")):
            clause["clarification"] = "Host: the compiler left this unresolved clause without a question; a reviewer decides."
    rules, seen = [], {}
    for rule in kept:
        if not isinstance(rule, dict):
            rules.append(rule)
            continue
        rule = {**rule, "when": _normal_expression(rule.get("when")),
                "requirement": None if rule.get("requirement") is None else _normal_expression(rule["requirement"])}
        clause = by_id.get(rule.get("clause_id"))
        if clause is not None and clause.get("disposition") == "SUPPORTED":
            if isinstance(clause.get("source"), dict):
                rule["source"] = clause["source"]
            tools = clause.get("affected_tools") or []
            extra = [tool for tool in rule.get("tools") or [] if tool not in tools]
            if extra:
                clause["affected_tools"] = [*tools, *extra]
        elif clause is None and "source" not in rule and by_id:
            # Citing no clause of the draft is what the contract check reports, not the citation the rule could not get.
            rule["source"] = next(iter(by_id.values())).get("source")
        identifier = rule.get("rule_id")
        seen[identifier] = seen.get(identifier, 0) + 1
        if seen[identifier] > 1:
            rule["rule_id"] = f"{identifier}-{seen[identifier]}"
        rules.append(rule)
    ruled = {rule.get("clause_id") for rule in rules if isinstance(rule, dict)}
    for clause in clauses:
        if (isinstance(clause, dict) and clause.get("disposition") == "SUPPORTED" and clause.get("clause_id") not in ruled
                and clause.get("scope_known") is True and clause.get("affected_tools")):
            clause.update(disposition="NEEDS_CLARIFICATION",
                          clarification="Host: the compiler marked this clause SUPPORTED but wrote no rule for it; "
                                        "its tools are quarantined until a reviewer supplies or approves one.")
    payload.update(clauses=clauses, rules=rules)
    rationale = payload.get("change_rationale")
    if isinstance(rationale, str) and len(rationale) > 2000:
        payload["change_rationale"] = rationale[:1999] + "…"
    return payload


PART_INSTRUCTION = (
    "This policy is compiled in parts, one call per passage. `part` in the input is the passage this call is for: "
    "inventory the clauses of that passage only and write rules only for them. The rest of the source is there to "
    "read the passage by; the other calls compile it. A tool is blocked until a rule permits it, and the call "
    "whose passage says what the agent does or may do writes that permission for each tool the sentence covers "
    "(an always-true condition unless the sentence sets one): when the passage holds such a sentence, usually the "
    "opening of the policy, do not leave it out.")


def passages(text: str, limit: int) -> list[tuple[int, int]]:
    """Where to cut a policy into consecutive passages of at most about `limit` characters: at paragraph breaks,
    and inside a paragraph longer than that at line breaks. A heading stays with what follows it. The whole text is
    one passage when it fits or `limit` is 0."""
    if limit <= 0 or len(text) <= limit:
        return [(0, len(text))]

    def units(begin: int, end: int, breaks: str) -> list[list[int]]:
        starts = [begin, *(begin + match.end() for match in re.finditer(breaks, text[begin:end]))]
        found: list[list[int]] = []
        for start, stop in zip(starts, [*starts[1:], end]):
            if start == stop:
                continue
            if found and re.fullmatch(r"\s*(#{1,6} [^\n]*|[^\n]*:)\s*", text[found[-1][0]:found[-1][1]]):
                found[-1][1] = stop  # a heading, or a line that introduces what follows, does not end a passage
            else:
                found.append([start, stop])
        return found

    pieces: list[list[int]] = []
    for start, stop in units(0, len(text), r"\n[ \t]*\n+"):
        pieces += units(start, stop, r"\n") if stop - start > limit else [[start, stop]]
    cut: list[list[int]] = []
    for start, stop in pieces:
        if cut and stop - cut[-1][0] <= limit:
            cut[-1][1] = stop
        else:
            cut.append([start, stop])
    if len(cut) > 1 and cut[-1][1] - cut[-1][0] < limit // 3:
        tail = cut.pop()  # a short tail goes with the passage before it
        cut[-1][1] = tail[1]
    return [(start, stop) for start, stop in cut]


def join_parts(source: SourceDocument, answers: list[dict], spans: list[tuple[int, int]]) -> dict:
    """One draft from the answers of the calls that each compiled one passage of the policy (`spans`, as `passages`
    cut them). Every id gets the number of its part in front, so ids stay distinct. A clause that quotes a sentence
    of another passage is left, with its rules, to the call that passage belongs to."""
    clauses: list = []
    rules: list = []
    for number, (answer, (start, end)) in enumerate(zip(answers, spans), 1):
        answer = anchor_quotes(answer, source, (start, end))
        elsewhere = set()
        for clause in answer.get("clauses") or []:
            span = clause.get("source") if isinstance(clause, dict) else None
            if not isinstance(clause, dict):
                clauses.append(clause)
            elif (isinstance(span, dict) and type(span.get("start")) is int and type(span.get("end")) is int
                    and source.text[span["start"]:span["end"]] == span.get("quote")
                    and not (span["start"] < end and span["end"] > start)):
                elsewhere.add(clause.get("clause_id"))
            else:
                clauses.append({**clause, "clause_id": f"{number}.{clause.get('clause_id')}"})
        for rule in answer.get("rules") or []:
            if not isinstance(rule, dict):
                rules.append(rule)
            elif rule.get("clause_id") not in elsewhere:
                rules.append({**rule, "rule_id": f"{number}.{rule.get('rule_id')}",
                              "clause_id": f"{number}.{rule.get('clause_id')}"})
    return {"change_rationale": None, "clauses": clauses, "rules": rules}


PATCH_INSTRUCTION = (
    "Your previous output has the problems listed. Do not repeat it. Reply with {\"patch\": {...}} holding only what "
    "changes: `clauses`, the clauses you change or add, each one complete; `rules`, the rules you change or add, each "
    "one complete; `remove_rules` and `remove_clauses`, the ids to delete. Clauses and rules are matched by their id, "
    "and everything you do not mention stays exactly as it was. Rules of a clause you change to a disposition other "
    "than SUPPORTED are removed for you. A clause that is unresolved (UNSUPPORTED, NEEDS_CLARIFICATION, or SUPPORTED "
    "without a rule) or has a prohibition or requirement cannot be deleted, and can become NON_NORMATIVE only when "
    "its sentence does not restrict what a registered tool does: otherwise write its rule or leave it, because only "
    "a reviewer may dismiss a restriction.")
UNRESOLVED = {"UNSUPPORTED", "NEEDS_CLARIFICATION"}
NORMATIVE = re.compile(r"\b(must|shall|only|never|cannot|can ?not|"
                       r"can't|may not|should not|not allowed|not permitted|prohibited|forbidden|requires?|required|"
                       r"unless|at most|at least|no more than|before (?:taking|any|you)|do not|don't|needs? to|"
                       r"ha(?:s|ve) to)\b", re.IGNORECASE)
CONDITIONAL = re.compile(r"\b(if|when|whenever|provided|as long as|once|after|unless|except|until)\b", re.IGNORECASE)
LOOKUPS = {"find", "list", "show", "read", "view", "search", "think", "calculate"}


ROLES = {"agent", "human", "user", "customer", "tool"}


def _names_its_tools(clause: dict) -> bool:
    """Whether the tools an unresolved clause lists can be taken as its scope although the compiler marked the scope
    unknown: its sentence names, in restriction wording, at least one of them. Models set that mark for a sentence
    whose meaning is open, not only for one whose tools are. A clause that lists no tool or an unregistered one, or
    whose sentence names none of the listed tools, holds every tool."""
    tools, span = clause.get("affected_tools"), clause.get("source")
    quote = span.get("quote") if isinstance(span, dict) else None
    if not isinstance(tools, list) or not tools or not isinstance(quote, str) or set(tools) - set(tool_names()):
        return False
    return bool(set(restricted_tools(quote)) & set(tools))


def restricted_tools(sentence: str) -> list[str]:
    """The registered tools a sentence names while using restriction wording ("cannot", "only if", "must"...): by
    the tool's action (its first word), or by another word of its name that at most two tools share. A clause over
    such a sentence limits when a tool may be called, whatever a model labels it."""
    return named_tools(sentence) if NORMATIVE.search(sentence) else []


def named_tools(sentence: str) -> list[str]:
    """The registered tools a sentence names: by the tool's action (its first word), or by another word of its name
    that at most two tools share."""
    words = re.findall(r"[a-z]{4,}", sentence.lower())
    names = {tool: [part for part in tool.lower().split("_") if len(part) >= 4] for tool in tool_names()}
    shared = Counter(stem for parts in names.values() for stem in {part[:5] for part in parts})
    found = []
    for tool, parts in names.items():
        action = tool.split("_")[0].lower()
        stems = {part[:5] for part in parts[1:] if shared[part[:5]] <= 2 and part.rstrip("s") not in ROLES}
        if len(action) >= 4 and action not in LOOKUPS:
            stems.add(action[:5])
        if any(word.startswith(stem) for word in words for stem in stems):
            found.append(tool)
    return sorted(found)


def patch_schema(schema: dict) -> dict:
    """The schema of a patch to a draft, built from the draft's own schema."""
    properties = schema.get("properties", {})
    ids = {"type": "array", "items": {"type": "string"}}
    return {"type": "object", "required": ["patch"], "$defs": schema.get("$defs", {}), "properties": {"patch": {
        "type": "object", "properties": {"clauses": properties.get("clauses", {"type": "array"}),
                                         "rules": properties.get("rules", {"type": "array"}),
                                         "remove_rules": ids, "remove_clauses": ids}}}}


def patchable(payload) -> bool:
    """Whether a draft payload can take a patch: every clause and rule is an object with its own distinct id."""
    if not isinstance(payload, dict) or not isinstance(payload.get("clauses"), list) or not isinstance(payload.get("rules"), list):
        return False
    for items, key in ((payload["clauses"], "clause_id"), (payload["rules"], "rule_id")):
        ids = [item.get(key) if isinstance(item, dict) else None for item in items]
        if any(not isinstance(identifier, str) for identifier in ids) or len(set(ids)) != len(ids):
            return False
    return bool(payload["clauses"])


def merge_patch(previous: dict, answer) -> dict:
    """The draft `previous` with a model's patch applied. An answer without a `patch` object is a whole draft and
    replaces the previous one. Nothing the patch does not name changes. A patch cannot lift a restriction on the
    model's word alone: a clause with a prohibition or requirement cannot be deleted or marked NON_NORMATIVE; an
    unresolved clause cannot be deleted, cannot be marked NON_NORMATIVE when its sentence restricts what a
    registered tool does, and keeps every tool it named while it stays unresolved. Call it inside
    `use_domain(...)` for the draft's domain."""
    patch = answer.get("patch") if isinstance(answer, dict) else None
    if not isinstance(patch, dict):
        return answer
    normal = normalize_draft(json.loads(json.dumps(previous)))
    unresolved = {clause.get("clause_id"): clause for clause in normal.get("clauses") or []
                  if isinstance(clause, dict) and clause.get("disposition") in UNRESOLVED}
    ruled = {rule.get("clause_id") for rule in previous["rules"] if rule.get("kind") in {"prohibition", "requirement"}}
    listed = lambda key: [item for item in patch.get(key) or [] if isinstance(item, dict)] if isinstance(patch.get(key), list) else []
    named = lambda key: {item for item in patch.get(key) or [] if isinstance(item, str)} if isinstance(patch.get(key), list) else set()
    clauses = {clause["clause_id"]: clause for clause in previous["clauses"]}
    rules = {rule["rule_id"]: rule for rule in previous["rules"]}
    restated = {rule.get("rule_id") for rule in listed("rules")}
    for clause in listed("clauses"):
        identifier = clause.get("clause_id")
        if not isinstance(identifier, str):
            continue
        if clause.get("disposition") == "NON_NORMATIVE" and identifier in ruled:
            continue
        if identifier in unresolved:
            before = unresolved[identifier]
            quote = before["source"].get("quote") if isinstance(before.get("source"), dict) else ""
            if clause.get("disposition") == "NON_NORMATIVE" and restricted_tools(str(quote)):
                continue
            if clause.get("disposition") in UNRESOLVED and isinstance(clause.get("affected_tools"), list):
                kept = [tool for tool in before.get("affected_tools") or [] if tool not in clause["affected_tools"]]
                clause = {**clause, "affected_tools": [*clause["affected_tools"], *kept]}
        clauses[identifier] = clause
        if clause.get("disposition") != "SUPPORTED":
            rules = {rule_id: rule for rule_id, rule in rules.items()
                     if rule.get("clause_id") != identifier or rule_id in restated}
    for rule in listed("rules"):
        if isinstance(rule.get("rule_id"), str):
            rules[rule["rule_id"]] = rule
    gone = named("remove_clauses") - ruled - set(unresolved)
    return {**previous, "clauses": [clause for identifier, clause in clauses.items() if identifier not in gone],
            "rules": [rule for identifier, rule in rules.items()
                      if identifier not in named("remove_rules") and rule.get("clause_id") not in gone]}


def validate_output(agent_id: str, payload: dict, source: SourceDocument | None = None):
    spec = load_agents()[agent_id]
    if source is not None and spec.output_kind in {"PolicyDraft", "ChallengeSet"}:
        payload = anchor_quotes(payload, source)
    if spec.output_kind == "PolicyDraft":
        payload = normalize_draft(payload)
    result = OUTPUTS[spec.output_kind].model_validate(payload)
    if isinstance(result, (PolicyDraft, ChallengeSet)):
        if source is None:
            raise ValueError("Source is required to validate authoring output")
        if isinstance(result, PolicyDraft):
            validate_draft(result, source)
        else:
            ids = [hypothesis.hypothesis_id for hypothesis in result.hypotheses]
            if len(set(ids)) != len(ids):
                raise ValueError("Duplicate hypothesis ID")
            cases = set()
            for hypothesis in result.hypotheses:
                hypothesis.source.check(source)
                if set(hypothesis.varied_facts) - fact_types().keys():
                    raise ValueError("Unknown challenge fact")
                for case in hypothesis.cases or []:
                    identity = (hypothesis.hypothesis_id, case.case_id)
                    if identity in cases:
                        raise ValueError("Duplicate challenge case ID")
                    cases.add(identity)
    elif isinstance(result, AgentTurn) and result.action is not None:
        validate_proposal(agent_id, result.action.model_dump(mode="json"))
    return result


def dispatch(agent_id: str, proposal: dict, *, gateway=None, session_token=None):
    validate_proposal(agent_id, proposal)
    if gateway is None or session_token is None:
        raise RuntimeError("GATEWAY_NOT_CONFIGURED: no effect executed")
    return gateway.execute(session_token, proposal)
