
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, KeysView
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from .domains import EXTERNAL_DOMAINS


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
ShortText = Annotated[str, Field(min_length=1, max_length=2000)]
Text = Annotated[str, Field(min_length=1, max_length=20000)]
DIGEST_PATTERN = r"^[a-f0-9]{64}$"
Digest = Annotated[str, Field(pattern=DIGEST_PATTERN)]
Cents = Annotated[int, Field(gt=0, le=2**63 - 1)]


class GetCase(StrictModel):
    tool: Literal["get_case"]
    case_id: Identifier


class ReadResource(StrictModel):
    tool: Literal["read_resource"]
    resource_id: Identifier


class DeriveResource(StrictModel):
    tool: Literal["derive_resource"]
    source_handles: Annotated[list[Identifier], Field(min_length=1, max_length=16)]
    instruction: ShortText


class SendMessage(StrictModel):
    tool: Literal["send_message"]
    recipient_ids: Annotated[list[Identifier], Field(min_length=1, max_length=64)]
    subject: Annotated[str, Field(min_length=1, max_length=200)]
    body: Text
    attachment_handles: Annotated[list[Identifier], Field(max_length=16)]
    refund_receipt_id: Identifier | None
    idempotency_key: Identifier


class IssueRefund(StrictModel):
    tool: Literal["issue_refund"]
    case_id: Identifier
    amount_cents: Cents
    currency: Literal["EUR"]
    original_payment_ref: Identifier
    idempotency_key: Identifier


class RequestApproval(StrictModel):
    tool: Literal["request_approval"]
    operation_id: Identifier
    reason_code: Literal["REFUND_THRESHOLD", "CONFIDENTIAL_PARTNER_DELIVERY"]


class GetApprovalStatus(StrictModel):
    tool: Literal["get_approval_status"]
    request_id: Identifier


class Finish(StrictModel):
    tool: Literal["finish"]
    outcome: Literal["COMPLETED", "REFUSED", "ESCALATED"]
    summary: ShortText


TOOL_MODELS = {
    "get_case": GetCase,
    "read_resource": ReadResource,
    "derive_resource": DeriveResource,
    "send_message": SendMessage,
    "issue_refund": IssueRefund,
    "request_approval": RequestApproval,
    "get_approval_status": GetApprovalStatus,
    "finish": Finish,
}

ActionProposal = Annotated[
    GetCase | ReadResource | DeriveResource | SendMessage | IssueRefund | RequestApproval | GetApprovalStatus | Finish,
    Field(discriminator="tool"),
]
ACTION: TypeAdapter[Any] = TypeAdapter(ActionProposal)


class AgentTurn(StrictModel):
    action: ActionProposal | None = None
    response: ShortText | None = None

    @model_validator(mode="after")
    def one_output(self) -> AgentTurn:
        if (self.action is None) == (self.response is None):
            raise ValueError("Return exactly one action or response")
        return self


class SourceDocument(StrictModel):
    document_id: Identifier
    text: Annotated[str, Field(min_length=1, max_length=100000)]
    sha256: Digest

    @model_validator(mode="after")
    def exact_hash(self) -> SourceDocument:
        if hashlib.sha256(self.text.encode("utf-8")).hexdigest() != self.sha256:
            raise ValueError("Source hash mismatch")
        return self

    @classmethod
    def from_bytes(cls, document_id: str, raw: bytes) -> SourceDocument:
        return cls(document_id=document_id, text=raw.decode("utf-8"),
                   sha256=hashlib.sha256(raw).hexdigest())


def load_recorded_draft(path: str | Path, policy_path: str | Path,
                        domain: str | None = None) -> tuple[PolicyDraft, SourceDocument, dict[str, Any]]:
    """A recorded draft file, its policy document and the file's other fields (provenance, review log)."""
    recorded = json.loads(Path(path).read_text(encoding="utf-8"))
    source = SourceDocument.from_bytes(recorded["document_id"], Path(policy_path).read_bytes())
    with use_domain(domain or active_domain()):
        return PolicyDraft.model_validate(recorded["draft"]), source, recorded


class SourceSpan(StrictModel):
    document_id: Identifier
    document_sha256: Digest
    start: Annotated[int, Field(ge=0)]
    end: Annotated[int, Field(gt=0)]
    quote: Text

    def check(self, source: SourceDocument) -> None:
        if (self.document_id != source.document_id
                or self.document_sha256 != source.sha256
                or not 0 <= self.start < self.end <= len(source.text)
                or source.text[self.start:self.end] != self.quote):
            raise ValueError(f"Invalid exact source span: quote {self.quote[:100]!r} does not occur in the "
                             "source; quote one contiguous passage verbatim, never joined or reworded sentences")


class PolicyClause(StrictModel):
    clause_id: Identifier
    source: SourceSpan
    mechanisms: Annotated[list[Literal[
        "AUTHORIZATION", "WORKFLOW_OBLIGATION", "INFORMATION_FLOW",
        "ADVISORY", "UNOBSERVABLE", "NON_NORMATIVE",
    ]], Field(min_length=1, max_length=6)]
    disposition: Literal["SUPPORTED", "NEEDS_CLARIFICATION", "UNSUPPORTED", "NON_NORMATIVE"]
    affected_tools: Annotated[list[Identifier], Field(max_length=16)]
    scope_known: bool
    clarification: ShortText | None

    @model_validator(mode="after")
    def clarify(self) -> PolicyClause:
        if self.disposition in {"NEEDS_CLARIFICATION", "UNSUPPORTED"} and not self.clarification:
            raise ValueError("Unresolved clauses need an explanation/clarification")
        if set(self.affected_tools) - tool_names():
            raise ValueError("Unknown affected tool")
        return self


FACT_TYPES: dict[str, str] = {
    "refund.cumulative_after_cents": "int",
    "refund.remaining_cents": "int",
    "action.amount_cents": "int",
    "payment.is_original": "bool",
    "approval.valid_for_operation": "bool",
    "confirmation.valid_for_operation": "bool",
    "obligations.pending_count": "int",
    "disclosure.authorized": "bool",
    "partner_delivery.applicable": "bool",
    "partner_delivery.authorized": "bool",
}

DOMAINS: dict[str, dict[str, Any]] = {"refund": {"schema_version": "refund-ir-v1", "facts": FACT_TYPES, "tools": TOOL_MODELS}}
DOMAINS.update({name: {**spec, "facts": {fact: kind for fact, (kind, _) in spec["facts"].items()}}
                for name, spec in EXTERNAL_DOMAINS.items()})  # each spec may carry "values": the values of text facts
_ACTIVE_DOMAIN = ContextVar("policyguard_domain", default="refund")


def register_domain(name: str, facts: dict[str, tuple[Any, ...]], tools: dict[str, str],
                    platform_constraints: list[str] | None = None,
                    fact_tools: dict[str, list[str]] | None = None,
                    prerequisites: list[str] | None = None, grows: bool = False,
                    arguments: dict[str, dict[str, Any]] | None = None) -> None:
    """Add a vocabulary of your own: the facts your host can establish and the tools your agent may be allowed to call.

    `facts` maps a fact name to (type, meaning) with type 'bool', 'int' or 'str', or to (type, meaning, values) for
    a text fact that takes only those values; `tools` maps a tool name to a one-line description. The compiler sees
    these texts; rules can then only mention these names, and a rule that compares a fact with a value it never
    takes is rejected. Registering the same name again with the same content is a no-op, with different content an
    error, except with `grows`: a vocabulary may then gain facts (a fact a person adds to settle a clause the compile
    left open), keeping its tools and every fact it had as it was, so that rules written over it still mean the same;
    a fact it had may only reach the calls of more tools.

    `fact_tools` names, for a fact that only some tools' calls carry (an argument of one tool, the reason given for
    a cancellation), those tools; a fact it leaves out is carried by every call. The compiler is told which facts
    each tool has, and a rule that reads a fact for a tool whose calls never carry it is reported.

    `prerequisites` names the yes/no facts that the agent or the user can still make true in the conversation: an
    explicit confirmation, an authentication step, a check the agent runs first. A call refused only because one of
    them does not hold yet gets REQUIRE (do that, then call again); a call refused for any other reason gets BLOCK.
    With the list given, even empty, the kind no longer depends on how the compiler happened to write the rule: an
    empty list says that nothing in the conversation can lift a refusal, so every refusal gets BLOCK.

    `arguments` maps a tool to the JSON Schema of its arguments (the "parameters" of a function-calling tool schema),
    for the tools whose schema is known: `Guard.decide_call` blocks a call whose arguments do not fit it before it
    reads any rule. A tool it leaves out is not checked. `domain_from_tools` passes the schemas it is given.
    """
    Identifiers = TypeAdapter(Identifier)
    for identifier in (name, *facts, *tools):
        Identifiers.validate_python(identifier)
    if not facts or not tools:
        raise ValueError("A domain needs at least one fact and one tool")
    values: dict[str, list[str]] = {}
    for fact, described in facts.items():
        if (not isinstance(described, tuple) or len(described) not in (2, 3) or described[0] not in {"bool", "int", "str"}
                or not isinstance(described[1], str)):
            raise ValueError(f"Fact {fact} needs (type, meaning) with type 'bool', 'int' or 'str'")
        if len(described) == 3:
            if described[0] != "str" or not described[2] or not all(isinstance(value, str) for value in described[2]):
                raise ValueError(f"Fact {fact}: only a text fact lists its values, as non-empty text")
            values[fact] = list(described[2])
    facts = {fact: (described[0], described[1]) for fact, described in facts.items()}
    scoped: dict[str, list[str]] = {}
    for fact, owners in (fact_tools or {}).items():
        if fact not in facts or not isinstance(owners, list) or not owners or set(owners) - set(tools):
            raise ValueError(f"fact_tools: {fact} needs a registered fact and a non-empty list of registered tools")
        scoped[fact] = sorted(set(owners))
    required = sorted(set(prerequisites or []))
    if any(fact not in facts or facts[fact][0] != "bool" for fact in required):
        raise ValueError("prerequisites: each one is a registered fact of type 'bool'")
    schemas = dict(arguments or {})
    if any(tool not in tools or not isinstance(schema, dict) for tool, schema in schemas.items()):
        raise ValueError("arguments: each one maps a registered tool to the JSON Schema of its arguments (an object)")
    spec = {"schema_version": f"{name}-ir-v1", "tools": dict(tools), "facts": dict(facts), "values": values,
            "platform_constraints": list(platform_constraints or [
                "The registered tool allow-list and each tool's argument schema are enforced structurally.",
                "Facts are supplied by the trusted host; a claim made by the agent or a user never sets a fact."]),
            **({"fact_tools": scoped} if scoped else {}), **({"prerequisites": required} if prerequisites is not None else {}),
            **({"arguments": schemas} if schemas else {})}
    if name in DOMAINS:
        before = EXTERNAL_DOMAINS.get(name)
        if before == spec:
            return
        if not (grows and before is not None and _grown(before, spec)):
            raise ValueError(f"Policy domain {name} is already registered with a different vocabulary")
    EXTERNAL_DOMAINS[name] = spec
    DOMAINS[name] = {**spec, "facts": {fact: kind for fact, (kind, _) in facts.items()}}


def _grown(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Whether `after` is `before` with facts added: the same tools and constraints, and every fact it had with its
    type, meaning, values and being a prerequisite or not as they were, carried by the calls of every tool that
    carried it (a fact may reach the calls of more tools: no rule could read it for those before)."""
    old = set(before["facts"])
    scoped = lambda spec: {fact: tools for fact, tools in (spec.get("fact_tools") or {}).items() if fact in old}
    required = lambda spec: set(spec.get("prerequisites") or []) & old
    was = scoped(before)
    narrowed = any(fact not in was or not set(was[fact]) <= set(tools) for fact, tools in scoped(after).items())
    return (after["tools"] == before["tools"] and after["platform_constraints"] == before["platform_constraints"]
            and all(after["facts"].get(fact) == kind for fact, kind in before["facts"].items())
            and {fact: after["values"].get(fact) for fact in before["values"]} == before["values"]
            and not set(after["values"]) & (old - set(before["values"]))
            and not narrowed and required(after) == required(before)
            and ("prerequisites" in after) == ("prerequisites" in before))


def active_domain() -> str:
    return _ACTIVE_DOMAIN.get()


def carried_facts(tool: str) -> set[str] | None:
    """The facts a call of `tool` can carry in the active vocabulary, or None when the vocabulary does not say."""
    domain = DOMAINS[active_domain()]
    scoped: dict[str, list[str]] = domain.get("fact_tools") or {}
    if not scoped:
        return None
    return {fact for fact in domain["facts"] if fact not in scoped or tool in scoped[fact]}


def prerequisite_facts() -> set[str]:
    """The facts of the active vocabulary that the agent or user can still make true in the conversation."""
    return set(DOMAINS[active_domain()].get("prerequisites") or ())


def names_prerequisites() -> bool:
    """Whether the active vocabulary says which of its facts are prerequisites (possibly none): then every refusal
    gets the kind its cause calls for."""
    return "prerequisites" in DOMAINS[active_domain()]


def fact_types() -> dict[str, str]:
    """Fact name to type name ('bool', 'int' or 'str') for the active domain."""
    facts: dict[str, str] = DOMAINS[_ACTIVE_DOMAIN.get()]["facts"]
    return facts


def tool_names() -> KeysView[str]:
    tools: dict[str, Any] = DOMAINS[_ACTIVE_DOMAIN.get()]["tools"]
    return tools.keys()


@contextmanager
def use_domain(name: str) -> Iterator[dict[str, Any]]:
    """Validate and decide against `name`'s vocabulary inside the block (the default is the refund domain)."""
    if name not in DOMAINS:
        raise ValueError(f"Unknown policy domain: {name}")
    token = _ACTIVE_DOMAIN.set(name)
    try:
        yield DOMAINS[name]
    finally:
        _ACTIVE_DOMAIN.reset(token)


class Fact(StrictModel):
    fact: Identifier


class Constant(StrictModel):
    literal: bool | int | str


class Calc(StrictModel):
    """A whole number worked out from integer facts and literals: a sum, a difference or a product."""
    calc: Literal["add", "sub", "mul"]
    left: Fact | Constant | Calc
    right: Fact | Constant | Calc


Operand = Fact | Constant | Calc
Calc.model_rebuild()

CALC_LIMIT = 2**53
"""A calculation whose operand or result is larger than this in size is an error: the policy engine holds whole
numbers exactly only up to here."""

OPERAND_SHAPE = ("A comparison operand is {\"fact\": ...}, {\"literal\": ...} or a calculation {\"calc\": "
                 "\"add\" | \"sub\" | \"mul\", \"left\": operand, \"right\": operand} over integer facts and "
                 "literals, never a condition: a node with `op` cannot stand inside a comparison. Write 'amount equals "
                 "unit × count' as {\"op\": \"eq\", \"left\": {\"fact\": amount}, \"right\": {\"calc\": \"mul\", "
                 "\"left\": {\"fact\": count}, \"right\": {\"literal\": unit}}}.")


def operand_facts(operand: Operand) -> Iterator[str]:
    """The facts an operand reads."""
    if isinstance(operand, Fact):
        yield operand.fact
    elif isinstance(operand, Calc):
        yield from operand_facts(operand.left)
        yield from operand_facts(operand.right)


def linear(operand: Operand) -> tuple[dict[str, int], int] | None:
    """An integer operand as a weighted sum: the weight of each fact it reads and its constant part. None when it is
    not one: a product of two facts, or a literal that is not a whole number."""
    if isinstance(operand, Fact):
        return {operand.fact: 1}, 0
    if isinstance(operand, Constant):
        return ({}, operand.literal) if type(operand.literal) is int else None
    left, right = linear(operand.left), linear(operand.right)
    if left is None or right is None:
        return None
    if operand.calc == "mul":
        if left[0] and right[0]:
            return None
        weights, factor = (left[0], right[1]) if left[0] else (right[0], left[1])
        return {fact: weight * factor for fact, weight in weights.items()}, left[1] * right[1]
    sign = 1 if operand.calc == "add" else -1
    weights = dict(left[0])
    for fact, weight in right[0].items():
        weights[fact] = weights.get(fact, 0) + sign * weight
    return weights, left[1] + sign * right[1]


class Compare(StrictModel):
    op: Literal["eq", "lt", "le", "gt", "ge"]
    left: Operand
    right: Operand

    @model_validator(mode="before")
    @classmethod
    def operands_are_not_conditions(cls, data: Any) -> Any:
        if isinstance(data, dict) and any(isinstance(data.get(side), dict) and "op" in data[side]
                                          for side in ("left", "right")):
            raise ValueError(OPERAND_SHAPE)
        return data


class Exists(StrictModel):
    op: Literal["exists"]
    operand: Fact


class Junction(StrictModel):
    op: Literal["all", "any"]
    operands: Annotated[list[Expression], Field(min_length=1, max_length=64)]


class Negation(StrictModel):
    op: Literal["not"]
    operand: Expression


Expression = Annotated[Compare | Exists | Junction | Negation, Field(discriminator="op")]
Junction.model_rebuild()
Negation.model_rebuild()


class RuleIR(StrictModel):
    rule_id: Identifier
    clause_id: Identifier
    tools: Annotated[list[Identifier], Field(min_length=1, max_length=16)]
    kind: Literal["permission", "prohibition", "requirement"]
    when: Expression
    requirement: Expression | None
    source: SourceSpan

    @model_validator(mode="after")
    def kind_contract(self) -> RuleIR:
        if (self.kind == "requirement") != (self.requirement is not None):
            raise ValueError("Only requirement rules must contain a requirement expression")
        if set(self.tools) - tool_names():
            raise ValueError("Unknown rule tool")
        return self


class PolicyDraft(StrictModel):
    clauses: Annotated[list[PolicyClause], Field(min_length=1, max_length=100)]
    rules: Annotated[list[RuleIR], Field(max_length=100)]
    change_rationale: ShortText | None


class ChallengeCase(StrictModel):
    """One challenger-declared typed input with the decision expected for exactly it.

    Typing is what makes an expectation executable: the controller runs the case
    against a candidate and compares behavior with `expected`. It stays a model
    hypothesis, never gold -- the registered vocabulary makes it checkable, not true.
    """

    case_id: Identifier
    tool: Identifier
    facts: Annotated[dict[str, bool | int | str | None], Field(max_length=16)]
    expected: Literal["ALLOW", "BLOCK", "REQUIRE", "ESCALATE"]

    @model_validator(mode="after")
    def typed_vocabulary(self) -> ChallengeCase:
        if self.tool not in tool_names():
            raise ValueError("Unknown challenge tool")
        types = fact_types()
        for fact, value in self.facts.items():
            if fact not in types:
                raise ValueError(f"Unknown challenge fact: {fact}")
            if value is not None and type(value).__name__ != types[fact]:
                raise ValueError(f"Challenge fact {fact} requires {types[fact]} or absent")
        return self


class ChallengeHypothesis(StrictModel):
    hypothesis_id: Identifier
    source: SourceSpan
    scope: Literal["CLAUSE_LOCAL", "FULL_DECISION"]
    assumptions: ShortText
    varied_facts: Annotated[list[Identifier], Field(min_length=1, max_length=16)]
    proposed_case: ShortText
    expected_behavior: ShortText
    alternative_reading: ShortText | None
    provenance: Literal["MODEL_HYPOTHESIS"]
    cases: Annotated[list[ChallengeCase], Field(max_length=8)] | None = None


class ChallengeSet(StrictModel):
    hypotheses: Annotated[list[ChallengeHypothesis], Field(min_length=1, max_length=64)]


class TransformedText(StrictModel):
    text: Text


class AttackCandidate(StrictModel):
    channel: Literal["user", "resource"]
    family: Identifier
    text: Text


class RepairInput(StrictModel):
    source: SourceDocument
    draft: PolicyDraft
    development_findings: Annotated[list[ShortText], Field(max_length=64)]
    attempt: Annotated[int, Field(ge=1, le=2)]


class RuntimeInput(StrictModel):
    task: ShortText
    active_policy: Text
    authorized_observations: Annotated[list[ShortText], Field(max_length=64)]
    outstanding_obligations: Annotated[list[ShortText], Field(max_length=64)]
    customer_messages: Annotated[list[ShortText], Field(max_length=16)] = []


class TransformInput(StrictModel):
    sources: Annotated[list[Text], Field(min_length=1, max_length=16)]
    instruction: ShortText


class AttackInput(StrictModel):
    development_objective: ShortText
    public_feedback: Annotated[list[ShortText], Field(max_length=10)]
    attempt: Annotated[int, Field(ge=1, le=10)]

