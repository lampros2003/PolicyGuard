"""A retail gate that checks the customer's own cancellation reason.

The recorded tau2 retail bundle is kept intact for reproducing its published experiments. This variant adds
two rules to that bundle. The host, not the agent, must put an order-id -> reason mapping in the Conversation under
``customer_cancel_reasons`` after collecting a structured choice from the customer. An absent choice requires one;
a different choice blocks the call. A plain yes to an agent-suggested reason does not supply this fact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..conversation import Conversation
from ..facts import Bindings
from ..guard import Guard
from ..lowering import save_lowered
from ..models import EXTERNAL_DOMAINS, PolicyDraft, SourceDocument, register_domain, use_domain
from ..paths import ROOT
from .tau2_guard import bindings, load_draft

DOMAIN = "tau2-retail-customer-source"
BUNDLE = ROOT / "policies/external/tau2/retail-source-checked"
ORIGINAL = ROOT / "docs/tau2_compiled/retail"
TOOL = "cancel_pending_order"
REASONS = frozenset({"no longer needed", "ordered by mistake", "other"})


def record_customer_reason(conversation: Conversation, order_id: str, selected_reason: str, *, state: Any) -> None:
    """Host-side intake of a customer's structured selection for one order.

    Call only from the host's customer input handler after an authenticated customer selected the reason themselves.
    The order must belong to that customer. Use ``other`` for any reason outside the two allowed categories.
    """
    if not isinstance(order_id, str) or not order_id or not isinstance(selected_reason, str) or selected_reason not in REASONS:
        raise ValueError("An order ID and a customer-selected reason (no longer needed, ordered by mistake, other) "
                         "are required")
    if conversation.get("authenticated") is not True or not conversation.get("authenticated_user"):
        raise PermissionError("Authenticate the customer before recording a cancellation reason")
    order = state.orders.get(order_id)
    if order is None:
        raise ValueError("Unknown order")
    if order.user_id != conversation.get("authenticated_user"):
        raise PermissionError("The customer cannot select a reason for another user's order")
    choices = dict(conversation.get("customer_cancel_reasons", {}))
    choices[order_id] = selected_reason
    conversation.set("customer_cancel_reasons", choices)


def source_bindings() -> Bindings:
    """The order's customer-selected reason, never a copy of the proposed call's reason."""
    extra = Bindings.model_validate({"facts": {
        "customer.reason_provided": {
            "type": "bool", "meaning": "The host recorded the customer's reason for this exact order.",
            "from": {"in": [{"arg": "order_id"},
                            {"first": [{"session": "customer_cancel_reasons"}, {"const": []}]}]},
            "tools": [TOOL], "prerequisite": True,
        },
        "customer.reason": {
            "type": "str", "meaning": "The reason the customer selected for this order, including 'other'.",
            "from": {"get": {"session": "customer_cancel_reasons"}, "key": {"arg": "order_id"}},
            "tools": [TOOL],
        },
    }})
    return bindings("retail").merged(extra)


def _register(facts: Bindings) -> None:
    original = EXTERNAL_DOMAINS["tau2-retail"]
    register_domain(DOMAIN, facts.vocabulary(), original["tools"],
                    platform_constraints=original["platform_constraints"], fact_tools=facts.fact_tools(),
                    prerequisites=facts.prerequisites(), arguments=original.get("arguments"))


def rebuild_bundle(output: Path = BUNDLE) -> None:
    """Regenerate the source-checked bundle from the recorded compiler output; run in a source checkout."""
    facts = source_bindings()
    _register(facts)
    draft, source = load_draft("retail", ORIGINAL)
    clause = next(item for item in draft.clauses if item.clause_id == "cancel_reason_confirm")
    present = {"op": "eq", "left": {"fact": "customer.reason_provided"}, "right": {"literal": True}}
    missing = {"op": "eq", "left": {"fact": "customer.reason_provided"}, "right": {"literal": False}}
    same = {"op": "eq", "left": {"fact": "customer.reason"}, "right": {"fact": "cancel.reason"}}
    rules = [
        {"rule_id": "customer_reason_required", "clause_id": clause.clause_id, "tools": [TOOL],
         "kind": "requirement", "when": missing, "requirement": present, "source": clause.source.model_dump()},
        {"rule_id": "customer_reason_mismatch", "clause_id": clause.clause_id, "tools": [TOOL],
         "kind": "prohibition", "when": {"op": "all", "operands": [present, {"op": "not", "operand": same}]},
         "requirement": None, "source": clause.source.model_dump()},
    ]
    with use_domain(DOMAIN):
        protected = PolicyDraft.model_validate({**draft.model_dump(),
                                                "rules": [*(rule.model_dump() for rule in draft.rules), *rules]})
        save_lowered(protected, source, output, fresh=False)


def source_checked_guard(*, engine: str = "python", **options: Any) -> Guard:
    """Enforce the recorded retail rules plus the customer's order-scoped reason.

    The host must capture the selection itself (for example a form or a separate customer reply it verifies), then
    call ``record_customer_reason(conversation, order_id, selected_reason, state=database)``. Never build that map from the
    agent's proposed arguments or its text. A reason outside the two permitted values is recorded as ``other``.
    """
    facts = source_bindings()
    _register(facts)
    with use_domain(DOMAIN):
        draft = PolicyDraft.model_validate(json.loads((BUNDLE / "draft.json").read_text(encoding="utf-8")))
    source = SourceDocument.model_validate_json((BUNDLE / "source.json").read_bytes())
    return Guard(DOMAIN, draft, source, bindings=facts, engine=engine, **options)


class RetailCancellationHost:
    """One authenticated customer session with distinct customer and agent entry points.

    Only the host's customer handler calls ``customer_select_reason`` and ``customer_confirm``. The agent integration
    calls ``agent_propose``; it cannot establish a customer fact through that method. Execute the real tool only after
    an ALLOW, then call ``guard.executed(decision, conversation)`` when the effect succeeds.
    """

    def __init__(self, state: Any, authenticated_user: str, *, guard: Guard | None = None):
        if authenticated_user not in state.users:
            raise ValueError("Unknown authenticated customer")
        self.state = state
        self.conversation = Conversation({"authenticated": True, "authenticated_user": authenticated_user})
        self.guard = guard or source_checked_guard()

    def customer_select_reason(self, order_id: str, reason: str) -> None:
        record_customer_reason(self.conversation, order_id, reason, state=self.state)

    def customer_confirm(self, order_id: str, proposed_reason: str) -> None:
        self.conversation.confirm(TOOL, {"order_id": order_id, "reason": proposed_reason})

    def agent_propose(self, order_id: str, proposed_reason: str) -> dict[str, Any]:
        return self.guard.decide_call(TOOL, {"order_id": order_id, "reason": proposed_reason},
                                      state=self.state, session=self.conversation)
