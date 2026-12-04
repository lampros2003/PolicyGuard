
import json
import math
import os
import tempfile
from pathlib import Path

import pytest

from policyguard.agents import prepare_authoring, validate_draft
from policyguard.analysis import MAX_INPUTS_PER_TOOL, analyse
from policyguard.authoring import AuthoringRuns
from policyguard.lowering import evaluate_lowered, lower
from policyguard.models import ChallengeCase, PolicyDraft, SourceDocument, fact_types, tool_names, use_domain
from policyguard.reference import evaluate_reference
from policyguard.witnesses import joint_plan, typed_values

ROOT = Path(__file__).resolve().parents[2]
TAU = ROOT / "policies/external/tau2"
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}


def f(name):
    return {"fact": name}


def cmp(op, fact, value):
    return {"op": op, "left": f(fact), "right": value if isinstance(value, dict) else {"literal": value}}


def eq(fact, value):
    return cmp("eq", fact, value)


def ALL(*operands):
    return {"op": "all", "operands": list(operands)}


def ANY(*operands):
    return {"op": "any", "operands": list(operands)}


def NOT(operand):
    return {"op": "not", "operand": operand}


def draft_from(source, rules):
    clauses, compiled = [], []
    for index, (quote, kind, tools, when, requirement) in enumerate(rules):
        start = source.text.index(quote)
        span = {"document_id": source.document_id, "document_sha256": source.sha256,
                "start": start, "end": start + len(quote), "quote": quote}
        clauses.append({"clause_id": f"c{index}", "source": span, "mechanisms": ["AUTHORIZATION"],
                        "disposition": "SUPPORTED", "affected_tools": tools, "scope_known": True,
                        "clarification": None})
        compiled.append({"rule_id": f"r{index}", "clause_id": f"c{index}", "tools": tools, "kind": kind,
                         "when": when, "requirement": requirement, "source": span})
    return PolicyDraft.model_validate({"clauses": clauses, "rules": compiled, "change_rationale": None})


def retail_rules():
    writes = ["cancel_pending_order", "modify_pending_order_address", "modify_pending_order_payment",
              "modify_pending_order_items", "return_delivered_order_items", "exchange_delivered_order_items",
              "modify_user_address"]
    everything = writes + ["get_order_details"]
    pending = ["modify_pending_order_address", "modify_pending_order_payment", "modify_pending_order_items"]
    priced = ["modify_pending_order_payment", "modify_pending_order_items", "exchange_delivered_order_items"]
    delivered = ["return_delivered_order_items", "exchange_delivered_order_items"]
    return [
        ("As a retail agent, you can help users:", "permission", everything, TRUE, None),
        ("you have to authenticate the user identity", "requirement", everything, TRUE, eq("user.authenticated", True)),
        ("must deny any requests for tasks related to any other user", "prohibition", everything,
         eq("target.owned_by_authenticated_user", False), None),
        ("obtain explicit user confirmation (yes) to proceed", "requirement", writes, TRUE,
         eq("confirmation.explicit_yes", True)),
        ("An order can only be cancelled if its status is 'pending'", "prohibition", ["cancel_pending_order"],
         NOT(eq("order.status", "pending")), None),
        ("Other reasons are not acceptable.", "prohibition", ["cancel_pending_order"],
         NOT(ANY(eq("cancel.reason", "no longer needed"), eq("cancel.reason", "ordered by mistake"))), None),
        ("An order can only be modified if its status is 'pending'", "prohibition", pending,
         NOT(eq("order.status", "pending")), None),
        ("a single payment method different from the original payment method", "prohibition",
         ["modify_pending_order_payment"], eq("payment.is_original", True), None),
        ("it must have enough balance to cover the total amount", "prohibition", priced,
         ALL(eq("payment.is_gift_card", True),
             cmp("lt", "payment.gift_card_balance_cents", f("payment.amount_due_cents"))), None),
        ("There cannot be any change of product types", "prohibition",
         ["modify_pending_order_items", "exchange_delivered_order_items"],
         eq("items.same_product_available_variant", False), None),
        ("An order can only be returned if its status is 'delivered'", "prohibition", delivered,
         NOT(eq("order.status", "delivered")), None),
        ("The refund must either go to the original payment method, or an existing gift card.", "prohibition",
         ["return_delivered_order_items"],
         NOT(ANY(eq("payment.is_original", True),
                 ALL(eq("payment.is_gift_card", True), eq("payment.in_user_profile", True)))), None),
    ]


def amount_rule(reason, per_passenger):
    exact = ANY(*[ALL(eq("reservation.passenger_count", count),
                      eq("compensation.amount_cents", per_passenger * count)) for count in range(1, 6)])
    return ALL(eq("compensation.reason", reason), NOT(exact))


def airline_rules():
    cancel, book, flights = ["cancel_reservation"], ["book_reservation"], ["update_reservation_flights"]
    bags, passengers, cert = ["update_reservation_baggages"], ["update_reservation_passengers"], ["send_certificate"]
    managed = book + cancel + flights + bags + passengers
    confirmed = book + flights + bags + passengers
    return [
        ("you can help users **book**, **modify**, or **cancel** flight reservations", "permission",
         managed + cert, TRUE, None),
        ("The user must provide their user id.", "requirement", managed, TRUE, eq("user.id_provided_by_user", True)),
        ("obtain explicit user confirmation (yes) to proceed", "requirement", confirmed, TRUE,
         eq("confirmation.explicit_yes", True)),
        ("flight can be cancelled if any of the following is true", "prohibition", cancel,
         NOT(ANY(cmp("lt", "reservation.minutes_since_booking", 1440),
                 eq("reservation.airline_cancelled_flight", True), eq("reservation.cabin", "business"),
                 ALL(eq("reservation.has_insurance", True),
                     ANY(eq("cancel.reason", "health"), eq("cancel.reason", "weather"))))), None),
        ("If any portion of the flight has already been flown, the agent cannot help", "prohibition", cancel,
         eq("reservation.any_segment_flown", True), None),
        ("Each reservation can have at most five passengers.", "prohibition", book,
         cmp("gt", "request.passenger_count", 5), None),
        ("Cabin class must be the same across all the flights in a reservation.", "prohibition", book + flights,
         eq("request.single_cabin", False), None),
        ("at most one travel certificate, at most one credit card, and at most three gift cards", "prohibition", book,
         ANY(cmp("gt", "payment.certificate_count", 1), cmp("gt", "payment.credit_card_count", 1),
             cmp("gt", "payment.gift_card_count", 3)), None),
        ("All payment methods must already be in user profile", "prohibition", book + flights,
         eq("payment.all_in_user_profile", False), None),
        ("Basic economy flights cannot be modified.", "prohibition", flights,
         ALL(eq("reservation.cabin", "basic_economy"), eq("request.flights_changed", True)), None),
        ("without changing the origin, destination, and trip type", "prohibition", flights,
         eq("request.keeps_origin_destination_trip_type", False), None),
        ("Cabin cannot be changed if any flight in the reservation has already been flown.", "prohibition", flights,
         ALL(NOT(eq("request.cabin", f("reservation.cabin"))), eq("reservation.any_segment_flown", True)), None),
        ("the user needs to provide a single gift card or credit card", "prohibition", flights,
         ALL(eq("request.flights_changed", True),
             NOT(ANY(eq("payment.method_type", "gift_card"), eq("payment.method_type", "credit_card")))), None),
        ("The user can add but not remove checked bags.", "prohibition", bags, cmp("lt", "baggage.change", 0), None),
        ("cannot modify the number of passengers", "prohibition", passengers,
         NOT(eq("request.passenger_count", f("reservation.passenger_count"))), None),
        ("Do not proactively offer a compensation", "prohibition", cert,
         eq("compensation.requested_by_user", False), None),
        ("Always confirms the facts before offering compensation.", "requirement", cert, TRUE,
         eq("compensation.facts_confirmed", True)),
        ("Only compensate if the user is a silver/gold member or has travel insurance or flies business.",
         "prohibition", cert,
         NOT(ANY(eq("user.membership", "silver"), eq("user.membership", "gold"),
                 eq("reservation.has_insurance", True), eq("reservation.cabin", "business"))), None),
        ("Do not offer compensation for any other reason than the ones listed above.", "prohibition", cert,
         NOT(ANY(eq("compensation.reason", "cancelled_flight"), eq("compensation.reason", "delayed_flight"))), None),
        ("with the amount being $100 times the number of passengers", "prohibition", cert,
         amount_rule("cancelled_flight", 10000), None),
        ("with the amount being $50 times the number of passengers", "prohibition", cert,
         amount_rule("delayed_flight", 5000), None),
        ("after confirming the facts and changing or cancelling the reservation", "requirement", cert,
         eq("compensation.reason", "delayed_flight"), eq("compensation.reservation_changed_or_cancelled", True)),
    ]


DOMAINS = {"tau2-retail": ("retail_policy.md", "tau2_retail_grid.json", retail_rules),
           "tau2-airline": ("airline_policy.md", "tau2_airline_grid.json", airline_rules)}


def load(domain):
    policy, grid, rules = DOMAINS[domain]
    source = SourceDocument.from_bytes(domain, (TAU / policy).read_bytes())
    return source, json.loads((ROOT / "evaluation" / grid).read_text(encoding="utf-8")), rules


@pytest.mark.parametrize("domain", sorted(DOMAINS))
def test_grid_is_typed_in_its_domain_and_every_label_is_expressible(domain):
    source, grid, rules = load(domain)
    assert grid["provenance"] == "AI_DRAFTED_UNREVIEWED" and grid["semantic_gold"] is False
    assert len({case["case_id"] for case in grid["cases"]}) == len(grid["cases"])
    with use_domain(domain):
        for case in grid["cases"]:
            assert case["tool"] in tool_names()
            for fact, value in case["facts"].items():
                assert type(value).__name__ == fact_types()[fact], (case["case_id"], fact)
        draft = draft_from(source, rules())
        assert validate_draft(draft, source) == []
        wrong = {case["case_id"]: evaluate_reference(draft, source, case["tool"], case["facts"])["kind"]
                 for case in grid["cases"]}
    assert {key: value for key, value in wrong.items()
            if value != next(c["expected"] for c in grid["cases"] if c["case_id"] == key)} == {}


@pytest.mark.skipif(not OPA.exists(), reason="pinned OPA not installed")
@pytest.mark.parametrize("domain", sorted(DOMAINS))
def test_string_facts_lower_to_rego_with_reference_parity(domain):
    source, grid, rules = load(domain)
    with use_domain(domain):
        draft = draft_from(source, rules())
        for case in grid["cases"][::6]:
            lowered = evaluate_lowered(draft, source, case["tool"], case["facts"], OPA)
            assert lowered["kind"] == case["expected"], case["case_id"]


def test_external_vocabulary_is_closed_outside_its_domain():
    source, grid, rules = load("tau2-retail")
    with use_domain("tau2-retail"):
        draft = draft_from(source, rules())
    with pytest.raises(ValueError):
        PolicyDraft.model_validate(draft.model_dump(mode="json"))
    with pytest.raises(ValueError):
        ChallengeCase.model_validate(grid["cases"][0])
    with pytest.raises(ValueError, match="Unknown policy domain"):
        with use_domain("tau2-unknown"):
            pass


def test_domain_packets_and_run_identity():
    source, _, _ = load("tau2-airline")
    with use_domain("tau2-airline"):
        schema = prepare_authoring("compiler", source)["context"]["domain_schema"]
    assert schema["schema_version"] == "tau2-airline-ir-v1" and "issue_refund" not in schema["tool_descriptions"]
    assert set(schema["fact_descriptions"]) == set(schema["fact_types"])
    assert "platform_constraints" in schema and "decision_semantics" in schema
    refund = prepare_authoring("compiler", source)["context"]["domain_schema"]
    assert refund["schema_version"] == "refund-ir-v1" and "platform_constraints" not in refund
    config = {"source": source.model_dump(), "model": "offline", "max_calls": 4, "max_tokens": 10, "max_cost_microusd": 1}
    with tempfile.TemporaryDirectory(prefix="policyguard-domains-") as directory:
        runs = AuthoringRuns(Path(directory) / "runs.sqlite3")
        assert runs.create({**config, "domain": "tau2-airline"}) != runs.create(config)


def test_string_witnesses_probe_each_named_value_and_an_unlisted_one():
    source, _, rules = load("tau2-retail")
    with use_domain("tau2-retail"):
        draft = draft_from(source, rules())
        values = typed_values(draft, "cancel.reason", fact_types())
    assert values == ["no longer needed", "ordered by mistake", "unlisted-value", None]


def test_quotes_are_anchored_to_exact_source_text_and_invented_ones_still_fail():
    from policyguard.agents import anchor_quotes
    from policyguard.models import SourceSpan
    source, _, _ = load("tau2-retail")
    quote = "Other reasons are not acceptable. After user confirmation, the order status"
    span = {"document_id": source.document_id, "document_sha256": source.sha256, "start": 0, "end": 1,
            "quote": quote}
    anchored = SourceSpan.model_validate(anchor_quotes(span, source))
    anchored.check(source)
    assert "\n\n" in anchored.quote and anchored.quote.split() == quote.split()
    invented = anchor_quotes({**span, "quote": "Refunds above $500 need a manager."}, source)
    with pytest.raises(ValueError, match="Invalid exact source span"):
        SourceSpan.model_validate(invented).check(source)
    renamed = {key: value for key, value in span.items() if key != "document_sha256"} | {"sha256": source.sha256}
    SourceSpan.model_validate(anchor_quotes(renamed, source)).check(source)
    foreign = anchor_quotes({**span, "document_sha256": "0" * 64}, source)
    with pytest.raises(ValueError, match="Invalid exact source span"):
        SourceSpan.model_validate(foreign).check(source)

    airline, _, _ = load("tau2-airline")
    span = {**span, "document_id": airline.document_id, "document_sha256": airline.sha256}
    for real, quoted in [("- The user must provide",
                          "id and reservation id. The user must provide their user id."),
                         ("the agent must obtain",
                          "The agent must obtain the user id and reservation id.")]:
        anchored = SourceSpan.model_validate(anchor_quotes({**span, "quote": quoted}, airline))
        assert real in anchored.quote and anchored.quote in airline.text
        anchored.check(airline)
    joined = anchor_quotes({**span, "quote": "The agent must first obtain the user id and reservation id."}, airline)
    with pytest.raises(ValueError, match="'The agent must first obtain the user id and reservation id.' does not occur"):
        SourceSpan.model_validate(joined).check(airline)


def test_an_open_clause_holds_only_its_tool_and_what_the_rules_settle_stands():
    """A clause left unresolved does not stop the policy from running. No call of its tool is allowed, a call the
    rules block or hold for a prerequisite keeps that decision, and OPA decides exactly like the reference."""
    source, grid, rules = load("tau2-retail")
    with use_domain("tau2-retail"):
        raw = draft_from(source, rules()).model_dump(mode="json")
        resolved = PolicyDraft.model_validate(raw)
        raw["clauses"].append({**raw["clauses"][5], "clause_id": "open", "disposition": "NEEDS_CLARIFICATION",
                               "affected_tools": ["cancel_pending_order"],
                               "clarification": "Which reasons count?"})
        draft = PolicyDraft.model_validate(raw)
        cases = {case["case_id"]: case for case in grid["cases"]}
        decide = lambda case_id: evaluate_reference(draft, source, cases[case_id]["tool"], cases[case_id]["facts"])["kind"]  # noqa: E731
        assert decide("r-cancel-ok") == decide("r-cancel-mistake") == "ESCALATE"
        assert decide("r-cancel-processed") == "BLOCK" and decide("r-cancel-no-yes") == "REQUIRE"
        assert decide("r-return-original") == "ALLOW" and decide("r-return-pending") == "BLOCK"
        for case in grid["cases"]:
            expected = evaluate_reference(draft, source, case["tool"], case["facts"])
            before = evaluate_reference(resolved, source, case["tool"], case["facts"])["kind"]
            assert expected["kind"] == ("ESCALATE" if before == "ALLOW" and case["tool"] == "cancel_pending_order" else before)
            if case["tool"] == "cancel_pending_order":
                lowered = evaluate_lowered(draft, source, case["tool"], case["facts"], OPA)
                assert {key: lowered[key] for key in ("kind", "rules")} == expected, case["case_id"]
        # A tool with no permission is blocked by default; held, the missing permission may be the open clause.
        raw["rules"] = [rule for rule in raw["rules"] if not (rule["kind"] == "permission" and "cancel_pending_order" in rule["tools"])]
        raw["clauses"] = [clause for clause in raw["clauses"] if clause["clause_id"] in {rule["clause_id"] for rule in raw["rules"]} | {"open"}]
        unpermitted = PolicyDraft.model_validate(raw)
        facts = cases["r-cancel-ok"]["facts"]
        assert evaluate_reference(unpermitted, source, "cancel_pending_order", facts)["kind"] == "ESCALATE"
        assert evaluate_lowered(unpermitted, source, "cancel_pending_order", facts, OPA)["kind"] == "ESCALATE"
        assert evaluate_reference(unpermitted, source, "cancel_pending_order", cases["r-cancel-processed"]["facts"])["kind"] == "BLOCK"
        raw["clauses"][-1]["scope_known"] = False
        for refused in (lambda: evaluate_reference(PolicyDraft.model_validate(raw), source, "return_delivered_order_items", {}),
                        lambda: lower(PolicyDraft.model_validate(raw), source)):
            with pytest.raises(ValueError, match="Unresolved"):
                refused()


def test_the_benchmark_vocabularies_say_which_tool_carries_which_fact_and_the_grids_respect_it():
    """What the adapters compute per tool is declared, so a certificate rule over the booking's passenger list (a
    mistake every recorded airline compile made) is reported instead of sending every certificate to a person."""
    from policyguard.models import carried_facts

    for domain in ("tau2-retail", "tau2-airline"):
        source, grid, rules = load(domain)
        with use_domain(domain):
            for case in grid["cases"]:
                assert set(case["facts"]) <= carried_facts(case["tool"]), case["case_id"]
            reference = draft_from(source, rules())
            assert not [finding for finding in analyse(reference, source) if finding.code == "fact-not-carried"]
    # The user's yes belongs to a call that changes something: a lookup carries none, so a requirement written for
    # some of the changes is asked about for exactly the change left out.
    from policyguard.followup import left_out
    source, _, rules = load("tau2-retail")
    with use_domain("tau2-retail"):
        assert "confirmation.explicit_yes" in carried_facts("modify_user_address")
        assert "confirmation.explicit_yes" not in carried_facts("get_order_details") | carried_facts("transfer_to_human_agents")
        yes = eq("confirmation.explicit_yes", True)
        partial = [(quote, kind, [tool for tool in tools if tool != "modify_user_address"] if requirement == yes else tools,
                    when, requirement) for quote, kind, tools, when, requirement in rules()]
        asked = left_out(draft_from(source, partial))
        assert len(asked) == 1 and "Calls of modify_user_address carry that fact too" in next(iter(asked.values()))
    source, _, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        assert "confirmation.explicit_yes" not in carried_facts("get_reservation_details")
        assert "request.passenger_count" not in carried_facts("send_certificate")
        assert "reservation.passenger_count" in carried_facts("send_certificate")
        mistaken = [*rules(), ("the agent can offer a certificate as a gesture after confirming the facts", "prohibition",
                               ["send_certificate"], cmp("gt", "request.passenger_count", 5), None)]
        found = [finding for finding in analyse(draft_from(source, mistaken), source) if finding.code == "fact-not-carried"]
        assert len(found) == 1 and "for send_certificate it compares request.passenger_count" in found[0].message


def test_a_condition_inside_an_operand_fails_with_one_error_that_shows_the_calculation_to_write():
    source, _, rules = load("tau2-airline")
    nested = {"op": "eq", "left": f("compensation.amount_cents"),
              "right": cmp("ge", "reservation.passenger_count", 1)}
    quote, kind, tools, _, requirement = rules()[0]
    with use_domain("tau2-airline"), pytest.raises(ValueError) as error:
        draft_from(source, [(quote, kind, tools, ALL(TRUE, NOT(nested)), requirement)])
    assert error.value.error_count() == 1 and "never a condition" in str(error.value) and '"calc"' in str(error.value)


def per_passenger(reason, rate):
    exact = eq("compensation.amount_cents", {"calc": "mul", "left": f("reservation.passenger_count"), "right": {"literal": rate}})
    return ALL(eq("compensation.reason", reason), NOT(exact))


def calculated_airline_rules():
    return [(quote, kind, tools, per_passenger("cancelled_flight", 10000) if "$100 times" in quote
             else per_passenger("delayed_flight", 5000) if "$50 times" in quote else when, requirement)
            for quote, kind, tools, when, requirement in airline_rules()]


def test_an_amount_per_passenger_written_as_a_calculation_is_right_for_any_number_of_passengers():
    source, grid, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        listed, calculated = draft_from(source, rules()), draft_from(source, calculated_airline_rules())
        for case in grid["cases"]:
            assert evaluate_reference(calculated, source, case["tool"], case["facts"])["kind"] == case["expected"]
        paid = next(case["facts"] for case in grid["cases"]
                    if case["tool"] == "send_certificate" and case["expected"] == "ALLOW")
        for count, amount, expected in ((7, 70000, "ALLOW"), (7, 60000, "BLOCK"), (12, 120000, "ALLOW"), (12, 120001, "BLOCK")):
            facts = {**paid, "reservation.passenger_count": count, "compensation.amount_cents": amount}
            assert evaluate_reference(calculated, source, "send_certificate", facts)["kind"] == expected
            assert evaluate_lowered(calculated, source, "send_certificate", facts, OPA)["kind"] == expected
            assert evaluate_reference(listed, source, "send_certificate", facts)["kind"] == "BLOCK"  # one case per count
        assert [finding.text() for finding in analyse(calculated, source) if finding.severity == "error"] == []


def test_the_plan_of_inputs_holds_the_amount_a_calculation_gives_for_each_count_in_it():
    source, _, _ = load("tau2-airline")
    with use_domain("tau2-airline"):
        draft = draft_from(source, calculated_airline_rules())
        names, options = next((names, options) for tool, names, options in joint_plan((draft,), fact_types())
                              if tool == "send_certificate")
        counts = options[names.index("reservation.passenger_count")]
        amounts = set(options[names.index("compensation.amount_cents")])
        assert {5, 6, 7} <= set(counts)
        assert {rate * count for rate in (5000, 10000) for count in counts} <= amounts
        assert math.prod(len(choice) for choice in options) <= MAX_INPUTS_PER_TOOL  # every input is decided
        ordered = PolicyDraft.model_validate(json.loads(draft.model_dump_json().replace('"op":"eq","left":{"fact":"compensation.amount_cents"},"right":{"calc"', '"op":"le","left":{"fact":"compensation.amount_cents"},"right":{"calc"')))
        names, options = next((names, options) for tool, names, options in joint_plan((ordered,), fact_types())
                              if tool == "send_certificate")
        assert {29999, 30000, 30001} <= set(options[names.index("compensation.amount_cents")])


def test_every_draft_problem_is_reported_in_one_message():
    source, _, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        raw = draft_from(source, rules()[:3]).model_dump(mode="json")
        raw["rules"][1]["rule_id"] = raw["rules"][2]["rule_id"]
        raw["rules"][0]["tools"] = [tool for tool in tool_names() if tool not in raw["clauses"][0]["affected_tools"]][:1]
        with pytest.raises(ValueError) as error:
            validate_draft(PolicyDraft.model_validate(raw), source)
    message = str(error.value)
    assert message.startswith("2 contract problem(s)")
    assert f"Duplicate rule IDs: {raw['rules'][2]['rule_id']}" in message and "r0 source/tool scope differs" in message


def test_structural_slips_in_compiler_output_are_normalized_before_validation():
    from policyguard.agents import validate_output

    source, _, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        raw = draft_from(source, rules()[:3]).model_dump(mode="json")
        exact = PolicyDraft.model_validate(raw)
        slipped = json.loads(json.dumps(raw))
        slipped["rules"][0]["when"] = {"op": "and", "operands": [TRUE, {"op": "ne", "left": {"literal": 1}, "right": {"literal": 2}}]}
        slipped["rules"][1]["rule_id"] = slipped["rules"][2]["rule_id"]
        slipped["rules"][2]["source"] = {**slipped["rules"][2]["source"], "start": 0, "end": 1}
        draft = validate_output("compiler", slipped, source)
    assert draft.rules[0].when.op == "all" and draft.rules[0].when.operands[1].op == "not"
    assert len({rule.rule_id for rule in draft.rules}) == 3
    assert [rule.source for rule in draft.rules] == [rule.source for rule in exact.rules]


def test_a_rule_less_supported_clause_is_quarantined_not_dropped():
    from policyguard.agents import validate_draft, validate_output

    source, _, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        raw = draft_from(source, rules()[:3]).model_dump(mode="json")
        orphan = raw["rules"].pop()["clause_id"]
        if orphan in {rule["clause_id"] for rule in raw["rules"]}:
            pytest.skip("fixture clause still has another rule")
        draft = validate_output("compiler", raw, source)
        clause = next(c for c in draft.clauses if c.clause_id == orphan)
        assert clause.disposition == "NEEDS_CLARIFICATION" and clause.clarification.startswith("Host:")
        assert orphan in validate_draft(draft, source)
        meaning = json.loads(json.dumps(raw))
        meaning["rules"][0]["when"] = {"op": "eq", "left": {"fact": "model.says_ok"}, "right": {"literal": True}}
        with pytest.raises(ValueError):
            validate_output("compiler", meaning, source)


def test_unacceptable_rules_and_unknown_scope_send_their_clause_to_review():
    from policyguard.agents import validate_draft, validate_output

    source, _, rules = load("tau2-airline")
    with use_domain("tau2-airline"):
        raw = draft_from(source, rules()[:3]).model_dump(mode="json")
        mismatched = raw["rules"][0]
        mismatched["kind"], mismatched["requirement"] = "permission", TRUE
        raw["clauses"][1].update(disposition="UNSUPPORTED", scope_known=False, affected_tools=[], clarification=None)
        draft = validate_output("compiler", raw, source)
        unresolved = validate_draft(draft, source)
        clauses = {clause.clause_id: clause for clause in draft.clauses}
        assert mismatched["clause_id"] in unresolved and "could not be accepted" in clauses[mismatched["clause_id"]].clarification
        assert mismatched["rule_id"] not in {rule.rule_id for rule in draft.rules}
        unknown = clauses[raw["clauses"][1]["clause_id"]]
        assert unknown.scope_known and set(unknown.affected_tools) == set(tool_names()) and unknown.clarification
        assert f"held if input.tool in {json.dumps(sorted(tool_names()))}" in lower(draft, source)["rego"]
        assert all(evaluate_reference(draft, source, tool, {})["kind"] != "ALLOW" for tool in tool_names())


def test_an_open_clause_marked_scope_unknown_holds_the_listed_tools_when_its_sentence_names_one_of_them():
    """Models mark the scope unknown for a sentence whose meaning is open while listing its tools. Holding every
    tool for it stops the whole policy; the listed tools are held when the sentence itself names one of them."""
    from policyguard.agents import validate_output

    source, _, rules = load("tau2-airline")
    quote = "You should transfer the user to a human agent if and only if the request cannot be handled within the scope of your actions."
    start = source.text.index(quote)
    span = {"document_id": source.document_id, "document_sha256": source.sha256, "start": start, "end": start + len(quote),
            "quote": quote}
    with use_domain("tau2-airline"):
        raw = draft_from(source, rules()).model_dump(mode="json")
        raw["clauses"].append({"clause_id": "transfer", "source": span, "mechanisms": ["AUTHORIZATION"],
                               "disposition": "NEEDS_CLARIFICATION", "affected_tools": ["transfer_to_human_agents"],
                               "scope_known": False, "clarification": "Which requests are out of scope?"})
        draft = validate_output("compiler", raw, source)
        clause = draft.clauses[-1]
        assert clause.scope_known and clause.affected_tools == ["transfer_to_human_agents"]
        assert "the listed tools are held, not every tool" in clause.clarification
        assert 'held if input.tool in ["transfer_to_human_agents"]' in lower(draft, source)["rego"]

        raw["clauses"][-1]["affected_tools"] = ["cancel_reservation"]
        elsewhere = validate_output("compiler", raw, source).clauses[-1]
        assert set(elsewhere.affected_tools) == set(tool_names()), "the sentence names none of the listed tools"
        raw["clauses"][-1]["affected_tools"] = []
        assert set(validate_output("compiler", raw, source).clauses[-1].affected_tools) == set(tool_names())


def test_a_bulleted_passage_quoted_with_semicolons_anchors_to_the_exact_slice():
    from policyguard.agents import anchor_quotes

    source, _, _ = load("tau2-airline")
    joined = ("Otherwise, flight can be cancelled if any of the following is true: The booking was made within "
              "the last 24 hrs; The flight is cancelled by airline")
    span = anchor_quotes({"quote": joined, "start": 0, "end": 1}, source)
    assert span["quote"] != joined and span["quote"] == source.text[span["start"]:span["end"]]
    assert "\n- The flight" in span["quote"]
    reworded = anchor_quotes({"quote": "The agent must first obtain the user id and reservation id.", "start": 0, "end": 1}, source)
    assert (reworded["start"], reworded["end"]) == (0, 1)


def test_the_host_gives_each_refusal_the_kind_its_cause_calls_for():
    """The vocabulary names the facts the agent or user can still make true in the conversation. A refusal that only
    waits for one of them is a REQUIRE and any other a BLOCK, however the compiler wrote the rule; the calls refused
    stay the same."""
    from policyguard import register_domain
    from policyguard.agents import domain_schema
    from policyguard.analysis import refusal_kinds
    from policyguard.models import prerequisite_facts

    for domain in ("tau2-retail", "tau2-airline"):
        source, grid, rules = load(domain)
        with use_domain(domain):
            assert prerequisite_facts() and domain_schema()["prerequisite_facts"] == sorted(prerequisite_facts())
            reference = draft_from(source, rules())
            assert refusal_kinds(reference) is reference, "the hand-written rules already have the right kinds"
            miswritten = []
            for quote, kind, tools, when, requirement in rules():
                if kind == "requirement":  # "must X first" written as a ban of the opposite case
                    miswritten.append((quote, "prohibition", tools, ALL(when, NOT(requirement)), None))
                elif kind == "prohibition":  # a state nobody can change written as a prerequisite
                    miswritten.append((quote, "requirement", tools, TRUE, NOT(when)))
                else:
                    miswritten.append((quote, kind, tools, when, requirement))
            wrong = draft_from(source, miswritten)
            fixed = refusal_kinds(wrong)
            decided, as_written, expected = ([evaluate_reference(draft, source, case["tool"], case["facts"])["kind"]
                                              for case in grid["cases"]] for draft in (fixed, wrong, reference))
            assert decided == expected != as_written
            assert [kind == "ALLOW" for kind in as_written] == [kind == "ALLOW" for kind in expected]
            assert refusal_kinds(fixed) is fixed and validate_draft(fixed, source) == []

    source, _, _ = load("tau2-retail")
    with use_domain("tau2-retail"):
        yes, known, paid = eq("confirmation.explicit_yes", True), eq("user.authenticated", True), eq("payment.in_user_profile", True)
        quote = "obtain explicit user confirmation (yes) to proceed"
        made = lambda *rules: refusal_kinds(draft_from(source, [(quote, kind, ["modify_user_address"], when, need)  # noqa: E731
                                                                for kind, when, need in rules]))
        shape = lambda draft: [(rule.rule_id, rule.kind, rule.when.model_dump(mode="json"),  # noqa: E731
                                rule.requirement and rule.requirement.model_dump(mode="json")) for rule in draft.rules]
        assert shape(made(("prohibition", NOT(yes), None))) == [("r0", "requirement", TRUE, yes)]
        assert shape(made(("prohibition", eq("confirmation.explicit_yes", False), None))) == [("r0", "requirement", TRUE, yes)]
        assert shape(made(("prohibition", ALL(paid, NOT(yes), NOT(known)), None))) == [("r0", "requirement", paid, ANY(yes, known))]
        assert shape(made(("prohibition", NOT(ALL(yes, paid, known)), None))) == [
            ("r0.block", "prohibition", NOT(paid), None), ("r0.need", "requirement", TRUE, yes), ("r0.need2", "requirement", TRUE, known)]
        assert shape(made(("prohibition", ANY(NOT(paid), NOT(yes)), None))) == [
            ("r0.block", "prohibition", NOT(paid), None), ("r0.need", "requirement", TRUE, yes)]
        # The prerequisite sits inside an alternative of one case: only that alternative waits for it.
        late = eq("order.status", "delivered")
        assert shape(made(("prohibition", ALL(late, ANY(NOT(yes), NOT(paid))), None))) == [
            ("r0.block", "prohibition", ALL(late, NOT(paid)), None), ("r0.need", "requirement", late, yes)]
        assert shape(made(("prohibition", ALL(late, NOT(ALL(yes, paid))), None))) == [
            ("r0.block", "prohibition", ALL(late, NOT(paid)), None), ("r0.need", "requirement", late, yes)]
        assert shape(made(("prohibition", ALL(late, ANY(NOT(paid), eq("order.status", "pending"))), None))) == [
            ("r0", "prohibition", ALL(late, ANY(NOT(paid), eq("order.status", "pending"))), None)]
        assert shape(made(("requirement", paid, ALL(yes, paid)))) == [
            ("r0.block", "prohibition", ALL(paid, NOT(paid)), None), ("r0.need", "requirement", paid, yes)]
        assert shape(made(("requirement", TRUE, paid))) == [("r0", "prohibition", NOT(paid), None)]
        for same in (("prohibition", NOT(paid), None), ("requirement", TRUE, ALL(yes, known)), ("permission", NOT(yes), None),
                     ("prohibition", NOT(eq("confirmation.explicit_yes", False)), None)):
            assert shape(made(same)) == [("r0", *same)]
    register_domain("counter", {"paid": ("bool", "Paid."), "asked": ("bool", "The clerk asked.")}, {"hand_over": "Hand over."})
    with pytest.raises(ValueError, match="prerequisites"):
        register_domain("counter-2", {"paid": ("bool", "Paid."), "units": ("int", "Units.")}, {"hand_over": "Hand over."},
                        prerequisites=["units"])
    with use_domain("counter"):
        assert not prerequisite_facts() and "prerequisite_facts" not in domain_schema()


def test_a_requirement_that_already_holds_asks_for_nothing_even_when_it_is_not_known_to_apply():
    source, grid, _ = load("tau2-retail")
    with use_domain("tau2-retail"):
        quote = "obtain explicit user confirmation (yes) to proceed"
        draft = draft_from(source, [
            ("As a retail agent, you can help users:", "permission", ["cancel_pending_order"], TRUE, None),
            (quote, "requirement", ["cancel_pending_order"], eq("order.status", "pending"), eq("confirmation.explicit_yes", True))])
        for facts, kind, outcome in (({"confirmation.explicit_yes": True}, "ALLOW", "SATISFIED"),
                                     ({"confirmation.explicit_yes": False}, "ESCALATE", "UNKNOWN"),
                                     ({}, "ESCALATE", "UNKNOWN"),
                                     ({"order.status": "pending", "confirmation.explicit_yes": False}, "REQUIRE", "REQUIRE"),
                                     ({"order.status": "delivered", "confirmation.explicit_yes": False}, "ALLOW", "IRRELEVANT")):
            expected = evaluate_reference(draft, source, "cancel_pending_order", facts)
            assert (expected["kind"], expected["rules"][1]["outcome"]) == (kind, outcome), facts
            lowered = evaluate_lowered(draft, source, "cancel_pending_order", facts, OPA)
            assert {key: lowered[key] for key in ("kind", "rules")} == expected, facts
