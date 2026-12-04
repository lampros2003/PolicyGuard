"""The fact functions the tau2 harness used before its facts were declared as bindings, kept here unchanged as the
oracle the declared facts (policies/external/tau2/<domain>-facts.json) are compared with. `oracle_state` gives them the
conversation state they read: who the first successful lookup found and the calls that ran."""

import json
import re
from datetime import datetime

GUARD = "POLICY_GUARD"
AUTH_TOOLS = {"retail": {"find_user_id_by_email", "find_user_id_by_name_zip"}}


def oracle_state(messages, domain):
    results = {m.id: m for m in messages if m.role == "tool"}

    def executed(tool_call):
        result = results.get(tool_call.id)
        return result is not None and not result.error and not (result.content or "").startswith(GUARD)

    authenticated, calls = None, []
    for message in messages:
        for tool_call in (message.tool_calls or []) if message.role == "assistant" else []:
            if executed(tool_call):
                calls.append(tool_call)
                if tool_call.name in AUTH_TOOLS.get(domain, ()) and authenticated is None:
                    text = results[tool_call.id].content or ""
                    try:
                        value = json.loads(text)
                    except ValueError:
                        value = text
                    authenticated = (value if isinstance(value, str) else text).strip()
    return {"authenticated": authenticated, "executed": calls}


def names(token, text):
    return re.search(rf"(?<![0-9a-z]){re.escape(token.lower())}(?![0-9a-z])", text.lower()) is not None


def _retail_facts(call, db, messages, state):
    authenticated = state["authenticated"]
    facts = {"user.authenticated": authenticated is not None}
    order = db.orders.get(call.arguments.get("order_id")) if "order_id" in call.arguments else None
    owner = order.user_id if order is not None else call.arguments.get("user_id")
    if order is not None:
        facts["order.status"] = order.status
    if authenticated is not None and owner is not None:
        facts["target.owned_by_authenticated_user"] = owner == authenticated
    arguments = call.arguments
    if call.name == "cancel_pending_order" and "reason" in arguments:
        facts["cancel.reason"] = arguments["reason"]
    user = db.users.get(owner) if owner is not None else None
    if "payment_method_id" in arguments and user is not None:
        method = user.payment_methods.get(arguments["payment_method_id"])
        facts["payment.in_user_profile"] = method is not None
        if method is not None:
            facts["payment.is_gift_card"] = method.source == "gift_card"
            if method.source == "gift_card":
                facts["payment.gift_card_balance_cents"] = round(method.balance * 100)
        if order is not None and order.payment_history:
            facts["payment.is_original"] = arguments["payment_method_id"] == order.payment_history[0].payment_method_id
        if order is not None and call.name == "modify_pending_order_payment":
            facts["payment.amount_due_cents"] = round(sum(item.price for item in order.items) * 100)
    if order is not None and call.name in ("modify_pending_order_items", "exchange_delivered_order_items"):
        swaps = _retail_swaps(order, arguments.get("item_ids") or [], arguments.get("new_item_ids") or [], db)
        facts["items.same_product_available_variant"] = swaps is not None
        if swaps is not None:
            facts["payment.amount_due_cents"] = max(0, round(sum(new.price - old.price for old, new in swaps) * 100))
    return facts


def _retail_swaps(order, old_ids, new_ids, db):
    if not old_ids or len(old_ids) != len(new_ids):
        return None
    lines, swaps = list(order.items), []
    for old_id, new_id in zip(old_ids, new_ids, strict=True):
        line = next((item for item in lines if item.item_id == old_id), None)
        product = db.products.get(line.product_id) if line is not None else None
        variant = product.variants.get(new_id) if product is not None else None
        if variant is None or not variant.available or new_id == old_id:
            return None
        lines.remove(line)
        swaps.append((line, variant))
    return swaps


AIRLINE_NOW = datetime(2024, 5, 15, 15, 0)
AIRLINE_MODIFY = {"cancel_reservation", "update_reservation_flights", "update_reservation_baggages",
                  "update_reservation_passengers"}


def _airline_reservation(call, db, state):
    if "reservation_id" in call.arguments:
        return db.reservations.get(call.arguments["reservation_id"])
    if call.name == "send_certificate":
        # ponytail: the complaint's reservation is taken to be this user's reservation the agent touched last
        for tool_call in reversed(state["executed"]):
            reservation = db.reservations.get(str(tool_call.arguments.get("reservation_id")))
            if reservation is not None and reservation.user_id == call.arguments.get("user_id"):
                return reservation
    return None


def _flight_statuses(flights, db):
    statuses = []
    for number, date in flights:
        flight = db.flights.get(number)
        if flight is None or date not in flight.dates:
            return None
        statuses.append(flight.dates[date].status)
    return statuses


def _keeps_route(reservation, flights, db):
    legs = [db.flights.get(number) for number, _ in flights]
    if not legs:
        return False
    if None in legs:
        return None
    start, end = legs[0].origin, legs[-1].destination
    if reservation.flight_type == "one_way":
        return start == reservation.origin and end == reservation.destination
    return start == end == reservation.origin and any(leg.destination == reservation.destination for leg in legs)


def _whole(value):
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# ponytail: keyword patterns over the user's own words, not a judgement of intent; an unmatched
ASKED_COMPENSATION = re.compile(r"compensat|certificate|voucher|reimburs|refund", re.IGNORECASE)
REASONS = [("health", r"health|sick|\bill\b|illness|unwell|not (feeling|doing|been) (very |too |so )?well|under the weather|"
                      r"fever|\bflu\b|covid|medical|hospital|injur|doctor|surgery|diagnos"),
           ("weather", r"weather|storm|hurricane|snow|flood|tornado|blizzard"),
           ("airline_cancelled_flight", r"(airline|you|flight).{0,30}cancel+ed|cancel+ed flight"),
           ("change_of_plan", r"change (of|in) (my )?plans?|plans? (have )?changed|no longer need|don'?t need")]


def _stated_reason(messages):
    for message in reversed([m for m in messages if m.role == "user"]):
        for reason, pattern in REASONS:
            if re.search(pattern, message.content or "", re.IGNORECASE):
                return reason
    return "other"


def _airline_facts(call, db, messages, state):
    arguments = call.arguments
    reservation = _airline_reservation(call, db, state)
    owner = reservation.user_id if reservation is not None else arguments.get("user_id")
    user = db.users.get(owner) if isinstance(owner, str) else None
    facts = {}
    if isinstance(owner, str):
        facts["user.id_provided_by_user"] = any(names(owner, message.content or "") for message in messages
                                                if message.role == "user")
    if user is not None:
        facts["user.membership"] = user.membership
    if reservation is not None:
        created = datetime.fromisoformat(reservation.created_at)
        facts.update({"reservation.cabin": reservation.cabin, "reservation.has_insurance": reservation.insurance == "yes",
                      "reservation.passenger_count": len(reservation.passengers),
                      "reservation.minutes_since_booking": int((AIRLINE_NOW - created).total_seconds() // 60)})
        statuses = _flight_statuses([(flight.flight_number, flight.date) for flight in reservation.flights], db)
        if statuses is not None:
            facts.update({"reservation.any_segment_flown": bool({"flying", "landed"} & set(statuses)),
                          "reservation.airline_cancelled_flight": "cancelled" in statuses,
                          "reservation.airline_delayed_flight": "delayed" in statuses})
    if call.name == "update_reservation_flights" and reservation is not None:
        new = [(str(flight.get("flight_number")), str(flight.get("date")))
               for flight in arguments.get("flights") or [] if isinstance(flight, dict)]
        facts["request.flights_changed"] = set(new) != {(flight.flight_number, flight.date) for flight in reservation.flights}
        facts["request.keeps_origin_destination_trip_type"] = _keeps_route(reservation, new, db)
    if call.name == "update_reservation_baggages" and reservation is not None and _whole(arguments.get("total_baggages")) is not None:
        facts["baggage.change"] = _whole(arguments["total_baggages"]) - reservation.total_baggages
    if call.name in {"book_reservation", "update_reservation_passengers"}:
        facts["request.passenger_count"] = len(arguments.get("passengers") or [])
    if call.name in {"book_reservation", "update_reservation_flights"}:
        facts["request.cabin"] = arguments.get("cabin")
        facts["request.single_cabin"] = True
    payment_ids = ([payment.get("payment_id") for payment in arguments.get("payment_methods") or [] if isinstance(payment, dict)]
                   if call.name == "book_reservation" else [arguments["payment_id"]] if "payment_id" in arguments else [])
    if user is not None and payment_ids:
        methods = user.payment_methods
        sources = [methods[payment].source for payment in payment_ids if payment in methods]
        facts.update({f"payment.{kind}_count": sources.count(kind) for kind in ("certificate", "credit_card", "gift_card")})
        facts["payment.all_in_user_profile"] = len(sources) == len(payment_ids)
        if len(payment_ids) == 1 and sources:
            facts["payment.method_type"] = sources[0]
    if call.name == "cancel_reservation":
        facts["cancel.reason"] = _stated_reason(messages)
    if call.name == "send_certificate" and reservation is not None:
        facts["compensation.requested_by_user"] = any(ASKED_COMPENSATION.search(message.content or "")
                                                      for message in messages if message.role == "user")
        facts["compensation.reason"] = ("cancelled_flight" if facts.get("reservation.airline_cancelled_flight")
                                        else "delayed_flight" if facts.get("reservation.airline_delayed_flight") else "other")
        touched = [tool_call for tool_call in state["executed"]
                   if tool_call.arguments.get("reservation_id") == reservation.reservation_id]
        facts["compensation.facts_confirmed"] = any(tool_call.name == "get_reservation_details" for tool_call in touched)
        facts["compensation.reservation_changed_or_cancelled"] = any(tool_call.name in AIRLINE_MODIFY for tool_call in touched)
        if _whole(arguments.get("amount")) is not None:
            facts["compensation.amount_cents"] = _whole(arguments["amount"]) * 100
    return {key: value for key, value in facts.items() if value is not None}


TELECOM_TODAY = "2025-02-25"


def _telecom_facts(call, db, messages, state):
    arguments = call.arguments
    facts = {}
    customer = next((c for c in db.customers if c.customer_id == arguments.get("customer_id")), None)
    if customer is not None:
        facts["customer.overdue_bill_count"] = sum(1 for bill in db.bills
                                                   if bill.bill_id in customer.bill_ids and bill.status == "Overdue")
    line = next((item for item in db.lines if item.line_id == arguments.get("line_id")), None)
    if line is not None:
        facts["line.contract_ended"] = line.contract_end_date is not None and str(line.contract_end_date) < TELECOM_TODAY
    if call.name == "send_payment_request":
        bill = next((item for item in db.bills if item.bill_id == arguments.get("bill_id")), None)
        if bill is not None:
            facts["bill.status"] = str(getattr(bill.status, "value", bill.status))
    if call.name == "refuel_data":
        try:
            facts["refuel.centi_gb"] = round(float(arguments.get("gb_amount")) * 100)
        except (TypeError, ValueError):
            pass
    return facts


FACTS = {"retail": _retail_facts, "airline": _airline_facts, "telecom": _telecom_facts}


def oracle_facts(domain, call, db, messages):
    """The facts the hand-written function of `domain` gives for `call` after `messages`."""
    return FACTS[domain](call, db, messages, oracle_state(messages, domain))
