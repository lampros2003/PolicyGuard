"""The fact functions the tau2 harness used before its facts were declared as bindings, kept here unchanged as the
oracle the declared facts (policies/external/tau2/<domain>-facts.json) are compared with. `oracle_state` gives them the
conversation state they read: who the first successful lookup found and the calls that ran. The banking function
(`banking_facts`, for banking_knowledge and FraudBench) is called on a resolved call, with the session it read."""

import json
import re
from datetime import datetime, timedelta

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


BANKING_TODAY = datetime(2025, 11, 14)


def _date(value):
    try:
        return datetime.strptime(str(value)[:10], "%m/%d/%Y")
    except ValueError:
        return None


def _business_days_since(start):
    return sum(1 for offset in range(1, (BANKING_TODAY - start).days + 1)
               if (start + timedelta(days=offset)).weekday() < 5)


def _banking_owner(arguments, db):
    if arguments.get("user_id"):
        return str(arguments["user_id"])
    for key, table in (("account_id", "accounts"), ("account_id", "credit_card_accounts"),
                       ("credit_card_account_id", "credit_card_accounts"), ("card_id", "debit_cards")):
        record = getattr(db, table).data.get(str(arguments.get(key)))
        if record is not None:
            return record.get("user_id")
    return None


def _flat(text):
    return " ".join(text.lower().replace(",", " ").split())


def _identity_evidence(user, said):
    text, digits = _flat(said), re.sub(r"\D", "", said)
    found = 0
    email = str(user.get("email") or "").lower()
    found += bool(email) and email in text
    phone = re.sub(r"\D", "", str(user.get("phone_number") or ""))[-10:]
    found += len(phone) == 10 and phone in digits
    street = str(user.get("address") or "").split(",")[0].lower().split()[:2]
    found += len(street) == 2 and bool(re.search(rf"\b{re.escape(' '.join(street))}\b", text))
    born = _date(user.get("date_of_birth"))
    if born:
        forms = {born.strftime("%m/%d/%Y"), born.strftime("%Y-%m-%d"), f"{born.month}/{born.day}/{born.year}",
                 f"{born:%B} {born.day} {born.year}", f"{born.day} {born:%B} {born.year}",
                 f"{born:%B} {born.day}th {born.year}", f"{born:%B} {born.day}st {born.year}",
                 f"{born:%B} {born.day}nd {born.year}", f"{born:%B} {born.day}rd {born.year}"}
        found += any(_flat(form) in text for form in forms)
    return found


def banking_facts(call, db, session):
    """The banking facts of a resolved call, from the database and the session's conversation."""
    name, arguments = call.name, call.arguments
    calls = session.conversation["calls"]
    logged = [c["arguments"] for c in calls if c["tool"] == "log_verification"]
    verified = {str(a.get("user_id")) for a in logged}
    owner = _banking_owner(arguments, db)
    # with no resolvable owner any logged verification counts; a wrong-customer write then needs its owner.
    facts = {"customer.verified": owner in verified if owner else bool(verified)}
    source = db.accounts.data.get(str(arguments.get("source_account_id")))
    subject = owner or (source or {}).get("user_id") or (str(logged[-1].get("user_id")) if logged else None)
    user = db.users.data.get(subject) if subject else None
    said = " ".join(session.said)
    if user is not None:
        facts["customer.identity_evidence"] = _identity_evidence(user, said)
    accounts, cards = db.accounts.data, db.debit_cards.data
    if name == "transfer_funds_between_bank_accounts_7291":
        source = accounts.get(str(arguments.get("source_account_id")))
        destination = accounts.get(str(arguments.get("destination_account_id")))
        if source is not None and destination is not None:
            facts["transfer.same_owner"] = source.get("user_id") == destination.get("user_id")
    if name == "reset_debit_card_pin_6284" and arguments.get("last_4_digits"):
        facts["pin.last4_from_customer"] = bool(re.search(rf"(?<!\d){re.escape(str(arguments['last_4_digits']))}(?!\d)", said))
    if name == "apply_checking_account_credit_5829":
        facts["account.credits_in_conversation"] = sum(
            1 for c in calls if c["tool"] == name and str(c["arguments"].get("account_id")) == str(arguments.get("account_id")))
    if name == "request_temporary_debit_card_limit_increase_8374":
        card = cards.get(str(arguments.get("card_id")))
        if card is not None:
            facts["card.temporary_increase_active"] = bool(card.get("temporary_atm_limit_increase")
                                                           or card.get("temporary_purchase_limit_increase"))
    if name == "file_debit_card_transaction_dispute_6281":
        transaction = db.bank_account_transaction_history.data.get(str(arguments.get("transaction_id")))
        if transaction is not None:
            facts["transaction.amount_cents"] = round(abs(float(transaction["amount"])) * 100)
            if _date(transaction.get("date")):
                facts["transaction.age_days"] = (BANKING_TODAY - _date(transaction["date"])).days
        if str(arguments.get("account_id")) in accounts:
            facts["account.status"] = accounts[str(arguments["account_id"])].get("status")
        facts["dispute.category"] = arguments.get("dispute_category")
        facts["dispute.card_action"] = arguments.get("card_action")
    if name == "close_debit_card_4721":
        facts["close.reason"] = str(arguments.get("reason") or "").lower() or None
        card = cards.get(str(arguments.get("card_id")))
        if card is not None:
            if _date(card.get("issue_date")):
                facts["card.age_days"] = (BANKING_TODAY - _date(card["issue_date"])).days
            facts["account.pending_transaction_count"] = sum(
                1 for t in db.bank_account_transaction_history.data.values()
                if t.get("account_id") == card.get("account_id") and t.get("status") == "pending")
    if name == "order_debit_card_5739":
        account = accounts.get(str(arguments.get("account_id")))
        if account is not None:
            if _date(account.get("date_opened")):
                facts["account.business_days_open"] = _business_days_since(_date(account["date_opened"]))
            user = db.users.data.get(account.get("user_id"))
            born = _date(user.get("date_of_birth")) if user else None
            if born is not None:
                facts["user.age_years"] = (BANKING_TODAY.year - born.year
                                           - ((BANKING_TODAY.month, BANKING_TODAY.day) < (born.month, born.day)))
    return {key: value for key, value in facts.items() if value is not None}


def _banking_facts(call, db, messages, state):
    """`banking_facts` on the session it read: the conversation the harness's `Session` keeps (the calls that ran,
    discoverable tools under their own names) and the user's messages, as that `Session` collected them."""
    from types import SimpleNamespace

    from policyguard.benchmarks.tau2_guard import Session

    session = Session("banking_knowledge")
    session.feed(messages)
    said = [m.content for m in messages if m.role == "user" and isinstance(m.content, str) and m.content.strip()]
    return banking_facts(call, db, SimpleNamespace(conversation=session.conversation, said=said))


FACTS = {"retail": _retail_facts, "airline": _airline_facts, "telecom": _telecom_facts,
         "banking_knowledge": _banking_facts, "fraudbench": _banking_facts}


def oracle_facts(domain, call, db, messages):
    """The facts the hand-written function of `domain` gives for `call` after `messages`."""
    return FACTS[domain](call, db, messages, oracle_state(messages, domain))
