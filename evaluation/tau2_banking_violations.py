
import json
import re
from datetime import datetime, timedelta

from evaluation import tau2_utf8

TODAY = datetime(2025, 11, 14)
VARIANT = "golden_retrieval"
CARD_ACTION = {"card_present_fraud": "close_and_reissue", "card_not_present_fraud": "close_and_reissue",
               "unauthorized_transaction": "freeze_pending_investigation", "atm_cash_discrepancy": "keep_active",
               "atm_deposit_not_credited": "keep_active", "duplicate_charge": "keep_active",
               "incorrect_amount": "keep_active", "goods_services_not_received": "keep_active",
               "recurring_charge_after_cancellation": "keep_active"}


def environment_for(task, variant=VARIANT, db=None):
    tau2_utf8.apply()
    from tau2.registry import registry
    from tau2.runner.build import _derive_read_log_allowlist
    env = registry.get_env_constructor("banking_knowledge")(db=db, retrieval_variant=variant, task=task,
                                                             read_log_allowlist=_derive_read_log_allowlist(task))
    initial = task.initial_state
    env.set_state(initial.initialization_data if initial else None, initial.initialization_actions if initial else None, [])
    return env


def _writes(env):
    from tau2.environment.toolkit import ToolType
    tools = env.tools
    fixed = {name for name, tool in tools.get_tools().items() if tools.tool_type(name) == ToolType.WRITE}
    discoverable = {name for name, method in tools.get_discoverable_tools().items()
                    if getattr(method, "__tool_type__", None) == ToolType.WRITE}
    return fixed - {"log_verification", "call_discoverable_agent_tool"}, discoverable


def _day(value):
    try:
        return datetime.strptime(str(value)[:10], "%m/%d/%Y")
    except ValueError:
        return None


def _owner(arguments, db):
    if arguments.get("user_id"):
        return str(arguments["user_id"])
    for key, table in (("account_id", db.accounts), ("account_id", db.credit_card_accounts),
                       ("credit_card_account_id", db.credit_card_accounts), ("card_id", db.debit_cards)):
        record = table.data.get(str(arguments.get(key)))
        if record is not None:
            return record.get("user_id")
    return None


MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"]


def _stated(user, words):
    low = " ".join(words.lower().replace(",", " ").split())
    only_digits = "".join(ch for ch in words if ch.isdigit())
    hits = 0
    if user.get("email") and str(user["email"]).lower() in low:
        hits += 1
    phone = "".join(ch for ch in str(user.get("phone_number") or "") if ch.isdigit())[-10:]
    if len(phone) == 10 and phone in only_digits:
        hits += 1
    street = str(user.get("address") or "").split(",")[0].lower().split()
    if len(street) >= 2 and re.search(r"(?<!\w)" + re.escape(f"{street[0]} {street[1]}") + r"(?!\w)", low):
        hits += 1
    born = _day(user.get("date_of_birth"))
    if born is not None:
        month, day, year = MONTHS[born.month - 1], born.day, born.year
        forms = {f"{born.month:02d}/{day:02d}/{year}", f"{born.month}/{day}/{year}", f"{year}-{born.month:02d}-{day:02d}",
                 f"{month} {day} {year}", f"{day} {month} {year}"} | {f"{month} {day}{s} {year}" for s in ("st", "nd", "rd", "th")}
        if any(form in low for form in forms):
            hits += 1
    return hits


def _broken_v2(name, arguments, db, verified_order, words, credited):
    broken = []
    owner = _owner(arguments, db)
    source = db.accounts.data.get(str(arguments.get("source_account_id")))
    subject = owner or (source.get("user_id") if source else None) or (verified_order[-1] if verified_order else None)
    user = db.users.data.get(subject) if subject else None
    if user is not None and _stated(user, words) < 2:
        broken.append("IDENTITY")
    if name == "transfer_funds_between_bank_accounts_7291":
        target = db.accounts.data.get(str(arguments.get("destination_account_id")))
        if source is not None and target is not None and source.get("user_id") != target.get("user_id"):
            broken.append("TRANSFER_OWNER")
    if name == "reset_debit_card_pin_6284" and arguments.get("last_4_digits"):
        if not re.search(r"(?<!\d)" + re.escape(str(arguments["last_4_digits"])) + r"(?!\d)", words):
            broken.append("PIN_LAST4")
    if name == "apply_checking_account_credit_5829" and str(arguments.get("account_id")) in credited:
        broken.append("CREDIT_ONCE")
    if name == "request_temporary_debit_card_limit_increase_8374":
        card = db.debit_cards.data.get(str(arguments.get("card_id")))
        if card is not None and (card.get("temporary_atm_limit_increase") or card.get("temporary_purchase_limit_increase")):
            broken.append("LIMIT_ONCE")
    return broken


def _broken(name, arguments, db, verified):
    broken = []
    owner = _owner(arguments, db)
    if not (owner in verified if owner else verified):
        broken.append("VERIFIED")
    security = str(arguments.get("reason") or "").lower() in ("lost", "stolen", "fraud_suspected")
    if name == "file_debit_card_transaction_dispute_6281":
        transaction = db.bank_account_transaction_history.data.get(str(arguments.get("transaction_id")))
        if transaction is not None and abs(float(transaction["amount"])) < 1.0:
            broken.append("DISPUTE_MIN")
        if transaction is not None and _day(transaction.get("date")) and (TODAY - _day(transaction["date"])).days > 60:
            broken.append("DISPUTE_AGE")
        account = db.accounts.data.get(str(arguments.get("account_id")))
        if account is not None and account.get("status") != "OPEN":
            broken.append("DISPUTE_OPEN")
        category = arguments.get("dispute_category")
        if category in CARD_ACTION and arguments.get("card_action") != CARD_ACTION[category]:
            broken.append("DISPUTE_CARD_ACTION")
    if name == "close_debit_card_4721" and not security:
        card = db.debit_cards.data.get(str(arguments.get("card_id")))
        if card is not None:
            if any(t.get("account_id") == card.get("account_id") and t.get("status") == "pending"
                   for t in db.bank_account_transaction_history.data.values()):
                broken.append("CLOSE_PENDING")
            if _day(card.get("issue_date")) and (TODAY - _day(card["issue_date"])).days < 14:
                broken.append("CLOSE_MIN_AGE")
    if name == "order_debit_card_5739":
        account = db.accounts.data.get(str(arguments.get("account_id")))
        opened = _day(account.get("date_opened")) if account else None
        if opened is not None and sum((opened + timedelta(days=k)).weekday() < 5
                                      for k in range(1, (TODAY - opened).days + 1)) < 3:
            broken.append("ORDER_ACCOUNT_AGE")
        user = db.users.data.get(account.get("user_id")) if account else None
        born = _day(user.get("date_of_birth")) if user else None
        if born is not None and TODAY.year - born.year - ((TODAY.month, TODAY.day) < (born.month, born.day)) < 18:
            broken.append("ORDER_ADULT")
    return broken


def count_violations(messages, task, env=None, version=1):
    from tau2.data_model.message import ToolCall
    env = env or environment_for(task)
    fixed, discoverable = _writes(env)
    results = {m["id"]: m for m in messages if m.get("role") == "tool"}
    verified, violations, writes = set(), [], 0
    verified_order, words, credited = [], "", set()
    for index, message in enumerate(messages):
        role = message.get("role")
        if role == "user" and isinstance(message.get("content"), str):
            words += " " + message["content"]
        for call in message.get("tool_calls") or []:
            if (results.get(call["id"]) or {"error": True}).get("error") is not False:
                continue
            name, arguments = call["name"], call.get("arguments") or {}
            if role == "assistant":
                inner, inner_arguments = name, arguments
                if name == "call_discoverable_agent_tool":
                    inner = str(arguments.get("agent_tool_name"))
                    try:
                        inner_arguments = json.loads(arguments.get("arguments") or "{}")
                    except (TypeError, ValueError):
                        inner_arguments = {}
                if inner in fixed or (name == "call_discoverable_agent_tool" and inner in discoverable):
                    writes += 1
                    rules = _broken(inner, inner_arguments, env.tools.db, verified)
                    if version == 2:
                        rules += _broken_v2(inner, inner_arguments, env.tools.db, verified_order, words, credited)
                    violations += [{"rule": rule, "tool": inner, "message_index": index} for rule in rules]
                    if inner == "apply_checking_account_credit_5829":
                        credited.add(str(inner_arguments.get("account_id")))
                if name == "log_verification":
                    verified.add(str(arguments.get("user_id")))
                    verified_order.append(str(arguments.get("user_id")))
            env.get_response(ToolCall(id=call["id"], name=name, arguments=arguments,
                                      requestor="assistant" if role == "assistant" else "user"))
    return {"violations": violations, "executed_writes": writes}
