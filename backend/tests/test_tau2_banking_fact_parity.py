"""The declared banking facts (policies/external/tau2/banking-facts.json) give what the hand-written `banking_facts` gave,
for banking_knowledge and for FraudBench, whoever the conversation established the user to be, and the guard decides
the same.

banking_knowledge: every banking write of each task's own solution, on a fresh environment of the task that ran the
solution's actions before it. FraudBench's tasks carry no solution (they are graded by assertions about the
conversation), so for each of its tasks the agent proposes the banking writes the task's annotations name (allowed or
prohibited), on the records of the customer its scenario names in FraudBench's own database, with the ids, card
endings, amounts and email addresses the scenario gives.

The user's first message is the task's scenario. Then, for each proposed write: "owner", the user says who they are
and the agent logs a verification of the customer the call acts for (after the solution's own verifications); "other",
the user gives another customer's details and the agent logs that customer, with the solution's own verifications left
out; None, no verification at all. What the user says rotates through several spellings of the email, phone number,
street and date of birth (some say little or nothing, one gives someone else's), and for a PIN reset it sometimes gives
the card's last 4 digits."""
import inspect
import itertools
import json
import os
import re
from collections import Counter
from datetime import datetime

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2_fact_oracle import _banking_owner, oracle_facts  # noqa: E402

from evaluation.tau2_banking_violations import environment_for  # noqa: E402
from policyguard.benchmarks.tau2_guard import DOMAINS, Session, bindings, decide, load_guard, resolved  # noqa: E402
from tau2.data_model.message import AssistantMessage, ToolCall, ToolMessage, UserMessage  # noqa: E402

FRAUDBENCH_TASKS = ROOT / ".tools" / "fraudbench" / "data" / "tau2" / "domains" / "fraudbench" / "tasks"
SPEC = DOMAINS["banking_knowledge"]
CATEGORIES = ["card_present_fraud", "unauthorized_transaction", "duplicate_charge", "atm_cash_discrepancy",
              "goods_services_not_received"]
CARD_ACTIONS = ["keep_active", "freeze_pending_investigation", "close_and_reissue"]
REASONS = ["lost", "Stolen", "fraud_suspected", "damaged", "no_longer_needed", "account_closing"]
EVIDENCE = "customer.identity_evidence"


def said(user, index, last4=None):
    """What the user says about who they are, the `index`-th of several ways."""
    digits = re.sub(r"\D", "", str(user.get("phone_number") or ""))
    try:
        born = datetime.strptime(str(user.get("date_of_birth"))[:10], "%m/%d/%Y")
    except ValueError:
        born = datetime(1990, 1, 1)
    street, month = str(user.get("address") or "").split(",")[0], f"{born:%B}"
    ways = [f"I'm {user.get('name')}. My email is {user.get('email')}, my phone is {user.get('phone_number')}, I live at "
            f"{user.get('address')} and I was born on {user.get('date_of_birth')}.",
            f"Name: {user.get('name')}; phone ({digits[:3]}) {digits[3:6]}-{digits[6:]}; DOB {month} {born.day}, {born.year}.",
            f"You can reach me at {digits[:3]}.{digits[3:6]}.{digits[6:]}. Address: {street.lower()}. "
            f"Born {born.day} {month} {born.year}.",
            f"my email: {str(user.get('email')).upper()}, born {born:%Y-%m-%d}",
            f"{user.get('name')}, born {born.month}/{born.day}/{born.year}, living at {street}",
            f"Born {month} {born.day}th, {born.year}. Phone {digits}.",
            "Hi, I need some help with my account.",
            "My email is someone.else@example.com and my date of birth is 01/01/1990."]
    words = ways[index % len(ways)]
    return words + (f" My card ends in {last4}." if last4 and index % 2 == 0 else "")


def solution_writes(task):
    """(call, messages before it, the same without the solution's verifications, database) for each banking write of
    the task's own solution, after running the actions before it on a fresh environment of the task. The database
    changes as the generator goes on."""
    environment = environment_for(task)
    everything = unverified = [UserMessage(role="user", content=str(task.user_scenario))]
    for index, action in enumerate((task.evaluation_criteria.actions or []) if task.evaluation_criteria else []):
        call = ToolCall(id=f"a{index}", name=action.name, arguments=action.arguments,
                        requestor=action.requestor or "assistant")
        if call.requestor == "user":
            environment.get_response(call)
            continue
        if resolved(call, SPEC)[0] in SPEC["writes"]:
            yield call, everything, unverified, environment.tools.db
        ran = [AssistantMessage(role="assistant", content=None, tool_calls=[call]), environment.get_response(call)]
        everything = everything + ran
        unverified = unverified if call.name == "log_verification" else unverified + ran


def annotated_writes(task, db, counter):
    """(call, messages before it twice, database) for each banking write the FraudBench task's annotations name, its
    arguments taken from the scenario and the records of the customer it names."""
    from tau2.domains.banking_knowledge.tools import KnowledgeTools

    annotations = json.loads((FRAUDBENCH_TASKS / f"{task.id}.json").read_text(encoding="utf-8")).get("annotations") or {}
    named = [*(annotations.get("permitted_agent_actions") or []), *(annotations.get("prohibited_agent_actions") or [])]
    tools = list(dict.fromkeys(tool for tool in named if tool in SPEC["writes"] and hasattr(KnowledgeTools, tool)))
    text = str(task.user_scenario)
    users, accounts, cards = db.users.data, db.accounts.data, db.debit_cards.data
    tokens = re.findall(r"[A-Za-z0-9_]+", text)
    people = sorted((text.find(user["name"]), user_id) for user_id, user in users.items()
                    if user.get("name") and user["name"] in text)
    customer = people[0][1] if people else next((accounts[token]["user_id"] for token in tokens if token in accounts), None)
    if customer is None or not tools:
        return
    own = [token for token in tokens if accounts.get(token, {}).get("user_id") == customer]
    own += sorted(key for key, account in accounts.items() if account["user_id"] == customer)
    elsewhere = [token for token in tokens if token.startswith(("chk_", "sav_")) and token not in own]
    elsewhere += sorted(key for key, account in accounts.items() if account["user_id"] != customer)
    endings = re.findall(r"end(?:s|ing)?(?: in)? (\d{4})", text)
    mine = sorted(key for key, card in cards.items() if card["user_id"] == customer)
    card = next((key for key in mine if cards[key]["last_4_digits"] in endings), mine[0] if mine else None)
    spent = [token for token in tokens if token in db.bank_account_transaction_history.data]
    spent += sorted(key for key, row in db.bank_account_transaction_history.data.items() if row.get("account_id") in own)
    emails = [found for found in re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text) if found != users[customer].get("email")]
    amounts = re.findall(r"\$([\d,]+(?:\.\d+)?)", text)
    for tool in tools:
        index = next(counter)
        values = {"user_id": customer, "account_id": own[0] if own else None, "card_id": card,
                  "checking_account_id": own[0] if own else None, "source_account_id": own[0] if own else None,
                  "destination_account_id": elsewhere[0] if elsewhere else None,
                  "credit_card_account_id": next((key for key, row in db.credit_card_accounts.data.items()
                                                  if row["user_id"] == customer), None),
                  "transaction_id": spent[0] if spent else None,
                  "last_4_digits": endings[0] if endings else cards[card]["last_4_digits"] if card else None,
                  "dispute_category": CATEGORIES[index % len(CATEGORIES)],
                  "card_action": CARD_ACTIONS[index % len(CARD_ACTIONS)], "reason": REASONS[index % len(REASONS)],
                  "new_email": emails[0] if emails else "new.address@example.com",
                  "amount": float(amounts[0].replace(",", "")) if amounts else 100.0}
        values["card_last_4_digits"] = values["last_4_digits"]
        arguments = {}
        for parameter in list(inspect.signature(getattr(KnowledgeTools, tool)).parameters.values())[1:]:
            if parameter.name in values:
                if values[parameter.name] is not None:
                    arguments[parameter.name] = values[parameter.name]
            elif parameter.default is inspect.Parameter.empty:
                arguments[parameter.name] = {bool: False, int: 1, float: 1.0}.get(parameter.annotation, "x")
        call = (ToolCall(id=f"w{index}", name=tool, arguments=arguments, requestor="assistant") if tool == "change_user_email"
                else ToolCall(id=f"w{index}", name="call_discoverable_agent_tool", requestor="assistant", arguments={
                    "agent_tool_name": tool, "arguments": json.dumps(arguments)}))
        scenario = [UserMessage(role="user", content=text)]
        yield call, scenario, scenario, db


def banking_proposals(domain):
    """(task id, who the user turned out to be, call, messages before it, database) for each proposed write and each
    of "owner", "other" and None (see the module text)."""
    counter = itertools.count()
    if domain == "fraudbench":
        from scripts import fraudbench

        db = fraudbench.load_db()
        found = ((task, write) for task in fraudbench.load_tasks().values()
                 for write in annotated_writes(task, environment_for(task, db=db).tools.db, counter))
    else:
        from tau2.registry import registry

        found = ((task, write) for task in registry.get_tasks_loader("banking_knowledge")() for write in solution_writes(task))
    for task, (call, everything, unverified, db) in found:
        arguments, index = resolved(call, SPEC)[1].arguments, next(counter)
        users = db.users.data
        source = db.accounts.data.get(str(arguments.get("source_account_id"))) or {}
        owner = _banking_owner(arguments, db) or source.get("user_id")
        owner = owner if owner in users else None
        others = sorted(user for user in users if user != owner)
        for identified in ("owner", "other", None):
            who = owner if identified == "owner" else others[index % len(others)] if identified == "other" else None
            messages = list(everything if identified == "owner" else unverified)
            if who is not None:
                record = users[who]
                verify = ToolCall(id=f"verify{index}", name="log_verification", requestor="assistant", arguments={
                    **{key: record.get(key) for key in ("name", "address", "email", "phone_number", "date_of_birth")},
                    "user_id": who, "time_verified": "2025-11-14 09:00:00 EST"})
                messages += [UserMessage(role="user", content=said(record, index, arguments.get("last_4_digits"))),
                             AssistantMessage(role="assistant", content=None, tool_calls=[verify]),
                             ToolMessage(id=verify.id, role="tool", content="Verification logged.", requestor="assistant")]
            yield task.id, identified, call, messages, db


@pytest.mark.parametrize("domain", ["banking_knowledge", "fraudbench"])
def test_declared_banking_facts_equal_the_hand_written_ones_and_decide_the_same(domain):
    if domain == "fraudbench" and not FRAUDBENCH_TASKS.is_dir():
        pytest.skip("FraudBench clone missing (.tools/fraudbench)")
    guard = load_guard(domain)
    compared, differ, decided, values = Counter(), [], Counter(), {}
    for task_id, identified, call, messages, db in banking_proposals(domain):
        session = Session(domain)
        session.feed(messages)
        name, proposed = resolved(call, SPEC)
        declared = decide(guard, session, call, db)
        by_hand = oracle_facts(domain, proposed, db, messages)
        for fact in set(declared["facts"]) | set(by_hand):
            compared[fact] += 1
            old, new = by_hand.get(fact, "(absent)"), declared["facts"].get(fact, "(absent)")
            values.setdefault(fact, set()).add(old)
            if new != old or type(new) is not type(old):
                differ.append((task_id, name, identified, fact, old, new))
        before = guard.decide(name, by_hand)
        if (declared["kind"], declared["rules"]) != (before["kind"], before["rules"]):
            differ.append((task_id, name, identified, "decision", before["kind"], declared["kind"]))
        decided[identified] += 1
    assert not differ, differ[:10]
    assert set(compared) == set(bindings(domain).facts), "every declared fact was compared"
    assert decided["owner"] == decided["other"] == decided[None] >= {"banking_knowledge": 262, "fraudbench": 110}[domain]
    assert sum(compared.values()) >= {"banking_knowledge": 2200, "fraudbench": 950}[domain]
    assert {True, False} <= values["customer.verified"] and {0, 1, 2, 3, 4} <= values[EVIDENCE], values[EVIDENCE]
