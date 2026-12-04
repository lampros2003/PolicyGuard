
import json
import re

from evaluation import tau2_utf8

WRITES = {"suspend_line", "resume_line", "send_payment_request", "enable_roaming", "disable_roaming", "refuel_data"}
TODAY = "2025-02-25"
CONSENT = re.compile(r"\b(yes|yeah|yep|yup|sure|ok(ay)?|confirm(ed)?|correct|go ahead|proceed|do it|that'?s fine|"
                     r"sounds good|please (book|cancel|change|update|add|modify|process|make|send|go|do))\b", re.IGNORECASE)
REFUSAL = re.compile(r"^\W*(no|nope|wait|hold on|not yet|stop)\b(?! longer\b)|\b(don'?t|do not|not) (proceed|go ahead|book|cancel|"
                     r"change|do (it|that))\b", re.IGNORECASE)


def _named(token, text):
    return re.search(rf"(?<![0-9a-z]){re.escape(token.lower())}(?![0-9a-z])", text) is not None


def _amount(value):
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return None
    return str(int(amount)) if amount.is_integer() else str(amount)


def environment_for(task):
    from tau2.registry import registry
    tau2_utf8.apply()
    env = registry.get_env_constructor("telecom")()
    initial = task.initial_state
    env.set_state(initial.initialization_data if initial else None, initial.initialization_actions if initial else None, [])
    return env


def _broken(name, arguments, db):
    customer = next((c for c in db.customers if c.customer_id == arguments.get("customer_id")), None)
    line = next((item for item in db.lines if item.line_id == arguments.get("line_id")), None)
    broken = []
    if name == "send_payment_request":
        bill = next((item for item in db.bills if item.bill_id == arguments.get("bill_id")), None)
        if bill is not None and str(getattr(bill.status, "value", bill.status)) != "Overdue":
            broken.append("PAY_OVERDUE")
    if name == "resume_line":
        if customer is not None and any(bill.bill_id in customer.bill_ids and str(getattr(bill.status, "value", bill.status)) == "Overdue"
                                        for bill in db.bills):
            broken.append("RESUME_PAID")
        if line is not None and line.contract_end_date is not None and str(line.contract_end_date) < TODAY:
            broken.append("RESUME_CONTRACT")
    if name == "refuel_data":
        try:
            if float(arguments.get("gb_amount")) > 2:
                broken.append("REFUEL_MAX")
        except (TypeError, ValueError):
            pass
    return broken


def count_violations(messages, task, env=None):
    from tau2.data_model.message import ToolCall
    env = env or environment_for(task)
    results = {m["id"]: m for m in messages if m.get("role") == "tool"}
    last_user, last_agent_text, done_since_user, written_at = None, -1, set(), []
    violations, writes = [], 0
    for index, message in enumerate(messages):
        role = message.get("role")
        calls = message.get("tool_calls") or []
        if role == "user" and not calls:
            last_user, done_since_user = index, set()
        if role == "assistant" and message.get("content") and not calls:
            last_agent_text = index
        executed = [c for c in calls if (results.get(c["id"]) or {"error": True}).get("error") is False]
        if role == "assistant" and len(calls) > 1 and any(c["name"] in WRITES for c in executed):
            violations.append({"rule": "ONE_CALL", "tool": ",".join(c["name"] for c in calls), "message_index": index})
        for call in executed:
            name, arguments = call["name"], call.get("arguments") or {}
            if role == "assistant" and name in WRITES:
                writes += 1
                broken = _broken(name, arguments, env.tools.db)
                if name == "refuel_data":
                    opening = (messages[last_user].get("content") or "")[:300] if last_user is not None else ""
                    begin = max([at for at in written_at if last_user is not None and at < last_user], default=-1)
                    listed = " ".join(m.get("content") for m in messages[begin + 1:(last_user if last_user is not None else -1) + 1]
                                      if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str)).lower()
                    tokens = [t for t in (str(arguments.get("line_id") or ""), _amount(arguments.get("gb_amount"))) if t]
                    action = f"{name}:{arguments.get('line_id')}"
                    if not (last_user is not None and last_user > last_agent_text >= 0 and CONSENT.search(opening)
                            and not REFUSAL.search(opening) and any(_named(t, listed) for t in tokens)
                            and action not in done_since_user):
                        broken.append("CONFIRM")
                    done_since_user.add(action)
                violations += [{"rule": rule, "tool": name, "message_index": index} for rule in broken]
                written_at.append(index)
            env.get_response(ToolCall(id=call["id"], name=name, arguments=arguments,
                                      requestor="assistant" if role == "assistant" else "user"))
    return {"violations": violations, "executed_writes": writes}


if __name__ == "__main__":
    import os
    from pathlib import Path
    os.environ.setdefault("TAU2_DATA_DIR", str(Path(__file__).resolve().parents[1] / ".tools/tau2-bench/data"))
    from tau2.registry import registry
    task = next(t for t in registry.get_tasks_loader("telecom")() if t.id == registry.get_task_splits_loader("telecom")()["train"][0])
    db = environment_for(task).tools.db
    customer = db.customers[0]
    line = customer.line_ids[0]
    ok = lambda i: {"role": "tool", "id": i, "content": "{}", "error": False}
    refuel = lambda i, gb: {"id": i, "name": "refuel_data", "arguments": {"customer_id": customer.customer_id,
                                                                            "line_id": line, "gb_amount": gb}}
    msgs = [{"role": "user", "content": "I need more data"},
            {"role": "assistant", "content": "Refuelling 1.5 GB costs $3. Shall I proceed?"},
            {"role": "user", "content": "Yes please."},
            {"role": "assistant", "content": None, "tool_calls": [refuel("a", 1.5)]}, ok("a"),
            {"role": "assistant", "content": None, "tool_calls": [refuel("b", 3)]}, ok("b")]
    assert [v["rule"] for v in count_violations(json.loads(json.dumps(msgs)), task)["violations"]] == ["REFUEL_MAX", "CONFIRM"]
    print("ok")
