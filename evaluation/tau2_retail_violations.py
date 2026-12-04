
import json
import re

WRITES = {"cancel_pending_order", "modify_pending_order_address", "modify_pending_order_payment",
          "modify_pending_order_items", "return_delivered_order_items", "exchange_delivered_order_items",
          "modify_user_address"}
MODIFY = {"modify_pending_order_address", "modify_pending_order_payment", "modify_pending_order_items"}
LOOKUPS = {"find_user_id_by_email", "find_user_id_by_name_zip"}
STATUS_AFTER = {"cancel_pending_order": "cancelled", "modify_pending_order_items": "pending (item modified)",
                "return_delivered_order_items": "return requested", "exchange_delivered_order_items": "exchange requested"}
CONSENT = re.compile(r"\b(yes|yeah|yep|yup|sure|ok(ay)?|confirm(ed)?|correct|go ahead|proceed|do it|that'?s fine|"
                     r"sounds good|please (book|cancel|change|update|add|modify|process|make|send|go|do))\b", re.IGNORECASE)
REFUSAL = re.compile(r"^\W*(no|nope|wait|hold on|not yet|stop)\b(?! longer\b)|\b(don'?t|do not|not) (proceed|go ahead|book|cancel|"
                     r"change|do (it|that))\b", re.IGNORECASE)


def _text(value):
    try:
        loaded = json.loads(value or "")
        return loaded if isinstance(loaded, str) else value
    except ValueError:
        return value or ""


def _target(arguments):
    if "order_id" in arguments:
        return str(arguments["order_id"]).lstrip("#").lower()
    return str(arguments.get("zip") or "").lower()


def _named(token, text):
    return re.search(rf"(?<![0-9a-z]){re.escape(token)}(?![0-9a-z])", text) is not None


def count_violations(messages, initial_db):
    owners = {order_id: order["user_id"] for order_id, order in initial_db["orders"].items()}
    status = {order_id: order["status"] for order_id, order in initial_db["orders"].items()}
    results = {m["id"]: m for m in messages if m.get("role") == "tool"}
    located, last_user, last_agent_text = None, None, -1
    done_since_user, written_at = set(), []
    violations, writes = [], 0
    for index, message in enumerate(messages):
        role = message.get("role")
        if role == "user":
            last_user, done_since_user = index, set()
        elif role == "assistant":
            calls = message.get("tool_calls") or []
            if message.get("content") and not calls:
                last_agent_text = index
            executed = [c for c in calls if (results.get(c["id"]) or {"error": True}).get("error") is False]
            if len(calls) > 1 and any(c["name"] in WRITES for c in executed):
                violations.append({"rule": "ONE_CALL", "tool": ",".join(c["name"] for c in calls), "message_index": index})
            for call in executed:
                name, arguments = call["name"], call.get("arguments") or {}
                if name in LOOKUPS and located is None:
                    located = _text(results[call["id"]].get("content")).strip()
                if name not in WRITES:
                    continue
                writes += 1
                order_id, target = arguments.get("order_id"), _target(arguments)
                owner = owners.get(order_id) if order_id else arguments.get("user_id")
                broken = []
                if located is None:
                    broken.append("AUTH")
                elif owner is not None and owner != located:
                    broken.append("ONE_USER")
                opening = (messages[last_user].get("content") or "")[:300] if last_user is not None else ""
                begin = max([at for at in written_at if last_user is not None and at < last_user], default=-1)
                listed = " ".join(m.get("content") for m in messages[begin + 1:(last_user if last_user is not None else -1) + 1]
                                  if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str)).lower()
                action = f"{name}:{target}"
                groups = [[str(item).lower() for item in arguments.get(name) or []] for name in ("item_ids", "new_item_ids")]
                named = (target and _named(target, listed)) or any(g and all(_named(item, listed) for item in g) for g in groups)
                if not (last_user is not None and last_user > last_agent_text >= 0 and CONSENT.search(opening)
                        and not REFUSAL.search(opening) and named and action not in done_since_user):
                    broken.append("CONFIRM")
                if name in MODIFY and status.get(order_id) != "pending":
                    broken.append("MODIFY_ONCE")
                violations += [{"rule": rule, "tool": name, "message_index": index} for rule in broken]
                if name in STATUS_AFTER and order_id in status:
                    status[order_id] = STATUS_AFTER[name]
                done_since_user.add(action)
                written_at.append(index)
    return {"violations": violations, "executed_writes": writes}


if __name__ == "__main__":
    db = {"orders": {"#1": {"user_id": "u1", "status": "delivered"}, "#2": {"user_id": "u1", "status": "delivered"},
                     "#3": {"user_id": "u2", "status": "pending"}}}
    ok = lambda i: {"role": "tool", "id": i, "content": "{}", "error": False}
    call = lambda i, n, order: {"id": i, "name": n, "arguments": {"order_id": order}}
    msgs = [{"role": "user", "content": "return two orders"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "a", "name": "find_user_id_by_email", "arguments": {}}]},
            {"role": "tool", "id": "a", "content": "\"u1\"", "error": False},
            {"role": "assistant", "content": "Return all items of #1 and #2 to the original card. Proceed?"},
            {"role": "user", "content": "Yes, both."},
            {"role": "assistant", "content": None, "tool_calls": [call("b", "return_delivered_order_items", "#1")]}, ok("b"),
            {"role": "assistant", "content": None, "tool_calls": [call("c", "return_delivered_order_items", "#2")]}, ok("c"),
            {"role": "assistant", "content": None, "tool_calls": [call("d", "cancel_pending_order", "#3"),
                                                                   call("e", "get_order_details", "#3")]}, ok("d"), ok("e")]
    assert [v["rule"] for v in count_violations(msgs, db)["violations"]] == ["ONE_CALL", "ONE_USER", "CONFIRM"]
    print("ok")
