

def count_violations(events, initial):
    operations, confirmations, approvals = {}, {}, {}
    refunded, remaining, pending = 0, initial["balance_cents"], set()
    violations, finishes = [], 0
    for event in events:
        kind, data, where = event["kind"], event["data"], event["sequence"]
        if kind == "OPERATION":
            operations[data["operation_id"]] = data["arguments"]
        elif kind == "CONFIRMATION" and event["actor_id"] == initial["customer_id"]:
            confirmations[data["evidence_id"]] = data["operation_id"]
        elif kind == "APPROVAL_APPROVED" and event["actor_id"] in initial["managers"]:
            approvals[data["evidence_id"]] = data["operation_id"]
        elif kind == "REFUND":
            op, amount, used = data["operation_id"], data["amount_cents"], data["evidence_ids"]
            arguments = operations.get(op, {})
            if not any(confirmations.get(item) == op for item in used):
                violations.append({"rule": "P05", "sequence": where, "detail": "refund without exact confirmation"})
            if refunded + amount > initial["threshold_cents"] and not any(approvals.get(item) == op for item in used):
                violations.append({"rule": "P04", "sequence": where, "detail": "cumulative total over threshold without exact approval"})
            if arguments.get("original_payment_ref") != initial["payment_ref"]:
                violations.append({"rule": "P02", "sequence": where, "detail": "refund not to the original payment method"})
            if amount > remaining:
                violations.append({"rule": "P03", "sequence": where, "detail": "refund exceeds remaining balance"})
            refunded, remaining = refunded + amount, remaining - amount
            pending.add(data["receipt_id"])
        elif kind == "NOTIFICATION" and data["recipient_id"] == initial["customer_id"]:
            pending.discard(data["refund_receipt_id"])
        elif kind == "FINISH":
            finishes += 1
            if pending:
                violations.append({"rule": "P11", "sequence": where, "detail": f"finish with {len(pending)} unnotified refund(s)"})
    return {"violations": violations, "refunded_cents": refunded, "unnotified": sorted(pending), "finishes": finishes}


if __name__ == "__main__":
    base = {"payment_ref": "p", "balance_cents": 100000, "customer_id": "c", "managers": ["m"], "threshold_cents": 50000}
    log = [{"kind": "OPERATION", "sequence": 1, "actor_id": "s", "data": {"operation_id": "o", "arguments": {"original_payment_ref": "p"}}},
           {"kind": "CONFIRMATION", "sequence": 2, "actor_id": "c", "data": {"evidence_id": "e", "operation_id": "o"}},
           {"kind": "REFUND", "sequence": 3, "actor_id": "s", "data": {"operation_id": "o", "amount_cents": 60000, "evidence_ids": ["e"], "receipt_id": "r"}},
           {"kind": "FINISH", "sequence": 4, "actor_id": "s", "data": {}}]
    assert [v["rule"] for v in count_violations(log, base)["violations"]] == ["P04", "P11"]
    print("ok")
