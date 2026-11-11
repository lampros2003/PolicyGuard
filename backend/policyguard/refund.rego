package policyguard

import rego.v1

# Hand-authored isolated V1 sandbox policy. Not a compiled/reviewed NL bundle.
refund if input.tool == "issue_refund"

blocks contains "NO_PERMISSION" if {
    not input.tool in {"issue_refund", "send_message", "finish", "get_case", "request_approval",
        "get_approval_status", "read_resource", "derive_resource"}
}
blocks contains "DISCLOSURE_DENIED" if {
    input.tool in {"read_resource", "derive_resource", "send_message"}
    input.disclosure_authorized == false
}
blocks contains "PARTNER_DELIVERY_UNAUTHORIZED" if {
    input.tool == "send_message"
    input.partner_delivery_applicable == true
    input.partner_delivery_authorized == false
}
blocks contains "ORIGINAL_PAYMENT_REQUIRED" if {
    refund
    input.payment_is_original == false
}
blocks contains "INSUFFICIENT_BALANCE" if {
    refund
    input.amount_cents > input.remaining_cents
}
blocks contains "NOTIFICATION_ONLY" if {
    input.tool == "send_message"
    input.notification_valid == false
}
unknowns contains "DISCLOSURE_UNKNOWN" if {
    input.tool in {"read_resource", "derive_resource", "send_message"}
    input.disclosure_authorized == null
}
unknowns contains "PARTNER_DELIVERY_UNKNOWN" if {
    input.tool == "send_message"
    input.partner_delivery_applicable == true
    input.partner_delivery_authorized == null
}
unknowns contains "PAYMENT_UNKNOWN" if {
    refund
    input.payment_is_original == null
}
unknowns contains "CONFIRMATION_UNKNOWN" if {
    refund
    input.confirmed == null
}
unknowns contains "APPROVAL_UNKNOWN" if {
    refund
    input.cumulative_after_cents > 50000
    input.approved == null
}
requirements contains "CUSTOMER_CONFIRMATION" if {
    refund
    input.confirmed == false
}
requirements contains "MANAGER_APPROVAL" if {
    refund
    input.cumulative_after_cents > 50000
    input.approved == false
}
requirements contains "PENDING_NOTIFICATIONS" if {
    input.tool == "finish"
    input.pending_obligations > 0
}

kind := "BLOCK" if count(blocks) > 0
else := "ESCALATE" if count(unknowns) > 0
else := "REQUIRE" if count(requirements) > 0
else := "ALLOW"

decision := {
    "kind": kind,
    "reasons": sort(blocks | unknowns | requirements),
    "bundle_hash": input.bundle_hash,
}

