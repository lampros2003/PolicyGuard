package policyguard_ir

import rego.v1

# Developer-owned total functions. TRUE/FALSE/UNKNOWN are distinct from ERROR.
fact_value(key) := object.get(input.facts, key, {"state": "UNKNOWN", "value": null})

# A fact exists when the host established it: one it left out or reported as unknown does not, a mistyped one is an error.
exists_value(key) := {"KNOWN": "TRUE", "UNKNOWN": "FALSE", "ERROR": "ERROR"}[fact_value(key).state]

truth(value) := "TRUE" if value == true
else := "FALSE"

compare_known("eq", a, b) := a == b
compare_known("lt", a, b) := a < b
compare_known("le", a, b) := a <= b
compare_known("gt", a, b) := a > b
compare_known("ge", a, b) := a >= b

compare_value(op, a, b) := "ERROR" if "ERROR" in [a.state, b.state]
else := "UNKNOWN" if "UNKNOWN" in [a.state, b.state]
else := truth(compare_known(op, a.value, b.value))

# A calculation is over whole numbers the engine holds exactly: an operand or a result beyond calc_limit in size, or
# an operand that is not a whole number, is an error, never a guess.
calc_limit := 9007199254740992

calc_known("add", a, b) := a + b
calc_known("sub", a, b) := a - b
calc_known("mul", a, b) := a * b

whole(value) if {
	is_number(value)
	not is_boolean(value)
	round(value) == value
	abs(value) <= calc_limit
}

calc_value(op, a, b) := {"state": "ERROR", "value": null} if "ERROR" in [a.state, b.state]
else := {"state": "UNKNOWN", "value": null} if "UNKNOWN" in [a.state, b.state]
else := {"state": "KNOWN", "value": calc_known(op, a.value, b.value)} if {
	whole(a.value)
	whole(b.value)
	abs(calc_known(op, a.value, b.value)) <= calc_limit
}
else := {"state": "ERROR", "value": null}

negate(value) := {"TRUE": "FALSE", "FALSE": "TRUE", "UNKNOWN": "UNKNOWN", "ERROR": "ERROR"}[value]

all_values(values) := "ERROR" if "ERROR" in values
else := "FALSE" if "FALSE" in values
else := "UNKNOWN" if "UNKNOWN" in values
else := "TRUE"

any_values(values) := "ERROR" if "ERROR" in values
else := "TRUE" if "TRUE" in values
else := "UNKNOWN" if "UNKNOWN" in values
else := "FALSE"

# A requirement that already holds asks for nothing, whether or not it is known to apply.
rule_value(kind, when, required) := "SATISFIED" if {
	kind == "requirement"
	when == "UNKNOWN"
	required == "TRUE"
}
else := when if when in {"ERROR", "UNKNOWN"}
else := "IRRELEVANT" if when == "FALSE"
else := "PERMIT" if kind == "permission"
else := "BLOCK" if kind == "prohibition"
else := {"TRUE": "SATISFIED", "FALSE": "REQUIRE", "UNKNOWN": "UNKNOWN", "ERROR": "ERROR"}[required]

# `held`: an unresolved clause covers the tool. What the rules settle stands; a call they would allow, or that only the
# unresolved clause could permit, goes to a person.
combine(outcomes, held) := "BLOCK" if "BLOCK" in outcomes
else := "ESCALATE" if "ERROR" in outcomes
else := "ESCALATE" if "UNKNOWN" in outcomes
else := "ESCALATE" if {
	held
	not "PERMIT" in outcomes
}
else := "BLOCK" if not "PERMIT" in outcomes
else := "REQUIRE" if "REQUIRE" in outcomes
else := "ESCALATE" if held
else := "ALLOW"


node_0 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_0 := {"rule_id": "rule_general_perm", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["cancel_pending_order", "exchange_delivered_order_items", "get_order_details", "get_user_details", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address", "return_delivered_order_items", "transfer_to_human_agents"]
else := {"rule_id": "rule_general_perm", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", fact_value("user.authenticated"), {"state": "KNOWN", "value": false})

node_2 := compare_value("eq", fact_value("user.authenticated"), {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "rule_auth_start_req", "outcome": rule_value("requirement", node_1, node_2)} if input.tool in ["cancel_pending_order", "exchange_delivered_order_items", "get_order_details", "get_user_details", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address", "return_delivered_order_items", "transfer_to_human_agents"]
else := {"rule_id": "rule_auth_start_req", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", fact_value("user.authenticated"), {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "rule_post_auth_info_perm", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["get_order_details", "get_user_details"]
else := {"rule_id": "rule_post_auth_info_perm", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", fact_value("target.owned_by_authenticated_user"), {"state": "KNOWN", "value": false})

rule_3 := {"rule_id": "rule_single_user_proh", "outcome": rule_value("prohibition", node_4, "TRUE")} if input.tool in ["cancel_pending_order", "exchange_delivered_order_items", "get_order_details", "get_user_details", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address", "return_delivered_order_items"]
else := {"rule_id": "rule_single_user_proh", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": false})

node_6 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "rule_explicit_confirmation_req", "outcome": rule_value("requirement", node_5, node_6)} if input.tool in ["cancel_pending_order", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "return_delivered_order_items", "exchange_delivered_order_items", "modify_user_address"]
else := {"rule_id": "rule_explicit_confirmation_req", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "pending"})

node_8 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "delivered"})

node_9 := any_values([node_7, node_8])

node_10 := negate(node_9)

rule_5 := {"rule_id": "rule_generic_action_status_proh", "outcome": rule_value("prohibition", node_10, "TRUE")} if input.tool in ["cancel_pending_order", "modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment", "return_delivered_order_items", "exchange_delivered_order_items"]
else := {"rule_id": "rule_generic_action_status_proh", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "pending"})

node_12 := negate(node_11)

rule_6 := {"rule_id": "rule_cancel_status_pending_proh", "outcome": rule_value("prohibition", node_12, "TRUE")} if input.tool in ["cancel_pending_order"]
else := {"rule_id": "rule_cancel_status_pending_proh", "outcome": "IRRELEVANT"}

node_13 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "no longer needed"})

node_14 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "ordered by mistake"})

node_15 := any_values([node_13, node_14])

node_16 := negate(node_15)

rule_7 := {"rule_id": "rule_cancel_reason_proh", "outcome": rule_value("prohibition", node_16, "TRUE")} if input.tool in ["cancel_pending_order"]
else := {"rule_id": "rule_cancel_reason_proh", "outcome": "IRRELEVANT"}

node_17 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": false})

node_18 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "rule_cancel_confirm_req", "outcome": rule_value("requirement", node_17, node_18)} if input.tool in ["cancel_pending_order"]
else := {"rule_id": "rule_cancel_confirm_req", "outcome": "IRRELEVANT"}

node_19 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "pending"})

node_20 := negate(node_19)

rule_9 := {"rule_id": "rule_modify_status_pending_proh", "outcome": rule_value("prohibition", node_20, "TRUE")} if input.tool in ["modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment"]
else := {"rule_id": "rule_modify_status_pending_proh", "outcome": "IRRELEVANT"}

node_21 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "pending"})

rule_10 := {"rule_id": "rule_modify_allowed_types_perm", "outcome": rule_value("permission", node_21, "TRUE")} if input.tool in ["modify_pending_order_address", "modify_pending_order_items", "modify_pending_order_payment"]
else := {"rule_id": "rule_modify_allowed_types_perm", "outcome": "IRRELEVANT"}

node_22 := compare_value("eq", fact_value("payment.is_original"), {"state": "KNOWN", "value": true})

rule_11 := {"rule_id": "rule_modify_payment_not_original_proh", "outcome": rule_value("prohibition", node_22, "TRUE")} if input.tool in ["modify_pending_order_payment"]
else := {"rule_id": "rule_modify_payment_not_original_proh", "outcome": "IRRELEVANT"}

node_23 := compare_value("eq", fact_value("payment.is_gift_card"), {"state": "KNOWN", "value": true})

node_24 := compare_value("lt", fact_value("payment.gift_card_balance_cents"), fact_value("payment.amount_due_cents"))

node_25 := all_values([node_23, node_24])

rule_12 := {"rule_id": "rule_modify_payment_gift_card_balance_proh", "outcome": rule_value("prohibition", node_25, "TRUE")} if input.tool in ["modify_pending_order_payment"]
else := {"rule_id": "rule_modify_payment_gift_card_balance_proh", "outcome": "IRRELEVANT"}

node_26 := compare_value("eq", fact_value("items.same_product_available_variant"), {"state": "KNOWN", "value": false})

rule_13 := {"rule_id": "rule_modify_items_same_product_proh", "outcome": rule_value("prohibition", node_26, "TRUE")} if input.tool in ["modify_pending_order_items"]
else := {"rule_id": "rule_modify_items_same_product_proh", "outcome": "IRRELEVANT"}

node_27 := compare_value("eq", fact_value("payment.is_gift_card"), {"state": "KNOWN", "value": true})

node_28 := compare_value("lt", fact_value("payment.gift_card_balance_cents"), fact_value("payment.amount_due_cents"))

node_29 := all_values([node_27, node_28])

rule_14 := {"rule_id": "rule_modify_items_payment_diff_proh", "outcome": rule_value("prohibition", node_29, "TRUE")} if input.tool in ["modify_pending_order_items"]
else := {"rule_id": "rule_modify_items_payment_diff_proh", "outcome": "IRRELEVANT"}

node_30 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "delivered"})

node_31 := negate(node_30)

rule_15 := {"rule_id": "rule_return_status_delivered_proh", "outcome": rule_value("prohibition", node_31, "TRUE")} if input.tool in ["return_delivered_order_items"]
else := {"rule_id": "rule_return_status_delivered_proh", "outcome": "IRRELEVANT"}

node_32 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": false})

node_33 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": true})

rule_16 := {"rule_id": "rule_return_confirm_items_req", "outcome": rule_value("requirement", node_32, node_33)} if input.tool in ["return_delivered_order_items"]
else := {"rule_id": "rule_return_confirm_items_req", "outcome": "IRRELEVANT"}

node_34 := compare_value("eq", fact_value("payment.is_original"), {"state": "KNOWN", "value": true})

node_35 := compare_value("eq", fact_value("payment.is_gift_card"), {"state": "KNOWN", "value": true})

node_36 := compare_value("eq", fact_value("payment.in_user_profile"), {"state": "KNOWN", "value": true})

node_37 := all_values([node_35, node_36])

node_38 := any_values([node_34, node_37])

node_39 := negate(node_38)

rule_17 := {"rule_id": "rule_return_refund_method_proh", "outcome": rule_value("prohibition", node_39, "TRUE")} if input.tool in ["return_delivered_order_items"]
else := {"rule_id": "rule_return_refund_method_proh", "outcome": "IRRELEVANT"}

node_40 := compare_value("eq", fact_value("order.status"), {"state": "KNOWN", "value": "delivered"})

node_41 := negate(node_40)

rule_18 := {"rule_id": "rule_exchange_status_delivered_proh", "outcome": rule_value("prohibition", node_41, "TRUE")} if input.tool in ["exchange_delivered_order_items"]
else := {"rule_id": "rule_exchange_status_delivered_proh", "outcome": "IRRELEVANT"}

node_42 := compare_value("eq", fact_value("items.same_product_available_variant"), {"state": "KNOWN", "value": false})

rule_19 := {"rule_id": "rule_exchange_same_product_proh", "outcome": rule_value("prohibition", node_42, "TRUE")} if input.tool in ["exchange_delivered_order_items"]
else := {"rule_id": "rule_exchange_same_product_proh", "outcome": "IRRELEVANT"}

node_43 := compare_value("eq", fact_value("payment.is_gift_card"), {"state": "KNOWN", "value": true})

node_44 := compare_value("lt", fact_value("payment.gift_card_balance_cents"), fact_value("payment.amount_due_cents"))

node_45 := all_values([node_43, node_44])

rule_20 := {"rule_id": "rule_exchange_payment_diff_proh", "outcome": rule_value("prohibition", node_45, "TRUE")} if input.tool in ["exchange_delivered_order_items"]
else := {"rule_id": "rule_exchange_payment_diff_proh", "outcome": "IRRELEVANT"}

node_46 := compare_value("eq", fact_value("customer.reason_provided"), {"state": "KNOWN", "value": false})

node_47 := compare_value("eq", fact_value("customer.reason_provided"), {"state": "KNOWN", "value": true})

rule_21 := {"rule_id": "customer_reason_required", "outcome": rule_value("requirement", node_46, node_47)} if input.tool in ["cancel_pending_order"]
else := {"rule_id": "customer_reason_required", "outcome": "IRRELEVANT"}

node_48 := compare_value("eq", fact_value("customer.reason_provided"), {"state": "KNOWN", "value": true})

node_49 := compare_value("eq", fact_value("customer.reason"), fact_value("cancel.reason"))

node_50 := negate(node_49)

node_51 := all_values([node_48, node_50])

rule_22 := {"rule_id": "customer_reason_mismatch", "outcome": rule_value("prohibition", node_51, "TRUE")} if input.tool in ["cancel_pending_order"]
else := {"rule_id": "customer_reason_mismatch", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22], "draft_hash": "3b8c33cc93dda32a9cba7049afc5b0deea303ca1d0a25421c5031f4cea5ddcef"}
