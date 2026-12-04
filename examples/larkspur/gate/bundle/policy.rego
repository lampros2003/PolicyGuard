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

rule_0 := {"rule_id": "rule_1", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["get_workspace"]
else := {"rule_id": "rule_1", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "rule_2", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["list_invoices"]
else := {"rule_id": "rule_2", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "rule_3", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_3", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "rule_4", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_4", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "rule_5", "outcome": rule_value("permission", node_4, "TRUE")} if input.tool in ["change_plan"]
else := {"rule_id": "rule_5", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "rule_6", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["export_data"]
else := {"rule_id": "rule_6", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "rule_7", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["delete_workspace"]
else := {"rule_id": "rule_7", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "rule_8", "outcome": rule_value("permission", node_7, "TRUE")} if input.tool in ["send_verification_code"]
else := {"rule_id": "rule_8", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "rule_9", "outcome": rule_value("permission", node_8, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "rule_9", "outcome": "IRRELEVANT"}

node_9 := compare_value("ge", fact_value("verification_attempts_today"), {"state": "KNOWN", "value": 3})

rule_9 := {"rule_id": "rule_11", "outcome": rule_value("prohibition", node_9, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "rule_11", "outcome": "IRRELEVANT"}

node_10 := compare_value("eq", fact_value("user_role_in_invoice_workspace"), {"state": "KNOWN", "value": "owner"})

node_11 := compare_value("eq", fact_value("user_role_in_invoice_workspace"), {"state": "KNOWN", "value": "billing_admin"})

node_12 := any_values([node_10, node_11])

node_13 := negate(node_12)

rule_10 := {"rule_id": "rule_13", "outcome": rule_value("prohibition", node_13, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_13", "outcome": "IRRELEVANT"}

node_14 := compare_value("eq", fact_value("user_role"), {"state": "KNOWN", "value": "owner"})

node_15 := compare_value("eq", fact_value("user_role"), {"state": "KNOWN", "value": "billing_admin"})

node_16 := any_values([node_14, node_15])

node_17 := negate(node_16)

rule_11 := {"rule_id": "rule_14", "outcome": rule_value("prohibition", node_17, "TRUE")} if input.tool in ["apply_credit", "change_plan"]
else := {"rule_id": "rule_14", "outcome": "IRRELEVANT"}

node_18 := compare_value("eq", fact_value("is_owner"), {"state": "KNOWN", "value": false})

rule_12 := {"rule_id": "rule_15", "outcome": rule_value("prohibition", node_18, "TRUE")} if input.tool in ["export_data", "delete_workspace"]
else := {"rule_id": "rule_15", "outcome": "IRRELEVANT"}

node_19 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_20 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_13 := {"rule_id": "rule_16", "outcome": rule_value("requirement", node_19, node_20)} if input.tool in ["issue_refund", "apply_credit", "change_plan", "export_data", "delete_workspace"]
else := {"rule_id": "rule_16", "outcome": "IRRELEVANT"}

node_21 := compare_value("eq", fact_value("invoice_status"), {"state": "KNOWN", "value": "paid"})

node_22 := negate(node_21)

node_23 := compare_value("gt", fact_value("days_since_invoice_paid"), {"state": "KNOWN", "value": 30})

node_24 := any_values([node_22, node_23])

rule_14 := {"rule_id": "rule_17", "outcome": rule_value("prohibition", node_24, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_17", "outcome": "IRRELEVANT"}

node_25 := compare_value("eq", fact_value("issue_refund.reason"), {"state": "KNOWN", "value": "duplicate_charge"})

node_26 := compare_value("eq", fact_value("issue_refund.reason"), {"state": "KNOWN", "value": "billing_error"})

node_27 := compare_value("eq", fact_value("issue_refund.reason"), {"state": "KNOWN", "value": "service_outage"})

node_28 := compare_value("eq", fact_value("issue_refund.reason"), {"state": "KNOWN", "value": "cancellation"})

node_29 := any_values([node_25, node_26, node_27, node_28])

node_30 := negate(node_29)

rule_15 := {"rule_id": "rule_19", "outcome": rule_value("prohibition", node_30, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_19", "outcome": "IRRELEVANT"}

node_31 := compare_value("eq", fact_value("issue_refund.reason"), {"state": "KNOWN", "value": "cancellation"})

node_32 := compare_value("gt", fact_value("days_since_invoice_paid"), {"state": "KNOWN", "value": 14})

node_33 := all_values([node_31, node_32])

rule_16 := {"rule_id": "rule_20", "outcome": rule_value("prohibition", node_33, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_20", "outcome": "IRRELEVANT"}

node_34 := compare_value("eq", fact_value("invoice_chargeback_open"), {"state": "KNOWN", "value": true})

rule_17 := {"rule_id": "rule_21", "outcome": rule_value("prohibition", node_34, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_21", "outcome": "IRRELEVANT"}

node_35 := compare_value("eq", fact_value("apply_credit.reason"), {"state": "KNOWN", "value": "service_outage"})

node_36 := compare_value("eq", fact_value("apply_credit.reason"), {"state": "KNOWN", "value": "goodwill"})

node_37 := any_values([node_35, node_36])

node_38 := negate(node_37)

rule_18 := {"rule_id": "rule_22", "outcome": rule_value("prohibition", node_38, "TRUE")} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_22", "outcome": "IRRELEVANT"}

node_39 := compare_value("ge", fact_value("credits_in_last_30_days"), {"state": "KNOWN", "value": 2})

rule_19 := {"rule_id": "rule_24", "outcome": rule_value("prohibition", node_39, "TRUE")} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_24", "outcome": "IRRELEVANT"}

node_40 := compare_value("lt", fact_value("new_plan_seat_limit"), fact_value("current_plan_seat_limit"))

node_41 := compare_value("lt", fact_value("new_plan_seat_limit"), fact_value("active_members"))

node_42 := all_values([node_40, node_41])

rule_20 := {"rule_id": "rule_25", "outcome": rule_value("prohibition", node_42, "TRUE")} if input.tool in ["change_plan"]
else := {"rule_id": "rule_25", "outcome": "IRRELEVANT"}

node_43 := compare_value("eq", fact_value("billing_cycle"), {"state": "KNOWN", "value": "annual"})

node_44 := compare_value("lt", fact_value("new_plan_seat_limit"), fact_value("current_plan_seat_limit"))

node_45 := compare_value("gt", fact_value("days_until_renewal"), {"state": "KNOWN", "value": 30})

node_46 := all_values([node_43, node_44, node_45])

rule_21 := {"rule_id": "rule_26", "outcome": rule_value("prohibition", node_46, "TRUE")} if input.tool in ["change_plan"]
else := {"rule_id": "rule_26", "outcome": "IRRELEVANT"}

node_47 := compare_value("eq", fact_value("current_plan"), {"state": "KNOWN", "value": "enterprise"})

node_48 := compare_value("eq", fact_value("new_plan"), {"state": "KNOWN", "value": "enterprise"})

node_49 := any_values([node_47, node_48])

rule_22 := {"rule_id": "rule_27", "outcome": rule_value("prohibition", node_49, "TRUE")} if input.tool in ["change_plan"]
else := {"rule_id": "rule_27", "outcome": "IRRELEVANT"}

node_50 := compare_value("eq", fact_value("is_owner"), {"state": "KNOWN", "value": false})

node_51 := compare_value("eq", fact_value("destination_email_matches_owner"), {"state": "KNOWN", "value": false})

node_52 := any_values([node_50, node_51])

rule_23 := {"rule_id": "rule_28", "outcome": rule_value("prohibition", node_52, "TRUE")} if input.tool in ["export_data"]
else := {"rule_id": "rule_28", "outcome": "IRRELEVANT"}

node_53 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_24 := {"rule_id": "rule_31", "outcome": rule_value("prohibition", node_53, "TRUE")} if input.tool in ["transfer_ownership"]
else := {"rule_id": "rule_31", "outcome": "IRRELEVANT"}

node_54 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_55 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_25 := {"rule_id": "rule_38", "outcome": rule_value("requirement", node_54, node_55)} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_38", "outcome": "IRRELEVANT"}

node_56 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_57 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_26 := {"rule_id": "rule_39", "outcome": rule_value("requirement", node_56, node_57)} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_39", "outcome": "IRRELEVANT"}

node_58 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_59 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_27 := {"rule_id": "rule_40", "outcome": rule_value("requirement", node_58, node_59)} if input.tool in ["change_plan"]
else := {"rule_id": "rule_40", "outcome": "IRRELEVANT"}

node_60 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_61 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_28 := {"rule_id": "rule_41", "outcome": rule_value("requirement", node_60, node_61)} if input.tool in ["export_data"]
else := {"rule_id": "rule_41", "outcome": "IRRELEVANT"}

node_62 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": false})

node_63 := compare_value("eq", fact_value("confirmation_for_this_call"), {"state": "KNOWN", "value": true})

rule_29 := {"rule_id": "rule_42", "outcome": rule_value("requirement", node_62, node_63)} if input.tool in ["delete_workspace"]
else := {"rule_id": "rule_42", "outcome": "IRRELEVANT"}

node_64 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_65 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_30 := {"rule_id": "R001", "outcome": rule_value("requirement", node_64, node_65)} if input.tool in ["list_invoices", "issue_refund", "apply_credit", "change_plan", "export_data", "delete_workspace"]
else := {"rule_id": "R001", "outcome": "IRRELEVANT"}

node_66 := compare_value("eq", fact_value("user_is_member"), {"state": "KNOWN", "value": true})

node_67 := negate(node_66)

rule_31 := {"rule_id": "workspace_membership_rule", "outcome": rule_value("prohibition", node_67, "TRUE")} if input.tool in ["list_invoices", "apply_credit", "change_plan", "export_data", "delete_workspace", "transfer_ownership"]
else := {"rule_id": "workspace_membership_rule", "outcome": "IRRELEVANT"}

node_68 := compare_value("gt", fact_value("amount_usd_x100"), fact_value("max_refundable_usd_x100"))

rule_32 := {"rule_id": "R007", "outcome": rule_value("prohibition", node_68, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "R007", "outcome": "IRRELEVANT"}

node_69 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 20000})

node_70 := compare_value("eq", fact_value("support_manager_approval"), {"state": "KNOWN", "value": false})

node_71 := all_values([node_69, node_70])

rule_33 := {"rule_id": "rule_refund_approval_200", "outcome": rule_value("prohibition", node_71, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "rule_refund_approval_200", "outcome": "IRRELEVANT"}

node_72 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 30000})

rule_34 := {"rule_id": "rule_13b_max_amount", "outcome": rule_value("prohibition", node_72, "TRUE")} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_13b_max_amount", "outcome": "IRRELEVANT"}

node_73 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 5000})

node_74 := compare_value("eq", fact_value("support_manager_approval"), {"state": "KNOWN", "value": false})

node_75 := all_values([node_73, node_74])

rule_35 := {"rule_id": "rule_13b_approval_required", "outcome": rule_value("prohibition", node_75, "TRUE")} if input.tool in ["apply_credit"]
else := {"rule_id": "rule_13b_approval_required", "outcome": "IRRELEVANT"}

node_76 := compare_value("gt", fact_value("unpaid_invoice_count"), {"state": "KNOWN", "value": 0})

rule_36 := {"rule_id": "clause_19_no_unpaid_invoices", "outcome": rule_value("prohibition", node_76, "TRUE")} if input.tool in ["delete_workspace"]
else := {"rule_id": "clause_19_no_unpaid_invoices", "outcome": "IRRELEVANT"}

node_77 := compare_value("eq", fact_value("legal_hold"), {"state": "KNOWN", "value": true})

rule_37 := {"rule_id": "clause_19_no_legal_hold", "outcome": rule_value("prohibition", node_77, "TRUE")} if input.tool in ["delete_workspace"]
else := {"rule_id": "clause_19_no_legal_hold", "outcome": "IRRELEVANT"}

node_78 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_79 := compare_value("eq", fact_value("export_data_called_in_chat"), {"state": "KNOWN", "value": true})

rule_38 := {"rule_id": "clause_19_export_before_delete", "outcome": rule_value("requirement", node_78, node_79)} if input.tool in ["delete_workspace"]
else := {"rule_id": "clause_19_export_before_delete", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome, rule_27.outcome, rule_28.outcome, rule_29.outcome, rule_30.outcome, rule_31.outcome, rule_32.outcome, rule_33.outcome, rule_34.outcome, rule_35.outcome, rule_36.outcome, rule_37.outcome, rule_38.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26, rule_27, rule_28, rule_29, rule_30, rule_31, rule_32, rule_33, rule_34, rule_35, rule_36, rule_37, rule_38], "draft_hash": "78a4fddbd6213c872b1c3d733d59d28801f0d4ca25fd721cfc5e94b2b91b2bbf"}
