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

rule_0 := {"rule_id": "R0_close_account_permission", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["close_account"]
else := {"rule_id": "R0_close_account_permission", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "R0_grant_access_permission", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R0_grant_access_permission", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "R0_order_hardware_permission", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["order_hardware"]
else := {"rule_id": "R0_order_hardware_permission", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "R0_reset_password_permission", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R0_reset_password_permission", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_5 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "R1_close_account_identity_verification", "outcome": rule_value("requirement", node_4, node_5)} if input.tool in ["close_account"]
else := {"rule_id": "R1_close_account_identity_verification", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_7 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "R1_grant_access_identity_verification", "outcome": rule_value("requirement", node_6, node_7)} if input.tool in ["grant_access"]
else := {"rule_id": "R1_grant_access_identity_verification", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_9 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "R1_order_hardware_identity_verification", "outcome": rule_value("requirement", node_8, node_9)} if input.tool in ["order_hardware"]
else := {"rule_id": "R1_order_hardware_identity_verification", "outcome": "IRRELEVANT"}

node_10 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_11 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "R1_reset_password_identity_verification", "outcome": rule_value("requirement", node_10, node_11)} if input.tool in ["reset_password"]
else := {"rule_id": "R1_reset_password_identity_verification", "outcome": "IRRELEVANT"}

node_12 := compare_value("eq", fact_value("requester_id"), fact_value("account_id"))

rule_8 := {"rule_id": "R2_reset_password_self_permission", "outcome": rule_value("permission", node_12, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R2_reset_password_self_permission", "outcome": "IRRELEVANT"}

node_13 := compare_value("eq", fact_value("requester_id"), fact_value("account_id"))

node_14 := negate(node_13)

node_15 := compare_value("eq", fact_value("is_manager"), {"state": "KNOWN", "value": false})

node_16 := all_values([node_14, node_15])

rule_9 := {"rule_id": "R3_reset_password_manager_prohibition", "outcome": rule_value("prohibition", node_16, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R3_reset_password_manager_prohibition", "outcome": "IRRELEVANT"}

node_17 := compare_value("ge", fact_value("password_resets_today"), {"state": "KNOWN", "value": 3})

rule_10 := {"rule_id": "R4_reset_password_rate_limit_prohibition", "outcome": rule_value("prohibition", node_17, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R4_reset_password_rate_limit_prohibition", "outcome": "IRRELEVANT"}

node_18 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_19 := compare_value("eq", fact_value("ticket_approved"), {"state": "KNOWN", "value": false})

node_20 := all_values([node_18, node_19])

rule_11 := {"rule_id": "R5_grant_access_admin_ticket_prohibition", "outcome": rule_value("prohibition", node_20, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R5_grant_access_admin_ticket_prohibition", "outcome": "IRRELEVANT"}

node_21 := compare_value("eq", fact_value("account_employment"), {"state": "KNOWN", "value": "contractor"})

node_22 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_23 := compare_value("eq", fact_value("system"), {"state": "KNOWN", "value": "production"})

node_24 := all_values([node_21, node_22, node_23])

rule_12 := {"rule_id": "R6_grant_access_contractor_admin_production_prohibition", "outcome": rule_value("prohibition", node_24, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R6_grant_access_contractor_admin_production_prohibition", "outcome": "IRRELEVANT"}

node_25 := compare_value("gt", fact_value("total_usd"), calc_value("mul", fact_value("team_member_count"), {"state": "KNOWN", "value": 500}))

rule_13 := {"rule_id": "R7_order_hardware_cost_limit_prohibition", "outcome": rule_value("prohibition", node_25, "TRUE")} if input.tool in ["order_hardware"]
else := {"rule_id": "R7_order_hardware_cost_limit_prohibition", "outcome": "IRRELEVANT"}

node_26 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_27 := compare_value("eq", fact_value("confirmed"), {"state": "KNOWN", "value": true})

rule_14 := {"rule_id": "R8_order_hardware_confirmation_requirement", "outcome": rule_value("requirement", node_26, node_27)} if input.tool in ["order_hardware"]
else := {"rule_id": "R8_order_hardware_confirmation_requirement", "outcome": "IRRELEVANT"}

node_28 := compare_value("eq", fact_value("account_status"), {"state": "KNOWN", "value": "left"})

node_29 := negate(node_28)

node_30 := compare_value("lt", fact_value("days_since_last_day"), {"state": "KNOWN", "value": 30})

node_31 := any_values([node_29, node_30])

rule_15 := {"rule_id": "R9_close_account_conditions_prohibition", "outcome": rule_value("prohibition", node_31, "TRUE")} if input.tool in ["close_account"]
else := {"rule_id": "R9_close_account_conditions_prohibition", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15], "draft_hash": "7c1ffc5d5d79c3d8bd41abdd7b99ef3983f0ea4dbffd4f18170836aff9756b23"}
