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

node_1 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_0 := {"rule_id": "R1", "outcome": rule_value("requirement", node_0, node_1)} if input.tool in ["close_account", "grant_access", "order_hardware", "reset_password"]
else := {"rule_id": "R1", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", fact_value("requester_id"), fact_value("account_id"))

rule_1 := {"rule_id": "R2", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R2", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", fact_value("is_manager"), {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "R3a", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R3a", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", fact_value("is_owner"), {"state": "KNOWN", "value": false})

node_5 := compare_value("eq", fact_value("is_manager"), {"state": "KNOWN", "value": false})

node_6 := all_values([node_4, node_5])

rule_3 := {"rule_id": "R3b", "outcome": rule_value("prohibition", node_6, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R3b", "outcome": "IRRELEVANT"}

node_7 := compare_value("ge", fact_value("password_resets_today"), {"state": "KNOWN", "value": 3})

rule_4 := {"rule_id": "R4", "outcome": rule_value("prohibition", node_7, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R4", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_9 := compare_value("eq", fact_value("ticket_approved"), {"state": "KNOWN", "value": true})

node_10 := all_values([node_8, node_9])

rule_5 := {"rule_id": "R5a", "outcome": rule_value("permission", node_10, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R5a", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_12 := compare_value("eq", fact_value("ticket_approved"), {"state": "KNOWN", "value": false})

node_13 := all_values([node_11, node_12])

rule_6 := {"rule_id": "R5b", "outcome": rule_value("prohibition", node_13, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R5b", "outcome": "IRRELEVANT"}

node_14 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "read"})

node_15 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "write"})

node_16 := any_values([node_14, node_15])

rule_7 := {"rule_id": "R6", "outcome": rule_value("permission", node_16, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R6", "outcome": "IRRELEVANT"}

node_17 := compare_value("eq", fact_value("account_employment"), {"state": "KNOWN", "value": "contractor"})

node_18 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_19 := compare_value("eq", fact_value("system"), {"state": "KNOWN", "value": "production"})

node_20 := all_values([node_17, node_18, node_19])

rule_8 := {"rule_id": "R7", "outcome": rule_value("prohibition", node_20, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R7", "outcome": "IRRELEVANT"}

node_21 := compare_value("le", fact_value("total_usd"), calc_value("mul", fact_value("team_member_count"), {"state": "KNOWN", "value": 500}))

rule_9 := {"rule_id": "R8a", "outcome": rule_value("permission", node_21, "TRUE")} if input.tool in ["order_hardware"]
else := {"rule_id": "R8a", "outcome": "IRRELEVANT"}

node_22 := compare_value("gt", fact_value("total_usd"), calc_value("mul", fact_value("team_member_count"), {"state": "KNOWN", "value": 500}))

rule_10 := {"rule_id": "R8b", "outcome": rule_value("prohibition", node_22, "TRUE")} if input.tool in ["order_hardware"]
else := {"rule_id": "R8b", "outcome": "IRRELEVANT"}

node_23 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_24 := compare_value("eq", fact_value("confirmed"), {"state": "KNOWN", "value": true})

rule_11 := {"rule_id": "R9", "outcome": rule_value("requirement", node_23, node_24)} if input.tool in ["order_hardware"]
else := {"rule_id": "R9", "outcome": "IRRELEVANT"}

node_25 := compare_value("eq", fact_value("account_status"), {"state": "KNOWN", "value": "left"})

node_26 := compare_value("ge", fact_value("days_since_last_day"), {"state": "KNOWN", "value": 30})

node_27 := all_values([node_25, node_26])

rule_12 := {"rule_id": "R10a", "outcome": rule_value("permission", node_27, "TRUE")} if input.tool in ["close_account"]
else := {"rule_id": "R10a", "outcome": "IRRELEVANT"}

node_28 := compare_value("eq", fact_value("account_status"), {"state": "KNOWN", "value": "left"})

node_29 := negate(node_28)

node_30 := compare_value("lt", fact_value("days_since_last_day"), {"state": "KNOWN", "value": 30})

node_31 := any_values([node_29, node_30])

rule_13 := {"rule_id": "R10b", "outcome": rule_value("prohibition", node_31, "TRUE")} if input.tool in ["close_account"]
else := {"rule_id": "R10b", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13], "draft_hash": "3d64bd6c3146ccd87d14f67c7b976221045bbe0d4fa95b79450786afbf2e59b2"}
