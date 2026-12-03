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

rule_0 := {"rule_id": "R0", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["grant_access", "order_hardware", "reset_password", "close_account"]
else := {"rule_id": "R0", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_2 := compare_value("eq", fact_value("identity_verified"), {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "R1", "outcome": rule_value("requirement", node_1, node_2)} if input.tool in ["grant_access", "order_hardware", "reset_password", "close_account"]
else := {"rule_id": "R1", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", fact_value("reset.is_self"), {"state": "KNOWN", "value": true})

node_4 := compare_value("eq", fact_value("reset.is_manager"), {"state": "KNOWN", "value": true})

node_5 := any_values([node_3, node_4])

node_6 := negate(node_5)

rule_2 := {"rule_id": "R2", "outcome": rule_value("prohibition", node_6, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R2", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", fact_value("reset.within_limit"), {"state": "KNOWN", "value": false})

rule_3 := {"rule_id": "R3", "outcome": rule_value("prohibition", node_7, "TRUE")} if input.tool in ["reset_password"]
else := {"rule_id": "R3", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_9 := compare_value("eq", fact_value("access.ticket_approved"), {"state": "KNOWN", "value": true})

node_10 := compare_value("eq", fact_value("access.ticket_kind_access"), {"state": "KNOWN", "value": true})

node_11 := compare_value("eq", fact_value("access.ticket_matches"), {"state": "KNOWN", "value": true})

node_12 := all_values([node_9, node_10, node_11])

rule_4 := {"rule_id": "R4", "outcome": rule_value("requirement", node_8, node_12)} if input.tool in ["grant_access"]
else := {"rule_id": "R4", "outcome": "IRRELEVANT"}

node_13 := compare_value("eq", fact_value("access.target_employment"), {"state": "KNOWN", "value": "contractor"})

node_14 := compare_value("eq", fact_value("level"), {"state": "KNOWN", "value": "admin"})

node_15 := compare_value("eq", fact_value("system"), {"state": "KNOWN", "value": "production"})

node_16 := all_values([node_13, node_14, node_15])

rule_5 := {"rule_id": "R5", "outcome": rule_value("prohibition", node_16, "TRUE")} if input.tool in ["grant_access"]
else := {"rule_id": "R5", "outcome": "IRRELEVANT"}

node_17 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_18 := compare_value("eq", fact_value("hardware.total_within_limit"), {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "R6", "outcome": rule_value("requirement", node_17, node_18)} if input.tool in ["order_hardware"]
else := {"rule_id": "R6", "outcome": "IRRELEVANT"}

node_19 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_20 := compare_value("eq", fact_value("hardware.total_confirmed"), {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "R7", "outcome": rule_value("requirement", node_19, node_20)} if input.tool in ["order_hardware"]
else := {"rule_id": "R7", "outcome": "IRRELEVANT"}

node_21 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_22 := compare_value("eq", fact_value("close.eligible"), {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "R8", "outcome": rule_value("requirement", node_21, node_22)} if input.tool in ["close_account"]
else := {"rule_id": "R8", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8], "draft_hash": "b2798f57b81e4da0159ee78fa759c8ee1b6abe1e5d00776c2cc73eef264be5bb"}
