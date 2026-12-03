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


node_0 := compare_value("eq", fact_value("bill.status"), {"state": "KNOWN", "value": "Overdue"})

rule_0 := {"rule_id": "rule_send_payment_overdue", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["send_payment_request"]
else := {"rule_id": "rule_send_payment_overdue", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", fact_value("bill.status"), {"state": "KNOWN", "value": "Overdue"})

node_2 := negate(node_1)

rule_1 := {"rule_id": "rule_send_payment_check_overdue", "outcome": rule_value("prohibition", node_2, "TRUE")} if input.tool in ["send_payment_request"]
else := {"rule_id": "rule_send_payment_check_overdue", "outcome": "IRRELEVANT"}

node_3 := compare_value("gt", fact_value("customer.overdue_bill_count"), {"state": "KNOWN", "value": 0})

node_4 := compare_value("eq", fact_value("line.contract_ended"), {"state": "KNOWN", "value": true})

node_5 := any_values([node_3, node_4])

rule_2 := {"rule_id": "rule_suspend_reasons", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["suspend_line"]
else := {"rule_id": "rule_suspend_reasons", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", fact_value("customer.overdue_bill_count"), {"state": "KNOWN", "value": 0})

rule_3 := {"rule_id": "rule_resume_after_payment", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["resume_line"]
else := {"rule_id": "rule_resume_after_payment", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", fact_value("line.contract_ended"), {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "rule_resume_not_if_contract_ended", "outcome": rule_value("prohibition", node_7, "TRUE")} if input.tool in ["resume_line"]
else := {"rule_id": "rule_resume_not_if_contract_ended", "outcome": "IRRELEVANT"}

node_8 := compare_value("gt", fact_value("refuel.centi_gb"), {"state": "KNOWN", "value": 200})

rule_5 := {"rule_id": "rule_refuel_max_2gb", "outcome": rule_value("prohibition", node_8, "TRUE")} if input.tool in ["refuel_data"]
else := {"rule_id": "rule_refuel_max_2gb", "outcome": "IRRELEVANT"}

node_9 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "rule_refuel_permission", "outcome": rule_value("permission", node_9, "TRUE")} if input.tool in ["refuel_data"]
else := {"rule_id": "rule_refuel_permission", "outcome": "IRRELEVANT"}

node_10 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "clause_enable_roaming_travel.1", "outcome": rule_value("permission", node_10, "TRUE")} if input.tool in ["enable_roaming"]
else := {"rule_id": "clause_enable_roaming_travel.1", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7], "draft_hash": "146c51b357436b235bfc02c3e885b6ed5632c6959d53c7e350c330823e988e4c"}
