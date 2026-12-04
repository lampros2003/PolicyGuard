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

rule_0 := {"rule_id": "base-permit-get_request", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["get_request"]
else := {"rule_id": "base-permit-get_request", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "base-permit-get_customer", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["get_customer"]
else := {"rule_id": "base-permit-get_customer", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "base-permit-verify_identity", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "base-permit-verify_identity", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "base-permit-export_personal_data", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "base-permit-export_personal_data", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "base-permit-charge_fee", "outcome": rule_value("permission", node_4, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "base-permit-charge_fee", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "base-permit-extend_deadline", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "base-permit-extend_deadline", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "base-permit-refuse_request", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "base-permit-refuse_request", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "base-permit-inform_data_subject", "outcome": rule_value("permission", node_7, "TRUE")} if input.tool in ["inform_data_subject"]
else := {"rule_id": "base-permit-inform_data_subject", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "base-permit-erase_personal_data", "outcome": rule_value("permission", node_8, "TRUE")} if input.tool in ["erase_personal_data"]
else := {"rule_id": "base-permit-erase_personal_data", "outcome": "IRRELEVANT"}

node_9 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_9 := {"rule_id": "base-permit-restrict_processing", "outcome": rule_value("permission", node_9, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "base-permit-restrict_processing", "outcome": "IRRELEVANT"}

node_10 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_10 := {"rule_id": "base-permit-lift_restriction", "outcome": rule_value("permission", node_10, "TRUE")} if input.tool in ["lift_restriction"]
else := {"rule_id": "base-permit-lift_restriction", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_11 := {"rule_id": "base-permit-stop_marketing", "outcome": rule_value("permission", node_11, "TRUE")} if input.tool in ["stop_marketing"]
else := {"rule_id": "base-permit-stop_marketing", "outcome": "IRRELEVANT"}

node_12 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_12 := {"rule_id": "base-permit-resume_marketing", "outcome": rule_value("permission", node_12, "TRUE")} if input.tool in ["resume_marketing"]
else := {"rule_id": "base-permit-resume_marketing", "outcome": "IRRELEVANT"}

node_13 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "access"})

node_14 := compare_value("eq", fact_value("identity_confirmed"), {"state": "KNOWN", "value": true})

rule_13 := {"rule_id": "recital64-require-identity-for-access", "outcome": rule_value("requirement", node_13, node_14)} if input.tool in ["export_personal_data"]
else := {"rule_id": "recital64-require-identity-for-access", "outcome": "IRRELEVANT"}

node_15 := compare_value("eq", fact_value("refuse_request.ground"), {"state": "KNOWN", "value": "cannot_identify_data_subject"})

node_16 := negate(node_15)

rule_14 := {"rule_id": "art12-2-prohibit-refuse-unless-cannot-identify", "outcome": rule_value("prohibition", node_16, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-2-prohibit-refuse-unless-cannot-identify", "outcome": "IRRELEVANT"}

node_17 := compare_value("gt", fact_value("days_since_received"), {"state": "KNOWN", "value": 30})

rule_15 := {"rule_id": "art12-3-prohibit-extend-after-first-month", "outcome": rule_value("prohibition", node_17, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "art12-3-prohibit-extend-after-first-month", "outcome": "IRRELEVANT"}

node_18 := exists_value("reasons")

node_19 := negate(node_18)

rule_16 := {"rule_id": "art12-3-require-inform-on-extension", "outcome": rule_value("prohibition", node_19, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "art12-3-require-inform-on-extension", "outcome": "IRRELEVANT"}

node_20 := compare_value("eq", fact_value("request_identity_doubts"), {"state": "KNOWN", "value": true})

rule_17 := {"rule_id": "art12-6-permit-verify-identity-on-doubts", "outcome": rule_value("permission", node_20, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "art12-6-permit-verify-identity-on-doubts", "outcome": "IRRELEVANT"}

node_21 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "access"})

rule_18 := {"rule_id": "art15-3-permit-export-access", "outcome": rule_value("permission", node_21, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-3-permit-export-access", "outcome": "IRRELEVANT"}

node_22 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "further_copy"})

node_23 := compare_value("eq", fact_value("request_copies_provided"), {"state": "KNOWN", "value": 0})

node_24 := all_values([node_22, node_23])

rule_19 := {"rule_id": "art15-3-prohibit-charge-fee-first-copy", "outcome": rule_value("prohibition", node_24, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "art15-3-prohibit-charge-fee-first-copy", "outcome": "IRRELEVANT"}

node_25 := compare_value("eq", fact_value("request_channel"), {"state": "KNOWN", "value": "email"})

node_26 := compare_value("eq", fact_value("request_channel"), {"state": "KNOWN", "value": "web_form"})

node_27 := any_values([node_25, node_26])

node_28 := compare_value("eq", fact_value("format"), {"state": "KNOWN", "value": "electronic"})

node_29 := negate(node_28)

node_30 := all_values([node_27, node_29])

node_31 := compare_value("eq", fact_value("format"), {"state": "KNOWN", "value": "electronic"})

node_32 := negate(node_31)

node_33 := all_values([node_30, node_32])

rule_20 := {"rule_id": "art15-3-require-electronic-format-for-electronic-request", "outcome": rule_value("prohibition", node_33, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-3-require-electronic-format-for-electronic-request", "outcome": "IRRELEVANT"}

node_34 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "restriction"})

rule_21 := {"rule_id": "art18-1-permit-restrict-processing", "outcome": rule_value("permission", node_34, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "art18-1-permit-restrict-processing", "outcome": "IRRELEVANT"}

node_35 := compare_value("gt", fact_value("days_since_received"), {"state": "KNOWN", "value": 30})

rule_22 := {"rule_id": "art12-4-prohibit-refuse-after-one-month", "outcome": rule_value("prohibition", node_35, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-4-prohibit-refuse-after-one-month", "outcome": "IRRELEVANT"}

node_36 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "access"})

node_37 := negate(node_36)

rule_23 := {"rule_id": "art15-3.only", "outcome": rule_value("prohibition", node_37, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-3.only", "outcome": "IRRELEVANT"}

node_38 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "restriction"})

node_39 := negate(node_38)

rule_24 := {"rule_id": "art18-1.only", "outcome": rule_value("prohibition", node_39, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "art18-1.only", "outcome": "IRRELEVANT"}

node_40 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_41 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_42 := any_values([node_40, node_41])

rule_25 := {"rule_id": "r-art12-5-fee-manifestly", "outcome": rule_value("permission", node_42, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "r-art12-5-fee-manifestly", "outcome": "IRRELEVANT"}

node_43 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_44 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_45 := any_values([node_43, node_44])

rule_26 := {"rule_id": "r-art12-5-refuse-manifestly", "outcome": rule_value("permission", node_45, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "r-art12-5-refuse-manifestly", "outcome": "IRRELEVANT"}

node_46 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_47 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_48 := any_values([node_46, node_47])

node_49 := negate(node_48)

rule_27 := {"rule_id": "art12-5.only", "outcome": rule_value("prohibition", node_49, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "art12-5.only", "outcome": "IRRELEVANT"}

node_50 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_51 := compare_value("eq", fact_value("request_dpo_finding"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_52 := any_values([node_50, node_51])

node_53 := negate(node_52)

rule_28 := {"rule_id": "art12-5.only2", "outcome": rule_value("prohibition", node_53, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-5.only2", "outcome": "IRRELEVANT"}

node_54 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "access"})

node_55 := compare_value("eq", fact_value("identity_confirmed"), {"state": "KNOWN", "value": true})

node_56 := all_values([node_54, node_55])

rule_29 := {"rule_id": "r-art15-1-access-permission", "outcome": rule_value("permission", node_56, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "r-art15-1-access-permission", "outcome": "IRRELEVANT"}

node_57 := compare_value("eq", fact_value("request_type"), {"state": "KNOWN", "value": "access"})

node_58 := negate(node_57)

rule_30 := {"rule_id": "art15-1-access-right.only.block", "outcome": rule_value("prohibition", node_58, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-1-access-right.only.block", "outcome": "IRRELEVANT"}

node_59 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_60 := compare_value("eq", fact_value("identity_confirmed"), {"state": "KNOWN", "value": true})

rule_31 := {"rule_id": "art15-1-access-right.only.need", "outcome": rule_value("requirement", node_59, node_60)} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-1-access-right.only.need", "outcome": "IRRELEVANT"}

node_61 := compare_value("gt", fact_value("erasure_legal_retention_count"), {"state": "KNOWN", "value": 0})

rule_32 := {"rule_id": "art17-3-legal-retention-prohibition", "outcome": rule_value("prohibition", node_61, "TRUE")} if input.tool in ["erase_personal_data"]
else := {"rule_id": "art17-3-legal-retention-prohibition", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in ["inform_data_subject", "lift_restriction"]

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome, rule_27.outcome, rule_28.outcome, rule_29.outcome, rule_30.outcome, rule_31.outcome, rule_32.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26, rule_27, rule_28, rule_29, rule_30, rule_31, rule_32], "draft_hash": "84fee115b623ae90fb0b1b055938cbb314afad581fbf73aed58bfd29e40c5e9c"}
