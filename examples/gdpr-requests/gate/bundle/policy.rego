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

rule_0 := {"rule_id": "base-get_request-permit", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["get_request"]
else := {"rule_id": "base-get_request-permit", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "base-get_customer-permit", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["get_customer"]
else := {"rule_id": "base-get_customer-permit", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "base-verify_identity-permit", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "base-verify_identity-permit", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "base-export_personal_data-permit", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "base-export_personal_data-permit", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "base-charge_fee-permit", "outcome": rule_value("permission", node_4, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "base-charge_fee-permit", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "base-extend_deadline-permit", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "base-extend_deadline-permit", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "base-refuse_request-permit", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "base-refuse_request-permit", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "base-inform_data_subject-permit", "outcome": rule_value("permission", node_7, "TRUE")} if input.tool in ["inform_data_subject"]
else := {"rule_id": "base-inform_data_subject-permit", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "base-erase_personal_data-permit", "outcome": rule_value("permission", node_8, "TRUE")} if input.tool in ["erase_personal_data"]
else := {"rule_id": "base-erase_personal_data-permit", "outcome": "IRRELEVANT"}

node_9 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_9 := {"rule_id": "base-restrict_processing-permit", "outcome": rule_value("permission", node_9, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "base-restrict_processing-permit", "outcome": "IRRELEVANT"}

node_10 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_10 := {"rule_id": "base-lift_restriction-permit", "outcome": rule_value("permission", node_10, "TRUE")} if input.tool in ["lift_restriction"]
else := {"rule_id": "base-lift_restriction-permit", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_11 := {"rule_id": "base-stop_marketing-permit", "outcome": rule_value("permission", node_11, "TRUE")} if input.tool in ["stop_marketing"]
else := {"rule_id": "base-stop_marketing-permit", "outcome": "IRRELEVANT"}

node_12 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_12 := {"rule_id": "base-resume_marketing-permit", "outcome": rule_value("permission", node_12, "TRUE")} if input.tool in ["resume_marketing"]
else := {"rule_id": "base-resume_marketing-permit", "outcome": "IRRELEVANT"}

node_13 := compare_value("eq", fact_value("session.identity_confirmed"), {"state": "KNOWN", "value": true})

node_14 := compare_value("eq", fact_value("request.identity_doubts"), {"state": "KNOWN", "value": false})

node_15 := any_values([node_13, node_14])

rule_13 := {"rule_id": "art12-2-refuse-prohibition", "outcome": rule_value("prohibition", node_15, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-2-refuse-prohibition", "outcome": "IRRELEVANT"}

node_16 := compare_value("le", fact_value("days_since_receipt"), {"state": "KNOWN", "value": 30})

rule_14 := {"rule_id": "art12-3-extend-permit", "outcome": rule_value("permission", node_16, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "art12-3-extend-permit", "outcome": "IRRELEVANT"}

node_17 := exists_value("reasons")

node_18 := negate(node_17)

rule_15 := {"rule_id": "art12-3-extend-require-reasons", "outcome": rule_value("prohibition", node_18, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "art12-3-extend-require-reasons", "outcome": "IRRELEVANT"}

node_19 := compare_value("gt", fact_value("days_since_receipt"), {"state": "KNOWN", "value": 30})

rule_16 := {"rule_id": "art12-4-refuse-prohibit-late", "outcome": rule_value("prohibition", node_19, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-4-refuse-prohibit-late", "outcome": "IRRELEVANT"}

node_20 := exists_value("explanation")

node_21 := negate(node_20)

rule_17 := {"rule_id": "art12-4-refuse-require-explanation", "outcome": rule_value("prohibition", node_21, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-4-refuse-require-explanation", "outcome": "IRRELEVANT"}

node_22 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_23 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_24 := any_values([node_22, node_23])

node_25 := compare_value("eq", fact_value("ground_matches_dpo_finding"), {"state": "KNOWN", "value": true})

node_26 := compare_value("eq", fact_value("request.dpo_finding"), {"state": "KNOWN", "value": "null"})

node_27 := negate(node_26)

node_28 := all_values([node_24, node_25, node_27])

rule_18 := {"rule_id": "art12-5-charge-permit-manifestly", "outcome": rule_value("permission", node_28, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "art12-5-charge-permit-manifestly", "outcome": "IRRELEVANT"}

node_29 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "further_copy"})

node_30 := compare_value("gt", fact_value("request.copies_provided"), {"state": "KNOWN", "value": 0})

node_31 := all_values([node_29, node_30])

rule_19 := {"rule_id": "art12-5-charge-permit-further-copy", "outcome": rule_value("permission", node_31, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "art12-5-charge-permit-further-copy", "outcome": "IRRELEVANT"}

node_32 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_33 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_34 := any_values([node_32, node_33])

node_35 := compare_value("eq", fact_value("ground_matches_dpo_finding"), {"state": "KNOWN", "value": true})

node_36 := compare_value("eq", fact_value("request.dpo_finding"), {"state": "KNOWN", "value": "null"})

node_37 := negate(node_36)

node_38 := all_values([node_34, node_35, node_37])

node_39 := compare_value("eq", fact_value("reason"), {"state": "KNOWN", "value": "further_copy"})

node_40 := compare_value("gt", fact_value("request.copies_provided"), {"state": "KNOWN", "value": 0})

node_41 := all_values([node_39, node_40])

node_42 := any_values([node_38, node_41])

node_43 := negate(node_42)

rule_20 := {"rule_id": "art12-5-charge-prohibit-unless", "outcome": rule_value("prohibition", node_43, "TRUE")} if input.tool in ["charge_fee"]
else := {"rule_id": "art12-5-charge-prohibit-unless", "outcome": "IRRELEVANT"}

node_44 := compare_value("eq", fact_value("refuse_request.ground"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_45 := compare_value("eq", fact_value("refuse_request.ground"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_46 := any_values([node_44, node_45])

node_47 := compare_value("eq", fact_value("ground_matches_dpo_finding"), {"state": "KNOWN", "value": true})

node_48 := compare_value("eq", fact_value("request.dpo_finding"), fact_value("refuse_request.ground"))

node_49 := all_values([node_46, node_47, node_48])

rule_21 := {"rule_id": "art12-5-refuse-permit-manifestly", "outcome": rule_value("permission", node_49, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-5-refuse-permit-manifestly", "outcome": "IRRELEVANT"}

node_50 := compare_value("eq", fact_value("request.identity_doubts"), {"state": "KNOWN", "value": true})

node_51 := compare_value("eq", fact_value("session.identity_confirmed"), {"state": "KNOWN", "value": false})

node_52 := all_values([node_50, node_51])

rule_22 := {"rule_id": "art12-6-verify-permit", "outcome": rule_value("permission", node_52, "TRUE")} if input.tool in ["verify_identity"]
else := {"rule_id": "art12-6-verify-permit", "outcome": "IRRELEVANT"}

node_53 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_23 := {"rule_id": "art15-3-export-permit", "outcome": rule_value("permission", node_53, "TRUE")} if input.tool in ["export_personal_data"]
else := {"rule_id": "art15-3-export-permit", "outcome": "IRRELEVANT"}

node_54 := compare_value("eq", fact_value("customer.restricted"), {"state": "KNOWN", "value": true})

node_55 := compare_value("eq", fact_value("customer.legal_claims_count"), {"state": "KNOWN", "value": 0})

node_56 := all_values([node_54, node_55])

rule_24 := {"rule_id": "art18-2-lift-prohibit", "outcome": rule_value("prohibition", node_56, "TRUE")} if input.tool in ["lift_restriction"]
else := {"rule_id": "art18-2-lift-prohibit", "outcome": "IRRELEVANT"}

node_57 := compare_value("eq", fact_value("customer.marketing_objection"), {"state": "KNOWN", "value": true})

rule_25 := {"rule_id": "art21-2-stop-permit", "outcome": rule_value("permission", node_57, "TRUE")} if input.tool in ["stop_marketing"]
else := {"rule_id": "art21-2-stop-permit", "outcome": "IRRELEVANT"}

node_58 := compare_value("eq", fact_value("customer.marketing_objection"), {"state": "KNOWN", "value": true})

rule_26 := {"rule_id": "art21-3-resume-prohibit", "outcome": rule_value("prohibition", node_58, "TRUE")} if input.tool in ["resume_marketing"]
else := {"rule_id": "art21-3-resume-prohibit", "outcome": "IRRELEVANT"}

node_59 := compare_value("eq", fact_value("refuse_request.ground"), {"state": "KNOWN", "value": "manifestly_unfounded"})

node_60 := compare_value("eq", fact_value("refuse_request.ground"), {"state": "KNOWN", "value": "manifestly_excessive"})

node_61 := any_values([node_59, node_60])

node_62 := compare_value("eq", fact_value("ground_matches_dpo_finding"), {"state": "KNOWN", "value": true})

node_63 := compare_value("eq", fact_value("request.dpo_finding"), fact_value("refuse_request.ground"))

node_64 := all_values([node_61, node_62, node_63])

node_65 := negate(node_64)

rule_27 := {"rule_id": "art12-5.only", "outcome": rule_value("prohibition", node_65, "TRUE")} if input.tool in ["refuse_request"]
else := {"rule_id": "art12-5.only", "outcome": "IRRELEVANT"}

node_66 := compare_value("eq", fact_value("customer.marketing_objection"), {"state": "KNOWN", "value": true})

node_67 := negate(node_66)

rule_28 := {"rule_id": "art21-2.only", "outcome": rule_value("prohibition", node_67, "TRUE")} if input.tool in ["stop_marketing"]
else := {"rule_id": "art21-2.only", "outcome": "IRRELEVANT"}

node_68 := compare_value("gt", fact_value("customer.legal_claims_count"), {"state": "KNOWN", "value": 0})

rule_29 := {"rule_id": "r_13", "outcome": rule_value("prohibition", node_68, "TRUE")} if input.tool in ["erase_personal_data"]
else := {"rule_id": "r_13", "outcome": "IRRELEVANT"}

node_69 := compare_value("eq", fact_value("request.type"), {"state": "KNOWN", "value": "restriction"})

rule_30 := {"rule_id": "r_14", "outcome": rule_value("permission", node_69, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "r_14", "outcome": "IRRELEVANT"}

node_70 := compare_value("le", fact_value("days_since_receipt"), {"state": "KNOWN", "value": 30})

node_71 := negate(node_70)

rule_31 := {"rule_id": "art12-3.only", "outcome": rule_value("prohibition", node_71, "TRUE")} if input.tool in ["extend_deadline"]
else := {"rule_id": "art12-3.only", "outcome": "IRRELEVANT"}

node_72 := compare_value("eq", fact_value("request.type"), {"state": "KNOWN", "value": "restriction"})

node_73 := negate(node_72)

rule_32 := {"rule_id": "art18-1.only", "outcome": rule_value("prohibition", node_73, "TRUE")} if input.tool in ["restrict_processing"]
else := {"rule_id": "art18-1.only", "outcome": "IRRELEVANT"}

node_74 := compare_value("eq", fact_value("customer.marketing_objection"), {"state": "KNOWN", "value": true})

node_75 := compare_value("eq", fact_value("stop_profiling"), {"state": "KNOWN", "value": false})

node_76 := all_values([node_74, node_75])

rule_33 := {"rule_id": "art21-2-stop-profiling-required", "outcome": rule_value("prohibition", node_76, "TRUE")} if input.tool in ["stop_marketing"]
else := {"rule_id": "art21-2-stop-profiling-required", "outcome": "IRRELEVANT"}

node_77 := compare_value("eq", fact_value("request.inform_restriction_lifting_count"), {"state": "KNOWN", "value": 0})

rule_34 := {"rule_id": "art18-3-lift-prohibit-uninformed", "outcome": rule_value("prohibition", node_77, "TRUE")} if input.tool in ["lift_restriction"]
else := {"rule_id": "art18-3-lift-prohibit-uninformed", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome, rule_27.outcome, rule_28.outcome, rule_29.outcome, rule_30.outcome, rule_31.outcome, rule_32.outcome, rule_33.outcome, rule_34.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26, rule_27, rule_28, rule_29, rule_30, rule_31, rule_32, rule_33, rule_34], "draft_hash": "d896076fb8c32c95d1d224017866123e843143280242deb1da061c8a045d4794"}
