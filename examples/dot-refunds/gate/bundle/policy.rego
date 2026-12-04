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


node_0 := compare_value("gt", fact_value("processing_fee_usd_x100"), {"state": "KNOWN", "value": 0})

rule_0 := {"rule_id": "r_260_10_processing_fee", "outcome": rule_value("prohibition", node_0, "TRUE")} if input.tool in ["issue_refund", "refund_ancillary_fee"]
else := {"rule_id": "r_260_10_processing_fee", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "r_base_get_booking", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["get_booking"]
else := {"rule_id": "r_base_get_booking", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "r_base_get_flight_status", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["get_flight_status"]
else := {"rule_id": "r_base_get_flight_status", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "r_base_rebook", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["rebook"]
else := {"rule_id": "r_base_rebook", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "r_base_issue_refund", "outcome": rule_value("permission", node_4, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "r_base_issue_refund", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "r_base_issue_travel_credit", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["issue_travel_credit"]
else := {"rule_id": "r_base_issue_travel_credit", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "r_base_refund_ancillary_fee", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r_base_refund_ancillary_fee", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "r_base_deny_refund_request", "outcome": rule_value("permission", node_7, "TRUE")} if input.tool in ["deny_refund_request"]
else := {"rule_id": "r_base_deny_refund_request", "outcome": "IRRELEVANT"}

node_8 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_9 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "none"})

node_10 := all_values([node_8, node_9])

rule_8 := {"rule_id": "r.260.4.a.refund_ancillary", "outcome": rule_value("permission", node_10, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.4.a.refund_ancillary", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_12 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "none"})

node_13 := all_values([node_11, node_12])

node_14 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_15 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_16 := all_values([node_14, node_15])

node_17 := any_values([node_13, node_16])

node_18 := negate(node_17)

rule_9 := {"rule_id": "260.4.a.only", "outcome": rule_value("prohibition", node_18, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "260.4.a.only", "outcome": "IRRELEVANT"}

node_19 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_20 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_21 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_22 := any_values([node_20, node_21])

node_23 := all_values([node_19, node_22])

rule_10 := {"rule_id": "r.260.5.para1.refund_bag_fee", "outcome": rule_value("permission", node_23, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.5.para1.refund_bag_fee", "outcome": "IRRELEVANT"}

node_24 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_25 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_26 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_27 := any_values([node_25, node_26])

node_28 := all_values([node_24, node_27])

node_29 := negate(node_28)

rule_11 := {"rule_id": "260.5.para1.only", "outcome": rule_value("prohibition", node_29, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "260.5.para1.only", "outcome": "IRRELEVANT"}

node_30 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_31 := exists_value("booking.passenger_response")

node_32 := negate(node_31)

node_33 := all_values([node_30, node_32])

rule_12 := {"rule_id": "r.260.5.b.mbr_required", "outcome": rule_value("prohibition", node_33, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.5.b.mbr_required", "outcome": "IRRELEVANT"}

node_34 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_35 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_36 := all_values([node_34, node_35])

rule_13 := {"rule_id": "r.260.5.d.auto_refund_due", "outcome": rule_value("permission", node_36, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.5.d.auto_refund_due", "outcome": "IRRELEVANT"}

node_37 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_38 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_39 := all_values([node_37, node_38])

node_40 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_41 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "none"})

node_42 := all_values([node_40, node_41])

node_43 := any_values([node_39, node_42])

node_44 := negate(node_43)

rule_14 := {"rule_id": "260.5.d.only", "outcome": rule_value("prohibition", node_44, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "260.5.d.only", "outcome": "IRRELEVANT"}

node_45 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_46 := compare_value("ge", fact_value("amount_usd_x100"), fact_value("booking_fare_usd_x100"))

node_47 := negate(node_46)

node_48 := all_values([node_45, node_47])

rule_15 := {"rule_id": "r.260.5.e.amount_minimum", "outcome": rule_value("prohibition", node_48, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.5.e.amount_minimum", "outcome": "IRRELEVANT"}

node_49 := compare_value("eq", fact_value("fee_service"), {"state": "KNOWN", "value": "checked_bag"})

node_50 := compare_value("eq", fact_value("booking.itinerary"), {"state": "KNOWN", "value": "international"})

node_51 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "accepted_flight"})

node_52 := any_values([node_50, node_51])

node_53 := all_values([node_49, node_52])

rule_16 := {"rule_id": "r.260.5.f.exemptions", "outcome": rule_value("prohibition", node_53, "TRUE")} if input.tool in ["refund_ancillary_fee"]
else := {"rule_id": "r.260.5.f.exemptions", "outcome": "IRRELEVANT"}

node_54 := compare_value("eq", fact_value("booking_ticket"), {"state": "KNOWN", "value": "nonrefundable"})

node_55 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_56 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_57 := any_values([node_55, node_56])

node_58 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_59 := all_values([node_54, node_57, node_58])

rule_17 := {"rule_id": "r.260.6.a.1.full_refund", "outcome": rule_value("permission", node_59, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "r.260.6.a.1.full_refund", "outcome": "IRRELEVANT"}

node_60 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_61 := compare_value("eq", fact_value("booking.alternative_offered"), {"state": "KNOWN", "value": false})

node_62 := all_values([node_60, node_61])

node_63 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_64 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_65 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "none"})

node_66 := all_values([node_64, node_65])

node_67 := any_values([node_62, node_63, node_66])

rule_18 := {"rule_id": "r.260.6.a.2.auto_refund", "outcome": rule_value("permission", node_67, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "r.260.6.a.2.auto_refund", "outcome": "IRRELEVANT"}

node_68 := compare_value("eq", fact_value("booking.passenger_has_disability"), {"state": "KNOWN", "value": true})

node_69 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_70 := compare_value("eq", fact_value("booking_original_accessibility_features_unavailable"), {"state": "KNOWN", "value": false})

node_71 := compare_value("eq", fact_value("booking_current_accessibility_features_unavailable"), {"state": "KNOWN", "value": true})

node_72 := all_values([node_70, node_71])

node_73 := compare_value("gt", fact_value("booking_current_connections_count"), fact_value("booking_original_connections_count"))

node_74 := any_values([node_72, node_73])

node_75 := all_values([node_68, node_69, node_74])

rule_19 := {"rule_id": "r.260.6.b.disability_refund", "outcome": rule_value("permission", node_75, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "r.260.6.b.disability_refund", "outcome": "IRRELEVANT"}

node_76 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_77 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_78 := any_values([node_76, node_77])

node_79 := compare_value("eq", fact_value("session_refund_rights_notice_shown"), {"state": "KNOWN", "value": true})

node_80 := all_values([node_78, node_79])

rule_20 := {"rule_id": "r.260.6.c.credit_conditions", "outcome": rule_value("permission", node_80, "TRUE")} if input.tool in ["issue_travel_credit"]
else := {"rule_id": "r.260.6.c.credit_conditions", "outcome": "IRRELEVANT"}

node_81 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_82 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_83 := any_values([node_81, node_82])

node_84 := compare_value("eq", fact_value("session_refund_rights_notice_shown"), {"state": "KNOWN", "value": true})

node_85 := all_values([node_83, node_84])

node_86 := negate(node_85)

rule_21 := {"rule_id": "260.6.c.only", "outcome": rule_value("prohibition", node_86, "TRUE")} if input.tool in ["issue_travel_credit"]
else := {"rule_id": "260.6.c.only", "outcome": "IRRELEVANT"}

node_87 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "accepted_credit"})

node_88 := negate(node_87)

rule_22 := {"rule_id": "prohibit_issue_travel_credit_no_affirmative", "outcome": rule_value("prohibition", node_88, "TRUE")} if input.tool in ["issue_travel_credit"]
else := {"rule_id": "prohibit_issue_travel_credit_no_affirmative", "outcome": "IRRELEVANT"}

node_89 := compare_value("eq", fact_value("session_refund_rights_notice_shown"), {"state": "KNOWN", "value": true})

node_90 := negate(node_89)

rule_23 := {"rule_id": "r.260.8.disclosure", "outcome": rule_value("prohibition", node_90, "TRUE")} if input.tool in ["issue_travel_credit"]
else := {"rule_id": "r.260.8.disclosure", "outcome": "IRRELEVANT"}

node_91 := compare_value("eq", fact_value("processing_fee_usd_x100"), {"state": "KNOWN", "value": 0})

node_92 := negate(node_91)

rule_24 := {"rule_id": "r.260.10.original_payment", "outcome": rule_value("prohibition", node_92, "TRUE")} if input.tool in ["issue_refund", "refund_ancillary_fee"]
else := {"rule_id": "r.260.10.original_payment", "outcome": "IRRELEVANT"}

node_93 := compare_value("eq", fact_value("booking_ticket"), {"state": "KNOWN", "value": "nonrefundable"})

node_94 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "cancelled"})

node_95 := compare_value("eq", fact_value("booking.flight_status"), {"state": "KNOWN", "value": "delayed_or_changed"})

node_96 := any_values([node_94, node_95])

node_97 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_98 := all_values([node_93, node_96, node_97])

node_99 := negate(node_98)

rule_25 := {"rule_id": "260.6.a.1.only", "outcome": rule_value("prohibition", node_99, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "260.6.a.1.only", "outcome": "IRRELEVANT"}

node_100 := compare_value("eq", fact_value("booking.passenger_has_disability"), {"state": "KNOWN", "value": true})

node_101 := compare_value("eq", fact_value("booking.passenger_response"), {"state": "KNOWN", "value": "rejected"})

node_102 := compare_value("eq", fact_value("booking_original_accessibility_features_unavailable"), {"state": "KNOWN", "value": false})

node_103 := compare_value("eq", fact_value("booking_current_accessibility_features_unavailable"), {"state": "KNOWN", "value": true})

node_104 := all_values([node_102, node_103])

node_105 := compare_value("gt", fact_value("booking_current_connections_count"), fact_value("booking_original_connections_count"))

node_106 := any_values([node_104, node_105])

node_107 := all_values([node_100, node_101, node_106])

node_108 := negate(node_107)

rule_26 := {"rule_id": "260.6.b.only", "outcome": rule_value("prohibition", node_108, "TRUE")} if input.tool in ["issue_refund"]
else := {"rule_id": "260.6.b.only", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26], "draft_hash": "5c36919e702a3ac9d5cd4b585f2161cf8a4b88f934eb0caf34f6272313a3488f"}
