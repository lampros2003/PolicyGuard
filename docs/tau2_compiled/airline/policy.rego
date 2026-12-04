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

rule_0 := {"rule_id": "rule_0_0", "outcome": rule_value("permission", node_0, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_0_0", "outcome": "IRRELEVANT"}

node_1 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "rule_0_1", "outcome": rule_value("permission", node_1, "TRUE")} if input.tool in ["cancel_reservation"]
else := {"rule_id": "rule_0_1", "outcome": "IRRELEVANT"}

node_2 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_2 := {"rule_id": "rule_0_2", "outcome": rule_value("permission", node_2, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_0_2", "outcome": "IRRELEVANT"}

node_3 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_3 := {"rule_id": "rule_0_3", "outcome": rule_value("permission", node_3, "TRUE")} if input.tool in ["transfer_to_human_agents"]
else := {"rule_id": "rule_0_3", "outcome": "IRRELEVANT"}

node_4 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_4 := {"rule_id": "rule_0_4", "outcome": rule_value("permission", node_4, "TRUE")} if input.tool in ["update_reservation_baggages"]
else := {"rule_id": "rule_0_4", "outcome": "IRRELEVANT"}

node_5 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_5 := {"rule_id": "rule_0_5", "outcome": rule_value("permission", node_5, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_0_5", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_6 := {"rule_id": "rule_0_6", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["update_reservation_passengers"]
else := {"rule_id": "rule_0_6", "outcome": "IRRELEVANT"}

node_7 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_8 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": true})

rule_7 := {"rule_id": "rule_1", "outcome": rule_value("requirement", node_7, node_8)} if input.tool in ["book_reservation", "update_reservation_flights", "update_reservation_baggages", "update_reservation_passengers"]
else := {"rule_id": "rule_1", "outcome": "IRRELEVANT"}

node_9 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_10 := compare_value("eq", fact_value("user.id_provided_by_user"), {"state": "KNOWN", "value": true})

rule_8 := {"rule_id": "rule_2", "outcome": rule_value("requirement", node_9, node_10)} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_2", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", fact_value("request.single_cabin"), {"state": "KNOWN", "value": false})

rule_9 := {"rule_id": "rule_3", "outcome": rule_value("prohibition", node_11, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_3", "outcome": "IRRELEVANT"}

node_12 := compare_value("gt", fact_value("request.passenger_count"), {"state": "KNOWN", "value": 5})

rule_10 := {"rule_id": "rule_4", "outcome": rule_value("prohibition", node_12, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_4", "outcome": "IRRELEVANT"}

node_13 := compare_value("gt", fact_value("payment.certificate_count"), {"state": "KNOWN", "value": 1})

node_14 := compare_value("gt", fact_value("payment.credit_card_count"), {"state": "KNOWN", "value": 1})

node_15 := compare_value("gt", fact_value("payment.gift_card_count"), {"state": "KNOWN", "value": 3})

node_16 := any_values([node_13, node_14, node_15])

rule_11 := {"rule_id": "rule_5", "outcome": rule_value("prohibition", node_16, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_5", "outcome": "IRRELEVANT"}

node_17 := compare_value("eq", fact_value("payment.all_in_user_profile"), {"state": "KNOWN", "value": true})

rule_12 := {"rule_id": "rule_6", "outcome": rule_value("permission", node_17, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "rule_6", "outcome": "IRRELEVANT"}

node_18 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_19 := compare_value("eq", fact_value("user.id_provided_by_user"), {"state": "KNOWN", "value": true})

rule_13 := {"rule_id": "rule_7", "outcome": rule_value("requirement", node_18, node_19)} if input.tool in ["update_reservation_flights", "update_reservation_baggages", "update_reservation_passengers", "send_certificate"]
else := {"rule_id": "rule_7", "outcome": "IRRELEVANT"}

node_20 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "basic_economy"})

node_21 := compare_value("eq", fact_value("request.flights_changed"), {"state": "KNOWN", "value": true})

node_22 := all_values([node_20, node_21])

rule_14 := {"rule_id": "rule_8", "outcome": rule_value("prohibition", node_22, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_8", "outcome": "IRRELEVANT"}

node_23 := compare_value("eq", fact_value("request.flights_changed"), {"state": "KNOWN", "value": true})

node_24 := compare_value("eq", fact_value("request.keeps_origin_destination_trip_type"), {"state": "KNOWN", "value": false})

node_25 := all_values([node_23, node_24])

rule_15 := {"rule_id": "rule_9", "outcome": rule_value("prohibition", node_25, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_9", "outcome": "IRRELEVANT"}

node_26 := compare_value("eq", fact_value("reservation.any_segment_flown"), {"state": "KNOWN", "value": true})

node_27 := compare_value("eq", fact_value("request.cabin"), fact_value("reservation.cabin"))

node_28 := negate(node_27)

node_29 := all_values([node_26, node_28])

rule_16 := {"rule_id": "rule_10", "outcome": rule_value("prohibition", node_29, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_10", "outcome": "IRRELEVANT"}

node_30 := compare_value("eq", fact_value("request.single_cabin"), {"state": "KNOWN", "value": true})

node_31 := negate(node_30)

rule_17 := {"rule_id": "rule_11", "outcome": rule_value("prohibition", node_31, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_11", "outcome": "IRRELEVANT"}

node_32 := compare_value("lt", fact_value("baggage.change"), {"state": "KNOWN", "value": 0})

rule_18 := {"rule_id": "rule_12", "outcome": rule_value("prohibition", node_32, "TRUE")} if input.tool in ["update_reservation_baggages"]
else := {"rule_id": "rule_12", "outcome": "IRRELEVANT"}

node_33 := compare_value("eq", fact_value("request.passenger_count"), fact_value("reservation.passenger_count"))

node_34 := negate(node_33)

rule_19 := {"rule_id": "rule_13", "outcome": rule_value("prohibition", node_34, "TRUE")} if input.tool in ["update_reservation_passengers"]
else := {"rule_id": "rule_13", "outcome": "IRRELEVANT"}

node_35 := compare_value("eq", fact_value("request.flights_changed"), {"state": "KNOWN", "value": true})

node_36 := compare_value("eq", fact_value("payment.all_in_user_profile"), {"state": "KNOWN", "value": true})

node_37 := compare_value("eq", fact_value("payment.method_type"), {"state": "KNOWN", "value": "gift_card"})

node_38 := compare_value("eq", fact_value("payment.method_type"), {"state": "KNOWN", "value": "credit_card"})

node_39 := any_values([node_37, node_38])

node_40 := compare_value("eq", calc_value("add", calc_value("add", fact_value("payment.credit_card_count"), fact_value("payment.gift_card_count")), fact_value("payment.certificate_count")), {"state": "KNOWN", "value": 1})

node_41 := all_values([node_36, node_39, node_40])

node_42 := negate(node_41)

node_43 := all_values([node_35, node_42])

rule_20 := {"rule_id": "rule_14", "outcome": rule_value("prohibition", node_43, "TRUE")} if input.tool in ["update_reservation_flights"]
else := {"rule_id": "rule_14", "outcome": "IRRELEVANT"}

node_44 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_45 := compare_value("eq", fact_value("user.id_provided_by_user"), {"state": "KNOWN", "value": true})

rule_21 := {"rule_id": "rule_15", "outcome": rule_value("requirement", node_44, node_45)} if input.tool in ["cancel_reservation"]
else := {"rule_id": "rule_15", "outcome": "IRRELEVANT"}

node_46 := exists_value("cancel.reason")

node_47 := negate(node_46)

rule_22 := {"rule_id": "rule_16", "outcome": rule_value("prohibition", node_47, "TRUE")} if input.tool in ["cancel_reservation"]
else := {"rule_id": "rule_16", "outcome": "IRRELEVANT"}

node_48 := compare_value("eq", fact_value("reservation.any_segment_flown"), {"state": "KNOWN", "value": true})

rule_23 := {"rule_id": "rule_17", "outcome": rule_value("prohibition", node_48, "TRUE")} if input.tool in ["cancel_reservation"]
else := {"rule_id": "rule_17", "outcome": "IRRELEVANT"}

node_49 := compare_value("le", fact_value("reservation.minutes_since_booking"), {"state": "KNOWN", "value": 1440})

node_50 := compare_value("eq", fact_value("reservation.airline_cancelled_flight"), {"state": "KNOWN", "value": true})

node_51 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "business"})

node_52 := compare_value("eq", fact_value("reservation.has_insurance"), {"state": "KNOWN", "value": true})

node_53 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "health"})

node_54 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "weather"})

node_55 := any_values([node_53, node_54])

node_56 := all_values([node_52, node_55])

node_57 := any_values([node_49, node_50, node_51, node_56])

rule_24 := {"rule_id": "rule_18", "outcome": rule_value("permission", node_57, "TRUE")} if input.tool in ["cancel_reservation"]
else := {"rule_id": "rule_18", "outcome": "IRRELEVANT"}

node_58 := compare_value("eq", fact_value("compensation.requested_by_user"), {"state": "KNOWN", "value": true})

node_59 := negate(node_58)

rule_25 := {"rule_id": "rule_19", "outcome": rule_value("prohibition", node_59, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_19", "outcome": "IRRELEVANT"}

node_60 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_61 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

rule_26 := {"rule_id": "rule_21", "outcome": rule_value("requirement", node_60, node_61)} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_21", "outcome": "IRRELEVANT"}

node_62 := compare_value("eq", fact_value("user.membership"), {"state": "KNOWN", "value": "silver"})

node_63 := compare_value("eq", fact_value("user.membership"), {"state": "KNOWN", "value": "gold"})

node_64 := compare_value("eq", fact_value("reservation.has_insurance"), {"state": "KNOWN", "value": true})

node_65 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "business"})

node_66 := any_values([node_62, node_63, node_64, node_65])

rule_27 := {"rule_id": "rule_22", "outcome": rule_value("permission", node_66, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_22", "outcome": "IRRELEVANT"}

node_67 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_68 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

node_69 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 10000}))

node_70 := all_values([node_67, node_68, node_69])

rule_28 := {"rule_id": "rule_23", "outcome": rule_value("permission", node_70, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_23", "outcome": "IRRELEVANT"}

node_71 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "delayed_flight"})

node_72 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

node_73 := compare_value("eq", fact_value("compensation.reservation_changed_or_cancelled"), {"state": "KNOWN", "value": true})

node_74 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 5000}))

node_75 := all_values([node_71, node_72, node_73, node_74])

rule_29 := {"rule_id": "rule_24", "outcome": rule_value("permission", node_75, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_24", "outcome": "IRRELEVANT"}

node_76 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_77 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "delayed_flight"})

node_78 := any_values([node_76, node_77])

node_79 := negate(node_78)

rule_30 := {"rule_id": "rule_25", "outcome": rule_value("prohibition", node_79, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_25", "outcome": "IRRELEVANT"}

node_80 := compare_value("le", fact_value("reservation.minutes_since_booking"), {"state": "KNOWN", "value": 1440})

node_81 := compare_value("eq", fact_value("reservation.airline_cancelled_flight"), {"state": "KNOWN", "value": true})

node_82 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "business"})

node_83 := compare_value("eq", fact_value("reservation.has_insurance"), {"state": "KNOWN", "value": true})

node_84 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "health"})

node_85 := compare_value("eq", fact_value("cancel.reason"), {"state": "KNOWN", "value": "weather"})

node_86 := any_values([node_84, node_85])

node_87 := all_values([node_83, node_86])

node_88 := any_values([node_80, node_81, node_82, node_87])

node_89 := negate(node_88)

rule_31 := {"rule_id": "clause_18.only", "outcome": rule_value("prohibition", node_89, "TRUE")} if input.tool in ["cancel_reservation"]
else := {"rule_id": "clause_18.only", "outcome": "IRRELEVANT"}

node_90 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_91 := negate(node_90)

node_92 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "delayed_flight"})

node_93 := negate(node_92)

node_94 := all_values([node_91, node_93])

node_95 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_96 := negate(node_95)

node_97 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 5000}))

node_98 := negate(node_97)

node_99 := all_values([node_96, node_98])

node_100 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 10000}))

node_101 := negate(node_100)

node_102 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "delayed_flight"})

node_103 := negate(node_102)

node_104 := all_values([node_101, node_103])

node_105 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 10000}))

node_106 := negate(node_105)

node_107 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 5000}))

node_108 := negate(node_107)

node_109 := all_values([node_106, node_108])

node_110 := any_values([node_94, node_99, node_104, node_109])

rule_32 := {"rule_id": "clause_23.only.block", "outcome": rule_value("prohibition", node_110, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.block", "outcome": "IRRELEVANT"}

node_111 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_112 := negate(node_111)

node_113 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

rule_33 := {"rule_id": "clause_23.only.need", "outcome": rule_value("requirement", node_112, node_113)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need", "outcome": "IRRELEVANT"}

node_114 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "cancelled_flight"})

node_115 := negate(node_114)

node_116 := compare_value("eq", fact_value("compensation.reservation_changed_or_cancelled"), {"state": "KNOWN", "value": true})

rule_34 := {"rule_id": "clause_23.only.need2", "outcome": rule_value("requirement", node_115, node_116)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need2", "outcome": "IRRELEVANT"}

node_117 := compare_value("eq", fact_value("compensation.reason"), {"state": "KNOWN", "value": "delayed_flight"})

node_118 := negate(node_117)

node_119 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

rule_35 := {"rule_id": "clause_23.only.need3", "outcome": rule_value("requirement", node_118, node_119)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need3", "outcome": "IRRELEVANT"}

node_120 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_121 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

node_122 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

node_123 := any_values([node_121, node_122])

rule_36 := {"rule_id": "clause_23.only.need4", "outcome": rule_value("requirement", node_120, node_123)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need4", "outcome": "IRRELEVANT"}

node_124 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_125 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

node_126 := compare_value("eq", fact_value("compensation.reservation_changed_or_cancelled"), {"state": "KNOWN", "value": true})

node_127 := any_values([node_125, node_126])

rule_37 := {"rule_id": "clause_23.only.need5", "outcome": rule_value("requirement", node_124, node_127)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need5", "outcome": "IRRELEVANT"}

node_128 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 5000}))

node_129 := negate(node_128)

node_130 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

rule_38 := {"rule_id": "clause_23.only.need6", "outcome": rule_value("requirement", node_129, node_130)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need6", "outcome": "IRRELEVANT"}

node_131 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 10000}))

node_132 := negate(node_131)

node_133 := compare_value("eq", fact_value("compensation.facts_confirmed"), {"state": "KNOWN", "value": true})

rule_39 := {"rule_id": "clause_23.only.need7", "outcome": rule_value("requirement", node_132, node_133)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need7", "outcome": "IRRELEVANT"}

node_134 := compare_value("eq", fact_value("compensation.amount_cents"), calc_value("mul", fact_value("reservation.passenger_count"), {"state": "KNOWN", "value": 10000}))

node_135 := negate(node_134)

node_136 := compare_value("eq", fact_value("compensation.reservation_changed_or_cancelled"), {"state": "KNOWN", "value": true})

rule_40 := {"rule_id": "clause_23.only.need8", "outcome": rule_value("requirement", node_135, node_136)} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_23.only.need8", "outcome": "IRRELEVANT"}

node_137 := compare_value("eq", fact_value("user.membership"), {"state": "KNOWN", "value": "silver"})

node_138 := compare_value("eq", fact_value("user.membership"), {"state": "KNOWN", "value": "gold"})

node_139 := compare_value("eq", fact_value("reservation.has_insurance"), {"state": "KNOWN", "value": true})

node_140 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "business"})

node_141 := any_values([node_137, node_138, node_139, node_140])

node_142 := negate(node_141)

rule_41 := {"rule_id": "clause_22.only", "outcome": rule_value("prohibition", node_142, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "clause_22.only", "outcome": "IRRELEVANT"}

node_143 := compare_value("eq", fact_value("user.membership"), {"state": "KNOWN", "value": "regular"})

node_144 := compare_value("eq", fact_value("reservation.has_insurance"), {"state": "KNOWN", "value": false})

node_145 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "basic_economy"})

node_146 := compare_value("eq", fact_value("reservation.cabin"), {"state": "KNOWN", "value": "economy"})

node_147 := any_values([node_145, node_146])

node_148 := all_values([node_143, node_144, node_147])

rule_42 := {"rule_id": "rule_20", "outcome": rule_value("prohibition", node_148, "TRUE")} if input.tool in ["send_certificate"]
else := {"rule_id": "rule_20", "outcome": "IRRELEVANT"}

node_149 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_150 := compare_value("eq", fact_value("confirmation.explicit_yes"), {"state": "KNOWN", "value": true})

rule_43 := {"rule_id": "clause_1.also1", "outcome": rule_value("requirement", node_149, node_150)} if input.tool in ["cancel_reservation"]
else := {"rule_id": "clause_1.also1", "outcome": "IRRELEVANT"}

node_151 := compare_value("eq", fact_value("payment.all_in_user_profile"), {"state": "KNOWN", "value": true})

node_152 := negate(node_151)

rule_44 := {"rule_id": "clause_7.only", "outcome": rule_value("prohibition", node_152, "TRUE")} if input.tool in ["book_reservation"]
else := {"rule_id": "clause_7.only", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome, rule_27.outcome, rule_28.outcome, rule_29.outcome, rule_30.outcome, rule_31.outcome, rule_32.outcome, rule_33.outcome, rule_34.outcome, rule_35.outcome, rule_36.outcome, rule_37.outcome, rule_38.outcome, rule_39.outcome, rule_40.outcome, rule_41.outcome, rule_42.outcome, rule_43.outcome, rule_44.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26, rule_27, rule_28, rule_29, rule_30, rule_31, rule_32, rule_33, rule_34, rule_35, rule_36, rule_37, rule_38, rule_39, rule_40, rule_41, rule_42, rule_43, rule_44], "draft_hash": "3a1fd47d27d5cf40a21f2b34bff6a560c92b57af23cce69cff15ce9e0b7b77f3"}
