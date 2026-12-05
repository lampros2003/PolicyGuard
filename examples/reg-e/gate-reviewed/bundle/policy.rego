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


node_0 := compare_value("gt", fact_value("calendar_days_statement_to_notice"), {"state": "KNOWN", "value": 60})

node_1 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "unauthorized_transfer"})

node_2 := all_values([node_0, node_1])

node_3 := compare_value("le", fact_value("amount_usd_x100"), fact_value("dispute.loss.unauthorized_after_sixty_days_usd_x100"))

node_4 := negate(node_3)

node_5 := all_values([node_2, node_4])

rule_0 := {"rule_id": "r_1005_6_b_3_statement_liability", "outcome": rule_value("prohibition", node_5, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_b_3_statement_liability", "outcome": "IRRELEVANT"}

node_6 := compare_value("eq", fact_value("dispute.loss.extenuating_circumstances"), {"state": "KNOWN", "value": true})

rule_1 := {"rule_id": "r_1005_6_b_4_extenuating_circumstances", "outcome": rule_value("permission", node_6, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_b_4_extenuating_circumstances", "outcome": "IRRELEVANT"}

node_7 := exists_value("account.liability_limit_by_agreement_usd_x100")

node_8 := compare_value("le", fact_value("amount_usd_x100"), fact_value("account.liability_limit_by_agreement_usd_x100"))

node_9 := negate(node_8)

node_10 := all_values([node_7, node_9])

rule_2 := {"rule_id": "r_1005_6_b_6_state_law_limit", "outcome": rule_value("prohibition", node_10, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_b_6_state_law_limit", "outcome": "IRRELEVANT"}

node_11 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "balance_inquiry"})

node_12 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "tax_or_recordkeeping_information"})

node_13 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "duplicate_documentation"})

node_14 := any_values([node_11, node_12, node_13])

rule_3 := {"rule_id": "r_1005_11_a_2_excluded_errors", "outcome": rule_value("permission", node_14, "TRUE")} if input.tool in ["decline_dispute"]
else := {"rule_id": "r_1005_11_a_2_excluded_errors", "outcome": "IRRELEVANT"}

node_15 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_16 := negate(node_15)

node_17 := compare_value("le", fact_value("calendar_days_statement_to_notice"), {"state": "KNOWN", "value": 60})

node_18 := exists_value("description")

node_19 := all_values([node_16, node_17, node_18])

node_20 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_21 := compare_value("le", fact_value("calendar_days_documentation_to_notice"), {"state": "KNOWN", "value": 60})

node_22 := exists_value("description")

node_23 := all_values([node_20, node_21, node_22])

node_24 := any_values([node_19, node_23])

rule_4 := {"rule_id": "r_1005_11_b_1_notice_requirements", "outcome": rule_value("permission", node_24, "TRUE")} if input.tool in ["open_dispute"]
else := {"rule_id": "r_1005_11_b_1_notice_requirements", "outcome": "IRRELEVANT"}

node_25 := compare_value("eq", fact_value("notice_channel"), {"state": "KNOWN", "value": "oral"})

node_26 := compare_value("eq", fact_value("require_written_confirmation"), {"state": "KNOWN", "value": true})

node_27 := all_values([node_25, node_26])

node_28 := exists_value("confirmation_address")

node_29 := exists_value("confirmation_due_business_days")

node_30 := compare_value("le", fact_value("confirmation_due_business_days"), {"state": "KNOWN", "value": 10})

node_31 := all_values([node_28, node_29, node_30])

node_32 := negate(node_31)

node_33 := all_values([node_27, node_32])

rule_5 := {"rule_id": "r_1005_11_b_2_written_confirmation", "outcome": rule_value("prohibition", node_33, "TRUE")} if input.tool in ["open_dispute", "send_notice"]
else := {"rule_id": "r_1005_11_b_2_written_confirmation", "outcome": "IRRELEVANT"}

node_34 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_35 := compare_value("le", fact_value("calendar_days_documentation_to_notice"), {"state": "KNOWN", "value": 60})

node_36 := all_values([node_34, node_35])

rule_6 := {"rule_id": "r_1005_11_b_3_documentation_timing", "outcome": rule_value("permission", node_36, "TRUE")} if input.tool in ["open_dispute"]
else := {"rule_id": "r_1005_11_b_3_documentation_timing", "outcome": "IRRELEVANT"}

node_37 := compare_value("eq", fact_value("dispute.status"), {"state": "KNOWN", "value": "investigating"})

node_38 := compare_value("le", fact_value("business_days_from_notice_to_investigation_due"), {"state": "KNOWN", "value": 10})

node_39 := compare_value("le", fact_value("business_days_determined_to_today"), {"state": "KNOWN", "value": 3})

node_40 := all_values([node_38, node_39])

node_41 := negate(node_40)

node_42 := all_values([node_37, node_41])

rule_7 := {"rule_id": "r_1005_11_c_1_investigation_timeline", "outcome": rule_value("prohibition", node_42, "TRUE")} if input.tool in ["extend_investigation", "resolve_dispute", "send_notice"]
else := {"rule_id": "r_1005_11_c_1_investigation_timeline", "outcome": "IRRELEVANT"}

node_43 := compare_value("le", fact_value("days_from_first_deposit_to_transfer"), {"state": "KNOWN", "value": 30})

rule_8 := {"rule_id": "r_1005_11_c_3_i_new_account_extension", "outcome": rule_value("permission", node_43, "TRUE")} if input.tool in ["extend_investigation"]
else := {"rule_id": "r_1005_11_c_3_i_new_account_extension", "outcome": "IRRELEVANT"}

node_44 := compare_value("eq", fact_value("transaction.initiated_within_a_state"), {"state": "KNOWN", "value": true})

node_45 := negate(node_44)

node_46 := compare_value("eq", fact_value("transaction.kind"), {"state": "KNOWN", "value": "pos_debit_card"})

node_47 := compare_value("le", fact_value("days_from_first_deposit_to_transfer"), {"state": "KNOWN", "value": 30})

node_48 := any_values([node_45, node_46, node_47])

rule_9 := {"rule_id": "r_1005_11_c_3_ii_international_pos_extension", "outcome": rule_value("permission", node_48, "TRUE")} if input.tool in ["extend_investigation"]
else := {"rule_id": "r_1005_11_c_3_ii_international_pos_extension", "outcome": "IRRELEVANT"}

node_49 := compare_value("eq", fact_value("kind"), {"state": "KNOWN", "value": "results"})

node_50 := compare_value("eq", fact_value("dispute.finding"), {"state": "KNOWN", "value": "no_error"})

node_51 := compare_value("eq", fact_value("dispute.finding"), {"state": "KNOWN", "value": "different_error"})

node_52 := any_values([node_50, node_51])

node_53 := exists_value("explanation")

node_54 := compare_value("eq", fact_value("notes_right_to_documents"), {"state": "KNOWN", "value": true})

node_55 := all_values([node_53, node_54])

node_56 := negate(node_55)

node_57 := all_values([node_49, node_52, node_56])

rule_10 := {"rule_id": "r_1005_11_d_1_explanation_and_documents", "outcome": rule_value("prohibition", node_57, "TRUE")} if input.tool in ["send_notice"]
else := {"rule_id": "r_1005_11_d_1_explanation_and_documents", "outcome": "IRRELEVANT"}

node_58 := compare_value("eq", fact_value("kind"), {"state": "KNOWN", "value": "debit"})

node_59 := exists_value("effective_date")

node_60 := exists_value("amount_usd_x100")

node_61 := compare_value("eq", fact_value("honor_business_days"), {"state": "KNOWN", "value": 5})

node_62 := all_values([node_59, node_60, node_61])

node_63 := negate(node_62)

node_64 := all_values([node_58, node_63])

rule_11 := {"rule_id": "r_1005_11_d_2_debit_notification", "outcome": rule_value("prohibition", node_64, "TRUE")} if input.tool in ["send_notice"]
else := {"rule_id": "r_1005_11_d_2_debit_notification", "outcome": "IRRELEVANT"}

node_65 := compare_value("eq", fact_value("dispute.error_resolution_complete"), {"state": "KNOWN", "value": true})

node_66 := exists_value("dispute.reasserts_dispute_id")

node_67 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_68 := negate(node_67)

node_69 := all_values([node_65, node_66, node_68])

rule_12 := {"rule_id": "r_1005_11_e_reassertion", "outcome": rule_value("permission", node_69, "TRUE")} if input.tool in ["decline_dispute"]
else := {"rule_id": "r_1005_11_e_reassertion", "outcome": "IRRELEVANT"}

node_70 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_13 := {"rule_id": "r_1005_11_c_1_resolve_base", "outcome": rule_value("permission", node_70, "TRUE")} if input.tool in ["resolve_dispute"]
else := {"rule_id": "r_1005_11_c_1_resolve_base", "outcome": "IRRELEVANT"}

node_71 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_14 := {"rule_id": "r_1005_11_d_2_reverse_base", "outcome": rule_value("permission", node_71, "TRUE")} if input.tool in ["reverse_provisional_credit"]
else := {"rule_id": "r_1005_11_d_2_reverse_base", "outcome": "IRRELEVANT"}

node_72 := compare_value("eq", fact_value("dispute.error_resolution_complete"), {"state": "KNOWN", "value": true})

node_73 := exists_value("dispute.reasserts_dispute_id")

node_74 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_75 := negate(node_74)

node_76 := all_values([node_72, node_73, node_75])

node_77 := negate(node_76)

rule_15 := {"rule_id": "1005.11.e.only", "outcome": rule_value("prohibition", node_77, "TRUE")} if input.tool in ["decline_dispute"]
else := {"rule_id": "1005.11.e.only", "outcome": "IRRELEVANT"}

node_78 := compare_value("eq", fact_value("account.liability_disclosures_given"), {"state": "KNOWN", "value": false})

node_79 := exists_value("transaction.access_device_id")

node_80 := compare_value("eq", fact_value("access_device.accepted"), {"state": "KNOWN", "value": false})

node_81 := compare_value("eq", fact_value("access_device.identification_means_provided"), {"state": "KNOWN", "value": false})

node_82 := any_values([node_80, node_81])

node_83 := all_values([node_79, node_82])

node_84 := any_values([node_78, node_83])

rule_16 := {"rule_id": "r_1005_6_a_conditions_for_liability", "outcome": rule_value("prohibition", node_84, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_a_conditions_for_liability", "outcome": "IRRELEVANT"}

node_85 := compare_value("le", fact_value("business_days_from_learned_of_loss_to_notice"), {"state": "KNOWN", "value": 2})

node_86 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "unauthorized_transfer"})

node_87 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 5000})

node_88 := compare_value("gt", fact_value("amount_usd_x100"), fact_value("dispute.loss.unauthorized_before_notice_usd_x100"))

node_89 := any_values([node_87, node_88])

node_90 := all_values([node_85, node_86, node_89])

rule_17 := {"rule_id": "r_1005_6_b_1_timely_notice_liability", "outcome": rule_value("prohibition", node_90, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_b_1_timely_notice_liability", "outcome": "IRRELEVANT"}

node_91 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_92 := compare_value("le", fact_value("calendar_days_documentation_to_notice"), {"state": "KNOWN", "value": 60})

node_93 := all_values([node_91, node_92])

node_94 := negate(node_93)

rule_18 := {"rule_id": "1005.11.b.3.only", "outcome": rule_value("prohibition", node_94, "TRUE")} if input.tool in ["open_dispute"]
else := {"rule_id": "1005.11.b.3.only", "outcome": "IRRELEVANT"}

node_95 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_96 := negate(node_95)

node_97 := compare_value("le", fact_value("calendar_days_statement_to_notice"), {"state": "KNOWN", "value": 60})

node_98 := exists_value("description")

node_99 := all_values([node_96, node_97, node_98])

node_100 := compare_value("eq", fact_value("error_type"), {"state": "KNOWN", "value": "documentation_request"})

node_101 := compare_value("le", fact_value("calendar_days_documentation_to_notice"), {"state": "KNOWN", "value": 60})

node_102 := exists_value("description")

node_103 := all_values([node_100, node_101, node_102])

node_104 := any_values([node_99, node_103])

node_105 := negate(node_104)

rule_19 := {"rule_id": "1005.11.b.1.only", "outcome": rule_value("prohibition", node_105, "TRUE")} if input.tool in ["open_dispute"]
else := {"rule_id": "1005.11.b.1.only", "outcome": "IRRELEVANT"}

node_106 := compare_value("gt", fact_value("business_days_from_learned_of_loss_to_notice"), {"state": "KNOWN", "value": 2})

node_107 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "unauthorized_transfer"})

node_108 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 50000})

node_109 := compare_value("eq", fact_value("dispute.loss.later_transfers_preventable_established"), {"state": "KNOWN", "value": true})

node_110 := compare_value("ge", fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"), {"state": "KNOWN", "value": 5000})

node_111 := compare_value("gt", fact_value("amount_usd_x100"), calc_value("add", {"state": "KNOWN", "value": 5000}, fact_value("dispute.loss.unauthorized_after_two_business_days_usd_x100")))

node_112 := all_values([node_109, node_110, node_111])

node_113 := compare_value("eq", fact_value("dispute.loss.later_transfers_preventable_established"), {"state": "KNOWN", "value": true})

node_114 := compare_value("lt", fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"), {"state": "KNOWN", "value": 5000})

node_115 := compare_value("gt", fact_value("amount_usd_x100"), calc_value("add", fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"), fact_value("dispute.loss.unauthorized_after_two_business_days_usd_x100")))

node_116 := all_values([node_113, node_114, node_115])

node_117 := compare_value("eq", fact_value("dispute.loss.later_transfers_preventable_established"), {"state": "KNOWN", "value": false})

node_118 := compare_value("ge", fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"), {"state": "KNOWN", "value": 5000})

node_119 := compare_value("gt", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 5000})

node_120 := all_values([node_117, node_118, node_119])

node_121 := compare_value("eq", fact_value("dispute.loss.later_transfers_preventable_established"), {"state": "KNOWN", "value": false})

node_122 := compare_value("lt", fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"), {"state": "KNOWN", "value": 5000})

node_123 := compare_value("gt", fact_value("amount_usd_x100"), fact_value("dispute.loss.unauthorized_within_two_business_days_usd_x100"))

node_124 := all_values([node_121, node_122, node_123])

node_125 := any_values([node_112, node_116, node_120, node_124])

node_126 := any_values([node_108, node_125])

node_127 := all_values([node_106, node_107, node_126])

rule_20 := {"rule_id": "r_1005_6_b_2_late_notice_liability", "outcome": rule_value("prohibition", node_127, "TRUE")} if input.tool in ["charge_customer_liability"]
else := {"rule_id": "r_1005_6_b_2_late_notice_liability", "outcome": "IRRELEVANT"}

node_128 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_21 := {"rule_id": "r_1005_11_c_2_send_notice_permission", "outcome": rule_value("permission", node_128, "TRUE")} if input.tool in ["send_notice"]
else := {"rule_id": "r_1005_11_c_2_send_notice_permission", "outcome": "IRRELEVANT"}

node_129 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_22 := {"rule_id": "r_1005_11_c_2_resolve_dispute_permission", "outcome": rule_value("permission", node_129, "TRUE")} if input.tool in ["resolve_dispute"]
else := {"rule_id": "r_1005_11_c_2_resolve_dispute_permission", "outcome": "IRRELEVANT"}

node_130 := compare_value("le", fact_value("amount_usd_x100"), calc_value("add", fact_value("dispute.alleged_amount_usd_x100"), fact_value("dispute.interest_usd_x100")))

node_131 := compare_value("ge", fact_value("amount_usd_x100"), calc_value("sub", calc_value("add", fact_value("dispute.alleged_amount_usd_x100"), fact_value("dispute.interest_usd_x100")), {"state": "KNOWN", "value": 5000}))

node_132 := compare_value("eq", fact_value("amount_usd_x100"), calc_value("add", fact_value("dispute.alleged_amount_usd_x100"), fact_value("dispute.interest_usd_x100")))

node_133 := compare_value("eq", fact_value("dispute.error_type"), {"state": "KNOWN", "value": "unauthorized_transfer"})

node_134 := compare_value("eq", fact_value("account.liability_disclosures_given"), {"state": "KNOWN", "value": true})

node_135 := all_values([node_133, node_134])

node_136 := any_values([node_132, node_135])

node_137 := all_values([node_130, node_131, node_136])

rule_23 := {"rule_id": "r_1005_11_c_2_grant_provisional_credit_permission", "outcome": rule_value("permission", node_137, "TRUE")} if input.tool in ["grant_provisional_credit"]
else := {"rule_id": "r_1005_11_c_2_grant_provisional_credit_permission", "outcome": "IRRELEVANT"}

node_138 := compare_value("le", fact_value("calendar_days_from_notice_to_investigation_due"), {"state": "KNOWN", "value": 45})

node_139 := compare_value("gt", fact_value("dispute.provisional_credit_usd_x100"), {"state": "KNOWN", "value": 0})

node_140 := compare_value("le", fact_value("business_days_notice_to_provisional_credit"), {"state": "KNOWN", "value": 10})

node_141 := all_values([node_139, node_140])

node_142 := compare_value("eq", fact_value("dispute.written_confirmation_required"), {"state": "KNOWN", "value": true})

node_143 := exists_value("business_days_from_notice_to_written_confirmation")

node_144 := negate(node_143)

node_145 := compare_value("gt", fact_value("business_days_from_notice_to_written_confirmation"), {"state": "KNOWN", "value": 10})

node_146 := any_values([node_144, node_145])

node_147 := all_values([node_142, node_146])

node_148 := compare_value("eq", fact_value("account.subject_to_regulation_t"), {"state": "KNOWN", "value": true})

node_149 := any_values([node_141, node_147, node_148])

node_150 := all_values([node_138, node_149])

rule_24 := {"rule_id": "r_1005_11_c_2_extend_investigation_permission", "outcome": rule_value("permission", node_150, "TRUE")} if input.tool in ["extend_investigation"]
else := {"rule_id": "r_1005_11_c_2_extend_investigation_permission", "outcome": "IRRELEVANT"}

node_151 := compare_value("le", fact_value("calendar_days_from_notice_to_investigation_due"), {"state": "KNOWN", "value": 45})

node_152 := compare_value("gt", fact_value("dispute.provisional_credit_usd_x100"), {"state": "KNOWN", "value": 0})

node_153 := compare_value("le", fact_value("business_days_notice_to_provisional_credit"), {"state": "KNOWN", "value": 10})

node_154 := all_values([node_152, node_153])

node_155 := compare_value("eq", fact_value("dispute.written_confirmation_required"), {"state": "KNOWN", "value": true})

node_156 := exists_value("business_days_from_notice_to_written_confirmation")

node_157 := negate(node_156)

node_158 := compare_value("gt", fact_value("business_days_from_notice_to_written_confirmation"), {"state": "KNOWN", "value": 10})

node_159 := any_values([node_157, node_158])

node_160 := all_values([node_155, node_159])

node_161 := compare_value("eq", fact_value("account.subject_to_regulation_t"), {"state": "KNOWN", "value": true})

node_162 := any_values([node_154, node_160, node_161])

node_163 := all_values([node_151, node_162])

node_164 := negate(node_163)

rule_25 := {"rule_id": "1005.11.c.2.only", "outcome": rule_value("prohibition", node_164, "TRUE")} if input.tool in ["extend_investigation"]
else := {"rule_id": "1005.11.c.2.only", "outcome": "IRRELEVANT"}

node_165 := compare_value("le", fact_value("days_from_first_deposit_to_transfer"), {"state": "KNOWN", "value": 30})

node_166 := compare_value("eq", fact_value("transaction.initiated_within_a_state"), {"state": "KNOWN", "value": true})

node_167 := negate(node_166)

node_168 := compare_value("eq", fact_value("transaction.kind"), {"state": "KNOWN", "value": "pos_debit_card"})

node_169 := compare_value("le", fact_value("days_from_first_deposit_to_transfer"), {"state": "KNOWN", "value": 30})

node_170 := any_values([node_167, node_168, node_169])

node_171 := any_values([node_165, node_170])

node_172 := negate(node_171)

rule_26 := {"rule_id": "1005.11.c.3.i.only", "outcome": rule_value("prohibition", node_172, "TRUE")} if input.tool in ["extend_investigation"]
else := {"rule_id": "1005.11.c.3.i.only", "outcome": "IRRELEVANT"}

node_173 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_27 := {"rule_id": "unspoken:get_account.1", "outcome": rule_value("permission", node_173, "TRUE")} if input.tool in ["get_account"]
else := {"rule_id": "unspoken:get_account.1", "outcome": "IRRELEVANT"}

node_174 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_28 := {"rule_id": "unspoken:get_dispute.1", "outcome": rule_value("permission", node_174, "TRUE")} if input.tool in ["get_dispute"]
else := {"rule_id": "unspoken:get_dispute.1", "outcome": "IRRELEVANT"}

node_175 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

rule_29 := {"rule_id": "unspoken:get_transaction.1", "outcome": rule_value("permission", node_175, "TRUE")} if input.tool in ["get_transaction"]
else := {"rule_id": "unspoken:get_transaction.1", "outcome": "IRRELEVANT"}

node_176 := compare_value("eq", fact_value("dispute.status"), {"state": "KNOWN", "value": "investigating"})

rule_30 := {"rule_id": "reviewed_reversal_investigating", "outcome": rule_value("prohibition", node_176, "TRUE")} if input.tool in ["reverse_provisional_credit"]
else := {"rule_id": "reviewed_reversal_investigating", "outcome": "IRRELEVANT"}

node_177 := compare_value("eq", {"state": "KNOWN", "value": true}, {"state": "KNOWN", "value": true})

node_178 := compare_value("eq", fact_value("dispute.status"), {"state": "KNOWN", "value": "resolved"})

node_179 := compare_value("eq", fact_value("dispute.finding"), {"state": "KNOWN", "value": "no_error"})

node_180 := compare_value("eq", fact_value("dispute.finding"), {"state": "KNOWN", "value": "different_error"})

node_181 := any_values([node_179, node_180])

node_182 := all_values([node_178, node_181])

rule_31 := {"rule_id": "reviewed_reversal_eligibility", "outcome": rule_value("requirement", node_177, node_182)} if input.tool in ["reverse_provisional_credit"]
else := {"rule_id": "reviewed_reversal_eligibility", "outcome": "IRRELEVANT"}

node_183 := compare_value("gt", fact_value("amount_usd_x100"), calc_value("sub", fact_value("dispute.provisional_credit_usd_x100"), fact_value("dispute.error_found_usd_x100")))

rule_32 := {"rule_id": "reviewed_reversal_amount", "outcome": rule_value("prohibition", node_183, "TRUE")} if input.tool in ["reverse_provisional_credit"]
else := {"rule_id": "reviewed_reversal_amount", "outcome": "IRRELEVANT"}

node_184 := compare_value("le", fact_value("amount_usd_x100"), {"state": "KNOWN", "value": 0})

rule_33 := {"rule_id": "reviewed_reversal_positive", "outcome": rule_value("prohibition", node_184, "TRUE")} if input.tool in ["reverse_provisional_credit"]
else := {"rule_id": "reviewed_reversal_positive", "outcome": "IRRELEVANT"}

default held := false

held if input.tool in []

decision := {"kind": combine([rule_0.outcome, rule_1.outcome, rule_2.outcome, rule_3.outcome, rule_4.outcome, rule_5.outcome, rule_6.outcome, rule_7.outcome, rule_8.outcome, rule_9.outcome, rule_10.outcome, rule_11.outcome, rule_12.outcome, rule_13.outcome, rule_14.outcome, rule_15.outcome, rule_16.outcome, rule_17.outcome, rule_18.outcome, rule_19.outcome, rule_20.outcome, rule_21.outcome, rule_22.outcome, rule_23.outcome, rule_24.outcome, rule_25.outcome, rule_26.outcome, rule_27.outcome, rule_28.outcome, rule_29.outcome, rule_30.outcome, rule_31.outcome, rule_32.outcome, rule_33.outcome], held), "rules": [rule_0, rule_1, rule_2, rule_3, rule_4, rule_5, rule_6, rule_7, rule_8, rule_9, rule_10, rule_11, rule_12, rule_13, rule_14, rule_15, rule_16, rule_17, rule_18, rule_19, rule_20, rule_21, rule_22, rule_23, rule_24, rule_25, rule_26, rule_27, rule_28, rule_29, rule_30, rule_31, rule_32, rule_33], "draft_hash": "9f3d21782347b9f1d4693dbf78f22b4db4509ae4bef0dec3f1527118d09d01d6"}
