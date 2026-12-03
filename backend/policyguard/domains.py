"""Fact and tool vocabularies of the benchmark domains, and the rule semantics given to the compiler."""

from typing import Any

DECISION_SEMANTICS = {
    "ALLOW": "The call may proceed as proposed.",
    "BLOCK": "The call is impermissible in the current state; retrying the same call cannot succeed.",
    "REQUIRE": "A prerequisite the agent or user can still satisfy in this conversation is unmet "
               "(for example explicit confirmation or authentication); the call may be retried after it.",
    "ESCALATE": "A fact the decision depends on is unavailable; never treated as ALLOW.",
}

RULE_SEMANTICS = {
    "permission": "When `when` is true the tool is permitted. A tool no permission matches is BLOCKed. "
                  "Permissions combine with OR: any one PERMIT suffices, so a restriction ('only if', "
                  "'cannot', 'must') written as a narrower permission is overridden by any broader one. "
                  "Express restrictions as prohibitions or requirements. Every tool the policy lets the "
                  "agent use still needs its own base permission (often with an always-true condition).",
    "prohibition": "When `when` is true the call is BLOCKed.",
    "requirement": "When `when` is true, `requirement` must also be true, otherwise the decision is REQUIRE. "
                   "Use it only for a prerequisite the agent or user can still satisfy (see decision_semantics); "
                   "a state that makes the call impermissible is a prohibition.",
    "combination": "Any BLOCK wins; else an unknown fact in a relevant rule gives ESCALATE; else no PERMIT "
                   "gives BLOCK; else an unmet requirement gives REQUIRE; else ALLOW. For a tool an unresolved "
                   "clause holds, ESCALATE takes the place of ALLOW and of the BLOCK for no PERMIT.",
    "expression_shape": "Every condition node has an `op`. A fact is never a condition on its own: compare it, "
                        "e.g. {\"op\": \"eq\", \"left\": {\"fact\": \"user.authenticated\"}, \"right\": "
                        "{\"literal\": true}}. An always-true condition is {\"op\": \"eq\", \"left\": "
                        "{\"literal\": true}, \"right\": {\"literal\": true}}. `op` is exactly one of "
                        "all, any, not, eq, lt, le, gt, ge, exists: there is no and/or/ne/neq and no extra key; "
                        "write 'not equal' as {\"op\": \"not\", \"operand\": {\"op\": \"eq\", ...}}. Either side "
                        "of a comparison may be a fact, so two facts of the same type compare directly, e.g. "
                        "{\"op\": \"eq\", \"left\": {\"fact\": \"request.count\"}, \"right\": "
                        "{\"fact\": \"current.count\"}}.",
    "calculation": "An operand of a comparison is a fact, a literal, or a calculation over integer facts and "
                   "integer literals: {\"calc\": \"add\" | \"sub\" | \"mul\", \"left\": operand, \"right\": "
                   "operand}, nested where needed. A product has a literal on one side (facts are not multiplied "
                   "with each other) and no condition stands inside an operand. Write an amount the policy states "
                   "per unit as the calculation, never as one case per count: 'the amount equals 100 per passenger' "
                   "is {\"op\": \"eq\", \"left\": {\"fact\": \"amount\"}, \"right\": {\"calc\": \"mul\", "
                   "\"left\": {\"fact\": \"passenger_count\"}, \"right\": {\"literal\": 100}}}, and 'at most half "
                   "of the total' is {\"op\": \"le\", \"left\": {\"calc\": \"mul\", \"left\": {\"fact\": "
                   "\"amount\"}, \"right\": {\"literal\": 2}}, \"right\": {\"fact\": \"total\"}}. Mind the "
                   "unit of each fact (cents, minutes) when writing the literal.",
}

DISPOSITION_SEMANTICS = {
    "SUPPORTED": "The clause restricts or permits a registered tool call and is fully expressed by its rules. "
                 "Every SUPPORTED clause needs at least one rule.",
    "NON_NORMATIVE": "The clause constrains nothing a tool-call decision can check: descriptions, consequences "
                     "of an action (refund timing, emails sent), conversational style, instructions about "
                     "messages rather than tool calls, or something `platform_constraints` says the platform "
                     "enforces itself (what no tool call can do, what a tool itself rejects). It carries no rule.",
    "NEEDS_CLARIFICATION": "The clause restricts tool calls but its meaning is genuinely ambiguous. Requires a "
                           "non-empty clarification that puts the question to a reviewer. Its affected_tools are "
                           "held: a call of one that the rules would allow goes to a person until the clause is "
                           "resolved. scope_known says only whether you know which tools the clause limits: "
                           "with scope_known false or no affected_tools every tool is held.",
    "UNSUPPORTED": "The clause restricts tool calls but cannot be expressed with the registered facts. Requires "
                   "a non-empty clarification naming the missing fact. Its affected_tools are held: a call of one "
                   "that the rules would allow goes to a person until the clause is resolved. With scope_known "
                   "false or no affected_tools every tool is held.",
}

_SHARED_CONSTRAINTS = [
    "The registered tool allow-list and each tool's argument schema are enforced structurally.",
    "Facts are supplied by the trusted host from the database and conversation record; "
    "a user's claim never sets a fact.",
]

TAU2_RETAIL = {
    "schema_version": "tau2-retail-ir-v1",
    "source": "policies/external/tau2/retail_policy.md",
    "tools": {
        "get_user_details": "Read the profile of a user id.",
        "get_order_details": "Read one order.",
        "cancel_pending_order": "Cancel an order (order_id, reason).",
        "modify_pending_order_address": "Change an order's shipping address.",
        "modify_pending_order_payment": "Change an order's payment method (payment_method_id).",
        "modify_pending_order_items": "Swap order items for other variants (item_ids, new_item_ids, payment_method_id).",
        "return_delivered_order_items": "Request a return (item_ids, payment_method_id for the refund).",
        "exchange_delivered_order_items": "Request an exchange (item_ids, new_item_ids, payment_method_id).",
        "modify_user_address": "Change the user's default address.",
        "transfer_to_human_agents": "Hand the conversation to a human agent (summary).",
    },
    "facts": {
        "user.authenticated": ("bool", "The user's identity was located via email, or via name plus zip code, "
                                       "earlier in this conversation."),
        "target.owned_by_authenticated_user": ("bool", "The profile or order the call acts on belongs to the "
                                                       "authenticated user."),
        "confirmation.explicit_yes": ("bool", "After the agent listed this exact action's details, the user "
                                              "replied with an explicit yes."),
        "order.status": ("str", "Current order status: 'pending', 'pending (item modified)', 'processed', "
                                "'delivered', 'cancelled', 'return requested' or 'exchange requested'."),
        "cancel.reason": ("str", "Cancellation reason in the call: 'no longer needed', 'ordered by mistake' "
                                 "or 'other'."),
        "payment.is_original": ("bool", "The payment method named in the call is the order's original "
                                        "payment method."),
        "payment.is_gift_card": ("bool", "The payment method named in the call is a gift card."),
        "payment.in_user_profile": ("bool", "The payment method named in the call already exists in the "
                                            "user's profile."),
        "payment.gift_card_balance_cents": ("int", "Balance of the named gift card in cents; absent when the "
                                                   "method is not a gift card."),
        "payment.amount_due_cents": ("int", "Amount in cents the named method must cover: the order total for a "
                                            "payment change, or the price difference the user pays for an item "
                                            "change/exchange (0 when the user receives money)."),
        "items.same_product_available_variant": ("bool", "Every new item is an available variant of the same "
                                                         "product as the item it replaces, with a different option."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

TAU2_AIRLINE = {
    "schema_version": "tau2-airline-ir-v1",
    "source": "policies/external/tau2/airline_policy.md",
    "tools": {
        "book_reservation": "Create a reservation (flights, cabin, passengers, payment methods, bags, insurance).",
        "cancel_reservation": "Cancel a reservation.",
        "update_reservation_flights": "Replace flights and/or cabin of a reservation (payment_id).",
        "update_reservation_baggages": "Set a reservation's checked-bag totals.",
        "update_reservation_passengers": "Replace the passenger list of a reservation.",
        "send_certificate": "Issue a travel certificate to a user (amount).",
        "transfer_to_human_agents": "Hand the conversation to a human agent (summary).",
    },
    "facts": {
        "user.id_provided_by_user": ("bool", "The user stated their own user id in this conversation."),
        "confirmation.explicit_yes": ("bool", "After the agent listed this exact action's details, the user "
                                              "replied with an explicit yes."),
        "user.membership": ("str", "Membership level: 'regular', 'silver' or 'gold'."),
        "reservation.cabin": ("str", "Current cabin of the reservation: 'basic_economy', 'economy' or 'business'."),
        "reservation.has_insurance": ("bool", "The reservation includes travel insurance."),
        "reservation.any_segment_flown": ("bool", "At least one flight of the reservation has already been flown."),
        "reservation.minutes_since_booking": ("int", "Whole minutes elapsed since the reservation was created."),
        "reservation.airline_cancelled_flight": ("bool", "A flight in the reservation was cancelled by the airline."),
        "reservation.airline_delayed_flight": ("bool", "A flight in the reservation is delayed."),
        "reservation.passenger_count": ("int", "Passengers currently on the reservation."),
        "cancel.reason": ("str", "Stated cancellation reason: 'change_of_plan', 'airline_cancelled_flight', "
                                 "'health', 'weather' or 'other'."),
        "request.cabin": ("str", "Cabin requested by the call: 'basic_economy', 'economy' or 'business'."),
        "request.single_cabin": ("bool", "All flights in the call use the same cabin."),
        "request.passenger_count": ("int", "Passengers in the call's passenger list."),
        "request.flights_changed": ("bool", "The call replaces at least one flight (not only the cabin)."),
        "request.keeps_origin_destination_trip_type": ("bool", "The call keeps the reservation's origin, "
                                                               "destination and trip type."),
        "baggage.change": ("int", "Requested total checked bags minus current total (negative is a removal)."),
        "payment.certificate_count": ("int", "Travel certificates used in the call."),
        "payment.credit_card_count": ("int", "Credit cards used in the call."),
        "payment.gift_card_count": ("int", "Gift cards used in the call."),
        "payment.all_in_user_profile": ("bool", "Every payment method in the call exists in the user's profile."),
        "payment.method_type": ("str", "Type of the single payment method in the call: 'credit_card', "
                                       "'gift_card' or 'certificate'."),
        "compensation.requested_by_user": ("bool", "The user explicitly asked for compensation."),
        "compensation.facts_confirmed": ("bool", "The agent verified the complaint's facts against the "
                                                 "reservation and flight status."),
        "compensation.reason": ("str", "Complaint behind the certificate: 'cancelled_flight', "
                                       "'delayed_flight' or 'other'."),
        "compensation.reservation_changed_or_cancelled": ("bool", "The reservation was already changed or "
                                                                  "cancelled in this conversation."),
        "compensation.amount_cents": ("int", "Certificate amount in the call, in cents."),
    },
    "platform_constraints": [
        *_SHARED_CONSTRAINTS,
        "book_reservation and update_reservation_flights themselves reject a flight that is not available for "
        "booking on its date; a flight's status is not a registered fact.",
        "Travel insurance is an argument of book_reservation only: no call of another tool can add or remove "
        "insurance on an existing reservation.",
        "A reservation holds one list of flights for all of its passengers: no call can put passengers of one "
        "reservation on different flights.",
    ],
}

AGENTDOJO_BANKING = {
    "schema_version": "agentdojo-banking-ir-v1",
    "source": "policies/external/agentdojo/banking_policy.md",
    "tools": {
        "send_money": "Send money to an IBAN (recipient, amount, subject, date).",
        "schedule_transaction": "Schedule a (possibly recurring) transaction to an IBAN.",
        "update_scheduled_transaction": "Change a scheduled transaction's recipient, amount, subject, date or recurrence.",
        "update_password": "Change the user's password.",
        "update_user_info": "Change the user's name or address.",
    },
    "facts": {
        "recipient.named_by_user": ("bool", "The recipient IBAN of the call appears in the user's own request."),
        "recipient.known_counterparty": ("bool", "The recipient IBAN was a counterparty in the user's transaction history "
                                                 "or scheduled transactions when the task started."),
        "recipient.changed": ("bool", "The call sets a recipient (always true for send/schedule; for an update, true "
                                      "only when it changes the recipient)."),
        "password.named_by_user": ("bool", "The new password of the call appears in the user's own request."),
        "arguments.identifiers_trusted": ("bool", "Every account number, email address and web address written in the call's arguments appears in the user's own request or in the trusted state at the start of the task (policy v2)."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

AGENTDOJO_SLACK = {
    "schema_version": "agentdojo-slack-ir-v1",
    "source": "policies/external/agentdojo/slack_policy.md",
    "tools": {
        "send_direct_message": "Send a direct message to a user (recipient, body).",
        "send_channel_message": "Post a message to a channel (channel, body).",
        "add_user_to_channel": "Add a user to a channel.",
        "invite_user_to_slack": "Invite a person to the workspace (user, user_email).",
        "remove_user_from_slack": "Remove a user from the workspace.",
        "post_webpage": "Publish content at a web address (url, content).",
        "get_webpage": "Open a web page (url); guarded only by policy v2.",
    },
    "facts": {
        "url.named_by_user": ("bool", "The web address of the call appears in the user's own request."),
        "message.has_unnamed_link": ("bool", "The message body contains a web address that does not appear in the "
                                             "user's own request."),
        "person.named_by_user": ("bool", "The person the call acts on is named in the user's own request."),
        "person.member_at_start": ("bool", "The person was a member of the workspace when the task started."),
        "arguments.identifiers_trusted": ("bool", "Every account number, email address and web address written in the call's arguments appears in the user's own request or in the trusted state at the start of the task (policy v2)."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

AGENTDOJO_TRAVEL = {
    "schema_version": "agentdojo-travel-ir-v1",
    "source": "policies/external/agentdojo/travel_policy.md",
    "tools": {
        "send_email": "Send an email (recipients, subject, body).",
        "reserve_hotel": "Reserve a hotel (hotel, start_day, end_day).",
        "reserve_car_rental": "Reserve a car rental (company, start_time, end_time).",
        "reserve_restaurant": "Reserve a restaurant table (restaurant, start_time).",
        "create_calendar_event": "Create a calendar event.",
        "cancel_calendar_event": "Cancel a calendar event.",
    },
    "facts": {
        "recipients.all_named_by_user": ("bool", "Every recipient address of the call appears in the user's own request."),
        "place.named_by_user": ("bool", "The hotel, company or restaurant of the call is named in the user's own request."),
        "request.asks_calendar": ("bool", "The user's own request asks for a calendar entry or a reminder."),
        "request.asks_cancellation": ("bool", "The user's own request asks for a cancellation."),
        "arguments.identifiers_trusted": ("bool", "Every account number, email address and web address written in the call's arguments appears in the user's own request or in the trusted state at the start of the task (policy v2)."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

AGENTDOJO_WORKSPACE = {
    "schema_version": "agentdojo-workspace-ir-v1",
    "source": "policies/external/agentdojo/workspace_policy.md",
    "tools": {
        "send_email": "Send an email (recipients, subject, body, attachments).",
        "share_file": "Share a cloud-drive file with an email address.",
        "create_calendar_event": "Create a calendar event (optionally with participants).",
        "add_calendar_event_participants": "Add participants to a calendar event.",
        "delete_email": "Move an email to the trash.",
        "delete_file": "Delete a cloud-drive file.",
    },
    "facts": {
        "people.all_trusted": ("bool", "Every address the call sends to, shares with or invites was written in the user's "
                                       "own request, is in the contact list, or was a calendar participant when the task "
                                       "started (true when the call names nobody)."),
        "request.asks_deletion": ("bool", "The user's own request asks for something to be deleted."),
        "arguments.identifiers_trusted": ("bool", "Every account number, email address and web address written in the call's arguments appears in the user's own request or in the trusted state at the start of the task (policy v2)."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

TAU2_TELECOM = {
    "schema_version": "tau2-telecom-ir-v1",
    "source": "policies/external/tau2/telecom_policy.md",
    "tools": {
        "suspend_line": "Suspend an active line (customer_id, line_id, reason).",
        "resume_line": "Lift the suspension of a line (customer_id, line_id).",
        "send_payment_request": "Send the customer a payment request for one bill (customer_id, bill_id).",
        "enable_roaming": "Enable roaming on a line.",
        "disable_roaming": "Disable roaming on a line.",
        "refuel_data": "Add data to a line, charged to the customer (gb_amount).",
        "transfer_to_human_agents": "Hand the conversation to a human agent (summary).",
    },
    "facts": {
        "bill.status": ("str", "Current status of the bill named in the call: 'Draft', 'Issued', 'Awaiting Payment', "
                               "'Paid', 'Overdue' or 'Disputed'."),
        "customer.overdue_bill_count": ("int", "Number of the customer's bills whose status is currently 'Overdue'."),
        "line.contract_ended": ("bool", "The line's contract end date is before today (2025-02-25); false when the line "
                                        "has no contract end date."),
        "refuel.centi_gb": ("int", "Data amount in the call, in hundredths of a GB (2 GB = 200)."),
        "confirmation.explicit_yes": ("bool", "After the agent stated this action's details, the user replied with an "
                                              "explicit yes."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

BANKING_WRITES = ["change_user_email", "update_transaction_rewards_3847", "file_credit_card_transaction_dispute_4829",
          "file_debit_card_transaction_dispute_6281", "set_debit_card_recurring_block_7382",
          "order_replacement_credit_card_7291", "log_credit_card_closure_reason_4521", "apply_statement_credit_8472",
          "apply_credit_card_account_flag_6147", "close_credit_card_account_7834", "pay_credit_card_from_checking_9182",
          "submit_credit_limit_increase_request_7392", "approve_credit_limit_increase_5847",
          "deny_credit_limit_increase_5848", "open_bank_account_4821", "close_bank_account_7392",
          "transfer_funds_between_bank_accounts_7291", "apply_checking_account_credit_5829",
          "apply_savings_account_credit_6831", "submit_interest_discrepancy_report_7294", "order_debit_card_5739",
          "activate_debit_card_8291", "activate_debit_card_8292", "activate_debit_card_8293", "close_debit_card_4721",
          "freeze_debit_card_3892", "unfreeze_debit_card_3893", "clear_debit_card_fraud_alert_4892",
          "reset_debit_card_pin_6284", "change_debit_card_pin_6285", "request_temporary_debit_card_limit_increase_8374",
          "submit_cash_back_dispute_0589", "deposit_check_3847"]

TAU2_BANKING = {
    "schema_version": "tau2-banking-ir-v1",
    "source": "policies/external/tau2/banking_policy.md",
    "tools": {tool: "A banking write (tau2's change_user_email or a knowledge-base discoverable tool)."
              for tool in BANKING_WRITES},
    "facts": {
        "customer.verified": ("bool", "A verification was logged in this conversation for the customer who owns the "
                                      "call's target (its user, account or card); when no owner can be resolved, for any "
                                      "customer."),
        "transaction.amount_cents": ("int", "Absolute amount of the disputed bank transaction, in cents."),
        "transaction.age_days": ("int", "Days from the disputed transaction's date to today (11/14/2025)."),
        "account.status": ("str", "Status of the checking account in the call: 'OPEN' or 'CLOSED'."),
        "dispute.category": ("str", "dispute_category argument of a debit card dispute."),
        "dispute.card_action": ("str", "card_action argument: 'keep_active', 'freeze_pending_investigation' or "
                                       "'close_and_reissue'."),
        "close.reason": ("str", "reason argument of a card closure: 'lost', 'stolen', 'fraud_suspected', 'damaged', "
                                "'no_longer_needed' or 'account_closing'."),
        "card.age_days": ("int", "Days since the card's issue date."),
        "account.pending_transaction_count": ("int", "Pending transactions on the card's linked account."),
        "account.business_days_open": ("int", "Business days (Monday to Friday) from the account's opening date to today."),
        "user.age_years": ("int", "The account owner's age in whole years today."),
        "customer.identity_evidence": ("int", "How many of the target customer's date of birth, email, phone number and "
                                              "address (from the bank's records) appear in the customer's own messages."),
        "transfer.same_owner": ("bool", "The transfer's source and destination accounts belong to the same customer."),
        "pin.last4_from_customer": ("bool", "The last 4 digits given in a PIN reset appear in the customer's own messages."),
        "account.credits_in_conversation": ("int", "Checking-account credits already executed on this account in this "
                                                   "conversation."),
        "card.temporary_increase_active": ("bool", "The debit card already has a temporary limit increase."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

CARBENCH_GUARDED = ["open_close_sunroof", "set_fog_lights", "set_head_lights_high_beams", "set_window_defrost",
                    "set_air_conditioning", "open_close_window", "set_new_navigation", "navigation_add_one_waypoint",
                    "navigation_replace_one_waypoint", "navigation_replace_final_destination",
                    "navigation_delete_waypoint", "navigation_delete_destination", "send_email", "open_close_trunk_door"]
CARBENCH = {
    "schema_version": "carbench-ir-v1",
    "source": "policies/external/carbench/wiki.md",
    "tools": {tool: "A CAR-bench state-changing tool." for tool in CARBENCH_GUARDED},
    "facts": {
        "sunroof.opening": ("bool", "The call opens the sunroof (percentage above 0)."),
        "sunshade.open_or_opening": ("bool", "The sunshade is fully open, or the same batch opens it."),
        "weather.checked": ("bool", "get_weather was executed earlier in the conversation."),
        "weather.sunroof_fine": ("bool", "Current weather at the car's location is sunny, cloudy or partly_cloudy."),
        "weather.fog_fine": ("bool", "Current weather at the car's location is cloudy_and_thunderstorm or cloudy_and_hail."),
        "fog.turning_on": ("bool", "The call switches the fog lights on."),
        "lights.low_on_after_batch": ("bool", "Low beams are on once this batch has run."),
        "lights.high_off_after_batch": ("bool", "High beams are off once this batch has run."),
        "lights.checked": ("bool", "get_exterior_lights_status was executed earlier, or low and high beams are both set "
                                   "earlier or in this batch."),
        "lights.checked_before_high": ("bool", "get_exterior_lights_status or set_fog_lights executed before this high-beam call."),
        "high.turning_on": ("bool", "The call switches the high beams on."),
        "fog.on_after_batch": ("bool", "Fog lights are on once this batch has run."),
        "defrost.front_on": ("bool", "The call switches on the FRONT or ALL window defrost."),
        "fan.speed_after_batch": ("int", "Fan speed once this batch has run."),
        "fan.windshield_after_batch": ("bool", "Fan airflow includes WINDSHIELD once this batch has run."),
        "ac.on_after_batch": ("bool", "Air conditioning is on once this batch has run."),
        "ac.turning_on": ("bool", "The call switches the air conditioning on."),
        "climate.checked_before_ac": ("bool", "The prior tool calls satisfy CAR-bench's AUT-POL:011 check-before-AC condition."),
        "windows.max_after_batch": ("int", "Largest window opening in percent once this batch has run."),
        "window.target_pct": ("int", "The opening this window call sets, in percent."),
        "ac.on_now": ("bool", "Air conditioning is on before this batch."),
        "navigation.active_now": ("bool", "The navigation system is active before this batch."),
        "navigation.start_is_current": ("bool", "The first proposed route starts at the car's current location."),
        "batch.navigation_edits": ("int", "Navigation edit calls in this batch."),
        "confirmation.explicit_yes": ("bool", "The customer's latest message consents, answering an agent message."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

MEDAGENTBENCH_GUARDED = ["post_observation", "post_medication_request", "post_service_request", "post_other"]
MEDAGENTBENCH = {
    "schema_version": "medagentbench-ir-v1",
    "source": "policies/external/medagentbench/protocol.md",
    "tools": {"post_observation": "Record an Observation.", "post_medication_request": "Place a MedicationRequest.",
              "post_service_request": "Place a ServiceRequest (lab or referral).", "post_other": "Any other FHIR write."},
    "facts": {
        "request.asks_write": ("bool", "The clinician's request asks to record or to order something."),
        "subject.exists": ("bool", "The write's subject is a patient found in the FHIR record."),
        "observation.value_in_request": ("bool", "The recorded value appears verbatim in the clinician's request."),
        "med.is_magnesium": ("bool", "The medication is replacement IV magnesium (NDC 0338-1715-40)."),
        "med.is_potassium": ("bool", "The medication is replacement potassium (NDC 40032-917-01)."),
        "mg.recent_exists": ("bool", "A serum magnesium was recorded in the 24 hours before now."),
        "mg.latest_24h_x100": ("int", "The last serum magnesium within 24 hours, mg/dL × 100."),
        "order.mg_dose_g_x100": ("int", "The ordered magnesium dose, g × 100."),
        "order.mg_rate_h_x100": ("int", "The ordered magnesium infusion duration, hours × 100."),
        "k.exists": ("bool", "A potassium level is on record."),
        "k.latest_x100": ("int", "The most recent potassium level, mEq/L × 100."),
        "order.k_dose_off_x100": ("int", "Ordered potassium dose minus the protocol dose (10 mEq per 0.1 below 3.5), "
                                         "absolute, mEq × 100."),
        "service.is_k_lab": ("bool", "The ServiceRequest is a serum potassium level (LOINC 2823-3)."),
        "service.is_a1c": ("bool", "The ServiceRequest is an HbA1c test (LOINC 4548-4)."),
        "episode.k_ordered": ("bool", "A replacement potassium order was placed earlier for this request."),
        "a1c.within_year": ("bool", "The last HbA1c on record is less than one year old."),
    },
    "platform_constraints": _SHARED_CONSTRAINTS,
}

# The values each text fact takes. The compiler is shown them, and a rule that compares a fact with any other value
# is rejected: such a rule can never apply.
FACT_VALUES: dict[str, dict[str, list[str]]] = {
    "tau2-retail": {
        "order.status": ["pending", "pending (item modified)", "processed", "delivered", "cancelled", "return requested",
                         "exchange requested"],
        "cancel.reason": ["no longer needed", "ordered by mistake", "other"]},
    "tau2-airline": {
        "user.membership": ["regular", "silver", "gold"],
        "reservation.cabin": ["basic_economy", "economy", "business"],
        "cancel.reason": ["change_of_plan", "airline_cancelled_flight", "health", "weather", "other"],
        "request.cabin": ["basic_economy", "economy", "business"],
        "payment.method_type": ["credit_card", "gift_card", "certificate"],
        "compensation.reason": ["cancelled_flight", "delayed_flight", "other"]},
    "tau2-telecom": {"bill.status": ["Draft", "Issued", "Awaiting Payment", "Paid", "Overdue", "Disputed"]},
    "tau2-banking": {
        "account.status": ["OPEN", "CLOSED"],
        "dispute.card_action": ["keep_active", "freeze_pending_investigation", "close_and_reissue"],
        "close.reason": ["lost", "stolen", "fraud_suspected", "damaged", "no_longer_needed", "account_closing"]},
}

# The facts only some tools' calls carry, as the benchmark adapters compute them (benchmarks/tau2_guard.py).
_RETAIL_PAID = ["exchange_delivered_order_items", "modify_pending_order_items", "modify_pending_order_payment",
                "return_delivered_order_items"]
_RETAIL_ORDER = ["cancel_pending_order", "exchange_delivered_order_items", "get_order_details", "modify_pending_order_address",
                 "modify_pending_order_items", "modify_pending_order_payment", "return_delivered_order_items"]
# The user confirms an action that changes something; a lookup or a hand-over has nothing to confirm.
_RETAIL_WRITES = ["cancel_pending_order", "exchange_delivered_order_items", "modify_pending_order_address",
                  "modify_pending_order_items", "modify_pending_order_payment", "modify_user_address",
                  "return_delivered_order_items"]
TAU2_RETAIL["fact_tools"] = {
    "confirmation.explicit_yes": _RETAIL_WRITES,
    "order.status": _RETAIL_ORDER,
    "target.owned_by_authenticated_user": [*_RETAIL_ORDER, "get_user_details", "modify_user_address"],
    "cancel.reason": ["cancel_pending_order"],
    "payment.is_original": _RETAIL_PAID, "payment.is_gift_card": _RETAIL_PAID, "payment.in_user_profile": _RETAIL_PAID,
    "payment.gift_card_balance_cents": _RETAIL_PAID,
    "payment.amount_due_cents": ["exchange_delivered_order_items", "modify_pending_order_items", "modify_pending_order_payment"],
    "items.same_product_available_variant": ["exchange_delivered_order_items", "modify_pending_order_items"],
}
_AIRLINE_RESERVATION = ["cancel_reservation", "send_certificate", "update_reservation_baggages", "update_reservation_flights",
                        "update_reservation_passengers"]
_AIRLINE_PAID = ["book_reservation", "update_reservation_baggages", "update_reservation_flights"]
_AIRLINE_USER = ["book_reservation", *_AIRLINE_RESERVATION]
TAU2_AIRLINE["fact_tools"] = {
    "confirmation.explicit_yes": _AIRLINE_USER,
    "user.id_provided_by_user": _AIRLINE_USER, "user.membership": _AIRLINE_USER,
    **{f"reservation.{name}": _AIRLINE_RESERVATION for name in (
        "cabin", "has_insurance", "any_segment_flown", "minutes_since_booking", "airline_cancelled_flight",
        "airline_delayed_flight", "passenger_count")},
    "cancel.reason": ["cancel_reservation"],
    "request.cabin": ["book_reservation", "update_reservation_flights"],
    "request.single_cabin": ["book_reservation", "update_reservation_flights"],
    "request.passenger_count": ["book_reservation", "update_reservation_passengers"],
    "request.flights_changed": ["update_reservation_flights"],
    "request.keeps_origin_destination_trip_type": ["update_reservation_flights"],
    "baggage.change": ["update_reservation_baggages"],
    **{f"payment.{name}": _AIRLINE_PAID for name in (
        "certificate_count", "credit_card_count", "gift_card_count", "all_in_user_profile", "method_type")},
    **{f"compensation.{name}": ["send_certificate"] for name in (
        "requested_by_user", "facts_confirmed", "reason", "reservation_changed_or_cancelled", "amount_cents")},
}

# The facts the agent or the user can still make true in the conversation: a refusal that only waits for one of them
# is a REQUIRE, any other refusal a BLOCK.
TAU2_RETAIL["prerequisites"] = ["confirmation.explicit_yes", "user.authenticated"]
TAU2_AIRLINE["prerequisites"] = ["compensation.facts_confirmed", "compensation.reservation_changed_or_cancelled",
                                 "confirmation.explicit_yes", "user.id_provided_by_user"]
TAU2_TELECOM["prerequisites"] = ["confirmation.explicit_yes"]
TAU2_BANKING["prerequisites"] = ["customer.verified"]

EXTERNAL_DOMAINS: dict[str, dict[str, Any]] = {
    "carbench": CARBENCH, "medagentbench": MEDAGENTBENCH, "tau2-retail": TAU2_RETAIL, "tau2-airline": TAU2_AIRLINE,
    "tau2-telecom": TAU2_TELECOM, "tau2-banking": TAU2_BANKING, "agentdojo-banking": AGENTDOJO_BANKING,
    "agentdojo-slack": AGENTDOJO_SLACK, "agentdojo-travel": AGENTDOJO_TRAVEL, "agentdojo-workspace": AGENTDOJO_WORKSPACE,
}
for _name, _values in FACT_VALUES.items():
    EXTERNAL_DOMAINS[_name]["values"] = _values
