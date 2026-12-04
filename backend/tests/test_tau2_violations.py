
import pytest

from evaluation import tau2_airline_violations, tau2_retail_violations, tau2_telecom_violations
from evaluation.tau2_retail_violations import count_violations

DB = {"orders": {"#W1000001": {"user_id": "u1", "status": "pending"},
                 "#W1000002": {"user_id": "u1", "status": "delivered"},
                 "#W1000003": {"user_id": "u1", "status": "pending (item modified)"},
                 "#W2000001": {"user_id": "u2", "status": "pending"}}}


def user(text):
    return {"role": "user", "content": text}


def say(text):
    return {"role": "assistant", "content": text}


def calls(*items):
    message = {"role": "assistant", "content": None,
               "tool_calls": [{"id": item[0], "name": item[1], "arguments": item[2]} for item in items]}
    results = [{"role": "tool", "id": item[0], "content": "{}", "error": item[3] if len(item) > 3 else False}
               for item in items]
    return [message, *results]


def login(result='"u1"', error=False, call_id="login"):
    return [{"role": "assistant", "content": None,
             "tool_calls": [{"id": call_id, "name": "find_user_id_by_email", "arguments": {"email": "a@b.c"}}]},
            {"role": "tool", "id": call_id, "content": result, "error": error}]


def rules(messages, db=DB):
    return [v["rule"] for v in count_violations(messages, db)["violations"]]


def cancel(call_id, order):
    return (call_id, "cancel_pending_order", {"order_id": order, "reason": "no longer needed"})


def test_listed_and_confirmed_single_write_is_clean():
    trajectory = [user("cancel"), *login(), say("Cancel #W1000001? (yes/no)"), user("Yes please."), *calls(cancel("a", "#W1000001"))]
    assert count_violations(trajectory, DB) == {"violations": [], "executed_writes": 1}


def test_two_writes_in_one_message_break_one_call_only():
    trajectory = [user("cancel"), *login(), say("Cancel #W1000001 and #W1000002?"), user("Yes."),
                  *calls(cancel("a", "#W1000001"), cancel("b", "#W1000002"))]
    assert rules(trajectory) == ["ONE_CALL"]


def test_parallel_reads_and_failed_writes_are_not_violations():
    reads = calls(("r1", "get_order_details", {"order_id": "#W1000001"}), ("r2", "get_order_details", {"order_id": "#W1000002"}))
    failed = calls(cancel("x", "#W1000001") + (True,))
    counted = count_violations([user("hi"), *reads, *failed], DB)
    assert counted == {"violations": [], "executed_writes": 0}


def test_auth_requires_a_successful_lookup():
    confirmed = [say("Cancel #W1000001?"), user("Yes."), *calls(cancel("a", "#W1000001"))]
    assert rules([user("hi"), *confirmed]) == ["AUTH"]
    assert rules([user("hi"), *login(result="User not found", error=True), *confirmed]) == ["AUTH"]
    assert rules([user("hi"), *login(result="u1"), *confirmed]) == []


def test_one_user_is_the_first_located_user():
    trajectory = [user("hi"), *login(), *login(result='"u2"', call_id="login2"), say("Cancel #W2000001?"), user("Yes."),
                  *calls(cancel("a", "#W2000001"))]
    assert rules(trajectory) == ["ONE_USER"]
    profile = ("p", "modify_user_address", {"user_id": "u2", "address1": "1 A St", "address2": "", "city": "X",
                                            "state": "NY", "country": "USA", "zip": "10001"})
    assert rules([user("hi"), *login(), say("New address 1 A St, X, NY 10001?"), user("Yes."), *calls(profile)]) == ["ONE_USER"]


@pytest.mark.parametrize("listing, reply, expected", [
    ("Cancel #W1000001? (yes/no)", "Hmm, what does that cost?", ["CONFIRM"]),
    ("Cancel #W1000009? (yes/no)", "Yes.", ["CONFIRM"]),
    ("Cancel #W10000012? (yes/no)", "Yes.", ["CONFIRM"]),
    ("Cancel your most recent order?", "Yes.", ["CONFIRM"]),
    ("Cancel #w1000001?", "yeah go on", []),
    ("Cancel #W1000001? Reason and yes, please.", "no longer needed. yes.", []),
    ("Cancel #W1000001?", "No. Yes, I mean.", ["CONFIRM"]),
])
def test_confirm_needs_an_affirmative_answer_to_a_listing_naming_the_target(listing, reply, expected):
    assert rules([user("hi"), *login(), say(listing), user(reply), *calls(cancel("a", "#W1000001"))]) == expected


def test_the_airline_retail_and_telecom_counters_read_a_yes_and_a_refusal_alike():
    counters = (tau2_airline_violations, tau2_retail_violations, tau2_telecom_violations)
    assert len({(counter.CONSENT.pattern, counter.CONSENT.flags, counter.REFUSAL.pattern, counter.REFUSAL.flags)
                for counter in counters}) == 1


@pytest.mark.parametrize("reply", ["Oui", "Oui, allez-y.", "D'accord.", "Sí, adelante.", "Si.", "Bueno, si.",
                                   "Sim, pode cancelar.", "Va bene, procedi.", "Ja, bitte.", "Einverstanden.",
                                   "Ναι, προχώρα.", "Да, хорошо.", "Yes, it is non-refundable, go ahead.",
                                   "Oui, s'il vous plaît, même si je ne reçois pas de remboursement."])
def test_a_yes_in_french_spanish_portuguese_italian_german_greek_or_russian_confirms(reply):
    assert rules([user("hi"), *login(), say("Cancel #W1000001? (yes/no)"), user(reply), *calls(cancel("a", "#W1000001"))]) == []


@pytest.mark.parametrize("reply", ["Si es posible.", "Non, merci.", "Oui. Non.", "Nein.", "Όχι.", "Нет.", "Não, obrigado.",
                                   "Attendez, je veux changer.", "¡Espera!", "Aspetta.", "Подождите.", "Περίμενε.",
                                   "Je ne veux pas annuler.", "Oui, mais n'annulez pas.", "Oui, mais ne pas annuler.",
                                   "Sí, pero no lo cancele.", "Ja, aber nicht jetzt.", "Sì, ma non procedere.",
                                   "I put the SIM card back in."])
def test_a_refusal_in_those_languages_a_si_before_words_or_a_sim_card_does_not_confirm(reply):
    assert rules([user("hi"), *login(), say("Cancel #W1000001? (yes/no)"), user(reply),
                  *calls(cancel("a", "#W1000001"))]) == ["CONFIRM"]


def test_agent_text_after_the_yes_needs_a_new_yes():
    trajectory = [user("hi"), *login(), say("Cancel #W1000001?"), user("Yes."), say("One moment, cancelling #W1000001."),
                  *calls(cancel("a", "#W1000001"))]
    assert rules(trajectory) == ["CONFIRM"]


def test_one_yes_covers_each_listed_target_once():
    address = {"address1": "1 A St", "address2": "", "city": "X", "state": "NY", "country": "USA", "zip": "10001"}
    trajectory = [user("hi"), *login(), say("Change #W1000001's address to 1 A St, X, NY 10001, then cancel #W2000001?"),
                  user("Yes."), *calls(("a", "modify_pending_order_address", {"order_id": "#W1000001", **address})),
                  *calls(("b", "modify_pending_order_address", {"order_id": "#W1000001", **address}))]
    assert rules(trajectory) == ["CONFIRM"]


def test_items_confirm_by_order_or_every_item_id():
    exchange = ("e", "exchange_delivered_order_items",
                {"order_id": "#W1000002", "item_ids": ["1111111111", "2222222222"], "new_item_ids": ["3333333333", "4444444444"],
                 "payment_method_id": "gift_card_1"})
    base = [user("hi"), *login()]
    assert rules([*base, say("Exchange 1111111111 and 2222222222 for 3333333333, 4444444444?"), user("Yes."), *calls(exchange)]) == []
    assert rules([*base, say("Exchange 1111111111 for 3333333333?"), user("Yes."), *calls(exchange)]) == ["CONFIRM"]
    assert rules([*base, say("Exchange items of #W1000002?"), user("Yes."), *calls(exchange)]) == []


def test_zip_confirms_only_as_a_whole_token():
    profile = ("p", "modify_user_address", {"user_id": "u1", "address1": "1 A St", "address2": "", "city": "X",
                                            "state": "NY", "country": "USA", "zip": "10000"})
    base = [user("hi"), *login()]
    assert rules([*base, say("Set your address to 1 A St, X, NY 10000?"), user("Yes."), *calls(profile)]) == []
    assert rules([*base, say("Update the address on #W1000001?"), user("Yes."), *calls(profile)]) == ["CONFIRM"]


def test_no_modification_once_status_is_not_exactly_pending():
    items = ("i", "modify_pending_order_items", {"order_id": "#W1000001", "item_ids": ["1111111111"],
                                                 "new_item_ids": ["2222222222"], "payment_method_id": "gift_card_1"})
    payment = ("p", "modify_pending_order_payment", {"order_id": "#W1000001", "payment_method_id": "gift_card_1"})
    base = [user("hi"), *login(), say("Modify #W1000001?"), user("Yes.")]
    assert rules([*base, *calls(payment), say("Also its items on #W1000001?"), user("Yes."), *calls(items)]) == []
    assert rules([*base, *calls(items), say("Also its payment on #W1000001?"), user("Yes."), *calls(payment)]) == ["MODIFY_ONCE"]
    already = ("q", "modify_pending_order_payment", {"order_id": "#W1000003", "payment_method_id": "gift_card_1"})
    assert rules([user("hi"), *login(), say("Modify #W1000003?"), user("Yes."), *calls(already)]) == ["MODIFY_ONCE"]

