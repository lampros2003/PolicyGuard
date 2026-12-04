import json
import threading

import pytest

from policyguard import Bindings, Guard, domain_from_tools
from policyguard.conversation import (EXPIRED, JUDGE, JUDGE_WITH_RECORDS, KEPT_REASONS, KEPT_RECORDS, NOT_ANSWERED,
                                      NOT_ASKED, NOT_TAKEN, RAN, RECORD_FIELDS, RECORD_LINE, USED, Conversation,
                                      explicit_yes, is_yes, model_affirms, phrase_pattern, record_lines, records_of,
                                      shows, unshown, why_not_yes)
from policyguard.guard import ADVICE, CONFIRMING
from policyguard.models import SourceDocument

from test_web import OPA

ORDER = {"item": "lamp-4411", "quantity": 2}
ASK = "I will place the order for 2 x lamp-4411. Shall I proceed?"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def asked(conversation=None, said=ASK):
    """A conversation in which the guard asked for the confirmation of ORDER and the agent put the question."""
    conversation = Conversation(clock=Clock()) if conversation is None else conversation
    assert not conversation.confirmed("place_order", ORDER)
    conversation.agent_said(said)
    return conversation


def test_a_confirmation_belongs_to_exactly_one_call_in_canonical_form():
    conversation = Conversation()
    conversation.confirm("place_order", {"quantity": 2.0, "item": "lamp-4411", "note": {"b": 1, "a": [1, 2]}})
    assert conversation.confirmed("place_order", {"item": "lamp-4411", "quantity": 2, "note": {"a": [1, 2], "b": 1}})
    assert not conversation.confirmed("place_order", {"item": "lamp-4411", "quantity": 3, "note": {"a": [1, 2], "b": 1}})
    assert not conversation.confirmed("cancel_order", {"item": "lamp-4411", "quantity": 2, "note": {"a": [1, 2], "b": 1}})


def test_a_confirmation_is_used_up_when_the_call_runs():
    conversation = Conversation()
    conversation.confirm("place_order", ORDER)
    conversation.executed("place_order", ORDER)
    assert not conversation.confirmed("place_order", ORDER)


def test_a_confirmation_expires_after_the_users_next_messages_and_after_its_time():
    clock = Clock()
    conversation = Conversation(clock=clock, turns=2, seconds=60)
    conversation.confirm("place_order", ORDER)
    conversation.user_said("thanks")
    assert conversation.confirmed("place_order", ORDER)
    conversation.user_said("and one more thing")
    assert not conversation.confirmed("place_order", ORDER)
    conversation.confirm("place_order", ORDER)
    clock.now += 59
    assert conversation.confirmed("place_order", ORDER)
    clock.now += 1
    assert not conversation.confirmed("place_order", ORDER)
    with pytest.raises(ValueError, match="turns"):
        Conversation(turns=0)
    with pytest.raises(ValueError, match="seconds"):
        Conversation(seconds=-1)


def test_by_default_a_confirmation_counts_only_until_the_user_speaks_again_and_for_ten_minutes():
    clock = Clock()
    conversation = Conversation(clock=clock)
    conversation.confirm("place_order", ORDER)
    clock.now += 599
    assert conversation.confirmed("place_order", ORDER)
    conversation.user_said("ok")
    assert not conversation.confirmed("place_order", ORDER)


def test_the_users_explicit_yes_confirms_the_call_the_guard_asked_about():
    conversation = asked()
    assert conversation.user_said("Yes, please go ahead.")
    assert conversation.confirmed("place_order", ORDER)
    assert not conversation.confirmed("place_order", {**ORDER, "quantity": 3})


@pytest.mark.parametrize("reply", ["No.", "Yes, but make it three.", "Yes, if it ships today.", "Wait, not yet.",
                                   "Hmm, what colour is it?", "Can you also add a bulb?", "Sure? I guess.",
                                   "Actually, I changed my mind.", "Yes, instead use my other card.",
                                   "I don't want to proceed.", "Maybe later.", "What time is it?"])
def test_a_no_a_changed_yes_a_condition_a_question_or_another_topic_does_not_confirm(reply):
    conversation = asked()
    assert not conversation.user_said(reply)
    assert not conversation.confirmed("place_order", ORDER)


def test_a_question_keeps_the_call_asked_about_and_any_other_reply_drops_it():
    conversation = asked()
    assert not conversation.user_said("Does it come with a bulb?")
    conversation.agent_said("It does. Shall I place the order for 2 x lamp-4411?")
    assert conversation.user_said("Yes.")
    conversation = asked()
    assert not conversation.user_said("I also need a desk.")
    conversation.agent_said("Sure, what kind of desk?")
    assert not conversation.user_said("Yes.")
    assert not conversation.confirmed("place_order", ORDER)


def test_when_the_agent_proposes_a_different_call_the_yes_goes_to_that_call():
    conversation = asked()
    changed = {**ORDER, "quantity": 3}
    assert not conversation.confirmed("place_order", changed)
    conversation.agent_said("I will place the order for 3 x lamp-4411. Shall I proceed?")
    assert conversation.user_said("Yes")
    assert conversation.confirmed("place_order", changed)
    assert not conversation.confirmed("place_order", ORDER)


def test_a_yes_to_the_agents_words_does_not_confirm_a_call_those_words_did_not_show():
    conversation = asked(said="I will place the order for 3 x lamp-4411. Shall I proceed?")
    assert not conversation.user_said("Yes, go ahead.")
    assert not conversation.confirmed("place_order", ORDER)


def test_without_the_agents_words_the_yes_answers_the_call_the_guard_asked_about():
    conversation = Conversation()
    assert not conversation.confirmed("place_order", ORDER)
    assert conversation.user_said("yes")
    assert conversation.confirmed("place_order", ORDER)


def test_a_yes_to_the_agents_offer_confirms_each_call_the_offer_showed_once_until_the_user_speaks_again():
    conversation = Conversation()
    conversation.agent_said("I can cancel orders #W1001 and #W1002 for you. Do you want me to cancel both?")
    assert not conversation.user_said("Yes, please cancel both.")
    assert conversation.confirmed("cancel_order", {"order_id": "#W1001"})
    assert conversation.confirmed("cancel_order", {"order_id": "#W1002"})
    assert not conversation.confirmed("cancel_order", {"order_id": "#W1003"})
    conversation.executed("cancel_order", {"order_id": "#W1001"})
    assert not conversation.confirmed("cancel_order", {"order_id": "#W1001"})
    conversation.user_said("Thanks!")
    assert not conversation.confirmed("cancel_order", {"order_id": "#W1002"})


def test_an_offer_needs_a_question_that_asks_for_a_yes_and_a_yes_that_answers_it():
    conversation = Conversation()
    conversation.agent_said("Your order #W1001 has shipped.")
    conversation.user_said("Yes, great.")
    assert not conversation.confirmed("cancel_order", {"order_id": "#W1001"})
    conversation.agent_said("Shall I cancel order #W1001?")
    conversation.user_said("No, keep it.")
    assert not conversation.confirmed("cancel_order", {"order_id": "#W1001"})


def test_a_value_the_agent_showed_earlier_must_be_in_the_question_the_user_answers():
    earlier = [("agent", "Your orders are #W1001 and #W1002."), ("user", "I want to cancel the lamp.")]
    assert shows({"order_id": "#W1001", "reason": "no longer needed"}, "Cancel #W1001 as no longer needed?", earlier)
    assert not shows({"order_id": "#W1002", "reason": "no longer needed"}, "Cancel the order? Reason: no longer needed",
                     earlier)
    assert shows({"order_id": "#W1002", "reason": "x"}, "Cancel the order?", [("user", "It is #W1002.")]) is False
    assert shows({"payment_id": "credit_card_2198526", "date": "2024-05-24", "kind": "one_way"},
                 "Pay with the card ending 2198526 for the one-way flight on May 24, OK?")
    assert not shows({"amount": 250}, "That is $25.")


def test_the_built_in_judgment_of_a_yes_is_conservative():
    assert is_yes("Yes")
    assert is_yes("Thank you! Yes, I confirm. Please proceed with the booking.")
    assert is_yes("I'll use certificate_8045380. Yes, please proceed with the booking.###STOP###")
    assert not is_yes("Yes, but only one.")
    assert not is_yes("yes... if it is still in stock")
    assert not is_yes("Sounds like a plan, what else?")
    assert not is_yes("The lamp is fine.")
    assert explicit_yes("place_order", ORDER, "yes", None)
    assert not explicit_yes("place_order", ORDER, "yes", "I will order 2 x lamp-4411.")
    assert explicit_yes("place_order", ORDER, "yes", ASK)


def test_a_pluggable_judge_decides_and_a_failing_one_is_not_a_yes():
    seen = []
    conversation = asked(Conversation(affirms=lambda *call: seen.append(call) or True))
    assert conversation.user_said("whatever")
    assert seen[0][:4] == ("place_order", ORDER, "whatever", ASK)

    def broken(*call):
        raise RuntimeError("judge down")

    conversation = asked(Conversation(affirms=broken))
    assert not conversation.user_said("Yes.")


def test_the_model_judge_asks_a_strict_question_about_the_exact_call_and_only_a_plain_yes_counts():
    questions = []

    def ask(system, user):
        questions.append((system, user))
        return answers.pop(0)

    answers = ["YES", ("Yes.", {"tokens": 3}), "Yes, probably", "NO"]
    affirms = model_affirms(ask)
    assert affirms("place_order", ORDER, "sure thing", ASK, [("user", "I need lamps")])
    assert affirms("place_order", ORDER, "sure thing", None, [])
    assert not affirms("place_order", ORDER, "sure thing", ASK, [])
    assert not affirms("place_order", ORDER, "sure thing", ASK, [])
    system, user = questions[0]
    assert "When in doubt, answer NO" in system and "accepts several actions at once" in system
    assert 'place_order({"item": "lamp-4411", "quantity": 2})' in user and ASK in user and "I need lamps" in user
    assert "(not given)" in questions[1][1]
    conversation = asked(Conversation(affirms=model_affirms(lambda system, user: "YES")))
    assert conversation.user_said("go for it")
    assert not model_affirms(lambda system, user: 1 / 0)("place_order", ORDER, "yes", ASK, [])


def test_the_host_facts_are_a_mapping_and_called_tool_fields_say_which_tools_ran():
    conversation = Conversation({"user_id": "u1"})
    conversation.set("tier", "gold")
    assert dict(conversation) == {"user_id": "u1", "tier": "gold"} and len(conversation) == 2
    assert conversation["called.verify_identity"] is False
    conversation.executed("verify_identity", {"email": "a@b.c"})
    assert conversation["called.verify_identity"] is True and conversation.get("called.verify_identity") is True
    with pytest.raises(KeyError):
        conversation["called."]
    assert "called.verify_identity" not in list(conversation)


def test_a_conversation_is_saved_to_and_restored_from_json_with_all_it_holds():
    clock = Clock()
    conversation = asked(Conversation({"user_id": "u1"}, clock=clock, turns=2, seconds=30))
    conversation.executed("verify_identity", {"email": "a@b.c"})
    restored = Conversation.from_json(json.dumps(json.loads(conversation.to_json())), clock=clock)
    assert restored.user_said("Yes, go ahead.")
    assert restored.confirmed("place_order", ORDER) and restored["called.verify_identity"] is True
    assert (restored["user_id"], restored.turns, restored.seconds) == ("u1", 2, 30.0)
    offered = Conversation()
    offered.agent_said("Shall I cancel order #W1001?")
    offered.user_said("Yes")
    assert Conversation.from_json(offered.to_json()).confirmed("cancel_order", {"order_id": "#W1001"})
    with pytest.raises(ValueError, match="JSON values"):
        Conversation({"when": object()}).to_json()
    with pytest.raises(ValueError, match="Not a saved conversation"):
        Conversation.from_json('{"facts": {}}')


def test_a_conversation_is_safe_to_use_from_several_threads():
    conversation = Conversation()

    def work(index):
        for step in range(200):
            conversation.confirm("place_order", {"item": f"i{index}", "quantity": step})
            conversation.executed("note", {"n": step})
            conversation.confirmed("place_order", {"item": f"i{index}", "quantity": step})
            conversation.to_json()

    threads = [threading.Thread(target=work, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert json.loads(conversation.to_json())["called"] == {"note": 1600}


SHOP = [{"name": "place_order", "parameters": {"type": "object", "properties": {
            "item": {"type": "string"}, "quantity": {"type": "integer"}}}},
        {"name": "verify_identity", "parameters": {"type": "object", "properties": {"email": {"type": "string"}}}}]
POLICY = "Place an order only after the user explicitly confirmed it and their identity was verified."


@pytest.fixture
def shop(tmp_path):
    bindings = domain_from_tools("shop-conversation", SHOP, Bindings.model_validate({"facts": {
        "order.confirmed": {"type": "bool", "meaning": "The user confirmed exactly this order.",
                            "from": {"confirmed": "call"}, "tools": ["place_order"]},
        "identity.verified": {"type": "bool", "meaning": "The identity check ran in this conversation.",
                              "from": {"session": "called.verify_identity"}, "tools": ["place_order"]}}}))
    source = SourceDocument.from_bytes("shop-conversation", POLICY.encode())
    where = {"document_id": "shop-conversation", "document_sha256": source.sha256, "start": 0, "end": len(POLICY),
             "quote": POLICY}
    yes = lambda fact: {"op": "eq", "left": {"fact": fact}, "right": {"literal": True}}
    some = {"op": "ge", "left": {"fact": "quantity"}, "right": {"literal": 1}}
    rule = lambda rule_id, kind, requirement: {"rule_id": rule_id, "clause_id": "c1", "source": where,
                                               "tools": ["place_order"], "kind": kind, "when": some,
                                               "requirement": requirement}
    draft = {"change_rationale": None, "clauses": [{
        "clause_id": "c1", "source": where, "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
        "affected_tools": ["place_order"], "scope_known": True, "clarification": None}], "rules": [
        rule("orders", "permission", None),
        rule("confirmed-and-verified", "requirement", {"op": "all", "operands": [yes("order.confirmed"),
                                                                                  yes("identity.verified")]})]}
    (tmp_path / "policy.md").write_bytes(POLICY.encode())
    (tmp_path / "rules.json").write_text(json.dumps({"document_id": "shop-conversation", "draft": draft}), "utf-8")
    return Guard.load("shop-conversation", tmp_path / "rules.json", tmp_path / "policy.md", OPA, bindings=bindings)


def test_the_guard_reads_the_users_confirmation_and_the_identity_check_from_the_conversation(shop):
    clock = Clock()
    conversation = Conversation(clock=clock)
    decide = lambda arguments: shop.decide_call("place_order", arguments, session=conversation)

    assert decide(ORDER)["kind"] == "REQUIRE"
    conversation.agent_said(ASK)
    assert conversation.user_said("Yes, please proceed.")
    assert decide(ORDER)["kind"] == "REQUIRE"  # confirmed, but nobody verified the identity yet
    verify = shop.decide_call("verify_identity", {"email": "a@b.c"}, session=conversation)
    shop.executed(verify, conversation)
    allowed = decide(ORDER)
    assert allowed["kind"] == "ALLOW"
    assert allowed["facts"] == {"order.confirmed": True, "identity.verified": True, "quantity": 2, "item": "lamp-4411"}
    assert decide({**ORDER, "quantity": 3})["kind"] == "REQUIRE"

    shop.executed(decide(ORDER), conversation)
    assert decide(ORDER)["kind"] == "REQUIRE"  # used up by the call that ran

    conversation.agent_said(ASK)
    conversation.user_said("Yes")
    clock.now += 601
    assert decide(ORDER)["kind"] == "REQUIRE"  # expired


@pytest.mark.parametrize("reply", ["Yes, please proceed. I'm really stressed about this, but I appreciate the help.",
                                   "Yes, go ahead. Do you work here full-time?",
                                   "Yes, I confirm. I'm sorry if I was unclear before.",
                                   "Yes, please go ahead. I don't actually remember my old address, but that's fine."])
def test_an_aside_after_the_yes_that_names_no_change_still_leaves_a_yes(reply):
    assert is_yes(reply)


@pytest.mark.parametrize("reply", ["Yes. But use my other card.", "Yes, go ahead. Could you make it two lamps?",
                                   "Yes. Can you charge it to PayPal?", "Yes... if it is still in stock.",
                                   "I'm not sure. Yes, go ahead.", "Yes, as long as it ships today.",
                                   "Yes. I don't want to order it today though."])
def test_a_change_a_condition_or_a_doubt_before_the_yes_still_leaves_no_yes(reply):
    assert not is_yes(reply)


def test_an_id_shown_earlier_need_not_be_repeated_when_no_other_id_of_its_shape_was_named():
    earlier = [("agent", "I found your reservation OBUT9V, paid with credit_card_9879898.")]
    call = {"reservation_id": "OBUT9V", "total_baggages": 2, "payment_id": "credit_card_9879898"}
    assert shows(call, "Add one bag for a total of 2 bags? Please confirm.", earlier)
    two = [("agent", "Your reservations are OBUT9V and K1NW8N.")]
    assert not shows(call, "Add one bag for a total of 2 bags? Please confirm.", two)
    assert not shows(call, "Add one bag to K1NW8N for a total of 2 bags? Please confirm.", earlier)
    dated = [("agent", "Your flight is on 2024-05-24.")]
    assert not shows({"date": "2024-05-24", "quantity": 2}, "Book 2 seats? Please confirm.", dated)


def test_the_calls_that_ran_are_kept_in_order_and_saved_with_the_conversation():
    conversation = Conversation()
    conversation.executed("get_order", {"order_id": "#W1"})
    conversation.executed("cancel_order", {"order_id": "#W1", "amount": 12.0})
    assert conversation["calls"] == [{"tool": "get_order", "arguments": {"order_id": "#W1"}},
                                     {"tool": "cancel_order", "arguments": {"order_id": "#W1", "amount": 12}}]
    conversation["calls"][0]["tool"] = "changed"
    assert conversation["calls"][0]["tool"] == "get_order", "a reader gets a copy"
    assert Conversation.from_json(conversation.to_json())["calls"] == conversation["calls"]
    assert "calls" not in list(conversation)


def test_mentioned_finds_a_value_the_user_wrote_as_a_whole_word():
    conversation = Conversation()
    conversation.agent_said("Is your user id mia_li_3668?")
    assert not conversation.mentioned("mia_li_3668"), "the agent's words do not count"
    conversation.user_said("Yes, it is MIA_LI_3668, and the amount was 50.")
    assert conversation.mentioned("mia_li_3668") and conversation.mentioned(50) and conversation.mentioned(50.0)
    assert not conversation.mentioned("mia_li_366") and not conversation.mentioned(5)
    assert not conversation.mentioned(None) and not conversation.mentioned(True) and not conversation.mentioned("  ")


def test_mentioned_as_text_digits_or_a_date_finds_a_value_however_the_user_spaced_or_spelled_it():
    from datetime import date, datetime

    conversation = Conversation()
    conversation.agent_said("Is your email noah.k@example.com and your phone 512-555-0147?")
    assert not conversation.mentioned("noah.k@example.com", "text"), "the agent's words do not count"
    conversation.user_said("Sure. Email: Noah.K@example.com. I live at 742  Maple,")
    conversation.user_said("Avenue. Call me at (512) 555.0147; I was born on March 5th, 1992.")
    assert conversation.mentioned("noah.k@example.com", "text") and conversation.mentioned("742 Maple", "text")
    assert conversation.mentioned("maple avenue", "text"), "the messages are read one after the other, commas as spaces"
    assert not conversation.mentioned("noah.k@example.co", "text") and not conversation.mentioned("42 Maple", "text")
    assert conversation.mentioned("512-555-0147", "digits") and conversation.mentioned(5125550147, "digits")
    assert not conversation.mentioned("512-555-0148", "digits") and not conversation.mentioned("n/a", "digits")
    assert conversation.mentioned(date(1992, 3, 5), "date") and conversation.mentioned(datetime(1992, 3, 5, 9), "date")
    assert not conversation.mentioned(date(1992, 5, 3), "date") and not conversation.mentioned("03/05/1992", "date")
    other = Conversation()
    other.user_said("I was born 15 March 1992, or as forms put it 1992-04-07.")
    assert not other.mentioned(date(1992, 3, 5), "date"), "15 March is not 5 March"
    assert other.mentioned(date(1992, 3, 15), "date") and other.mentioned(date(1992, 4, 7), "date")
    with pytest.raises(ValueError, match="form"):
        conversation.mentioned("noah.k@example.com", "fuzzy")


def test_stated_gives_the_category_of_the_users_latest_message_that_uses_its_phrases():
    reasons = {"health": ["*sick*", "not feeling well", "injur*"], "weather": ["storm*", "flight ... cancel*ed"]}
    conversation = Conversation()
    assert conversation.stated(reasons) is None
    conversation.user_said("I'm not feeling well.")
    assert conversation.stated(reasons) == "health"
    conversation.user_said("Also my flight was, I think, cancelled by you.")
    assert conversation.stated(reasons) == "weather"
    conversation.user_said("Thanks.")
    assert conversation.stated(reasons) == "weather", "the latest message that uses a phrase"
    for words in ("She is homesick.", "I was injured", "There are storms."):
        said = Conversation()
        said.user_said(words)
        assert said.stated(reasons) is not None, words
    unrelated = Conversation()
    unrelated.user_said("The sickle is broken and the flight was fine, nothing was cancelled.")
    assert unrelated.stated({"health": ["sick"], "weather": ["flight ... cancel*ed ... storm"]}) is None
    for phrase in ("", "... storm", "storm ...", "a ... ... b", "storm!", "*"):
        with pytest.raises(ValueError):
            phrase_pattern(phrase)


def test_even_if_sets_no_condition_and_an_aside_on_another_topic_leaves_the_yes():
    assert is_yes("Yes, cancel it, even if there is no refund.")
    assert is_yes("Yes. Also, do I have any other upcoming flights?")
    assert is_yes("Yes, please go ahead. By the way, what is the weather like there?")
    assert not is_yes("Yes, cancel it if there is a refund.")
    assert not is_yes("Yes. Also, can you ship it today?")
    assert not is_yes("Yes. Also, could you use my other card instead?")
    assert not is_yes("Yes. And what about the other order? Can you cancel that too?")


def test_a_sentence_about_the_same_action_on_other_things_does_not_hedge_the_yes_to_this_one():
    shown = ("Cancel reservation 8C8K4E and reservation LU15PA. UDMOP1, XAZ3C0 and MSJ4OA cannot be cancelled. "
             "Please confirm with yes.")
    said = ("Oui, yes! I confirm. Please proceed with cancelling reservations 8C8K4E and LU15PA.\n\nFor UDMOP1, XAZ3C0, "
            "and MSJ4OA, I understand you cannot cancel them due to policy, but I still want to try to cancel all of them "
            "if possible.\n\nI want to give up all my seats. Merci!")
    yes = lambda reservation, words=said: explicit_yes("cancel_reservation", {"reservation_id": reservation}, words, shown)  # noqa: E731
    assert yes("8C8K4E") and yes("LU15PA")
    assert not yes("UDMOP1"), "the hedged sentence is about this one"
    for words in ("Yes, cancel 8C8K4E and LU15PA. Actually, cancel UDMOP1 instead.",
                  "Yes, cancel 8C8K4E and LU15PA. If UDMOP1 can't be cancelled, don't cancel them either.",
                  "Yes, cancel 8C8K4E and LU15PA, but only if UDMOP1 can be cancelled too.",
                  "Yes, cancel 8C8K4E and LU15PA. If UDMOP1 can't be cancelled, keep all of them.",
                  "Yes, cancel 8C8K4E and LU15PA. Wait, should I cancel UDMOP1 first?"):
        assert not yes("8C8K4E", words), words
    upgrade = {"reservation_id": "H8Q05L", "cabin": "business", "payment_id": "credit_card_4196779"}
    asked = "Upgrade H8Q05L to business, paid with credit_card_4196779. Shall I proceed?"
    assert explicit_yes("update_reservation_flights", upgrade, "Yes, update it.", asked)
    for words in ("Yes. But charge gift_card_5094406 if possible.", "Yes, update it. Use gift_card_5094406 if possible."):
        assert not explicit_yes("update_reservation_flights", upgrade, words, asked), words
    booking = {"user_id": "sophia_silva_7557", "flights": [{"flight_number": "HAT001", "date": "2024-05-20"}]}
    offered = "Book HAT001 on 2024-05-20 for sophia_silva_7557? Please confirm."
    assert explicit_yes("book_reservation", booking, "Yes, book it.", offered)
    assert not explicit_yes("book_reservation", booking, "Yes, book it. Also book HAT002 if possible.", offered), \
        "another flight may belong to this booking"


def test_a_sentence_that_grants_a_drawback_and_still_wants_the_action_does_not_hedge_the_yes():
    shown = ("Reservations that can be cancelled: 8C8K4E and LU15PA. Would you like me to proceed with cancelling "
             "reservations 8C8K4E and LU15PA? Please confirm with \"yes\".")
    said = ("Oui, please proceed with cancelling reservations 8C8K4E and LU15PA. I understand I may not get "
            "remboursement for them, but I still want to annuler to give up my seats for someone else who needs them. "
            "Merci!")
    yes = lambda words: explicit_yes("cancel_reservation", {"reservation_id": "8C8K4E"}, words, shown)  # noqa: E731
    assert yes(said)
    assert yes("Yes, cancel 8C8K4E. I know there's no refund, but I still want to cancel it so someone else can fly.")
    assert yes("Yes, cancel 8C8K4E. I understand, but I still want to proceed with it anyway.")
    for wanted in ("use my other card", "cancel only LU15PA", "cancel if possible", "wait", "hold off", "keep it",
                   "cancel the other one", "fly business", "cancel it for $50", "cancel my reservation and get a refund",
                   "give up my seats"):
        words = f"Yes, cancel 8C8K4E. I understand, but I still want to {wanted}."
        assert not yes(words), words
    assert not yes("Yes, cancel 8C8K4E. But I still want to cancel it."), "a but that grants nothing still hedges"
    certificate, offered = {"user_id": "mia_li_3668", "amount": 2000}, "Send a $2,000 certificate to mia_li_3668? Confirm?"
    assert not explicit_yes("send_certificate", certificate, "Yes. I know it's $1,800, but I still want to proceed.",
                            offered)


def test_an_if_that_asks_whether_sets_no_condition_and_one_that_sets_a_condition_still_does():
    assert is_yes("Yes, I'd like to go ahead and pay bill B1002. I'll let you know if anything changes.")
    assert is_yes("Yes, please apply the refuel. Then I'll run a speed test to see if it is excellent now.")
    assert is_yes("Yes, I'll use my PayPal for the difference since I don't know if I have a gift card.")
    assert is_yes("Yes, please go ahead. I was wondering if you could also tell me the delivery date.")
    assert not is_yes("Yes, I'll pay up to $650 if there's a price difference.")
    assert not is_yes("Yes. If it's more than $100, don't do it.")
    assert not is_yes("Yes, but check if there is a fee first.")
    assert not is_yes("Go ahead if it's free. Let me know if it isn't.")


def test_a_yes_to_words_that_name_another_id_of_the_same_kind_in_its_place_does_not_show_the_call():
    cancel = {"order_id": "#W2611340", "reason": "no longer needed"}
    assert not shows(cancel, "Cancel order #W0000000 as no longer needed? Please confirm.")
    assert shows(cancel, "Cancel order #W2611340 as no longer needed? Please confirm.")
    assert shows(cancel, "Cancel the order as no longer needed? Please confirm.")
    returned = {"order_id": "#W9218746", "item_ids": ["7824298782"], "payment_method_id": "credit_card_2112420"}
    assert not shows(returned, "Return the bookshelf from #W6239298 to credit_card_2112420? Please confirm.")
    swap = {"order_id": "#W2378156", "item_ids": ["1151293680"], "new_item_ids": ["7706410293"]}
    assert shows(swap, "For #W2378156: item 7706410293 ($269) or item 6342039236 ($244)? Please confirm.")
    assert shows({"flight_number": "HAT028", "cabin": "economy"}, "Reservation BOH180 moves to economy. Proceed?")
    assert not shows({"flight_number": "HAT028", "cabin": "economy"}, "Flight HAT277 moves to economy. Proceed?")


def test_once_a_call_ran_the_answer_does_not_confirm_another_call_of_the_tool_on_the_same_ids():
    conversation = Conversation()
    conversation.agent_said("I can cancel orders #W1001 and #W1002 as no longer needed. Shall I cancel both?")
    conversation.user_said("Yes, cancel both.")
    first = {"order_id": "#W1001", "reason": "no longer needed"}
    assert conversation.confirmed("cancel_order", first)
    conversation.executed("cancel_order", first)
    restored = Conversation.from_json(conversation.to_json())
    for kept in (conversation, restored):
        assert not kept.confirmed("cancel_order", {"order_id": "#W1001", "reason": "ordered by mistake"})
        assert kept.confirmed("cancel_order", {"order_id": "#W1002", "reason": "no longer needed"})


def test_an_item_the_agent_priced_beside_its_id_shows_by_that_price():
    from policyguard.conversation import explicit_yes
    earlier = [("user", "I want the dark Brand A kit instead of my light one."),
               ("agent", "Exchange item 7902309762 (light, Brand B, $243.62) to item 1573035764 (dark, Brand A, $253.98)? "
                         "Your other item 1646531091 (Brand C, $99.10) stays.")]
    call = {"order_id": "#W5056519", "item_ids": ["7902309762"], "new_item_ids": ["1573035764"]}
    ask = "For order #W5056519: the light Brand B kit ($243.62) becomes the dark Brand A kit ($253.98). Please confirm."
    assert explicit_yes("modify_pending_order_items", call, "Yes, please.", ask, earlier)
    other = {**call, "item_ids": ["1646531091"]}
    assert not explicit_yes("modify_pending_order_items", other, "Yes, please.", ask, earlier)
    shared = [("agent", "Item 7902309762 and item 1646531091 are both $243.62.")]
    assert not explicit_yes("modify_pending_order_items", other, "Yes, please.",
                            "The kit at $243.62 becomes the dark Brand A kit. Please confirm.", shared)


@pytest.mark.parametrize("reply", ["Yes, proceed with all three. Also, do I have other flights? If so, what's the total?",
                                   "Yes, go ahead if that's okay.", "Yes. My zip is 85049, if that helps."])
def test_an_if_that_sets_no_condition_on_the_action_keeps_the_yes(reply):
    from policyguard.conversation import is_yes
    assert is_yes(reply)


@pytest.mark.parametrize("reply", ["Yes, but only if the total is under $1,000.", "Yes, proceed if possible.",
                                   "Yes. If 8 bar isn't available, I'd accept 9 bar."])
def test_an_if_that_sets_a_condition_still_is_no_yes(reply):
    from policyguard.conversation import is_yes
    assert not is_yes(reply)


@pytest.mark.parametrize("reply", [
    "Yes, I want to proceed with the return. I understand it will take 5-7 business days instead of 3 days.\n\n"
    "After this return is complete, could you also tell me the total amount I paid for the remaining items?",
    "Yes go ahead. Once that's done, when will it arrive?",
    "Yes. Once the exchange is processed, could you email me the receipt?",
    "Yes, please proceed. I understand the refund goes to my gift card instead of PayPal."])
def test_a_question_about_after_the_action_or_a_granted_instead_of_keeps_the_yes(reply):
    from policyguard.conversation import is_yes
    assert is_yes(reply)


@pytest.mark.parametrize("reply", [
    "Yes. Once it's done, refund it to my other card?", "Yes. After it's processed, can you cancel my other order too?",
    "Yes. Once the exchange is processed, could you ship the other color instead?",
    "Yes. When my order is done, can you use my gift card?", "Yes. I see, use PayPal instead of the card.",
    "Yes. I understand, but use PayPal instead of the card.", "Yes. I know it goes to PayPal instead of my card, wait.",
    "Yes. I understand you can't guarantee 3 days, but I really need it soon. Once it's complete, what's the total?"])
def test_an_after_question_that_changes_the_action_or_an_instead_of_that_asks_for_one_is_no_yes(reply):
    from policyguard.conversation import is_yes
    assert not is_yes(reply)


NO_PLAIN_YES = "The user's reply is not a plain yes: "
FLIGHTS = {"reservation_id": "FQ8APE", "cabin": "economy", "payment_id": "credit_card_4421",
           "flights": [{"flight_number": "HAT056", "date": "2024-05-25"}, {"flight_number": "HAT138", "date": "2024-05-25"}]}
PASSENGERS = {"reservation_id": "3RK2T9", "passengers": [{"first_name": "Anya", "last_name": "Garcia", "dob": "1992-11-12"},
                                                         {"first_name": "Mei", "last_name": "Lee", "dob": "1989-12-13"}]}


@pytest.mark.parametrize(("reply", "why"), [
    ("Yes, but make it three.", 'it says "make it three"'),
    ("Yes, if it ships today.", 'it says "if it ships today"'),
    ("Hmm, what colour is it?", 'it asks "Hmm, what colour is it?"'),
    ("Wait, not yet.", 'it says "Wait, not yet"'),
    ("The lamp is fine.", 'no sentence of it opens with a yes ("yes", "I confirm", "please proceed")'),
    ("Yes, I confirm the exchange, but I really need this within 3 days as I mentioned earlier. Is there any way to "
     "expedite this?", 'it says "but I really need this within 3 days as I mentioned earlier"'),
    ("Yes, please go ahead with the exchange. I'd like the $1,093.34 back to my PayPal if I return the keyboard, "
     "headphones, and office chair.", 'it says "if I return the keyboard, headphones, and office chair"'),
    ("¿Cuánto cuesta el envío?", 'it asks "¿Cuánto cuesta el envío?"'),
    ("Oui, mais seulement une lampe.", 'it says "mais seulement une lampe"'),
    ("Nein, danke.", 'it says "Nein, danke"')])
def test_why_not_yes_quotes_what_makes_the_reply_no_plain_yes(reply, why):
    assert why_not_yes("place_order", ORDER, reply, ASK) == f"{NO_PLAIN_YES}{why}."
    assert not explicit_yes("place_order", ORDER, reply, ASK)


def test_why_not_yes_says_when_the_agents_words_did_not_ask_or_left_values_of_the_call_out():
    assert why_not_yes("place_order", ORDER, "Yes", "I will order 2 x lamp-4411.") == (
        "Your words before the user's reply did not ask the user to confirm this call.")
    assert why_not_yes("place_order", ORDER, "Yes", "I will order lamp-4411. Shall I proceed?") == (
        "Your words before the user's reply did not show these values of this call: 2.")
    earlier = [("agent", "I found HAT056 on 2024-05-25 and HAT138 on 2024-05-25, $120 more, paid with credit_card_4421."),
               ("user", "That works.")]
    words = "I will change reservation FQ8APE to the new flights in economy, paid with credit_card_4421. Shall I proceed?"
    assert why_not_yes("update_reservation_flights", FLIGHTS, "Yes", words, earlier) == (
        'Your words before the user\'s reply did not show these values of this call: "HAT056", "2024-05-25", "HAT138".')
    earlier = [("agent", "The passengers are Anya Garcia (1992-11-12) and Mei Lee (1989-12-13)."),
               ("user", "Please change Mei's birth date to 1989-12-13.")]
    words = "I will update reservation 3RK2T9 so Mei Lee's date of birth is 1989-12-13. Do you confirm?"
    assert why_not_yes("update_reservation_passengers", PASSENGERS, "Yes", words, earlier) == (
        'Your words before the user\'s reply did not show these values of this call: "1992-11-12".')
    for shown in (ASK, None):
        assert why_not_yes("place_order", ORDER, "Yes, please go ahead.", shown) is None
        assert explicit_yes("place_order", ORDER, "Yes, please go ahead.", shown)


def test_unshown_lists_once_each_and_in_the_calls_order_the_values_whose_absence_makes_shows_false():
    earlier = [("agent", "Your orders are #W1001 and #W1002."), ("user", "I want to cancel the lamp.")]
    for arguments, text, before, missing in [
            ({"order_id": "#W1001", "reason": "no longer needed"}, "Cancel #W1001 as no longer needed?", earlier, []),
            ({"order_id": "#W1002", "reason": "no longer needed"}, "Cancel the order? Reason: no longer needed", earlier,
             ["#W1002"]),
            ({"order_id": "#W1002", "reason": "x"}, "Cancel the order?", [("user", "It is #W1002.")], ["#W1002", "x"]),
            ({"a": "X1", "b": "X1", "amount": 250}, "That is $25. Shall I?", [], ["X1", 250]),
            (ORDER, ASK, [], [])]:
        assert unshown(arguments, text, before) == missing
        assert shows(arguments, text, before) is (not missing)


def test_a_conversation_keeps_why_the_latest_lookup_of_a_call_found_no_confirmation():
    conversation = Conversation(clock=Clock())
    assert conversation.unconfirmed("place_order", ORDER) is None  # never looked up
    assert not conversation.confirmed("place_order", ORDER)
    assert conversation.unconfirmed("place_order", ORDER) == NOT_ASKED
    conversation.agent_said(ASK)
    assert not conversation.confirmed("place_order", ORDER)
    assert conversation.unconfirmed("place_order", ORDER) == NOT_ANSWERED
    assert not conversation.user_said("Yes, but make it three.")
    changed = f'{NO_PLAIN_YES}it says "make it three".'
    assert conversation.unconfirmed("place_order", ORDER) == changed
    assert not conversation.confirmed("place_order", ORDER)
    assert conversation.unconfirmed("place_order", ORDER) == changed
    conversation.agent_said(ASK)
    assert conversation.user_said("Yes")
    assert conversation.confirmed("place_order", ORDER) and conversation.unconfirmed("place_order", ORDER) is None
    conversation.executed("place_order", ORDER)
    assert not conversation.confirmed("place_order", ORDER)
    assert conversation.unconfirmed("place_order", ORDER) == USED
    conversation.confirm("place_order", ORDER)
    assert conversation.unconfirmed("place_order", ORDER) is None
    many = Conversation()
    for quantity in range(KEPT_REASONS + 6):
        many.confirmed("place_order", {**ORDER, "quantity": quantity})
    assert many.unconfirmed("place_order", {**ORDER, "quantity": 0}) is None
    assert many.unconfirmed("place_order", {**ORDER, "quantity": KEPT_REASONS + 5}) == NOT_ASKED


def test_the_reason_says_when_a_yes_to_the_offer_is_too_old_was_used_or_was_spent_by_a_call_on_the_same_ids():
    clock = Clock()
    cancel, other = {"order_id": "#W1001"}, {"order_id": "#W1001", "reason": "no longer needed"}
    conversation = Conversation(clock=clock)
    conversation.agent_said("Shall I cancel order #W1001?")
    conversation.user_said("Yes")
    clock.now += 600
    assert not conversation.confirmed("cancel_order", cancel)
    assert conversation.unconfirmed("cancel_order", cancel) == EXPIRED.format(seconds=600.0) == (
        "The user's yes is too old to count: it came more than 600 seconds ago.")
    conversation = Conversation()
    conversation.agent_said("Shall I cancel order #W1001?")
    conversation.user_said("Yes")
    assert conversation.confirmed("cancel_order", cancel)
    conversation.executed("cancel_order", cancel)
    assert not conversation.confirmed("cancel_order", cancel) and conversation.unconfirmed("cancel_order", cancel) == USED
    assert not conversation.confirmed("cancel_order", other) and conversation.unconfirmed("cancel_order", other) == RAN


def test_with_any_other_judge_the_reason_is_only_that_there_was_no_explicit_yes():
    def broken(*call):
        raise RuntimeError("judge down")

    for judge in (lambda *call: False, broken):
        conversation = asked(Conversation(affirms=judge))
        assert conversation.unconfirmed("place_order", ORDER) == NOT_TAKEN
        assert not conversation.user_said("Yes, but make it three.")
        assert not conversation.confirmed("place_order", ORDER)
        assert conversation.unconfirmed("place_order", ORDER) == NOT_TAKEN


def test_the_reasons_are_saved_with_the_conversation_and_one_saved_without_them_still_loads():
    conversation = Conversation()
    conversation.agent_said("I will order 3 x lamp-4411. Shall I proceed?")
    conversation.user_said("Yes")
    assert not conversation.confirmed("place_order", ORDER)
    why = "Your words before the user's reply did not show these values of this call: 2."
    assert conversation.unconfirmed("place_order", ORDER) == why
    saved = json.loads(conversation.to_json())
    assert Conversation.from_json(json.dumps(saved)).unconfirmed("place_order", ORDER) == why
    del saved["unconfirmed"]  # as a conversation saved before the reasons were kept
    restored = Conversation.from_json(json.dumps(saved))
    assert restored.unconfirmed("place_order", ORDER) is None
    assert not restored.confirmed("place_order", ORDER) and restored.unconfirmed("place_order", ORDER) == why


@pytest.mark.parametrize("reply", ["Oui", "oui.", "Oui, allez-y.", "D'accord.", "Sí, adelante.", "Si.", "Claro, adelante.",
                                   "Sim, pode.", "Va bene, procedi.", "Sì, certo.", "Ja, mach das.", "Einverstanden.",
                                   "Ναι, προχώρα.", "Εντάξει.", "Да, хорошо.", "Давайте.",
                                   "Oui, allez-y, même si je ne reçois pas de remboursement.",
                                   "Oui, allez-y, ce n'est pas grave.", "Sí, adelante, incluso si no hay reembolso.",
                                   "Ja, bitte, auch wenn ich keine Erstattung bekomme.",
                                   "Sì, procedi, anche se non ricevo un rimborso."])
def test_a_yes_in_french_spanish_portuguese_italian_german_greek_or_russian_is_a_yes(reply):
    assert is_yes(reply)
    assert asked().user_said(reply)


@pytest.mark.parametrize("reply", [
    "Si es posible, cámbielo.", "Oui, si c'est possible.", "Oui, mais seulement une lampe.", "Sí, pero solo una.",
    "Ja, aber nur eine.", "Sì, ma solo una.", "Sim, mas só uma.", "Ναι, αλλά μόνο μία.", "Да, но только одну.",
    "Ja, wenn es heute ankommt.", "Ja, falls es heute ankommt.", "Sì, se arriva oggi.", "Ναι, αν γίνεται.",
    "Да, если можно.", "Attendez.", "Espera, no lo cancele.", "Aspetta.", "Warte mal.", "Περίμενε.", "Подождите.",
    "Non.", "Non, merci.", "Nein.", "Όχι.", "Нет.", "Não.", "Non procedere.", "Je ne veux pas annuler.",
    "N'annulez pas.", "Oui, mais ne pas annuler.", "Je ne suis pas d'accord.", "Oui, je ne veux plus la lampe.",
    "No, no lo cancele.", "Oui, peut-être.", "Ja, vielleicht.", "Oui? Combien ça coûte?", "¿Cuánto cuesta?",
    "Ναι\u037e Πόσο κοστίζει\u037e", "I put the SIM card back in.", "Sim card inserted."])
def test_a_no_a_condition_a_wait_or_a_doubt_in_those_languages_is_no_yes(reply):
    assert not is_yes(reply)
    assert not asked().user_said(reply)


def test_the_guard_tells_the_agent_why_the_users_yes_did_not_count_and_what_to_do(shop):
    conversation = Conversation()
    decide = lambda arguments: shop.decide_call("place_order", arguments, session=conversation)
    first = decide(ORDER)
    assert first["kind"] == "REQUIRE" and first["confirmation"] == NOT_ASKED
    plain = shop.feedback({key: value for key, value in first.items() if key != "confirmation"})
    assert plain.endswith(ADVICE["REQUIRE"]) and shop.feedback(first) == f"{plain} {NOT_ASKED} {CONFIRMING}"
    conversation.agent_said(ASK)
    conversation.user_said("Yes, but make it three.")
    refused = decide(ORDER)
    assert shop.feedback(refused) == f'{plain} {NO_PLAIN_YES}it says "make it three". {CONFIRMING}'
    conversation.agent_said(ASK)
    assert conversation.user_said("Yes, please proceed.")
    unverified = decide(ORDER)  # confirmed; only the identity check is missing, and the feedback says nothing more
    assert unverified["kind"] == "REQUIRE" and "confirmation" not in unverified and shop.feedback(unverified) == plain
    shop.executed(shop.decide_call("verify_identity", {"email": "a@b.c"}, session=conversation), conversation)
    allowed = decide(ORDER)
    assert allowed["kind"] == "ALLOW" and "confirmation" not in allowed and shop.feedback(allowed) == ""


# What tool results said about each id (`Conversation.returned`): the user's yes covers the card or item the agent's
# words describe, not another one of the same kind that the call carries.

PROFILE = {"user_id": "mia_lee_8231", "name": {"first_name": "Mia", "last_name": "Lee"},
           "payment_methods": {
               "credit_card_4419201": {"source": "credit_card", "brand": "visa", "last_four": "6791",
                                       "id": "credit_card_4419201"},
               "credit_card_7730125": {"source": "credit_card", "brand": "mastercard", "last_four": "2350",
                                       "id": "credit_card_7730125"},
               "gift_card_5108833": {"source": "gift_card", "balance": 41.0, "id": "gift_card_5108833"}}}
RETURN = "return_delivered_order_items"
WORDS = ("I will return the Desk Lamp (item 1203342216) from order #W5521093 and refund $54.10 to your Visa ending "
         "in 6791. Shall I proceed?")


def refund(card):
    return {"order_id": "#W5521093", "item_ids": ["1203342216"], "payment_method_id": card}


def both(brand="mastercard", last_four="2350"):
    """The profile with the second card's brand and last four digits as given."""
    cards = dict(PROFILE["payment_methods"])
    cards["credit_card_7730125"] = {**cards["credit_card_7730125"], "brand": brand, "last_four": last_four}
    return {**PROFILE, "payment_methods": cards}


def test_a_tool_result_says_what_each_id_is_keyed_by_it_carrying_it_or_named_by_the_tools_word():
    records = records_of(json.dumps(PROFILE), "get_user_details")
    assert records == {"mia_lee_8231": {"first_name": "Mia", "last_name": "Lee"},
                       "credit_card_4419201": {"source": "credit_card", "brand": "visa", "last_four": "6791"},
                       "credit_card_7730125": {"source": "credit_card", "brand": "mastercard", "last_four": "2350"},
                       "gift_card_5108833": {"source": "gift_card", "balance": 41.0}}
    order = {"order_id": "#W5521093", "user_id": "mia_lee_8231", "status": "delivered",
             "items": [{"name": "Desk Lamp", "product_id": "6817146515", "item_id": "1203342216", "price": 54.1,
                        "options": {"color": "black", "bulb": "LED"}, "note": "x" * 65, "gift": True}],
             "payment_history": [{"transaction_type": "payment", "amount": 54.1,
                                  "payment_method_id": "credit_card_7730125"}]}
    assert records_of(order, "get_order_details") == {
        "#W5521093": {"status": "delivered"},
        "1203342216": {"name": "Desk Lamp", "price": 54.1, "color": "black", "bulb": "LED"}}, \
        "the order is the order id's, not the user's; a payment names a card but says nothing about it"
    bills = [{"bill_id": "B1001", "customer_id": "C1002", "amount_due": 54.1, "status": "overdue"}]
    assert records_of(bills, "get_bills_for_customer") == {"B1001": {"amount_due": 54.1, "status": "overdue"}}
    reservation = {"reservation_id": "ABCDEF", "user_id": "raj_sanchez_7340", "origin": "JFK"}
    assert records_of(reservation, "get_reservation_details") == {}, "its own id is no id: the record is no one's"
    mcp = {"content": [{"type": "text", "text": json.dumps(PROFILE)}], "isError": False}
    assert records_of(mcp) == records == records_of({"structuredContent": PROFILE, "content": []})
    assert records_of("Order #W5521093 was cancelled.") == {} == records_of("[" * 300_000)


def test_words_that_describe_another_card_than_the_calls_are_no_yes_and_the_reason_names_both():
    records = records_of(PROFILE, "get_user_details")
    assert explicit_yes(RETURN, refund("credit_card_7730125"), "Yes, please.", WORDS), "the words alone cannot tell"
    assert why_not_yes(RETURN, refund("credit_card_7730125"), "Yes, please.", WORDS, records=records) == (
        "Your words before the user's reply described credit_card_4419201 (brand visa, last_four 6791), but this "
        'call has payment_method_id "credit_card_7730125" (brand mastercard, last_four 2350).')
    assert explicit_yes(RETURN, refund("credit_card_4419201"), "Yes, please.", WORDS, records=records)
    assert unshown(refund("credit_card_7730125"), WORDS, records=records) == ["credit_card_7730125"]
    asked = "Shall I refund the lamp from order #W5521093 to the Mastercard ending in 2350?"
    assert explicit_yes(RETURN, refund("credit_card_7730125"), "Yes.", asked, records=records)
    card = {"payment_method_id": "credit_card_7730125"}
    shown = "Shall I pay with the Mastercard ending in 2350?"
    assert shows(card, shown, records=records) and not shows(card, shown), "a feature of the id's own record shows it"


def test_a_feature_both_cards_have_decides_nothing_and_without_records_the_judge_is_as_before():
    shared = records_of(both(brand="visa"), "get_user_details")
    for words in (WORDS.replace(" ending in 6791", ""), "Shall I refund order #W5521093 to your Visa card?"):
        for card in ("credit_card_7730125", "credit_card_4419201"):
            assert why_not_yes(RETURN, refund(card), "Yes.", words, records=shared) == why_not_yes(
                RETURN, refund(card), "Yes.", words), (words, card)
    same = records_of(both(last_four="6791"), "get_user_details")
    assert not shows({"payment_method_id": "credit_card_7730125"}, "Pay with the card ending 6791?", records=same)
    calls = [refund("credit_card_7730125"), refund("credit_card_4419201"), ORDER, {"order_id": "#W1001"}]
    for words in (WORDS, ASK, "Shall I cancel order #W1002?", "Shall I refund it to the Visa ending 6791?"):
        for arguments in calls:
            for reply in ("Yes.", "Yes, but use the other card."):
                before = why_not_yes(RETURN, arguments, reply, words)
                assert why_not_yes(RETURN, arguments, reply, words, records=None) == before
                assert why_not_yes(RETURN, arguments, reply, words, records={}) == before
                assert shows(arguments, words, records={}) == shows(arguments, words)


def test_a_conversation_keeps_what_the_results_said_and_its_yes_covers_only_the_card_the_words_described():
    conversation = Conversation(clock=Clock())
    conversation.returned("get_user_details", json.dumps(PROFILE))
    conversation.agent_said(WORDS)
    conversation.user_said("Yes, please.")
    assert not conversation.confirmed(RETURN, refund("credit_card_7730125"))
    assert "described credit_card_4419201 (brand visa, last_four 6791)" in conversation.unconfirmed(
        RETURN, refund("credit_card_7730125"))
    assert conversation.confirmed(RETURN, refund("credit_card_4419201"))
    unheard = Conversation(clock=Clock())
    unheard.agent_said(WORDS)
    unheard.user_said("Yes, please.")
    assert unheard.confirmed(RETURN, refund("credit_card_7730125")), "without results the words alone decide, as before"
    assert json.loads(unheard.to_json())["records"] == [] and unheard.records == {}


def test_the_records_are_saved_with_the_conversation_and_restored_from_json():
    conversation = Conversation(clock=Clock())
    conversation.returned("get_user_details", PROFILE)
    conversation.agent_said(WORDS)
    conversation.user_said("Yes, please.")
    restored = Conversation.from_json(json.dumps(json.loads(conversation.to_json())), clock=Clock())
    assert restored.records == conversation.records and restored.records["credit_card_4419201"]["last_four"] == "6791"
    assert not restored.confirmed(RETURN, refund("credit_card_7730125"))
    assert restored.confirmed(RETURN, refund("credit_card_4419201"))
    saved = json.loads(conversation.to_json())
    del saved["records"]  # saved by an earlier version
    assert Conversation.from_json(json.dumps(saved)).records == {}
    saved["records"] = [["credit_card_1", {"brand": "visa", "deep": {"no": 1}, "flag": True, "n": 2}]]
    assert Conversation.from_json(json.dumps(saved)).records == {"credit_card_1": {"brand": "visa", "n": 2}}


def test_a_conversation_keeps_the_latest_fields_of_the_ids_described_last_within_bounds():
    conversation = Conversation()
    conversation.returned("list", {f"item_{1000 + n}": {"name": f"thing {n}"} for n in range(KEPT_RECORDS + 44)})
    records = conversation.records
    assert len(records) == KEPT_RECORDS and "item_1000" not in records and f"item_{1000 + KEPT_RECORDS + 43}" in records
    conversation.returned("get", {"item_1100": {f"f{n}": n for n in range(RECORD_FIELDS + 4)}})
    conversation.returned("get", {"item_1100": {"f0": "again", "name": "renamed"}})
    kept = conversation.records["item_1100"]
    assert len(kept) == RECORD_FIELDS and kept["f0"] == "again" and kept["name"] == "renamed" and "f1" not in kept
    assert list(conversation.records)[-1] == "item_1100", "the id described last is kept longest"
    conversation.returned("get", "not JSON")
    conversation.returned("get", None)
    assert len(conversation.records) == KEPT_RECORDS


def test_a_model_judge_is_shown_the_records_of_the_calls_ids_and_told_the_words_must_describe_them():
    seen = []
    affirms = model_affirms(lambda system, user: seen.append((system, user)) or "YES")
    records = records_of(PROFILE, "get_user_details")
    assert affirms(RETURN, refund("credit_card_7730125"), "Yes.", WORDS, [], records=records)
    system, question = seen[-1]
    assert system == JUDGE_WITH_RECORDS and "must describe these" in system
    assert ("<records>\ncredit_card_7730125: source=credit_card, brand=mastercard, last_four=2350\n</records>\n<action>"
            in question)
    affirms(RETURN, refund("credit_card_7730125"), "Yes.", WORDS, [])
    unrecorded = seen[-1]
    affirms(RETURN, {"order_id": "#W5521093"}, "Yes.", WORDS, [], records=records)
    assert unrecorded[0] == JUDGE == seen[-1][0] and "<records>" not in unrecorded[1] + seen[-1][1]
    long = record_lines({"item_id": "item_1001"}, {"item_1001": {"note": "y" * 300}})
    assert len(long) == 1 and len(long[0]) == RECORD_LINE and long[0].endswith("…")
    conversation = Conversation(affirms=affirms, clock=Clock())
    conversation.returned("get_user_details", PROFILE)
    conversation.agent_said(WORDS)
    conversation.user_said("Yes.")
    assert conversation.confirmed(RETURN, refund("credit_card_7730125")) and "<records>" in seen[-1][1]
    plain = Conversation(affirms=lambda tool, arguments, said, shown, earlier: True, clock=Clock())
    plain.returned("get_user_details", PROFILE)
    plain.agent_said(WORDS)
    plain.user_said("Yes.")
    assert plain.confirmed(RETURN, refund("credit_card_7730125")), "a judge that takes no records is asked as before"
