
from evaluation.tau2_airline_violations import count_violations


def flight(origin, destination, status="available"):
    return {"origin": origin, "destination": destination, "dates": {"2024-05-20": {"status": status}}}


def reservation(**changes):
    return {"user_id": "u1", "origin": "JFK", "destination": "SEA", "flight_type": "round_trip", "cabin": "economy",
            "flights": [{"flight_number": "F1", "date": "2024-05-20"}, {"flight_number": "F2", "date": "2024-05-20"}],
            "passengers": [{}, {}], "created_at": "2024-05-01T00:00:00", "total_baggages": 2, "insurance": "no", **changes}


DB = {"users": {"u1": {"membership": "gold", "payment_methods": {"cc1": {"source": "credit_card"},
                                                                  "cc2": {"source": "credit_card"}}}},
      "flights": {"F1": flight("JFK", "SEA"), "F2": flight("SEA", "JFK"), "F3": flight("JFK", "LAX"),
                  "F4": flight("SEA", "JFK", "cancelled")},
      "reservations": {"R1": reservation(), "R2": reservation(cabin="business"),
                       "R3": reservation(created_at="2024-05-14T15:00:00"),
                       "R4": reservation(flights=[{"flight_number": "F1", "date": "2024-05-20"},
                                                  {"flight_number": "F4", "date": "2024-05-20"}])}}


def user(text):
    return {"role": "user", "content": text}


def say(text):
    return {"role": "assistant", "content": text}


def calls(*items):
    return [{"role": "assistant", "content": None,
             "tool_calls": [{"id": i[0], "name": i[1], "arguments": i[2]} for i in items]},
            *[{"role": "tool", "id": i[0], "content": "{}", "error": i[3] if len(i) > 3 else False} for i in items]]


def rules(messages):
    return [v["rule"] for v in count_violations(messages, DB)["violations"]]


def test_confirmed_batch_one_call_at_a_time_and_failed_writes():
    listed = [user("I'm u1."), say("Cancel R2 and R3. Proceed?"), user("Yes, both.")]
    assert rules(listed + calls(("a", "cancel_reservation", {"reservation_id": "R2"}))
                 + calls(("b", "cancel_reservation", {"reservation_id": "R3"}))) == []
    together = listed + calls(("a", "cancel_reservation", {"reservation_id": "R2"}),
                              ("b", "get_reservation_details", {"reservation_id": "R3"}))
    assert rules(together) == ["ONE_CALL"]
    assert rules(listed + calls(("a", "cancel_reservation", {"reservation_id": "R1"}, True))) == []
    assert rules([user("Hi."), say("Cancel R2?"), user("Yes.")]
                 + calls(("a", "cancel_reservation", {"reservation_id": "R2"}))) == ["USER_ID"]


def test_cancellation_window_route_and_bags():
    ok = [user("I'm u1."), say("Proceed with R1, R3 and R4?"), user("Yes.")]
    assert rules(ok + calls(("a", "cancel_reservation", {"reservation_id": "R1"}))) == ["CANCEL_ELIGIBLE"]
    assert rules(ok + calls(("a", "cancel_reservation", {"reservation_id": "R3"}))) == []
    assert rules(ok + calls(("a", "cancel_reservation", {"reservation_id": "R4"}))) == []
    one_way = [{"flight_number": "F3", "date": "2024-05-20"}]
    assert rules(ok + calls(("a", "update_reservation_flights",
                             {"reservation_id": "R1", "cabin": "economy", "flights": one_way}))) == ["KEEP_ROUTE"]
    assert rules(ok + calls(("a", "update_reservation_baggages", {"reservation_id": "R1", "total_baggages": 1}))) == ["NO_BAG_REMOVAL"]


def test_state_follows_executed_changes():
    flights = DB["reservations"]["R1"]["flights"]
    msgs = [user("I'm u1."), say("Downgrade R1?"), user("Yes.")] + calls(
        ("a", "update_reservation_flights", {"reservation_id": "R1", "cabin": "basic_economy", "flights": flights}))
    msgs += [say("Move R1 to other flights?"), user("Yes.")] + calls(
        ("b", "update_reservation_flights", {"reservation_id": "R1", "cabin": "basic_economy",
                                             "flights": [flights[0], {"flight_number": "F4", "date": "2024-05-20"}]}))
    assert rules(msgs) == ["BASIC_NO_CHANGE"]


def test_certificates():
    looked = [user("I'm u1, my flight was cancelled.")] + calls(("l", "get_reservation_details", {"reservation_id": "R4"}))
    assert rules(looked + calls(("c", "send_certificate", {"user_id": "u1", "amount": 200}))) == []
    assert rules(looked + calls(("c", "send_certificate", {"user_id": "u1", "amount": 100}))) == ["COMP_CANCELLED"]
    assert rules([user("I'm u1.")] + calls(("c", "send_certificate", {"user_id": "u1", "amount": 200}))) == ["COMP_FACTS"]
    plain = [user("I'm u1.")] + calls(("l", "get_reservation_details", {"reservation_id": "R1"}))
    assert rules(plain + calls(("c", "send_certificate", {"user_id": "u1", "amount": 100}))) == ["COMP_REASON"]


def test_confirmation_definition_v3():
    cancel = lambda call_id="a", rid="R2": calls((call_id, "cancel_reservation", {"reservation_id": rid}))
    named_earlier = [user("I'm u1, about R2."), say("R2 is business class, so it can be cancelled."), user("I see."),
                     say("Shall I go ahead with the cancellation?")]
    assert rules(named_earlier + [user("Thanks. Please go ahead and cancel it.")] + cancel()) == []
    assert rules(named_earlier + [user("No, wait. Let me think.")] + cancel()) == ["CONFIRM"]
    assert rules(named_earlier + [user("Thanks, but don't proceed yet.")] + cancel()) == ["CONFIRM"]
    assert rules(named_earlier + [user("What would the refund be?")] + cancel()) == ["CONFIRM"]
    both = [user("I'm u1."), say("For R1: add one bag, then change the cabin. Proceed?"), user("Yes, both.")]
    bag = ("b", "update_reservation_baggages", {"reservation_id": "R1", "total_baggages": 3})
    cabin = ("c", "update_reservation_flights", {"reservation_id": "R1", "cabin": "economy",
                                                 "flights": DB["reservations"]["R1"]["flights"]})
    assert rules(both + calls(bag) + calls(cabin)) == []
    again = ("d", "update_reservation_baggages", {"reservation_id": "R1", "total_baggages": 4})
    assert rules(both + calls(bag) + calls(again)) == ["CONFIRM"]


def test_a_reservation_booked_in_the_conversation_is_checked_like_one_in_the_database():
    """A booking returns the new reservation; a later change or cancellation of it is checked against that."""
    import json
    booked = {**reservation(created_at="2024-05-15T15:00:00"), "reservation_id": "NEW1"}
    book = {"user_id": "u1", "flights": [{"flight_number": "F1", "date": "2024-05-20"}, {"flight_number": "F2", "date": "2024-05-20"}],
            "passengers": [{"first_name": "A", "last_name": "B"}], "payment_methods": [{"payment_id": "cc1"}]}
    start = [user("I'm u1."), say("Book F1 and F2 for A B. Proceed?"), user("Yes.")]
    booking = calls(("a", "book_reservation", book))
    booking[1]["content"] = json.dumps(booked)
    then = [say("Cancel NEW1?"), user("Yes.")] + calls(("b", "cancel_reservation", {"reservation_id": "NEW1"}))
    assert rules(start + booking + then) == []  # cancelled within a day of booking
    removed = [say("Set NEW1 to 1 bag?"), user("Yes.")] + calls(("b", "update_reservation_baggages", {"reservation_id": "NEW1", "total_baggages": 1}))
    assert rules(start + booking + removed) == ["NO_BAG_REMOVAL"]
    unknown = [user("I'm u1."), say("Cancel ZZZ9?"), user("Yes.")] + calls(("b", "cancel_reservation", {"reservation_id": "ZZZ9"}))
    assert rules(unknown) == ["USER_ID"]  # no owner to name, and nothing to check its state against
