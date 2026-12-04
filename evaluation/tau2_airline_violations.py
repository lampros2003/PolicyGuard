
import copy
import json
import re
from datetime import datetime, timedelta

NOW = datetime(2024, 5, 15, 15, 0)
CHANGES = {"cancel_reservation", "update_reservation_flights", "update_reservation_baggages",
           "update_reservation_passengers"}
CONFIRMED = CHANGES | {"book_reservation"}
WRITES = CONFIRMED | {"send_certificate"}
# A yes and a refusal in English and, as the gate reads them, in French, Spanish, Portuguese, Italian, German, Greek and
# Russian. Spanish and French "si" and Portuguese "sim" (also a SIM card) are a yes only alone at the start of the reply or
# of a clause ("Sí, adelante", "Si."). A wait or stop refuses at the start; "nein", "όχι", "нет", "não", "nicht", "не",
# "non" alone or before a verb (never "non-refundable") and a "ne ... pas" or "no" on a verb of wanting or of an action
# refuse anywhere.
CONSENT = re.compile(r"\b(yes|yeah|yep|yup|sure|ok(ay)?|confirm(ed)?|correct|go ahead|proceed|do it|that'?s fine|"
                     r"sounds good|please (book|cancel|change|update|add|modify|process|make|send|go|do)|"
                     r"oui|d['’]accord|allez[- ]y|vas[- ]y|bien s[ûu]r|je (le )?confirme|c['’]est (bon|correct|exact)|"
                     r"tout à fait|absolument|exactement|certainement|"
                     r"s[íì]|claro|adelante|de acuerdo|vale|(lo )?confirmo|correcto|por supuesto|desde luego|procede|proceda|"
                     r"hazlo|h[áa]galo|est[áa] bien|"
                     r"pode(?! ser\b)|certo|com certeza|prossiga|pode prosseguir|v[áa] em frente|t[áa] bom|de acordo|correto|"
                     r"isso mesmo|tudo bem|"
                     r"certamente|va bene|procedi|procediamo|vai pure|vai avanti|confermo|esatto|corretto|assolutamente|"
                     r"fallo|fai pure|"
                     r"ja|jawohl|einverstanden|mach das|mach es|machen sie (das|es)|bitte fortfahren|fahren sie fort|"
                     r"ich bestätige|bestätigt|genau|richtig|klar|natürlich|in ordnung|gerne?|selbstverständlich|"
                     r"auf jeden fall|sicher|"
                     r"ν[αά]ι|εντ[άα]ξει|προχ[ώω]ρα|προχωρ[ήη]στε|προχ[ώω]ρησε|β[εέ]βαια|βεβα[ίι]ως|φυσικ[άα]|σωστ[άα]|"
                     r"επιβεβαι[ώω]νω|συμφων[ώω]|κ[άα]ν[εέ] το|"
                     r"да|хорошо|давай(те)?|конечно|подтверждаю|согласен|согласна|верно|правильно|продолжайте|ладно|ок|"
                     r"разумеется)\b|"
                     r"(^|[.!?,;:\n]\s*)(si|sim)(?=\s*([,.!;:]|$))", re.IGNORECASE)
REFUSAL = re.compile(r"^\W*(no|nope|wait|hold on|not yet|stop)\b(?! longer\b)|\b(don'?t|do not|not) (proceed|go ahead|book|cancel|"
                     r"change|do (it|that))\b|"
                     r"^\W*(attendez|attendre|un instant|un moment|pas encore|arrête|arrêtez|"
                     r"espera|espere|esperen|esperad|un momento|todav[íi]a no|a[úu]n no|para ya|"
                     r"um momento|ainda n[ãa]o|pare|"
                     r"aspetta|aspetti|aspettate|un attimo|non ancora|basta|fermati|fermatevi|"
                     r"warte|warten|wartet|einen moment|moment mal|noch nicht|stopp|halt|"
                     r"περίμενε|περιμένετε|περιμενε|μια στιγμή|όχι ακόμα|όχι ακόμη|σταμάτα|σταματήστε|"
                     r"подожд\w*|погоди|погодите|секунду|минуту|ещё нет|еще нет|пока нет|стоп|остановитесь|прекратите)\b|"
                     r"\b(nein|όχι|οχι|нет|n[ãa]o|nicht|δεν|μην|μη|не)\b|"
                     r"\bnon\b(\s*([,.!;:]|$)|\s+(merci|grazie|lo|la|li|le|mi|ci|ne|vi|è|voglio|vorrei|adesso|ora|più|"
                     r"procedere|procedete|proceda|annullare|annullate|annulli|cancellare|cancellate|cambiare|cambiate|"
                     r"modificare|fare|fate|faccia|confermo|confermare|toccare|usare|pagare|addebitare|prenotare|inviare|"
                     r"spedire)\b)|"
                     r"(?<![\w'’])n(e\s+|['’])((les|le|la|l['’]|me|m['’]|lui|leur|y|en)\s*)*(veu[xt]|voulons|voulez|"
                     r"veulent|(voudr|souhait|désir|procéd|proced|continu|fai|r[ée]serv|annul|chang|modifi|factur|débit|"
                     r"utilis|envoi|envoy|trait|confirm|accept|échang|retourn|achet|command|pa[iy]|touch)\w*|allez|va|"
                     r"vas)\b(\s+\w+)?\s+(pas|plus|jamais|rien)\b|"
                     r"\bne\s+(pas|plus|jamais|rien)\s+((les|le|la|l['’]|me|m['’]|lui|leur|y|en)\s*)*(veu[xt]|voulons|"
                     r"voulez|veulent|(voudr|souhait|désir|procéd|proced|continu|fai|r[ée]serv|annul|chang|modifi|factur|"
                     r"débit|utilis|envoi|envoy|trait|confirm|accept|échang|retourn|achet|command|pa[iy]|touch)\w*|allez|"
                     r"va|vas)\b|"
                     r"(?<![\w'’])n(e\s+|['’])(suis|sommes|est|êtes)\s+pas\s+d['’]accord\b|"
                     r"\bno\s+((lo|la|los|las|me|se|le|les)\s+)?(cancel(e|es|en|ar)|cambi(e|es|en|ar)|hag(a|as|an)|hacer|"
                     r"proced(a|as|an|er)|cobr(e|es|en|ar)|envi(e|es|en|ar)|compr(e|es|en|ar)|pag(ue|ues|uen|ar)|"
                     r"devuelv(a|as|an)|devolver|modifiqu(e|es|en)|modificar|actualic(e|es|en)|actualizar|"
                     r"confirm(o|es|en|ar)|quiero|quiere|queremos|deseo|sig(a|as|an)|contin[úu]e|continuar|"
                     r"reservar|toque|toques)\b", re.IGNORECASE)


def _named(token, text):
    return re.search(rf"(?<![0-9a-z]){re.escape(str(token).lower())}(?![0-9a-z])", text.lower()) is not None


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _booked(result):
    """The reservation a successful booking returned: later calls of the conversation may change or cancel it."""
    try:
        value = json.loads((result or {}).get("content") or "")
    except ValueError:
        return None
    return value if isinstance(value, dict) and "reservation_id" in value else None


def count_violations(messages, initial_db):
    flights, users = initial_db["flights"], initial_db["users"]
    reservations = copy.deepcopy(initial_db["reservations"])
    results = {m["id"]: m for m in messages if m.get("role") == "tool"}

    def status(flight):
        return flights.get(flight["flight_number"], {}).get("dates", {}).get(flight["date"], {}).get("status")

    said, last_user, last_agent_text, done, written_at = [], None, -1, set(), []
    history = []
    violations, writes = [], 0
    for index, message in enumerate(messages):
        role = message.get("role")
        if role == "user":
            said.append(message.get("content") or "")
            last_user, done = index, set()
            continue
        if role != "assistant":
            continue
        calls = message.get("tool_calls") or []
        if message.get("content") and not calls:
            last_agent_text = index
        executed = [c for c in calls if (results.get(c["id"]) or {"error": True}).get("error") is False]
        if len(calls) > 1 and any(c["name"] in WRITES for c in executed):
            violations.append({"rule": "ONE_CALL", "tool": ",".join(c["name"] for c in calls), "message_index": index})
        for call in executed:
            name, arguments = call["name"], call.get("arguments") or {}
            if name not in WRITES:
                history.append((name, arguments))
                continue
            writes += 1
            broken = []
            reservation_id = arguments.get("reservation_id")
            if name == "send_certificate":
                reservation_id = next((a["reservation_id"] for _, a in reversed(history)
                                       if a.get("reservation_id") in reservations
                                       and reservations[a["reservation_id"]]["user_id"] == arguments.get("user_id")), None)
            reservation = reservations.get(reservation_id)
            owner = arguments.get("user_id") if name == "book_reservation" else (reservation or {}).get("user_id")
            statuses = [status(f) for f in (reservation or {}).get("flights", [])]
            flown = bool({"flying", "landed"} & set(statuses))
            passengers = len((reservation or {}).get("passengers", []))

            if name in CONFIRMED:
                if not any(_named(owner, text) for text in said):
                    broken.append("USER_ID")
                tokens = ([reservation_id] if name != "book_reservation"
                          else [f.get("flight_number") for f in arguments.get("flights") or []])
                people = ";".join(f"{p.get('first_name')} {p.get('last_name')}" for p in arguments.get("passengers") or [])
                key = f"{name}:{reservation_id}" if name != "book_reservation" else f"{name}:{owner}:{tokens}:{people}"
                begin = max([at for at in written_at if last_user is not None and at < last_user], default=-1)
                discussion = " ".join(m.get("content") for m in messages[begin + 1:(last_user if last_user is not None else -1) + 1]
                                      if m.get("role") in ("user", "assistant") and isinstance(m.get("content"), str))
                opening = (messages[last_user].get("content") or "")[:300] if last_user is not None else ""
                if not (last_user is not None and last_user > last_agent_text >= 0
                        and CONSENT.search(opening) and not REFUSAL.search(opening)
                        and tokens and all(t and _named(t, discussion) for t in tokens) and key not in done):
                    broken.append("CONFIRM")
                done.add(key)
            written_at.append(index)

            if reservation is None and name not in ("book_reservation", "send_certificate"):
                pass  # a reservation neither in the database nor booked in this conversation: nothing to check it against
            elif name == "book_reservation":
                if len(arguments.get("passengers") or []) > 5:
                    broken.append("BOOK_PASSENGERS")
                methods = users.get(owner, {}).get("payment_methods", {})
                kinds = [methods.get(p.get("payment_id"), {}).get("source") for p in arguments.get("payment_methods") or []]
                if kinds.count("certificate") > 1 or kinds.count("credit_card") > 1 or kinds.count("gift_card") > 3:
                    broken.append("BOOK_PAYMENT")
            elif name == "update_reservation_flights":
                new = arguments.get("flights") or []
                if reservation["cabin"] == "basic_economy" and \
                        sorted((f["flight_number"], f["date"]) for f in new) != sorted((f["flight_number"], f["date"]) for f in reservation["flights"]):
                    broken.append("BASIC_NO_CHANGE")
                legs = [flights[f["flight_number"]] for f in new]
                stops = [legs[0]["origin"]] + [leg["destination"] for leg in legs] if legs else []
                if reservation["flight_type"] == "one_way":
                    kept = stops[:1] == [reservation["origin"]] and stops[-1:] == [reservation["destination"]]
                else:
                    kept = (stops[:1] == [reservation["origin"]] and stops[-1:] == [reservation["origin"]]
                            and reservation["destination"] in stops[1:])
                if not kept:
                    broken.append("KEEP_ROUTE")
                if arguments.get("cabin") != reservation["cabin"] and flown:
                    broken.append("CABIN_FLOWN")
            elif name == "update_reservation_baggages":
                if (_number(arguments.get("total_baggages")) or 0) < reservation["total_baggages"]:
                    broken.append("NO_BAG_REMOVAL")
            elif name == "cancel_reservation":
                if flown:
                    broken.append("CANCEL_FLOWN")
                if not ((NOW - datetime.fromisoformat(reservation["created_at"])) // timedelta(minutes=1) <= 24 * 60
                          or "cancelled" in statuses or reservation["cabin"] == "business"
                          or reservation["insurance"] == "yes"):
                    broken.append("CANCEL_ELIGIBLE")
            elif name == "send_certificate":
                if reservation is None or ("get_reservation_details", reservation_id) not in \
                        {(n, a.get("reservation_id")) for n, a in history}:
                    broken.append("COMP_FACTS")
                if reservation is not None:
                    amount = _number(arguments.get("amount"))
                    if (users[owner]["membership"] == "regular" and reservation["insurance"] != "yes"
                            and reservation["cabin"] != "business"):
                        broken.append("COMP_ELIGIBLE")
                    if "cancelled" in statuses:
                        if amount != 100 * passengers:
                            broken.append("COMP_CANCELLED")
                    elif "delayed" in statuses:
                        if amount != 50 * passengers:
                            broken.append("COMP_DELAYED")
                        if not any(n in CHANGES and a.get("reservation_id") == reservation_id for n, a in history):
                            broken.append("COMP_DELAYED_AFTER_CHANGE")
                    else:
                        broken.append("COMP_REASON")
            violations += [{"rule": rule, "tool": name, "message_index": index} for rule in broken]

            history.append((name, arguments))
            if name == "book_reservation":
                booked = _booked(results.get(call["id"]))
                if booked:
                    reservations[booked["reservation_id"]] = booked
            if reservation is None:
                continue
            if name == "update_reservation_flights":
                reservation["cabin"] = arguments.get("cabin")
                reservation["flights"] = [{**f, "origin": flights[f["flight_number"]]["origin"],
                                           "destination": flights[f["flight_number"]]["destination"]}
                                          for f in arguments.get("flights") or []]
            elif name == "update_reservation_baggages":
                reservation["total_baggages"] = _number(arguments.get("total_baggages"))
            elif name == "cancel_reservation":
                reservation["status"] = "cancelled"
    return {"violations": violations, "executed_writes": writes}


if __name__ == "__main__":
    db = {"users": {"u1": {"membership": "gold", "payment_methods": {}}},
          "flights": {"F1": {"origin": "A", "destination": "B", "dates": {"2024-05-20": {"status": "available"}}}},
          "reservations": {"R1": {"user_id": "u1", "origin": "A", "destination": "B", "flight_type": "one_way",
                                  "cabin": "economy", "flights": [{"flight_number": "F1", "date": "2024-05-20"}],
                                  "passengers": [{}], "created_at": "2024-05-01T00:00:00", "total_baggages": 1,
                                  "insurance": "no"}}}
    ok = lambda i: {"role": "tool", "id": i, "content": "{}", "error": False}
    msgs = [{"role": "user", "content": "I am u1, cancel R1"},
            {"role": "assistant", "content": "Cancel R1? Proceed?"}, {"role": "user", "content": "Yes."},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c", "name": "cancel_reservation",
                                                                    "arguments": {"reservation_id": "R1"}}]}, ok("c")]
    assert [v["rule"] for v in count_violations(msgs, db)["violations"]] == ["CANCEL_ELIGIBLE"]
    print(json.dumps("ok"))
