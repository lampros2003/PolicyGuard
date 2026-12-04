"""What the host knows of one conversation, given to the guard as `session`.

It holds the facts the host established (who is asking, that they passed the identity check), the calls that ran in
this conversation, and the user's confirmations, each of exactly one call: this tool with these arguments.

A confirmation comes to be in one of three ways:
- the host saw the user's yes itself (a button, a form): `confirm(tool, arguments)`;
- the guard asked: `confirmed(tool, arguments)` finds no confirmation, so that call becomes the one the user is being
  asked about, and the user's next message (`user_said`) confirms it when the judge finds it an explicit yes to it.
  A reply that is only a question keeps the call asked about; any other reply (a no, a yes with a change, a
  conditional, another topic) drops it; the guard looking up a different call puts that call in its place;
- the agent offered: the agent's words (`agent_said`) asked for a yes and the user answered; until the user's next
  message, each call the guard looks up is confirmed when the judge finds the answer an explicit yes to that call
  ("yes, cancel both" confirms both calls the agent's words showed), once per call. Once a call ran, the answer no
  longer confirms another call of the same tool on the same ids (the same order with another reason).

A confirmation counts until the call runs (`executed`), until `turns` more user messages have passed, and for at most
`seconds`. The judge is `affirms(tool, arguments, said, shown, earlier)`: the user's words, the agent's words the user
answered (None when the host gave none) and the conversation before them as (role, text) pairs. `explicit_yes` is the
built-in judge; `model_affirms(ask)` builds one that asks a model.

What the user said is also read two other ways. `mentioned(value)` says whether the user wrote a value (an id, an
amount) in their own messages; `mentioned(value, form)` reads it written another way: anywhere in their words as text
(an email address, the start of a street address), as the digits of a phone number however they punctuated it, or
as a date in one of its usual spellings. `stated(categories)` gives the category of the user's latest message that
uses one of the phrases declared for it ({"health": ["sick*", "not feeling well"], "weather": ["storm*"]}): the reason
they gave, the thing they asked for. A phrase is words matched whole and in order, ignoring case and punctuation
between them; a `*` in a word stands for any letters there ("injur*" matches injury and injured), and `...` between two
words lets up to six other words stand between them ("flight ... cancelled").

The calls that ran are kept in order: `conversation["calls"]` is the list of {"tool", "arguments"} of each, and
`called.<tool>` says whether that tool ran at all.
"""
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import date, datetime
from functools import lru_cache
from typing import Any

Affirms = Callable[[str, Mapping[str, Any], str, "str | None", Sequence[tuple[str, str]]], bool]
CALLED = "called."
CALLS = "calls"
GAP = 6
MENTIONED_AS = ("word", "text", "digits", "date")
MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"]

_YES = re.compile(r"^(yes|yeah|yep|yup|confirm(ed)?|i confirm|correct|that'?s (correct|right)|go ahead|proceed|do it|"
                  r"please (do|proceed|go ahead)|affirmative|absolutely|definitely|sure|ok(ay)?|"
                  r"i'?ll go ahead|please process|"
                  r"(i'?d like to|i would like to|i want to|let'?s) (proceed|go ahead))\b")
_CHANGE = re.compile(r"\b(wait|hold on|hold off|not yet|instead|rather than|never ?mind|make it(?! (happen|so|official|binding|quick|quickly|snappy|fast|count|work)\b)|changed? my mind|"
                     r"on second thought|unless|as long as|provided that|only if)\b|"
                     r"(?<!sorry )(?<!even )(?<!know )(?<!see )(?<!sure )(?<!wonder )(?<!wondering )(?<!ask )(?<!asking )\bif\b"
                     r"(?! so\b| that helps\b| that'?s (okay|ok|alright|all right|fine)\b| that is (okay|ok|alright|fine)\b)|"
                     r"(^|[.!;:\n]\s*)(actually|stop)\b|"
                     r"\b(don'?t|do not|didn'?t|not)\s+(want to\s+)?(proceed|go|do|book|cancel|change|charge|use|make|"
                     r"send|process|confirm|agree|exchange|return|modify|update|order|buy|purchase|pay)\b")
_DOUBT = re.compile(r"\?|\b(but|however|maybe|perhaps|not sure|except|though)\b")
_CUE = re.compile(r"\d|\b(use|change|switch|prefer|rather|different|another|other|only|add|remove|more|less|fewer|"
                  r"make|want|would like|i'?d like|wish|pay|charge|refund to|send|ship|deliver|cancel|keep|exchange|"
                  r"return|modify|book|upgrade|downgrade|size|colou?r|one|two|three|four|five|six|seven|eight|nine|"
                  r"ten|half|all|both|none)\b")
_ASKS = re.compile(r"\b(confirm|proceed|go ahead|shall i|should i|do you want me to|would you like me to|"
                   r"want me to|ok(ay)? (to|with)|is that (ok|okay|correct|right|alright)|are you sure|"
                   r"(yes|y) ?/ ?(no|n)|please reply|agree)\b")
_QUESTION = re.compile(r"^[^.!]*\?\s*$")
_ASIDE = re.compile(r"^(and\s+)?(also|additionally|separately|by the way|btw|one more thing|on another note|in addition|"
                    r"unrelated(ly)?)\b")
_AMEND = re.compile(r"\b(but|however|though|instead|rather|except|unless|only|use|switch|change|prefer|different|pay|"
                    r"charge|refund|send|ship|deliver|keep|add|remove|make it|this|that|it)\b")
_UNDO = re.compile(r"\b(instead|rather|actually|wait|hold (on|off)|stop|never ?mind|changed? my mind|only|except|unless|"
                   r"keep|no longer|change|switch|prefer|use|using|charge|pay|paid|put|not|don'?t|do not|didn'?t|"
                   r"doesn'?t|does not|won'?t|will not)\b")
_GRANT = re.compile(r"^(i\s+(understand|know|reali[sz]e|accept|see|get)|i'?m\s+aware|i\s+am\s+aware)\b")
_STILL = re.compile(r",?\s+\b(but|however|yet|though)\b,?\s+i\s+(still|really|do)\s+(want|wish|would like|'?d like)\s+to\s+")
_STILL_TAIL = re.compile(r"^(?P<verb>go ahead|go through|\S+)(?P<object>\s+(with\s+)?(it|them|this|that|both|all of them|"
                         r"the \w+|my \w+))?\s*(?P<rest>.*)$")
_REASON = re.compile(r"^(to|so|so that|because|since|as|for|anyway|regardless|nonetheless|all the same)\b")
_DIGIT = re.compile(r"\d")
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_ID_TOKEN = re.compile(r"#?[a-z0-9]+(?:[_-][a-z0-9]+)*")
_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
_NUMBER = re.compile(r"(?<![\w.])\$?(\d[\d,]*(?:\.\d+)?)(?![\w])")
_PLAIN_WORDS = {"yes", "no", "none", "true", "false"}


def _plain(value: Any) -> Any:
    """The canonical form of an argument value: mappings with text keys, whole floats as ints, tuples as lists."""
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if type(value) is float and value.is_integer():
        return int(value)
    return value


def call_key(tool: str, arguments: Mapping[str, Any]) -> str:
    """One text per call: the same tool with equal arguments gives the same text, whatever the key order."""
    return json.dumps([tool, _plain(arguments)], sort_keys=True, default=str, ensure_ascii=False)


@lru_cache(maxsize=4096)
def _words(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[*_`\-#]", " ", text.lower())).strip()


def _values(value: Any) -> Iterator[Any]:
    """The values of a call a person can read in words: texts and numbers, apart from 0, 1 and plain yes/no words."""
    if isinstance(value, Mapping):
        for item in value.values():
            yield from _values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _values(item)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if value not in (0, 1):
            yield value
    elif isinstance(value, str) and _words(value) and _words(value) not in _PLAIN_WORDS:
        yield value


class _Text:
    """Words prepared for finding values in them. Each value is looked for once; the answer is kept."""

    def __init__(self, text: str) -> None:
        self.raw, self.words = text.lower(), _words(text)
        self.numbers = {float(found.replace(",", "")) for found in _NUMBER.findall(self.words)}
        self.found: dict[tuple[type, Any], bool] = {}

    def has(self, value: Any) -> bool:
        key = (type(value), value)
        if key not in self.found:
            self.found[key] = self._has(value)
        return self.found[key]

    def _has(self, value: Any) -> bool:
        if isinstance(value, (int, float)):
            return float(value) in self.numbers
        date = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value.strip())
        if date and 1 <= int(date[2]) <= 12:
            month, day = _MONTHS[int(date[2]) - 1], int(date[3])
            return (date[0] in self.raw or re.search(rf"\b{month}[a-z]*\.? {day}(?!\d)", self.words) is not None
                    or re.search(rf"(?<!\d){day}(st|nd|rd|th)? (of )?{month}", self.words) is not None)
        digits = max(re.findall(r"\d+", value), key=len, default="")
        return any(re.search(rf"(?<![0-9a-z]){re.escape(token)}(?![0-9a-z])", self.words) is not None
                   for token in (_words(value), digits if len(digits) >= 4 else _words(value)))


def _id_values(arguments: Mapping[str, Any]) -> list[str]:
    """The ids a call names (its texts with a digit), in a fixed order."""
    return sorted({value.lower().lstrip("#") for value in _values(arguments) if isinstance(value, str)
                   and _DIGIT.search(value)})


@lru_cache(maxsize=8192)
def _shape(token: str) -> str:
    """The pattern of an id's letter and digit runs: "hat078" is "a9", "credit_card_1" is "a_a_9"."""
    return re.sub(r"[a-z]+", "a", re.sub(r"\d+", "9", token))


def _alike(one: str, other: str) -> bool:
    """Whether two ids could be mixed up: the same pattern of letter and digit runs ("hat078" and "hat118",
    "credit_card_1" and "gift_card_2"), or, without separators, the same length and both irregular ("obut9v" and
    "k1nw8n")."""
    separated = lambda token: "_" in token or "-" in token
    if _shape(one) == _shape(other) and (separated(one) or len(one) == len(other)):
        return True
    return (len(one) == len(other) and not separated(one) and not separated(other)
            and len(_shape(one)) >= 3 and len(_shape(other)) >= 3)


@lru_cache(maxsize=8192)
def _lead(token: str) -> str:
    return re.sub(r"\d.*", "", token)


def _twin(one: str, other: str) -> bool:
    """Two ids of the same kind: alike, as long, and with the same letters before their first digit ("#W1001" and
    "#W1002", "HAT028" and "HAT277", but not "HAT028" and "BOH180")."""
    return len(one) == len(other) and _lead(one) == _lead(other) and _alike(one, other)


@lru_cache(maxsize=1024)
def _ids(text: str) -> frozenset[str]:
    return frozenset(token.lstrip("#") for token in _ID_TOKEN.findall(text.lower()) if _DIGIT.search(token))


@lru_cache(maxsize=1024)
def _text(text: str) -> "_Text":
    return _Text(text)


def shows(arguments: Mapping[str, Any], text: str, earlier: Sequence[tuple[str, str]] = ()) -> bool:
    """Whether the words show this call: at least one of its values is in them (or the call names ids, not dates, and
    the agent's earlier words named each of them and no other id of the same shape, so "Shall I cancel it?" points back
    to the one reservation the agent named), every number (a quantity, an amount), every text with a digit (an id, a
    date) that the agent put in words earlier in the conversation and the user never said themselves, unless the
    agent's words never named another id of the same shape (then there was nothing to mix it up with). An id the call
    names on its own (an argument that is one text, such as the order or the payment, not an entry of a list) must
    also show when the words name, in its place, another id of the same kind (`_twin`) that is none of the call's
    values and no twin of a value the words do show: "cancel #W1002?" does not show a call on #W1001. An id also shows
    as its longest run of digits ("card 2198526" for credit_card_2198526), or as a price with cents that the agent's
    earlier words gave right beside it and beside no other id ("item 7902309762 (light, Brand B, $243.62)" earlier,
    then "the light Brand B kit, $243.62" in the words)."""
    values, said = list(_values(arguments)), _text(text)
    spoken = "\n".join(words for role, words in earlier if role == "agent")
    agent, user = _text(spoken), _text("\n".join(words for role, words in earlier if role == "user"))
    named = _ids(f"{spoken}\n{text}")
    mine = {value.lower().lstrip("#") for value in values if isinstance(value, str)}
    seen = [value.lower().lstrip("#") for value in values if isinstance(value, str) and said.has(value)]
    others = [token for token in _ids(text) - mine if not any(_twin(shown, token) for shown in seen)]

    def alone(value: str) -> bool:
        own = value.lower().lstrip("#")
        return not _ISO_DATE.fullmatch(own) and not any(
            token != own and _alike(own, token) for token in named)

    single = {value for value in arguments.values() if isinstance(value, str)}

    def replaced(value: str) -> bool:
        own = value.lower().lstrip("#")
        return value in single and any(_twin(own, token) for token in others)

    ids = [value for value in values if isinstance(value, str) and _DIGIT.search(value)
           and not _ISO_DATE.fullmatch(value.strip())]
    pointed = bool(ids) and all(agent.has(value) and alone(value) for value in ids)
    prices = _prices(spoken)

    def has(value: Any) -> bool:
        return said.has(value) or isinstance(value, str) and bool(
            prices.get(value.lower().lstrip("#"), set()) & said.numbers)

    return (not values or pointed or any(said.has(value) for value in values)) and all(
        has(value) for value in values
        if not isinstance(value, str) or _DIGIT.search(value) and (
            agent.has(value) and not user.has(value) and not alone(value) or replaced(value)))


_PRICE = re.compile(r"\$\s?(\d[\d,]*\.\d\d)(?!\d)")


@lru_cache(maxsize=1024)
def _prices(spoken: str) -> dict[str, frozenset[float]]:
    """The prices with cents the agent's words gave right after each id of five or more characters (before the next
    one, a line break or 80 characters), keeping only those given beside one id."""
    text = spoken.lower()
    found: dict[str, set[float]] = {}
    blank = _PRICE.sub(lambda match: " " * len(match.group()), text)
    marks = [(match.start(), match.end(), match.group().lstrip("#")) for match in _ID_TOKEN.finditer(blank)
             if _DIGIT.search(match.group()) and len(match.group().lstrip("#")) >= 5]
    for index, (_, end, token) in enumerate(marks):
        stop = min([end + 80, *(start for start, _, _ in marks[index + 1:index + 2])])
        window = text[end:stop].split("\n", 1)[0]
        found.setdefault(token, set()).update(float(amount.replace(",", "")) for amount in _PRICE.findall(window))
    owners: dict[float, set[str]] = {}
    for token, amounts in found.items():
        for amount in amounts:
            owners.setdefault(amount, set()).add(token)
    return {token: frozenset(amount for amount in amounts if len(owners[amount]) == 1)
            for token, amounts in found.items()}


def _aside(sentence: str) -> bool:
    """A sentence that opens another topic ("Also, do I have other flights?") and names nothing that would change or
    point back to this action."""
    return _ASIDE.match(sentence.strip(" -\t\"'")) is not None and _AMEND.search(sentence) is None


def is_yes(said: str) -> bool:
    """An explicit, unconditional yes: a sentence of the message opens with an affirmative ("yes", "I confirm",
    "please proceed"); nothing in the message changes, delays, refuses or sets a condition on the action ("even if"
    sets none, nor does an "if" that asks whether: "let me know if", "see if", "not sure if", nor "if so", "if that
    helps" or "if that's okay"); and no sentence up to that one asks or hedges, nor does a later one that also names a change (another
    item, a payment, a quantity), unless that one opens another topic ("Also, ...") and names nothing that would change
    or point back to the action. "Yes, please proceed. I'm sorry if I was unclear." and "Yes. Also, do I have other
    flights?" are a yes; "Yes. But use my other card." and "Yes. Also, can you ship it today?" are not."""
    text = re.sub(r"[*_`]", "", said.lower().replace("###stop###", ""))
    if _CHANGE.search(text):
        return False
    sentences = [sentence for sentence in re.split(r"(?<=[.!?])\s+|\n+", text) if sentence.strip()]
    for index, sentence in enumerate(sentences):
        clauses = (re.sub(r"^((and|so|um+|uh+|oh|well|then|oui|great|perfect|alright|all right|good|hi|hello)\b[,.!]*\s*)+",
                          "", clause.strip(" -\t\"'")) for clause in re.split(r"[.!;:]|\s\d+\.\s|,\s(?=and\b)", sentence))
        if any(_YES.match(clause) for clause in clauses):
            return not any(_DOUBT.search(before) for before in sentences[:index + 1]) and not any(
                _DOUBT.search(after) and _CUE.search(after) and not _aside(after) for after in sentences[index + 1:])
    return False


def _elsewhere(sentence: str, tool: str, arguments: Mapping[str, Any]) -> bool:
    """A sentence about the same action on other things: it names ids of the kind of an id the call names on its own
    (the reservation, the order; not an entry of a list, such as a flight of a booking), none of the call's ids, uses
    the first word of the tool's name ("cancel" for cancel_reservation) and nothing that would undo or change an
    action or its payment ("instead", "not", "only", "keep", "use", "charge", ...): "For UDMOP1 and XAZ3C0, I still
    want to cancel them if possible" beside a yes to cancelling 8C8K4E."""
    own, named = set(_id_values(arguments)), _ids(sentence)
    single = _id_values({key: value for key, value in arguments.items() if isinstance(value, str)})
    verb = tool.split("_")[0].lower()
    return (bool(named) and not named & own and any(_alike(token, value) for token in named for value in single)
            and re.search(rf"\b{re.escape(verb)}", sentence.lower()) is not None and _UNDO.search(sentence.lower()) is None)


def _reaffirms(sentence: str, tool: str) -> bool:
    """A sentence that grants a drawback and says the user still wants this action: "I understand I may not get a
    refund, but I still want to cancel so someone else can fly." It opens with "I understand", "I know", "I realize",
    "I accept", "I see", "I get" or "I'm aware"; after "but I still want to" comes the action's verb (the first word of
    the tool's name, "proceed", "go ahead" or one other word), maybe "it", "them", "with it" or "the reservation", then
    nothing or a reason ("to ...", "so ...", "because ...", "anyway"). It holds no digit, no question, nothing that
    delays, refuses or sets a condition, and after "but" nothing that names a change ("use", "only", "keep", "other",
    a refund): "I understand, but I still want to use my other card" is not one."""
    text = sentence.lower().strip(" -\t\"'").rstrip(".! ")
    found = _STILL.search(text)
    if found is None or _GRANT.match(text) is None or _DIGIT.search(text) or "?" in text or _CHANGE.search(text):
        return False
    tail = _STILL_TAIL.match(text[found.end():])
    if tail is None or tail["rest"] and _REASON.match(tail["rest"]) is None:
        return False
    verb = tail["verb"]
    kept = "" if verb.startswith(tool.split("_")[0].lower()) or verb in ("proceed", "go ahead", "go through") else verb
    wanted = f"{kept} {tail['object'] or ''} {tail['rest']}"
    return not (_CUE.search(wanted) or _UNDO.search(wanted) or re.search(r"\brefund", wanted))


def explicit_yes(tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                 earlier: Sequence[tuple[str, str]] = ()) -> bool:
    """The built-in judge: the user's message is an explicit yes and, when the host gave the agent's words, those words
    ask for the user's confirmation and, with the user's reply, show this call. A sentence of the reply about the same
    action on other things (`_elsewhere`) is not read as part of the answer about this call: its "if possible" is
    about those. Nor is a sentence that grants a drawback and still wants this action (`_reaffirms`): its "but" is not
    a hedge."""
    sentences = [sentence for sentence in re.split(r"(?<=[.!?])\s+|\n+", said) if sentence.strip()]
    answer = "\n".join(sentence for sentence in sentences
                       if not _elsewhere(sentence, tool, arguments) and not _reaffirms(sentence, tool))
    return is_yes(answer) and (shown is None or (_ASKS.search(_words(shown)) is not None
                                                 and shows(arguments, shown, earlier)))


JUDGE = """You decide whether a user confirmed one exact action of a customer-service agent before it runs.
Answer YES when the user's reply is an explicit yes to this action with these details: the agent's words (when given)
asked the user to confirm it and showed its details (which order, reservation or account, the items, amounts, dates,
payment), possibly in plain words such as an item's name or a card's last digits, and the reply accepts them. A reply
that accepts several actions at once ("yes to both", "proceed with all three") confirms each of them that the agent's
words showed. Remarks that do not touch this action (feelings, thanks, a question about something else) do not matter.
Answer NO when the reply refuses, hesitates, sets a condition, asks about this action, or asks for anything different
from these details (another item, amount, payment method or date); when the agent's words showed different details;
or when this action is not among what the user accepted. When in doubt, answer NO.
Reply with one word: YES or NO."""


def model_affirms(ask: Callable[[str, str], Any], context: int = 6) -> Affirms:
    """A judge that asks a model `ask(system, user) -> answer text` a strict yes/no question about the exact call,
    with the last `context` messages before the agent's words. An answer that is not a plain YES, or a call that
    fails, is not a yes."""
    def affirms(tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                earlier: Sequence[tuple[str, str]] = ()) -> bool:
        before = "\n".join(f"{role.upper()}: {text}" for role, text in list(earlier)[-context:]) if context else ""
        question = (f"<earlier_conversation>\n{before or '(none)'}\n</earlier_conversation>\n"
                    f"<agent_said>\n{shown if shown is not None else '(not given)'}\n</agent_said>\n"
                    f"<user_replied>\n{said}\n</user_replied>\n"
                    f"<action>\n{tool}({json.dumps(_plain(arguments), ensure_ascii=False, sort_keys=True)})\n</action>")
        try:
            answer = ask(JUDGE, question)
        except Exception:
            return False
        answer = answer[0] if isinstance(answer, tuple) else answer
        return isinstance(answer, str) and re.sub(r"[^a-z]", "", answer.lower()) == "yes"
    return affirms


@lru_cache(maxsize=4096)
def phrase_pattern(phrase: str) -> "re.Pattern[str]":
    """The pattern of one declared phrase (see the module text); a ValueError names what is wrong with it."""
    words = phrase.lower().replace("\u2019", "'").split()
    if not words or len(phrase) > 120 or words[0] == "..." or words[-1] == "...":
        raise ValueError(f"A phrase is one to a few words, and '...' stands only between two of them: {phrase!r}")
    parts: list[str] = []
    gap = False
    for word in words:
        if word == "...":
            if gap:
                raise ValueError(f"Two '...' in a row in {phrase!r}")
            gap = True
            continue
        if not re.fullmatch(r"[a-z0-9'*@._-]+", word) or not word.strip("*"):
            raise ValueError(f"A phrase word holds letters, digits, ' . - _ @ and *: {word!r} in {phrase!r}")
        if parts:
            parts.append(rf"[^a-z0-9']+(?:[a-z0-9']+[^a-z0-9']+){{0,{GAP}}}" if gap else r"[^a-z0-9']+")
        parts.append("[a-z0-9']*".join(re.escape(piece) for piece in word.split("*")))
        gap = False
    return re.compile(r"(?<![a-z0-9'])" + "".join(parts) + r"(?![a-z0-9'])")


def says(text: str, phrases: Sequence[str]) -> bool:
    """Whether the text uses one of the phrases."""
    lowered = text.lower().replace("\u2019", "'")
    return any(phrase_pattern(phrase).search(lowered) is not None for phrase in phrases)


def _token(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = str(value).strip().lower()
    return text or None


def _flat(text: str) -> str:
    """The text in lower case, with commas as spaces and one space between words."""
    return " ".join(text.lower().replace(",", " ").split())


def spellings(day: date) -> list[str]:
    """The spellings of a date that `mentioned(day, "date")` looks for, as `_flat` leaves them: 03/15/1992, 3/15/1992,
    1992-03-15, march 15 1992, 15 march 1992 and march 15th 1992 (with any of st, nd, rd and th)."""
    month, number, year = MONTHS[day.month - 1], day.day, day.year
    return [f"{day.month:02d}/{number:02d}/{year}", f"{day.month}/{number}/{year}", f"{year}-{day.month:02d}-{number:02d}",
            f"{month} {number} {year}", f"{number} {month} {year}",
            *(f"{month} {number}{suffix} {year}" for suffix in ("st", "nd", "rd", "th"))]


class Conversation(Mapping[str, Any]):
    """The facts the host set, readable as a Mapping; `called.<tool>` also reads whether that tool ran in this
    conversation (True or False), and `calls` the calls that ran, in order. Safe to use from several threads; `to_json`
    and `from_json` keep it between requests. `id` names the conversation (a random one unless given): a person's
    approval of a call the guard held is bound to the conversation the call came from."""

    def __init__(self, facts: Mapping[str, Any] | None = None, *, id: str | None = None,
                 affirms: Affirms | None = None, turns: int = 1, seconds: float = 600.0,
                 clock: Callable[[], float] = time.time) -> None:
        if type(turns) is not int or turns < 1 or type(seconds) not in (int, float) or not seconds > 0:
            raise ValueError("turns is a whole number of user messages (at least 1) and seconds a positive number")
        if id is not None and (not isinstance(id, str) or not id):
            raise ValueError("A conversation's id is a non-empty text")
        self.id: str = id if id is not None else secrets.token_hex(8)
        self.facts: dict[str, Any] = dict(facts or {})
        self.affirms: Affirms = affirms or explicit_yes
        self.turns, self.seconds, self.clock = turns, float(seconds), clock
        self._lock = threading.RLock()
        self._turn = 0
        self._history: list[tuple[str, str]] = []
        self._agent_from = 0
        self._confirmed: dict[str, dict[str, Any]] = {}
        self._called: dict[str, int] = {}
        self._calls: list[dict[str, Any]] = []
        self._asked: dict[str, Any] | None = None
        self._offer: dict[str, Any] | None = None

    def __getitem__(self, name: str) -> Any:
        with self._lock:
            if name in self.facts:
                return self.facts[name]
            if isinstance(name, str) and name.startswith(CALLED) and len(name) > len(CALLED):
                return name[len(CALLED):] in self._called
            if name == CALLS:
                return [dict(call) for call in self._calls]
            raise KeyError(name)

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            return iter(list(self.facts))

    def __len__(self) -> int:
        with self._lock:
            return len(self.facts)

    def set(self, name: str, value: Any) -> None:
        """A fact the host established about this conversation."""
        with self._lock:
            self.facts[name] = value

    def confirm(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The host saw the user say yes to exactly this call."""
        with self._lock:
            self._confirmed[call_key(tool, arguments)] = {"turn": self._turn, "at": self.clock()}

    def agent_said(self, text: str) -> None:
        """What the agent said to the user; the judge checks the user's answer against it."""
        with self._lock:
            if text and text.strip():
                self._history.append(("agent", text))

    def user_said(self, text: str) -> bool:
        """The user's next message. True when it confirmed the call the guard last asked a confirmation for."""
        with self._lock:
            now, turn_from = self.clock(), self._agent_from
            shown = "\n".join(said for _, said in self._history[turn_from:]) or None
            self._turn += 1
            self._history.append(("user", text))
            self._agent_from, self._offer, asked = len(self._history), None, self._asked
            if asked is not None and now - asked["at"] < self.seconds:
                start = min(asked["from"], turn_from)
                words = "\n".join(said for role, said in self._history[start:-1] if role == "agent") or None
                if self._judge(asked["tool"], asked["arguments"], text, words, self._history[:start]):
                    self._asked = None
                    self._confirmed[asked["key"]] = {"turn": self._turn, "at": now}
                    return True
                if _QUESTION.match(text.replace("###STOP###", "").strip()):
                    return False
            self._asked = None
            if shown is not None:
                self._offer = {"said": text, "shown": shown, "from": turn_from, "at": now, "used": []}
            return False

    def confirmed(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        """Whether the user confirmed exactly this call. The `confirmed` binding reads it. When not, this call becomes
        the one the user is being asked about."""
        with self._lock:
            key, now = call_key(tool, arguments), self.clock()
            found = self._confirmed.get(key)
            if found is not None and self._turn - found["turn"] < self.turns and now - found["at"] < self.seconds:
                return True
            self._confirmed.pop(key, None)
            offer = self._offer
            if (offer is not None and key not in offer["used"] and now - offer["at"] < self.seconds
                    and [tool, _id_values(arguments)] not in offer.get("ran", [])
                    and self._judge(tool, arguments, offer["said"], offer["shown"], self._history[:offer["from"]])):
                offer["used"].append(key)
                self._confirmed[key] = {"turn": self._turn, "at": now}
                return True
            if self._asked is None or self._asked["key"] != key:
                self._asked = {"key": key, "tool": tool, "arguments": _plain(arguments), "at": now,
                               "from": self._agent_from}
            return False

    def executed(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The call ran: its confirmation is used up, `called.<tool>` reads True from now on and `calls` ends with it."""
        with self._lock:
            key = call_key(tool, arguments)
            self._confirmed.pop(key, None)
            if self._asked is not None and self._asked["key"] == key:
                self._asked = None
            self._called[tool] = self._called.get(tool, 0) + 1
            self._calls.append({"tool": tool, "arguments": _plain(arguments)})
            if self._offer is not None:
                self._offer.setdefault("ran", []).append([tool, _id_values(arguments)])

    def mentioned(self, value: Any, form: str = "word") -> bool:
        """Whether the user wrote this value in their own messages. `form` says how it may be written:
        - "word": as a whole word or number of one message, ignoring case (an id, an amount);
        - "text": anywhere in their messages read one after the other, not run together with other letters, digits or
          underscores, ignoring case, commas and how many spaces stand between words (an email address, "742 Maple");
        - "digits": its digits, in their order and next to one another, among all the digits the user wrote, whatever
          stands between those (a phone number given as (512) 555-0147 or 512.555.0147);
        - "date": a date (a `date` or `datetime`) in one of the `spellings` of it, read as "text" is."""
        if form not in MENTIONED_AS:
            raise ValueError(f"form is one of {', '.join(MENTIONED_AS)}, not {form!r}")
        token = _token(value)
        with self._lock:
            said = [text for role, text in self._history if role == "user"]
        if form == "word":
            if token is None:
                return False
            pattern = re.compile(rf"(?<![0-9a-z]){re.escape(token)}(?![0-9a-z])")
            return any(pattern.search(text.lower()) is not None for text in said)
        if form == "digits":
            digits = re.sub(r"\D", "", token or "")
            return bool(digits) and digits in re.sub(r"\D", "", " ".join(said))
        if form == "date":
            wanted = spellings(value.date() if isinstance(value, datetime) else value) if isinstance(value, date) else []
        else:
            wanted = [_flat(token)] if token is not None and _flat(token) else []
        text = _flat(" ".join(said))
        return any(re.search(rf"(?<!\w){re.escape(found)}(?!\w)", text) is not None for found in wanted)

    def stated(self, categories: Mapping[str, Sequence[str]]) -> str | None:
        """The category of the user's latest message that uses one of the phrases declared for it, the categories
        tried in their order; None when no message of the user uses any of them."""
        with self._lock:
            said = [text for role, text in self._history if role == "user"]
        for text in reversed(said):
            for category, phrases in categories.items():
                if says(text, phrases):
                    return category
        return None

    def _judge(self, tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
               earlier: Sequence[tuple[str, str]]) -> bool:
        try:
            return bool(self.affirms(tool, arguments, said, shown, list(earlier)))
        except Exception:
            return False

    def to_json(self) -> str:
        """The whole conversation as JSON text; the facts must be JSON values."""
        with self._lock:
            state = {"id": self.id, "facts": self.facts, "turns": self.turns, "seconds": self.seconds, "turn": self._turn,
                     "history": self._history, "agent_from": self._agent_from, "confirmed": self._confirmed,
                     "called": self._called, "calls": self._calls, "asked": self._asked, "offer": self._offer}
            try:
                return json.dumps(state, ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Only JSON values can be saved as conversation facts: {error}") from error

    @classmethod
    def from_json(cls, text: str, *, affirms: Affirms | None = None,
                  clock: Callable[[], float] = time.time) -> "Conversation":
        """A conversation saved with `to_json`. The host gives its judge and clock again."""
        try:
            state = json.loads(text)
            conversation = cls(state["facts"], id=state.get("id"), affirms=affirms, turns=state["turns"],
                               seconds=state["seconds"], clock=clock)
            conversation._turn, conversation._agent_from = int(state["turn"]), int(state["agent_from"])
            conversation._history = [(str(role), str(said)) for role, said in state["history"]]
            conversation._confirmed = {str(key): dict(value) for key, value in state["confirmed"].items()}
            conversation._called = {str(tool): int(count) for tool, count in state["called"].items()}
            conversation._calls = [{"tool": str(call["tool"]), "arguments": dict(call["arguments"])}
                                   for call in state.get("calls", [])]
            conversation._asked, conversation._offer = state["asked"], state["offer"]
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"Not a saved conversation (save one with Conversation.to_json): {error}") from error
        return conversation
