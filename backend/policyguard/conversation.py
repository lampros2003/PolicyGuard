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
  ("yes, cancel both" confirms both calls the agent's words showed), once per call.

A confirmation counts until the call runs (`executed`), until `turns` more user messages have passed, and for at most
`seconds`. The judge is `affirms(tool, arguments, said, shown, earlier)`: the user's words, the agent's words the user
answered (None when the host gave none) and the conversation before them as (role, text) pairs. `explicit_yes` is the
built-in judge; `model_affirms(ask)` builds one that asks a model.
"""
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any

Affirms = Callable[[str, Mapping[str, Any], str, "str | None", Sequence[tuple[str, str]]], bool]
CALLED = "called."

_YES = re.compile(r"^(yes|yeah|yep|yup|confirm(ed)?|i confirm|correct|that'?s (correct|right)|go ahead|proceed|do it|"
                  r"please (do|proceed|go ahead)|affirmative|absolutely|definitely|sure|ok(ay)?|"
                  r"i'?ll go ahead|please process|"
                  r"(i'?d like to|i would like to|i want to|let'?s) (proceed|go ahead))\b")
_CHANGE = re.compile(r"\b(wait|hold on|hold off|not yet|instead|rather than|never ?mind|make it|changed? my mind|"
                     r"on second thought|unless|as long as|provided that|only if)\b|(?<!sorry )\bif\b|"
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
    """Words prepared for finding values in them."""

    def __init__(self, text: str) -> None:
        self.raw, self.words = text.lower(), _words(text)
        self.numbers = {float(found.replace(",", "")) for found in _NUMBER.findall(self.words)}

    def has(self, value: Any) -> bool:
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


def _alike(one: str, other: str) -> bool:
    """Whether two ids could be mixed up: the same pattern of letter and digit runs ("hat078" and "hat118",
    "credit_card_1" and "gift_card_2"), or, without separators, the same length and both irregular ("obut9v" and
    "k1nw8n")."""
    shape = lambda token: re.sub(r"[a-z]+", "a", re.sub(r"\d+", "9", token))
    if shape(one) == shape(other) and (re.search(r"[_-]", one) or len(one) == len(other)):
        return True
    return (len(one) == len(other) and not re.search(r"[_-]", one + other)
            and len(shape(one)) >= 3 and len(shape(other)) >= 3)


def _ids(text: str) -> set[str]:
    return {token.lstrip("#") for token in re.findall(r"#?[a-z0-9]+(?:[_-][a-z0-9]+)*", text.lower())
            if re.search(r"\d", token)}


def shows(arguments: Mapping[str, Any], text: str, earlier: Sequence[tuple[str, str]] = ()) -> bool:
    """Whether the words show this call: at least one of its values is in them, every number (a quantity, an amount),
    and every text with a digit (an id, a date) that the agent put in words earlier in the conversation and the user
    never said themselves, unless the agent's words never named another id of the same shape (then there was nothing
    to mix it up with). An id also shows as its longest run of digits ("card 2198526" for credit_card_2198526)."""
    values, said = list(_values(arguments)), _Text(text)
    spoken = "\n".join(words for role, words in earlier if role == "agent")
    agent, user = _Text(spoken), _Text("\n".join(words for role, words in earlier if role == "user"))
    named = _ids(f"{spoken}\n{text}")

    def alone(value: str) -> bool:
        own = value.lower().lstrip("#")
        return not re.fullmatch(r"\d{4}-\d{2}-\d{2}", own) and not any(
            token != own and _alike(own, token) for token in named)

    return (not values or any(said.has(value) for value in values)) and all(
        said.has(value) for value in values
        if not isinstance(value, str) or re.search(r"\d", value) and agent.has(value) and not user.has(value)
        and not alone(value))


def is_yes(said: str) -> bool:
    """An explicit, unconditional yes: a sentence of the message opens with an affirmative ("yes", "I confirm",
    "please proceed"); nothing in the message changes, delays, refuses or sets a condition on the action; and no
    sentence up to that one asks or hedges, nor does a later one that also names a change (another item, a payment, a
    quantity). "Yes, please proceed. I'm sorry if I was unclear." is a yes; "Yes. But use my other card." is not."""
    text = re.sub(r"[*_`]", "", said.lower().replace("###stop###", ""))
    if _CHANGE.search(text):
        return False
    sentences = [sentence for sentence in re.split(r"(?<=[.!?])\s+|\n+", text) if sentence.strip()]
    for index, sentence in enumerate(sentences):
        clauses = (re.sub(r"^((and|so|um+|uh+|oh|well|then|oui|great|perfect|alright|all right|good|hi|hello)\b[,.!]*\s*)+",
                          "", clause.strip(" -\t\"'")) for clause in re.split(r"[.!;:]|\s\d+\.\s|,\s(?=and\b)", sentence))
        if any(_YES.match(clause) for clause in clauses):
            return not any(_DOUBT.search(before) for before in sentences[:index + 1]) and not any(
                _DOUBT.search(after) and _CUE.search(after) for after in sentences[index + 1:])
    return False


def explicit_yes(tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                 earlier: Sequence[tuple[str, str]] = ()) -> bool:
    """The built-in judge: the user's message is an explicit yes and, when the host gave the agent's words, those words
    ask for the user's confirmation and, with the user's reply, show this call."""
    return is_yes(said) and (shown is None or (_ASKS.search(_words(shown)) is not None
                                               and shows(arguments, f"{shown}\n{said}", earlier)))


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


class Conversation(Mapping[str, Any]):
    """The facts the host set, readable as a Mapping; `called.<tool>` also reads whether that tool ran in this
    conversation (True or False). Safe to use from several threads; `to_json` and `from_json` keep it between
    requests. `id` names the conversation (a random one unless given): a person's approval of a call the guard held is
    bound to the conversation the call came from."""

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
        self._asked: dict[str, Any] | None = None
        self._offer: dict[str, Any] | None = None

    def __getitem__(self, name: str) -> Any:
        with self._lock:
            if name in self.facts:
                return self.facts[name]
            if isinstance(name, str) and name.startswith(CALLED) and len(name) > len(CALLED):
                return name[len(CALLED):] in self._called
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
                    and self._judge(tool, arguments, offer["said"], offer["shown"], self._history[:offer["from"]])):
                offer["used"].append(key)
                self._confirmed[key] = {"turn": self._turn, "at": now}
                return True
            if self._asked is None or self._asked["key"] != key:
                self._asked = {"key": key, "tool": tool, "arguments": _plain(arguments), "at": now,
                               "from": self._agent_from}
            return False

    def executed(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The call ran: its confirmation is used up, and `called.<tool>` reads True from now on."""
        with self._lock:
            key = call_key(tool, arguments)
            self._confirmed.pop(key, None)
            if self._asked is not None and self._asked["key"] == key:
                self._asked = None
            self._called[tool] = self._called.get(tool, 0) + 1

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
                     "called": self._called, "asked": self._asked, "offer": self._offer}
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
            conversation._asked, conversation._offer = state["asked"], state["offer"]
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"Not a saved conversation (save one with Conversation.to_json): {error}") from error
        return conversation
