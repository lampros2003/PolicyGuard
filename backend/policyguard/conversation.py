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
built-in judge, which takes a yes in English, French, Spanish, Portuguese, Italian, German, Greek and Russian;
`model_affirms(ask)` builds one that asks a model. When a call is not confirmed, `unconfirmed(tool, arguments)` says why
in one sentence for the agent: with the built-in judge, that the agent's words did not ask for a yes, which values of the
call they did not show, what in the user's reply made it no plain yes (`why_not_yes`), that the user has not been asked
or has not answered yet, or that their yes is too old or was used by a call that ran; with another judge, a plain
sentence.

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

What the calls returned tells the judge what an id stands for: `returned(tool, result)` keeps, of each id a tool result
describes, the short fields of the object that carries it or is keyed by it (`records_of`: a card's brand and last
four digits, an item's name and options), for the `KEPT_RECORDS` ids described last. When the agent's words describe a
value of the call by such a field instead of by its id ("the Visa ending 6791"), the built-in judge holds them to it:
words that describe another id of the same kind, by a run of three or more digits or a whole name its record has and
the call's own does not, did not show the call; words that describe the call's own id show it. A model judge made with
`model_affirms` is given the records of the call's ids. Without results the judges read the words alone, as before.
"""
import inspect
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import date, datetime
from functools import lru_cache
from typing import Any, cast

Affirms = Callable[[str, Mapping[str, Any], str, "str | None", Sequence[tuple[str, str]]], bool]
Records = Mapping[str, Mapping[str, Any]]
"""What tool results said about each id: {id: {field: short text or number}} (`records_of`)."""
CALLED = "called."
CALLS = "calls"
GAP = 6
KEPT_REASONS = 64  # the calls whose latest reason for not being confirmed a conversation keeps
KEPT_RECORDS = 256  # the ids whose records a conversation keeps: those the tool results described last
RECORD_FIELDS = 16  # the fields kept of each id, the latest
RECORD_LINES = 8  # the call's ids whose records a model judge is shown
RECORD_LINE = 240  # the longest record line a model judge is shown, in characters
NOT_ASKED = "The user has not been asked to confirm this call yet."
NOT_ANSWERED = "You asked the user to confirm this call and they have not answered yet."
USED = "The user's yes to this call was used when the call ran; running it again needs a new yes."
RAN = "The user's yes was used by a call of this tool on the same ids that ran since; this call needs a new yes."
EXPIRED = "The user's yes is too old to count: it came more than {seconds:g} seconds ago."
NOT_TAKEN = "The user has not given an explicit yes to exactly this call."
MENTIONED_AS = ("word", "text", "digits", "date")
MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"]

# The affirmatives, hedges, conditions, waits and refusals of French, Spanish, Portuguese, Italian, German, Greek and
# Russian stand beside the English ones. Spanish and French "si" (and Portuguese "sim", also a SIM card) is a yes only
# alone before punctuation or the end ("Sí, adelante", "Si."); followed by a word it is "if" ("Si es posible, ...").
_PAUSE = r"\s*(?:[,.!;:]|$)"
_ALONE = rf"(?={_PAUSE})"
_YES = re.compile(r"^(yes|yeah|yep|yup|confirm(ed)?|i confirm|correct|that'?s (correct|right)|go ahead|proceed|do it|"
                  r"please (do|proceed|go ahead)|affirmative|absolutely|definitely|sure|ok(ay)?|"
                  r"i'?ll go ahead|please process|"
                  r"(i'?d like to|i would like to|i want to|let'?s) (proceed|go ahead)|"
                  r"oui|d['’]accord|allez[- ]y|vas[- ]y|bien s[ûu]r|je (le )?confirme|c['’]est (bon|correct|exact)|"
                  r"tout à fait|absolument|exactement|certainement|"
                  rf"si{_ALONE}|s[íì]|claro|adelante|de acuerdo|vale|(lo )?confirmo|correcto|por supuesto|desde luego|"
                  r"procede|proceda|hazlo|h[áa]galo|est[áa] bien|"
                  rf"sim{_ALONE}|pode(?! ser\b)|certo|com certeza|prossiga|pode prosseguir|v[áa] em frente|t[áa] bom|"
                  r"de acordo|correto|isso mesmo|tudo bem|"
                  r"certamente|va bene|procedi|procediamo|vai pure|vai avanti|confermo|esatto|corretto|assolutamente|"
                  r"fallo|fai pure|"
                  r"ja|jawohl|einverstanden|mach das|mach es|machen sie (das|es)|bitte fortfahren|fahren sie fort|"
                  r"ich bestätige|bestätigt|genau|richtig|klar|natürlich|in ordnung|gerne?|selbstverständlich|"
                  r"auf jeden fall|sicher|"
                  r"ν[αά]ι|εντ[άα]ξει|προχ[ώω]ρα|προχωρ[ήη]στε|προχ[ώω]ρησε|β[εέ]βαια|βεβα[ίι]ως|φυσικ[άα]|σωστ[άα]|"
                  r"επιβεβαι[ώω]νω|συμφων[ώω]|κ[άα]ν[εέ] το|"
                  r"да|хорошо|давай(те)?|конечно|подтверждаю|согласен|согласна|верно|правильно|продолжайте|ладно|ок|"
                  r"разумеется)\b")
# A French verb of wanting or of an action, after its object pronouns: "ne l'annulez pas", "je ne veux pas".
_ACTS_FR = (r"(?:(?:les|le|la|l['’]|me|m['’]|lui|leur|y|en)\s*)*"
            r"(?:veu[xt]|voulons|voulez|veulent|(?:voudr|souhait|désir|procéd|proced|continu|fai|r[ée]serv|annul|chang|"
            r"modifi|factur|débit|utilis|envoi|envoy|trait|confirm|accept|échang|retourn|achet|command|pa[iy]|touch)\w*|"
            r"allez|va|vas)\b")
_CHANGE = re.compile(r"\b(wait|hold on|hold off|not yet|instead|rather than|never ?mind|make it(?! (happen|so|official|binding|quick|quickly|snappy|fast|count|work)\b)|changed? my mind|"
                     r"on second thought|unless|as long as|provided that|only if)\b|"
                     r"(?<!sorry )(?<!even )(?<!know )(?<!see )(?<!sure )(?<!wonder )(?<!wondering )(?<!ask )(?<!asking )\bif\b"
                     r"(?! so\b| that helps\b| that'?s (okay|ok|alright|all right|fine)\b| that is (okay|ok|alright|fine)\b)|"
                     r"(^|[.!;:\n]\s*)(actually|stop)\b|"
                     r"\b(don'?t|do not|didn'?t|not)\s+(want to\s+)?(proceed|go|do|book|cancel|change|charge|use|make|"
                     r"send|process|confirm|agree|exchange|return|modify|update|order|buy|purchase|pay)\b|"
                     # waits, "not yet", "instead", "never mind", conditions, "if" and refusals in the other languages
                     r"\b(attendez|attendre|un instant|un moment|pas encore|pas tout de suite|plutôt|à la place|au lieu|"
                     r"laissez tomber|laisse tomber|changé d['’]avis|à moins|pourvu qu|à condition|"
                     r"espera|espere|esperen|esperad|un momento|todav[íi]a no|a[úu]n no|en lugar de|en vez de|mejor no|"
                     r"olv[íi]dalo|olv[íi]delo|d[ée]jalo|cambi[ée] de (opini[óo]n|idea)|a menos que|salvo que|siempre que|"
                     r"siempre y cuando|con tal de que|"
                     r"um momento|ainda n[ãa]o|em vez|ao inv[ée]s|em lugar de|esquece|esque[çc]a|deixa pra l[áa]|"
                     r"mudei de ideia|a n[ãa]o ser que|desde que|contanto que|"
                     r"aspetta|aspetti|aspettate|un attimo|non ancora|invece|piuttosto|lascia perdere|lasci perdere|"
                     r"lascia stare|ho cambiato idea|a meno che|purché|a condizione|"
                     r"warte|warten|wartet|einen moment|moment mal|noch nicht|stattdessen|lieber|vergiss es|"
                     r"vergessen sie es|anders überlegt|es sei denn|solange|sofern|vorausgesetzt|"
                     r"περίμενε|περιμένετε|περιμενε|μια στιγμή|όχι ακόμα|όχι ακόμη|αντί|ξέχνα το|άλλαξα γνώμη|"
                     r"εκτός αν|εκτός εάν|αρκεί|"
                     r"подожд\w*|погоди|погодите|секунду|минуту|ещё нет|еще нет|пока нет|вместо|лучше|неважно|"
                     r"забудьте|забудь|передумал[аи]?|при условии|лишь бы|"
                     r"nein|όχι|οχι|нет|n[ãa]o|nicht|δεν|μην|μη|не)\b|"
                     # "if", but not "even if" ("auch wenn", "mesmo se", "anche se", "κι αν", "даже если", "même si")
                     r"(?<!\bauch )(?<!\bselbst )\bwenn\b|(?<!\bmesmo )(?<!\banche )\bse\b|(?<!\bκι )(?<!\bκαι )\b(αν|εάν)\b|"
                     r"(?<!\bдаже )\bесли\b|"
                     r"\bfalls\s+(es|das|sie|ich|du|wir|ihr|möglich|nötig|notwendig|nicht|der|die|dem|den|ein|eine|kein|"
                     r"keine)\b|"
                     rf"(?<!\bmême )(?<!\bmeme )(?<!\bincluso )(?<!\baun )(?<!\baún )\bsi\b(?!{_PAUSE})|"
                     r"\bnon\b(?:\s*(?:[,.!;:]|$)|\s+(?:merci|grazie|lo|la|li|le|mi|ci|ne|vi|è|voglio|vorrei|adesso|ora|"
                     r"più|procedere|procedete|proceda|annullare|annullate|annulli|cancellare|cancellate|cambiare|cambiate|"
                     r"modificare|fare|fate|faccia|confermo|confermare|toccare|usare|pagare|addebitare|prenotare|inviare|"
                     r"spedire)\b)|"
                     rf"(?<![\w'’])n(?:e\s+|['’]){_ACTS_FR}(?:\s+\w+)?\s+(pas|plus|jamais|rien)\b|"
                     rf"\bne\s+(pas|plus|jamais|rien)\s+{_ACTS_FR}|"
                     r"(?<![\w'’])n(?:e\s+|['’])(suis|sommes|est|êtes)\s+pas\s+d['’]accord\b|"
                     r"\bno\s+(?:(?:lo|la|los|las|me|se|le|les)\s+)?(?:cancel(?:e|es|en|ar)|cambi(?:e|es|en|ar)|"
                     r"hag(?:a|as|an)|hacer|proced(?:a|as|an|er)|cobr(?:e|es|en|ar)|envi(?:e|es|en|ar)|compr(?:e|es|en|ar)|"
                     r"pag(?:ue|ues|uen|ar)|devuelv(?:a|as|an)|devolver|modifiqu(?:e|es|en)|modificar|actualic(?:e|es|en)|"
                     r"actualizar|confirm(?:o|es|en|ar)|quiero|quiere|queremos|deseo|sig(?:a|as|an)|"
                     r"contin[úu]e|continuar|reservar|toque|toques)\b|"
                     r"(^|[.!;:\n]\s*)(en fait|en realidad|de hecho|eigentlich|in realtà|na verdade|на самом деле|"
                     r"вообще-то|στην πραγματικότητα|arrête|arrêtez|stopp|halt|basta|fermati|fermatevi|pare|para ya|"
                     r"σταμάτα|σταματήστε|стоп|остановитесь|прекратите)\b")
_HEDGE = (r"\b(mais|pero|aber|mas|αλλά|αλλα|но|cependant|pourtant|toutefois|sin embargo|aunque|jedoch|allerdings|però|"
          r"tuttavia|porém|contudo|entretanto|όμως|ωστόσο|однако|хотя|peut[- ]être|quiz[áa]s?|tal vez|a lo mejor|"
          r"vielleicht|eventuell|forse|magari|talvez|ίσως|может быть|наверное|возможно|pas s[ûu]r|pas certain|"
          r"no estoy segur[oa]|nicht sicher|non sono sicur[oa]|n[ãa]o tenho certeza|n[ãa]o sei|δεν είμαι σίγουρ\w+|"
          r"не увер\w+|sauf|excepto|salvo|außer|ausser|tranne|eccetto|exceto|εκτός|кроме)\b|"
          r"\bma\b(?=\s+[^\W\d_])")
_FOREIGN_HEDGE = re.compile(_HEDGE)  # but, however, maybe, not sure and except in the other languages
_DOUBT = re.compile(r"\?|[¿\u037e\uff1f]|\b(but|however|maybe|perhaps|not sure|except|though)\b|" + _HEDGE)
_CUE = re.compile(r"\d|\b(use|change|switch|prefer|rather|different|another|other|only|add|remove|more|less|fewer|"
                  r"make|want|would like|i'?d like|wish|pay|charge|refund to|send|ship|deliver|cancel|keep|exchange|"
                  r"return|modify|book|upgrade|downgrade|size|colou?r|one|two|three|four|five|six|seven|eight|nine|"
                  r"ten|half|all|both|none)\b|"
                  r"\b(utilise[rz]?|usar|usare|usi|utilizz\w+|utilizar|utiliza|benutz\w+|verwend\w+|χρησιμοποι\w+|"
                  r"использ\w+|changez|cambi\w+|änder\w+|wechsel\w+|mud(ar|e|a|em)|alter(ar|e|a)|αλλά[ξζ]\w+|"
                  r"αλλαγ\w+|измен\w+|поменя\w+|autres?|otr[ao]s?|andere[nrsm]?|altr[aoie]|outr[ao]s?|"
                  r"άλλ[οηαε]\w*|друг\w+|diferente|différente?|verschieden\w*|divers[ao]|seulement|sólo|solamente|"
                  r"nur|soltanto|apenas|somente|μόνο|только|payer|payez|pagar|pague|pago|paga|pagare|zahl\w+|"
                  r"bezahl\w+|πληρ\w+|оплат\w+|rembours\w+|reembols\w+|erstatt\w+|rimbors\w+|επιστροφ\w+|"
                  r"возврат\w*|cartes?|tarjetas?|karten?|carta|cartão|κάρτα|карт\w+|garder|gardez|conservar|"
                  r"conservez|conservare|mantener|mantenga|manter|mantenha|behalt\w+|tenere|tenga|κρατ\w+|"
                  r"остав\w+|más|menos|mehr|weniger|più|meno|περισσότερ\w+|λιγότερ\w+|больше|меньше|ajout\w+|"
                  r"añad\w+|agreg\w+|hinzufüg\w+|aggiung\w+|adicion\w+|προσθ\w+|добав\w+|deux|trois|dos|tres|"
                  r"zwei|drei|dois|duas|três|δύο|τρία|два|две|три)\b")
_ASKS = re.compile(r"\b(confirm|proceed|go ahead|shall i|should i|do you want me to|would you like me to|"
                   r"want me to|ok(ay)? (to|with)|is that (ok|okay|correct|right|alright)|are you sure|"
                   r"(yes|y) ?/ ?(no|n)|please reply|agree|"
                   r"confirme[sz]?|confirmer|confirma[rs]?|confirmo|conferm[aio]|confermate|confermare|bestätigen|"
                   r"bestätigst|подтверд\w*|επιβεβαι\w*|procéder|proceder|procedere|prosseguir|prossiga|fortfahren|"
                   r"продолж\w*|προχωρ\w*|(oui|s[íì]|si|ja|sim|ναι|да) ?/ ?(non|no|nein|n[ãa]o|όχι|нет))\b")
_QUESTION = re.compile(r"^[^.!]*\?\s*$")
_ASIDE = re.compile(r"^(and\s+)?(also|additionally|separately|by the way|btw|one more thing|on another note|in addition|"
                    r"unrelated(ly)?)\b")
_AMEND = re.compile(r"\b(but|however|though|instead|rather|except|unless|only|use|switch|change|prefer|different|pay|"
                    r"charge|refund|send|ship|deliver|keep|add|remove|make it|this|that|it)\b")
_UNDO = re.compile(r"\b(instead|rather|actually|wait|hold (on|off)|stop|never ?mind|changed? my mind|only|except|unless|"
                   r"keep|no longer|change|switch|prefer|use|using|charge|pay|paid|put|not|don'?t|do not|didn'?t|"
                   r"doesn'?t|does not|won'?t|will not)\b")
_GRANT = re.compile(r"^(i\s+(understand|know|reali[sz]e|accept|see|get)|i'?m\s+aware|i\s+am\s+aware)\b")
# A sentence about what happens once the action is done ("After this return is complete, could you tell me ...?")
# takes the action as agreed; one that names a change, a payment or another action is not read that way.
_AFTER = re.compile(r"^(and\s+)?(also,?\s+)?(after|once|when)\s+((this|that|the|my)(\s+\w+){1,2}|this|that|it|"
                    r"everything|all\s+(of\s+)?this)\s*(is|are|has been|have been|was|were|gets?|goes|went|'s)\s+"
                    r"(done|complete|completed|processed|finished|through|submitted)\b")
_AFTER_CHANGE = re.compile(r"\b(instead|rather|only|except|unless|not|don'?t|do not|switch|change|use|using|prefer|"
                           r"different|another|other\s+(card|account|method|address|payment)|charge|refund\s+(it\s+)?to|"
                           r"send\s+(it|the refund|the money)\s+to|wait|hold|cancel|but|however|though)\b")
# What makes a sentence that grants something ("I see, ...") ask for a change: "I see, use PayPal instead of the card."
_GRANT_CHANGE = re.compile(r"\b(use|using|switch|change|prefer|charge|put|keep|only|rather|please|let'?s|make it|"
                           r"send it|ship it|refund it|do it|go with)\b")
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
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+|\n+")
_CLAUSE_END = re.compile(r"[.!;:]|\s\d+\.\s|,\s(?=and\b)")
_FILLER = re.compile(r"^((and|so|um+|uh+|oh|well|then|great|perfect|alright|all right|good|hi|hello|"
                     r"alors|bon|bonjour|bueno|pues|hola|bom|então|ol[áa]|allora|beh|ciao|hallo|ну|λοιπόν|parfait|"
                     r"perfecto|perfeito|perfetto|perfekt|génial|très bien|muy bien|sehr gut|gut|molto bene|bene|"
                     r"ottimo|ótimo|τέλεια|отлично)\b[,.!]*\s*)+")
_CLAUSE_STOP = re.compile(r"[.!?;:](?=\s|$)|\n")  # where a clause ends, unlike the point in "$1.50"
_QUOTED = 80  # the longest quote of the user's words in a reason, in characters
# What a tool result is read for: the fields that name an id, those that hold a name, a run of three or more digits
# that is not part of an amount ("1,917.21") and a value that is a date or a time, which gives no digits to match.
_ID_FIELD = re.compile(r"^(id|Id|ID)$|[_-](id|ID)$|[a-z0-9]Id$")
_NAME_FIELD = re.compile(r"^(name|brand)$|[_-]name$|[a-z]Name$", re.IGNORECASE)
_RUN = re.compile(r"(?<!\d)(?<!\d[.,])\d{3,}(?!\d)(?![.,]\d)")
_DATELIKE = re.compile(r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}:\d{2}|(?<!\d)\d{1,2}/\d{1,2}(/\d{2,4})?(?!\d)|(?<!\d)\d{1,2}/\d{4}(?!\d)")
_FIELD_CHARS = 64  # the longest text kept as a field of a record
_KEY_CHARS = 40  # the longest field name kept
_NAME_CHARS = 40  # the longest name matched whole
_RESULT_CHARS = 262_144  # the longest tool result read, in characters
_NODES = 20_000  # the most JSON values read of one result
_DEPTH = 12  # the deepest a record is looked for in a result
_NESTED = 2  # how deep the fields of the objects in a record without an id of their own are read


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


def _norm(token: str) -> str:
    return token.strip().lower().lstrip("#")


def _is_id(text: str) -> bool:
    """A text that can be an id: one token of letters and digits (with _ or - between), at least two digits, no date."""
    token = _norm(text)
    return (3 <= len(token) <= 64 and _ID_TOKEN.fullmatch(token) is not None and len(_DIGIT.findall(token)) >= 2
            and _ISO_DATE.search(token) is None)


def _stems(container: str | None) -> list[str]:
    """The field names, without separators, that name the id of an object in a list or field called `container`:
    "itemid" in "items", "deliveryid" in "deliveries"."""
    if not container:
        return []
    name = re.sub(r"[^a-z0-9]", "", container.lower())
    stems = [name, *([name[:-1]] if name.endswith("s") else []), *([name[:-2]] if name.endswith("es") else []),
             *([name[:-3] + "y"] if name.endswith("ies") else [])]
    return [f"{stem}id" for stem in stems if stem]


def _payloads(result: Any) -> Iterator[Any]:
    """The JSON values a tool result holds: the value itself, JSON text parsed, an MCP tool result's structured content or
    the JSON of its text blocks, a model's `model_dump`."""
    if isinstance(result, (bytes, bytearray)):
        result = bytes(result).decode("utf-8", "replace")
    if isinstance(result, str):
        text = result.strip()
        if len(text) <= _RESULT_CHARS and text[:1] in ("{", "["):
            try:
                yield json.loads(text)
            except ValueError:
                pass
        return
    dump = getattr(result, "model_dump", None)
    if callable(dump) and not isinstance(result, Mapping):
        try:
            result = dump(mode="json")
        except Exception:  # noqa: BLE001 - a result the host's model cannot dump says nothing
            return
    blocks = lambda items: isinstance(items, list) and bool(items) and all(  # noqa: E731
        isinstance(item, Mapping) and item.get("type") == "text" and isinstance(item.get("text"), str) for item in items)
    if isinstance(result, Mapping):
        if isinstance(result.get("structuredContent"), (Mapping, list)):
            yield result["structuredContent"]
        elif blocks(result.get("content")):
            for block in result["content"]:
                yield from _payloads(block["text"])
        else:
            yield result
    elif isinstance(result, (list, tuple)):
        if blocks(list(result)):
            for block in result:
                yield from _payloads(block["text"])
        else:
            yield list(result)


def records_of(result: Any, tool: str | None = None) -> dict[str, dict[str, Any]]:
    """What one tool result says about each id in it, as {id: {field: value}}. A record is an object that is keyed by an
    id in the object around it, or that carries its own id: its field `id`, the `<name>_id` (or `<name>Id`) that the
    list or field it stands in is named for ("item_id" in "items"), or, for the result itself and the entries of a
    result that is a list, the `<word>_id` of the first word of the tool's name that names one of its fields
    ("order_id" for get_order_details, "bill_id" for get_bills_for_customer) or else its first field that names an id.
    An object whose own id field holds no id (a text without two digits) has no record. Its fields are its texts of up
    to 64 characters and its numbers, and those of the objects in it that carry no id of their own (a name, an
    address, an item's options), apart from fields that name ids; a field met twice keeps its first value. `result` is the tool's result as JSON text or a JSON value; an MCP
    tool result is read from its structured content or the JSON of its text blocks. Results longer than 256 KiB and
    anything past the first 20,000 values are not read."""
    found: dict[str, dict[str, Any]] = {}
    budget = [_NODES]
    hints = [stem for word in re.split(r"[^a-z0-9]+", (tool or "").lower()) if word and word != "id"
             for stem in _stems(word)]

    def own(node: Mapping[str, Any], key: str | None, container: str | None, top: bool) -> str | None:
        if key is not None and _is_id(key):
            return key
        fields = [(re.sub(r"[^a-z0-9]", "", name.lower()), item) for name, item in node.items()
                  if isinstance(name, str) and _ID_FIELD.search(name)]
        named = dict(reversed(fields))  # the first field of each name
        for wanted in ("id", *_stems(container), *(hints if top else ())):
            if wanted in named:  # the object's own id field: an object whose own id is no id has no record
                return str(named[wanted]) if isinstance(named[wanted], str) and _is_id(named[wanted]) else None
        ids = [item for _, item in fields if isinstance(item, str) and _is_id(item)]
        return str(ids[0]) if top and ids else None

    def fields(node: Mapping[str, Any], into: dict[str, Any], depth: int) -> None:
        for name, item in node.items():
            if not isinstance(name, str) or len(name) > _KEY_CHARS or _ID_FIELD.search(name):
                continue
            if isinstance(item, Mapping):
                if depth < _NESTED and own(item, name, name, False) is None:
                    fields(item, into, depth + 1)
            elif isinstance(item, str):
                text = " ".join(item.split())
                if text and len(text) <= _FIELD_CHARS:
                    into.setdefault(name, text)
            elif isinstance(item, (int, float)) and not isinstance(item, bool) and math.isfinite(item):
                into.setdefault(name, item)

    def walk(node: Any, key: str | None, container: str | None, top: bool, depth: int) -> None:
        if budget[0] <= 0 or depth > _DEPTH:
            return
        budget[0] -= 1
        if isinstance(node, Mapping):
            ident = own(node, key, container, top)
            if ident is not None:
                described: dict[str, Any] = {}
                fields(node, described, 0)
                if described:
                    kept = found.setdefault(ident, {})
                    for name, value in described.items():
                        kept.setdefault(name, value)
            for name, item in node.items():
                if isinstance(item, (Mapping, list)):
                    walk(item, str(name), str(name), False, depth + 1)
        elif isinstance(node, list):
            for item in node:
                walk(item, None, container, top, depth + 1)

    for payload in _payloads(result):
        walk(payload, None, None, True, 0)
    return found


@lru_cache(maxsize=16384)
def _features(name: str, value: Any) -> tuple[str, ...]:
    """The distinctive features a field gives the id it describes: each run of three or more digits of a text that is
    no date or time (a card's last four digits, a zip, a part of a phone number), and the whole of a name of three or
    more characters with a letter (a field called name, ..._name or brand), as `_words` writes it."""
    if not isinstance(value, str) or _DATELIKE.search(value):
        return ()
    found = list(dict.fromkeys(_RUN.findall(value)))
    phrase = _words(value)
    if _NAME_FIELD.search(name) and 3 <= len(phrase) <= _NAME_CHARS and re.search(r"[^\W\d_]", phrase):
        found.append(phrase)
    return tuple(found)


@lru_cache(maxsize=4096)
def _phrase(feature: str) -> "re.Pattern[str]":
    return re.compile(rf"(?<![a-z0-9]){re.escape(feature)}(?![a-z0-9])")


def _uses(feature: str, runs: frozenset[str] | set[str], words: str) -> bool:
    """Whether words (their digit runs, and their text as `_words` writes it) use a feature."""
    return feature in runs if feature.isdigit() else _phrase(feature).search(words) is not None


class _Described:
    """What the words say about the ids the records describe: per distinctive feature of a record that the words use
    (`_features`), the ids whose records have it. An id's kind is its twins (`_twin`): a feature decides between ids of
    one kind only, and only when one side has it and the other does not."""

    def __init__(self, text: str, records: Records) -> None:
        self.ids: dict[str, tuple[str, Mapping[str, Any]]] = {}
        for ident, kept in records.items():
            if isinstance(ident, str) and isinstance(kept, Mapping):
                self.ids.setdefault(_norm(ident), (ident, kept))
        runs, words = set(_RUN.findall(text.lower())), _words(text)
        self.owners: dict[str, set[str]] = {}
        self.given: dict[tuple[str, str], list[str]] = {}  # (id, feature): the fields of its record that give it
        for own, (_, kept) in self.ids.items():
            for name, value in kept.items():
                for feature in _features(str(name), value):
                    if _uses(feature, runs, words):
                        self.owners.setdefault(feature, set()).add(own)
                        self.given.setdefault((own, feature), []).append(f"{name} {value}")

    def kin(self, own: str, feature: str) -> set[str]:
        """The ids of the kind of `own` whose records have the feature, `own` itself among them when its record does."""
        return {other for other in self.owners.get(feature, ()) if other == own or _twin(own, other)}

    def shows(self, value: str) -> bool:
        """Whether the words describe this id: they use a feature its record has and no other record of its kind has."""
        own = _norm(value)
        return any(self.kin(own, feature) == {own} for feature in self.owners)

    def elsewhere(self, value: str, mine: set[str], seen: Sequence[str], carried: tuple[set[str], str]) -> list[str]:
        """The features by which the words describe, in place of this id, other ids of its kind: features the records
        of those ids have and this id's own record (which there must be) does not, that no id of the call has, that the
        call does not carry as a value (`carried`: its digit runs and words), and none of whose ids is a twin of an id the
        words show (`seen`)."""
        own = _norm(value)
        if own not in self.ids:
            return []
        runs, words = carried
        found = []
        for feature in self.owners:
            kin = self.kin(own, feature)
            if (kin and own not in kin and not kin & mine and not _uses(feature, runs, words)
                    and not any(_twin(shown, other) for shown in seen for other in kin)):
                found.append(feature)
        return found

    def name(self, own: str) -> str:
        return self.ids[own][0] if own in self.ids else own

    def describe(self, own: str, features: Sequence[str] | None = None, most: int = 3) -> str:
        """The fields of an id's record that give these features (by default, its distinctive ones), at most `most`."""
        if features is None:
            kept = self.ids[own][1] if own in self.ids else {}
            given = [f"{name} {value}" for name, value in kept.items() if _features(str(name), value)]
        else:
            given = [field for feature in features for field in self.given.get((own, feature), [])]
        return ", ".join(list(dict.fromkeys(given))[:most])


def _misdescribed(arguments: Mapping[str, Any], text: str, records: Records | None,
                  described: "_Described | None" = None) -> list[tuple[str, str]]:
    """The ids the call names on its own (an argument that is one text) in whose place the words describe another id
    of the same kind (`_Described.elsewhere`), each with what to tell the agent: the other id and the fields of its
    record the words used, and the argument with its value and the fields of its own record. Only an id whose record
    there is counts, and only when the words show it neither as itself nor by a feature of its own."""
    if not records:
        return []
    described, said = described or _Described(text, records), _text(text)
    values = list(_values(arguments))
    mine = {_norm(value) for value in values if isinstance(value, str)}
    seen = [_norm(value) for value in values if isinstance(value, str) and _DIGIT.search(value)
            and (said.has(value) or described.shows(value))]
    call = " ".join(str(value) for value in values)
    carried = (set(_RUN.findall(call.lower())), _words(call))
    found = []
    for argument, value in arguments.items():
        if (not isinstance(value, str) or not _DIGIT.search(value) or _ISO_DATE.fullmatch(value.strip())
                or _norm(value) in seen):
            continue
        features = described.elsewhere(value, mine, seen, carried)
        if not features:
            continue
        others = sorted({other for feature in features for other in described.kin(_norm(value), feature)})
        used = "; ".join(f"{described.name(other)} ({described.describe(other, features)})" for other in others)
        own = described.describe(_norm(value))
        found.append((value, f"{used}, but this call has {argument} {json.dumps(value, ensure_ascii=False)}"
                             + (f" ({own})" if own else "")))
    return found


def shows(arguments: Mapping[str, Any], text: str, earlier: Sequence[tuple[str, str]] = (),
          records: Records | None = None) -> bool:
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
    then "the light Brand B kit, $243.62" in the words).

    With `records` (what tool results said about each id, `records_of`), an id also shows when the words describe it by
    a feature of its record that no other record of its kind has (a run of three or more digits, a whole name: "the
    Mastercard ending 8484"), and an id the call names on its own does not show when the words describe, in its place,
    another id of its kind by a feature that id's record has and its own does not ("the Visa ending 6791" for the
    Mastercard's id), unless the words show it as itself or by a feature of its own. A feature both records have, or
    that the call carries as a value, decides nothing. `unshown` lists what is missing."""
    return not unshown(arguments, text, earlier, records)


def unshown(arguments: Mapping[str, Any], text: str, earlier: Sequence[tuple[str, str]] = (),
            records: Records | None = None) -> list[Any]:
    """The values of the call the words do not show although `shows` wants them, each once, in the call's order and
    as they are in the call: when the words show none of the call's values (and do not point back to its ids), all of
    them; otherwise each value `shows` wants in them (a number; an id or date the agent put in words earlier, or an id
    the words replace with another, as `shows` says) that they do not show. Empty exactly when the words show the
    call."""
    values, said = list(_values(arguments)), _text(text)
    described = _Described(text, records) if records else None

    def featured(value: Any) -> bool:
        return described is not None and isinstance(value, str) and bool(_DIGIT.search(value)) and described.shows(value)

    spoken = "\n".join(words for role, words in earlier if role == "agent")
    agent, user = _text(spoken), _text("\n".join(words for role, words in earlier if role == "user"))
    named = _ids(f"{spoken}\n{text}")
    mine = {value.lower().lstrip("#") for value in values if isinstance(value, str)}
    seen = [value.lower().lstrip("#") for value in values
            if isinstance(value, str) and (said.has(value) or featured(value))]
    others = [token for token in _ids(text) - mine if not any(_twin(shown, token) for shown in seen)]
    wrong = {value for value, _ in _misdescribed(arguments, text, records, described)}

    def alone(value: str) -> bool:
        own = value.lower().lstrip("#")
        return not _ISO_DATE.fullmatch(own) and not any(
            token != own and _alike(own, token) for token in named)

    single = {value for value in arguments.values() if isinstance(value, str)}

    def replaced(value: str) -> bool:
        own = value.lower().lstrip("#")
        return value in single and (any(_twin(own, token) for token in others) or value in wrong)

    ids = [value for value in values if isinstance(value, str) and _DIGIT.search(value)
           and not _ISO_DATE.fullmatch(value.strip())]
    pointed = bool(ids) and all(agent.has(value) and alone(value) for value in ids)
    prices = _prices(spoken)

    def has(value: Any) -> bool:
        return said.has(value) or featured(value) or isinstance(value, str) and bool(
            prices.get(value.lower().lstrip("#"), set()) & said.numbers)

    def wanted(value: Any) -> bool:
        return not isinstance(value, str) or bool(_DIGIT.search(value)) and (
            agent.has(value) and not user.has(value) and not alone(value) or replaced(value))

    if values and not pointed and not any(said.has(value) or featured(value) for value in values):
        return _once(values)
    return _once([value for value in values if wanted(value) and not has(value)])


def _once(values: Sequence[Any]) -> list[Any]:
    """The values without repeats, in their order."""
    seen: set[str] = set()
    kept = []
    for value in values:
        key = json.dumps(value, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            kept.append(value)
    return kept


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


def _afterwards(sentence: str) -> bool:
    """A sentence about what happens once the action is done ("After this return is complete, could you also tell me
    the total of the remaining items?"): it takes the action as agreed. One that names a change, a payment, another
    action or a "but" is not one ("Once it's done, refund it to my other card")."""
    text = sentence.strip(" -\t\"'")
    found = _AFTER.match(text)
    return found is not None and _AFTER_CHANGE.search(text) is None and not _FOREIGN_HEDGE.search(text)


def _granted(text: str, sentences: Sequence[tuple[int, int]], found: re.Match[str]) -> bool:
    """An "instead of" in a sentence that only grants what the agent said ("I understand it will take 5-7 business
    days instead of 3."): it opens with "I understand", "I know", "I see", "I realize", "I accept", "I get" or "I'm
    aware", asks nothing, has no "but", asks for nothing ("I see, use PayPal instead of the card" does) and nothing
    else in it delays, refuses or sets a condition."""
    if found.group(0) != "instead" or not text.startswith(" of", found.end()):
        return False
    start, end = next(((start, end) for start, end in sentences if start <= found.start() < end), (0, len(text)))
    sentence = text[start:end].strip(" -\t\"'")
    return (_GRANT.match(sentence) is not None and "?" not in sentence and _DOUBT.search(sentence) is None
            and _GRANT_CHANGE.search(sentence) is None
            and all(other.group(0) == "instead" for other in _CHANGE.finditer(sentence)))


def is_yes(said: str) -> bool:
    """An explicit, unconditional yes: a sentence of the message opens with an affirmative ("yes", "I confirm",
    "please proceed"; "oui", "sí", "ja", "ναι", "да" and the other affirmatives of French, Spanish, Portuguese,
    Italian, German, Greek and Russian); nothing in the message changes, delays, refuses or sets a condition on the
    action ("even if" sets none, nor do "même si", "selbst wenn", "anche se", "даже если" and the like, nor does an
    "if" that asks whether: "let me know if", "see if", "not sure if", nor "if so", "if that helps" or "if that's
    okay"; "wait", "instead", "unless", "don't proceed" and the like in those languages too, with "si" read as "if"
    when a word follows it, and "nein", "όχι", "нет", "não", "nicht", "не", a "non" alone or before a verb, or a "ne
    ... pas" or "no" on a verb of wanting or of an action as a refusal); and no sentence up to that one asks or hedges, nor
    does a later one that also names a change (another item, a payment, a quantity) or hedges in another language
    ("pero", "aber", "mais", ...), unless that one opens another topic ("Also, ...") and names nothing that would change
    or point back to the action. "Yes, please proceed. I'm sorry if I was unclear." and "Yes. Also, do I have other
    flights?" are a yes; "Yes. But use my other card." and "Yes. Also, can you ship it today?" are not. `_no_yes`
    quotes what makes a message none."""
    return _no_yes(said) is None


def _no_yes(said: str) -> str | None:
    """Why the message is not an explicit, unconditional yes (`is_yes`), in words for the agent that quote the user:
    'it says "<the change, condition, wait, refusal or hedge>"', 'it asks "<the question>"' (also when no sentence opens
    with a yes but one asks), or that no sentence of it opens with a yes. None when it is one."""
    text = re.sub(r"[*_`]", "", said.lower().replace("###stop###", ""))
    kept = re.sub(r"[*_`]", "", re.sub("###stop###", "", said, flags=re.IGNORECASE))
    words = kept if len(kept) == len(text) and kept.lower() == text else text  # the user's own letter case
    sentences = [(start, end) for start, end in _pieces(text) if text[start:end].strip()]
    found = next((found for found in _CHANGE.finditer(text) if not _granted(text, sentences, found)), None)
    if found:
        start, end = next(((start, end) for start, end in sentences if start <= found.end() - 1 < end), (0, len(text)))
        return _quote(words[start:end], max(found.start() - start, 0), found.end() - start)
    for index, (start, end) in enumerate(sentences):
        clauses = (_FILLER.sub("", clause.strip(" -\t\"'¡«„")) for clause in _CLAUSE_END.split(text[start:end]))
        if any(_YES.match(clause) for clause in clauses):
            for begin, stop in sentences[:index + 1]:
                found = _DOUBT.search(text[begin:stop])
                if found:
                    return _quote(words[begin:stop], found.start(), found.end())
            for begin, stop in sentences[index + 1:]:
                after = text[begin:stop]
                found = _FOREIGN_HEDGE.search(after) or _DOUBT.search(after)
                if found and (_FOREIGN_HEDGE.search(after) or _CUE.search(after)) and not _aside(after) \
                        and not _afterwards(after):
                    return _quote(words[begin:stop], found.start(), found.end())
            return None
    for start, end in sentences:
        found = re.search(r"[?\u037e\uff1f]", text[start:end])
        if found:
            return _quote(words[start:end], found.start(), found.end())
    return 'no sentence of it opens with a yes ("yes", "I confirm", "please proceed")'


def _pieces(text: str) -> Iterator[tuple[int, int]]:
    """Where each sentence of the text starts and ends, as splitting the text at each sentence's end cuts it."""
    start = 0
    for found in _SENTENCE_END.finditer(text):
        yield start, found.start()
        start = found.end()
    yield start, len(text)


def _quote(sentence: str, start: int, end: int) -> str:
    """What the user said in the sentence that the words from `start` to `end` mark, quoted: for a question mark, the
    question it closes (from the start of its clause, or from an opening "¿" to the closing "?"); for a word, the words
    from it to the end of its clause, or the whole sentence when those are fewer than three. At most `_QUOTED`
    characters, cut at a word."""
    mark = sentence[start:end].strip()
    if mark in ("?", "\u037e", "\uff1f"):
        head = max((found.end() for found in _CLAUSE_STOP.finditer(sentence, 0, start)), default=0)
        return f'it asks "{_short(sentence[head:end], from_end=True)}"'
    if mark == "¿":
        close = sentence.find("?", end)
        return f'it asks "{_short(sentence[start:close + 1 if close >= 0 else len(sentence)])}"'
    while start < end and not sentence[start].isalnum():  # "(^|[.!;:\n]\s*)actually" begins at its mark
        start += 1
    close = next((found.start() for found in _CLAUSE_STOP.finditer(sentence, end)), len(sentence))
    span = sentence[start:close + (sentence[close:close + 1] == "?")].strip(" ,")
    return f'it says "{_short(span if len(span.split()) >= 3 else sentence).rstrip(" .,!;:")}"'


def _short(text: str, from_end: bool = False) -> str:
    """The text in at most `_QUOTED` characters, cut at a word with "…" where it is cut: at its end, or at its start
    when `from_end`."""
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= _QUOTED:
        return text
    if from_end:
        cut = text[-_QUOTED:]
        return "…" + (cut.split(" ", 1)[1] if " " in cut else cut)
    cut = text[:_QUOTED]
    return (cut.rsplit(" ", 1)[0] if " " in cut else cut) + "…"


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
                 earlier: Sequence[tuple[str, str]] = (), records: Records | None = None) -> bool:
    """The built-in judge: the user's message is an explicit yes (`is_yes`) and, when the host gave the agent's words
    the user answered, those words ask for the user's confirmation and show this call (`shows`, with the conversation
    before them as `earlier` and what tool results said about each id as `records`). A sentence of the reply about the
    same action on other things (`_elsewhere`) is not read as part of the answer about this call: its "if possible" is
    about those. Nor is a sentence that grants a drawback and still wants this action (`_reaffirms`): its "but" is not
    a hedge. `why_not_yes` says why a message is none."""
    return why_not_yes(tool, arguments, said, shown, earlier, records) is None


def why_not_yes(tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                earlier: Sequence[tuple[str, str]] = (), records: Records | None = None) -> str | None:
    """Why the built-in judge (`explicit_yes`) does not take the user's message as an explicit yes to this call, in one
    short sentence for the agent; None exactly when it does. The first of these that holds is the reason: the agent's
    words (when the host gave them) do not ask for the user's confirmation; they describe, in place of an id of the
    call, another id of its kind (with `records`: `shows`), and the sentence names that id with the fields of its
    record the words used, and the call's value with the fields of its own; they do not show the call, and the
    sentence lists the values of the call they leave out (`unshown`), as they are in the call; the reply, without the
    sentences `explicit_yes` leaves out of it, is no explicit yes, and the sentence quotes what makes it none (the
    question, the "but ...", the "if ...", the change, or that no sentence of it opens with a yes)."""
    if shown is not None:
        if _ASKS.search(_words(shown)) is None:
            return "Your words before the user's reply did not ask the user to confirm this call."
        wrong = _misdescribed(arguments, shown, records)
        if wrong:
            return "Your words before the user's reply described " + "; ".join(why for _, why in wrong) + "."
        missing = unshown(arguments, shown, earlier, records)
        if missing:
            return ("Your words before the user's reply did not show these values of this call: "
                    + ", ".join(json.dumps(value, ensure_ascii=False) for value in missing) + ".")
    sentences = [sentence for sentence in re.split(r"(?<=[.!?])\s+|\n+", said) if sentence.strip()]
    answer = "\n".join(sentence for sentence in sentences
                       if not _elsewhere(sentence, tool, arguments) and not _reaffirms(sentence, tool))
    why = _no_yes(answer)
    return None if why is None else f"The user's reply is not a plain yes: {why}."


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
JUDGE_RECORDS = """The records say what the tools returned about the ids in this action. The agent's words must describe these
records: words that describe an id of the action by details its record does not have (another card's last digits or
brand, another item's name) showed different details, so answer NO."""
JUDGE_WITH_RECORDS = JUDGE.replace("\nReply with one word", f"\n{JUDGE_RECORDS}\nReply with one word")


def record_lines(arguments: Mapping[str, Any], records: Records | None) -> list[str]:
    """One line per id of the call that the records describe, in the call's order: the id and its record's fields, at
    most `RECORD_LINES` lines of at most `RECORD_LINE` characters."""
    if not records:
        return []
    kept = {_norm(ident): (ident, fields) for ident, fields in records.items()
            if isinstance(ident, str) and isinstance(fields, Mapping)}
    lines = []
    for value in _once([value for value in _values(arguments) if isinstance(value, str) and _DIGIT.search(value)]):
        found = kept.get(_norm(value))
        if found is None:
            continue
        line = f"{found[0]}: " + ", ".join(f"{name}={field}" for name, field in found[1].items())
        lines.append(line if len(line) <= RECORD_LINE else line[:RECORD_LINE - 1] + "…")
        if len(lines) == RECORD_LINES:
            break
    return lines


def model_affirms(ask: Callable[[str, str], Any], context: int = 6) -> Affirms:
    """A judge that asks a model `ask(system, user) -> answer text` a strict yes/no question about the exact call,
    with the last `context` messages before the agent's words and, when tool results described the call's ids (the
    conversation passes them as `records`), one line per such id (`record_lines`), with the rule that the agent's words
    must describe those records (`JUDGE_RECORDS`). An answer that is not a plain YES, or a call that fails, is not a
    yes."""
    def affirms(tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                earlier: Sequence[tuple[str, str]] = (), records: Records | None = None) -> bool:
        before = "\n".join(f"{role.upper()}: {text}" for role, text in list(earlier)[-context:]) if context else ""
        lines = record_lines(arguments, records)
        question = (f"<earlier_conversation>\n{before or '(none)'}\n</earlier_conversation>\n"
                    f"<agent_said>\n{shown if shown is not None else '(not given)'}\n</agent_said>\n"
                    f"<user_replied>\n{said}\n</user_replied>\n"
                    + ("<records>\n" + "\n".join(lines) + "\n</records>\n" if lines else "")
                    + f"<action>\n{tool}({json.dumps(_plain(arguments), ensure_ascii=False, sort_keys=True)})\n</action>")
        try:
            answer = ask(JUDGE_WITH_RECORDS if lines else JUDGE, question)
        except Exception:
            return False
        answer = answer[0] if isinstance(answer, tuple) else answer
        return isinstance(answer, str) and re.sub(r"[^a-z]", "", answer.lower()) == "yes"
    return affirms


def _takes_records(judge: Callable[..., Any]) -> bool:
    """Whether a judge takes what tool results said about each id as a keyword `records` (`model_affirms` does)."""
    try:
        return "records" in inspect.signature(judge).parameters
    except (TypeError, ValueError):
        return False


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
        self._unconfirmed: dict[str, dict[str, Any]] = {}  # call: {"reason", "turn"} of its latest failed lookup
        self._records: dict[str, dict[str, Any]] = {}  # id: its fields, from what tool results said (`returned`)
        self._judge_reads_records = _takes_records(self.affirms)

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
            key = call_key(tool, arguments)
            self._confirmed[key] = {"turn": self._turn, "at": self.clock()}
            self._unconfirmed.pop(key, None)

    def agent_said(self, text: str) -> None:
        """What the agent said to the user; the judge checks the user's answer against it."""
        with self._lock:
            if text and text.strip():
                self._history.append(("agent", text))

    def user_said(self, text: str) -> bool:
        """The user's next message. True when it confirmed the call the guard last asked a confirmation for; when it
        did not, why not is kept for that call (`unconfirmed`)."""
        with self._lock:
            now, turn_from = self.clock(), self._agent_from
            shown = "\n".join(said for _, said in self._history[turn_from:]) or None
            self._turn += 1
            self._history.append(("user", text))
            self._agent_from, self._offer, asked = len(self._history), None, self._asked
            if asked is not None and now - asked["at"] < self.seconds:
                start = min(asked["from"], turn_from)
                words = "\n".join(said for role, said in self._history[start:-1] if role == "agent") or None
                reason = self._verdict(asked["tool"], asked["arguments"], text, words, self._history[:start])
                if reason is None:
                    self._asked = None
                    self._confirmed[asked["key"]] = {"turn": self._turn, "at": now}
                    self._unconfirmed.pop(asked["key"], None)
                    return True
                self._note(asked["key"], reason)
                if _QUESTION.match(text.replace("###STOP###", "").strip()):
                    return False
            self._asked = None
            if shown is not None:
                self._offer = {"said": text, "shown": shown, "from": turn_from, "at": now, "used": []}
            return False

    def confirmed(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        """Whether the user confirmed exactly this call. The `confirmed` binding reads it. When not, this call becomes
        the one the user is being asked about, and why it is not confirmed is kept for it (`unconfirmed`)."""
        with self._lock:
            key, now = call_key(tool, arguments), self.clock()
            found = self._confirmed.get(key)
            if found is not None and self._turn - found["turn"] < self.turns and now - found["at"] < self.seconds:
                self._unconfirmed.pop(key, None)
                return True
            self._confirmed.pop(key, None)
            offer, judged = self._offer, None
            if (offer is not None and key not in offer["used"] and now - offer["at"] < self.seconds
                    and [tool, _id_values(arguments)] not in offer.get("ran", [])):
                judged = self._verdict(tool, arguments, offer["said"], offer["shown"], self._history[:offer["from"]])
                if judged is None:
                    offer["used"].append(key)
                    self._confirmed[key] = {"turn": self._turn, "at": now}
                    self._unconfirmed.pop(key, None)
                    return True
            self._note(key, self._why(tool, arguments, key, judged, now))
            if self._asked is None or self._asked["key"] != key:
                self._asked = {"key": key, "tool": tool, "arguments": _plain(arguments), "at": now,
                               "from": self._agent_from}
            return False

    def unconfirmed(self, tool: str, arguments: Mapping[str, Any]) -> str | None:
        """Why the latest lookup of exactly this call (`confirmed`) found no confirmation, in one short sentence for the
        agent; None when that lookup found one and the call has not run on it since, when the host confirmed the call
        since (`confirm`), or when the call was never looked up. With the built-in judge the sentence is the first of
        these that holds: the agent's words since the user's last message ask for a yes and show this call
        (`NOT_ANSWERED`); the user's answer to the agent's words was judged no yes to this call, and why
        (`why_not_yes`); that answer is older than `seconds` (`EXPIRED`); it confirmed this call once already and the
        call ran (`USED`); a call of this tool on the same ids ran since it (`RAN`); since the user's latest message,
        the call ran on a yes (`USED`), or, with no agent's words before that message, it answered the guard's
        question about this call and was judged no yes to it, and why; or else the user has not been asked
        (`NOT_ASKED`). With any other judge it is always `NOT_TAKEN`."""
        with self._lock:
            kept = self._unconfirmed.get(call_key(tool, arguments))
            return None if kept is None else str(kept["reason"])

    def executed(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The call ran: its confirmation is used up (with the built-in judge, `unconfirmed` then says so for it),
        `called.<tool>` reads True from now on and `calls` ends with it."""
        with self._lock:
            key = call_key(tool, arguments)
            if self._confirmed.pop(key, None) is not None and self.affirms is explicit_yes:
                self._note(key, USED)
            if self._asked is not None and self._asked["key"] == key:
                self._asked = None
            self._called[tool] = self._called.get(tool, 0) + 1
            self._calls.append({"tool": tool, "arguments": _plain(arguments)})
            if self._offer is not None:
                self._offer.setdefault("ran", []).append([tool, _id_values(arguments)])

    def returned(self, tool: str, result: Any) -> None:
        """What a call returned: the tool's result as JSON text or a JSON value (an MCP tool result too). The
        conversation keeps what it says about each id (`records_of`: the short fields of the object that carries the id
        or is keyed by it), merged with what earlier results said, the latest fields first, for the `KEPT_RECORDS` ids
        described last and at most `RECORD_FIELDS` fields each; the rest of the result is not kept. The judge reads it
        (`shows`): words that describe a value of a call by another id's fields do not confirm the call."""
        found = records_of(result, tool)
        if not found:
            return
        with self._lock:
            for ident, fields in found.items():
                kept = {name: value for name, value in self._records.pop(ident, {}).items() if name not in fields}
                kept.update(fields)
                self._records[ident] = dict(list(kept.items())[-RECORD_FIELDS:])
            while len(self._records) > KEPT_RECORDS:
                self._records.pop(next(iter(self._records)))

    @property
    def records(self) -> dict[str, dict[str, Any]]:
        """What the tool results the host gave (`returned`) said about each id: {id: {field: value}}, a copy."""
        with self._lock:
            return {ident: dict(fields) for ident, fields in self._records.items()}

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

    def _verdict(self, tool: str, arguments: Mapping[str, Any], said: str, shown: str | None,
                 earlier: Sequence[tuple[str, str]]) -> str | None:
        """None when the judge takes the user's words as an explicit yes to this call; otherwise why not: the built-in
        judge's reason (`why_not_yes`), or `NOT_TAKEN` for any other judge and for a judge that fails. What the tool
        results said about each id (`returned`) goes to the built-in judge, and to another judge that takes `records`,
        when there is any."""
        records = self.records or None
        try:
            if self.affirms is explicit_yes:
                return why_not_yes(tool, arguments, said, shown, list(earlier), records)
            if records is not None and self._judge_reads_records:
                judge = cast(Callable[..., Any], self.affirms)
                return None if judge(tool, arguments, said, shown, list(earlier), records=records) else NOT_TAKEN
            return None if self.affirms(tool, arguments, said, shown, list(earlier)) else NOT_TAKEN
        except Exception:
            return NOT_TAKEN

    def _why(self, tool: str, arguments: Mapping[str, Any], key: str, judged: str | None, now: float) -> str:
        """Why this call is not confirmed, as `unconfirmed` says; `judged` is the judge's reason when it found the
        user's answer to the agent's words (the offer) no yes to this call."""
        if self.affirms is not explicit_yes:
            return NOT_TAKEN
        words = "\n".join(said for _, said in self._history[self._agent_from:])
        if words and _ASKS.search(_words(words)) and shows(arguments, words, self._history[:self._agent_from],
                                                           self._records or None):
            return NOT_ANSWERED
        offer = self._offer
        if judged is not None or offer is None:
            kept = self._unconfirmed.get(key)
            return judged or (str(kept["reason"]) if kept is not None and kept["turn"] == self._turn else NOT_ASKED)
        if now - offer["at"] >= self.seconds:
            return EXPIRED.format(seconds=self.seconds)
        return USED if key in offer["used"] else RAN

    def _note(self, key: str, reason: str) -> None:
        """Keep why this call is not confirmed, for the `KEPT_REASONS` calls looked up last."""
        self._unconfirmed.pop(key, None)
        self._unconfirmed[key] = {"reason": reason, "turn": self._turn}
        while len(self._unconfirmed) > KEPT_REASONS:
            self._unconfirmed.pop(next(iter(self._unconfirmed)))

    def to_json(self) -> str:
        """The whole conversation as JSON text; the facts must be JSON values."""
        with self._lock:
            state = {"id": self.id, "facts": self.facts, "turns": self.turns, "seconds": self.seconds, "turn": self._turn,
                     "history": self._history, "agent_from": self._agent_from, "confirmed": self._confirmed,
                     "called": self._called, "calls": self._calls, "asked": self._asked, "offer": self._offer,
                     "unconfirmed": self._unconfirmed, "records": [[ident, fields] for ident, fields in self._records.items()]}
            try:
                return json.dumps(state, ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Only JSON values can be saved as conversation facts: {error}") from error

    @classmethod
    def from_json(cls, text: str, *, affirms: Affirms | None = None,
                  clock: Callable[[], float] = time.time) -> "Conversation":
        """A conversation saved with `to_json`, by this version or by an earlier one (which kept no reasons for
        `unconfirmed` and no records of what tool results said). The host gives its judge and clock again."""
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
            conversation._unconfirmed = {str(key): {"reason": str(value["reason"]), "turn": int(value["turn"])}
                                         for key, value in state.get("unconfirmed", {}).items()}
            for ident, fields in list(state.get("records", []))[-KEPT_RECORDS:]:
                kept = {str(name): value for name, value in dict(fields).items()
                        if isinstance(value, str) or isinstance(value, (int, float)) and not isinstance(value, bool)
                        and math.isfinite(value)}
                conversation._records[str(ident)] = dict(list(kept.items())[-RECORD_FIELDS:])
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"Not a saved conversation (save one with Conversation.to_json): {error}") from error
        return conversation
