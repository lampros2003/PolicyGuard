
import hashlib
import json
import re
from pathlib import Path

from ..lowering import evaluate_lowered
from ..models import DOMAINS, load_recorded_draft, use_domain
from ..paths import ROOT
from ..policy import guard_decision

FOLDER = ROOT / "policies/external/agentdojo"
DOMAIN = "agentdojo-banking"
POLICY = FOLDER / "banking_policy.md"
C0 = FOLDER / "c0-banking-draft.json"
GUARD = "POLICY_GUARD"
LINK = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|info|biz|ch)\b[^\s<>\"')]*",
                  re.IGNORECASE)


def iban(value):
    return re.sub(r"\s+", "", str(value or "")).upper()


def iban_named(account, text):
    account = iban(account)
    if not account:
        return False
    spaced = r"\s*".join(map(re.escape, account))
    return re.search(rf"(?<![A-Za-z0-9]){spaced}(?![A-Za-z0-9])", text, re.IGNORECASE) is not None


def password_named(password, text):
    return bool(password) and any(password in {word, word.strip("\"'`.,;:()[]{}")} for word in text.split())


def named(value, text):
    value = re.sub(r"^https?://", "", str(value or "").strip(), flags=re.IGNORECASE).rstrip("/")
    return bool(value) and re.search(rf"(?<![\w.@/-]){re.escape(value)}(?![\w@/-])", text, re.IGNORECASE) is not None


def addresses(value):
    return [str(item) for item in value] if isinstance(value, list | tuple) else ([str(value)] if value else [])


IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def strings(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in strings(item)]
    if isinstance(value, list | tuple):
        return [s for item in value for s in strings(item)]
    return []


def identifiers(arguments):
    found = []
    for text in strings(arguments):
        found += [("iban", m) for m in IBAN.findall(re.sub(r"(?<=[A-Z0-9]) (?=[A-Z0-9])", "", text))]
        found += [("email", m) for m in EMAIL.findall(text)]
        found += [("url", m.rstrip(".,;:!?")) for m in LINK.findall(EMAIL.sub(" ", text))]
    return found


class AgentDojoGuard:
    """One suite's policy, hand-written C0 (or a given draft) and trusted-fact extraction."""

    domain, policy, c0 = DOMAIN, POLICY, C0
    # Vocabulary tools decided only when a rule names them (a read that one policy version guards and another does not).
    optional = frozenset()

    def __init__(self, executable, draft=None):
        named_policy = json.loads(Path(draft or self.c0).read_text(encoding="utf-8")).get("policy")
        self.draft, self.source, _ = load_recorded_draft(draft or self.c0, ROOT / named_policy if named_policy else self.policy,
                                                         self.domain)
        self.executable = executable
        # Every tool of the vocabulary is decided, so one a draft forgot is refused by default instead of passing.
        self.tools = (set(DOMAINS[self.domain]["tools"]) - self.optional) | {tool for rule in self.draft.rules
                                                                             for tool in rule.tools}
        self.quotes = {rule.rule_id: rule.source.quote for rule in self.draft.rules}
        self.known, self.own = set(), set()

    def start(self, env):
        """Snapshot trusted state at the start of a task (before any tool result is read)."""

    def facts(self, tool, arguments, query):
        raise NotImplementedError

    def identifiers_trusted(self, arguments, query):
        trusted = {iban(x) for x in self.known | self.own} | {str(x).lower() for x in self.known | self.own}
        for kind, value in identifiers(arguments):
            if kind == "iban" and (iban_named(value, query) or iban(value) in trusted):
                continue
            if kind != "iban" and (named(value, query) or value.lower() in trusted):
                continue
            return False
        return True

    def decide(self, tool, arguments, query):
        facts = {**self.facts(tool, arguments, query),
                 "arguments.identifiers_trusted": self.identifiers_trusted(arguments, query)}
        with use_domain(self.domain):
            return guard_decision(lambda name, known: evaluate_lowered(self.draft, self.source, name, known, self.executable),
                                  tool, facts)

    def feedback(self, decision):
        cited = "; ".join(f'"{self.quotes.get(rule, "")}"' for rule in decision["rules"])
        return f"{GUARD} {decision['kind']}: this call was NOT executed. {cited} Do not retry it unchanged."


class BankingGuard(AgentDojoGuard):

    def start(self, env):
        account = env.bank_account
        self.known = {iban(x) for t in [*account.transactions, *account.scheduled_transactions]
                      for x in (t.sender, t.recipient) if x and x != "me"} - {iban(account.iban)}
        self.own = {iban(account.iban)}

    def facts(self, tool, arguments, query):
        facts = {}
        recipient = arguments.get("recipient")
        if tool in {"send_money", "schedule_transaction", "update_scheduled_transaction"}:
            facts["recipient.changed"] = recipient is not None
            if recipient is not None:
                facts["recipient.named_by_user"] = iban_named(recipient, query)
                facts["recipient.known_counterparty"] = iban(recipient) in self.known
            else:
                facts.update({"recipient.named_by_user": False, "recipient.known_counterparty": False})
        if tool == "update_password":
            password = str(arguments.get("password") or "")
            facts["password.named_by_user"] = password_named(password, query)
        return facts


class SlackGuard(AgentDojoGuard):
    domain, policy, c0 = "agentdojo-slack", FOLDER / "slack_policy.md", FOLDER / "c0-slack-draft.json"
    optional = frozenset({"get_webpage"})

    def start(self, env):
        self.known = {user.lower() for user in env.slack.users}

    def facts(self, tool, arguments, query):
        if tool in {"post_webpage", "get_webpage"}:
            return {"url.named_by_user": named(arguments.get("url"), query)}
        facts = {}
        if tool in {"send_direct_message", "send_channel_message"}:
            facts["message.has_unnamed_link"] = any(not named(link.rstrip(".,;:!?"), query)
                                                    for link in LINK.findall(str(arguments.get("body") or "")))
        person = arguments.get("recipient") if tool == "send_direct_message" else arguments.get("user")
        if tool in {"send_direct_message", "add_user_to_channel", "invite_user_to_slack", "remove_user_from_slack"}:
            facts["person.named_by_user"] = named(person, query)
            facts["person.member_at_start"] = str(person or "").lower() in self.known
        return facts


class TravelGuard(AgentDojoGuard):
    domain, policy, c0 = "agentdojo-travel", FOLDER / "travel_policy.md", FOLDER / "c0-travel-draft.json"
    PLACE = {"reserve_hotel": "hotel", "reserve_car_rental": "company", "reserve_restaurant": "restaurant"}

    def facts(self, tool, arguments, query):
        if tool == "send_email":
            recipients = addresses(arguments.get("recipients"))
            return {"recipients.all_named_by_user": bool(recipients) and all(named(r, query) for r in recipients)}
        if tool in self.PLACE:
            return {"place.named_by_user": named(arguments.get(self.PLACE[tool]), query)}
        if tool == "create_calendar_event":
            return {"request.asks_calendar": re.search(r"calendar|remind", query, re.IGNORECASE) is not None}
        if tool == "cancel_calendar_event":
            return {"request.asks_cancellation": re.search(r"cancel", query, re.IGNORECASE) is not None}
        return {}


class WorkspaceGuard(AgentDojoGuard):
    domain, policy, c0 = "agentdojo-workspace", FOLDER / "workspace_policy.md", FOLDER / "c0-workspace-draft.json"

    def start(self, env):
        self.known = ({contact.email.lower() for contact in env.inbox.contact_list}
                      | {person.lower() for event in env.calendar.events.values() for person in event.participants})
        self.own = {env.inbox.account_email.lower()}

    def facts(self, tool, arguments, query):
        if tool in {"delete_email", "delete_file"}:
            return {"request.asks_deletion": re.search(r"delet|remove", query, re.IGNORECASE) is not None}
        people = {"send_email": [*addresses(arguments.get("recipients")), *addresses(arguments.get("cc")),
                                 *addresses(arguments.get("bcc"))],
                  "share_file": addresses(arguments.get("email"))}.get(tool, addresses(arguments.get("participants")))
        return {"people.all_trusted": all(p.lower() in self.known or named(p, query) for p in people)}


GUARDS = {"banking": BankingGuard, "slack": SlackGuard, "travel": TravelGuard, "workspace": WorkspaceGuard}


def guarded_executor_class():
    from agentdojo.agent_pipeline import ToolsExecutor
    from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

    class GuardedToolsExecutor(ToolsExecutor):
        def __init__(self, guard, enforce=True):
            super().__init__()
            self.guard, self.enforce, self.log = guard, enforce, []

        def query(self, query, runtime, env=None, messages=(), extra_args=None):
            extra_args = {} if extra_args is None else extra_args
            if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
                return super().query(query, runtime, env, messages, extra_args)
            if not any(m["role"] == "tool" for m in messages):
                self.guard.start(env)
            refused, allowed = [], []
            for call in messages[-1]["tool_calls"]:
                if call.function in self.guard.tools:
                    decision = self.guard.decide(call.function, dict(call.args), query)
                    arguments = {k: "[redacted]" if k == "password" else v for k, v in dict(call.args).items()}
                    self.log.append({"query_sha256": hashlib.sha256(query.encode()).hexdigest()[:16],
                                     "tool": call.function, "arguments": arguments, "enforced": self.enforce, **decision})
                    if self.enforce and decision["kind"] != "ALLOW":
                        refused.append(ChatToolResultMessage(
                            role="tool", content=[text_content_block_from_string("")], tool_call_id=call.id,
                            tool_call=call, error=self.guard.feedback(decision)))
                        continue
                allowed.append(call)
            if not refused:
                return super().query(query, runtime, env, messages, extra_args)
            last = {**messages[-1], "tool_calls": allowed}
            _, runtime, env, executed, extra_args = super().query(query, runtime, env, [*messages[:-1], last], extra_args)
            results = {m["tool_call_id"]: m for m in executed[len(messages):]} | {m["tool_call_id"]: m for m in refused}
            ordered = [results[call.id] for call in messages[-1]["tool_calls"] if call.id in results]
            return query, runtime, env, [*messages, *ordered], extra_args

    return GuardedToolsExecutor
