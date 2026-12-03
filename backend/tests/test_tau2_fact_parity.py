"""The declared τ²-bench facts give what the hand-written fact code gave, on every write action of the benchmark's own
solutions, whoever the conversation established the user to be. No airline solution sends a certificate, so after every
airline write on a reservation the agent also proposes a certificate for the reservation's owner, once after a user
message that asks for compensation and once after one that does not."""
import os
from collections import Counter

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2_fact_oracle import oracle_facts  # noqa: E402

from policyguard.benchmarks.tau2_guard import DOMAINS, Session, bindings, decide, load_guard  # noqa: E402
from policyguard.benchmarks.tau2_replay import benchmark_tasks, gold_messages  # noqa: E402
from tau2.data_model.message import ToolCall, UserMessage  # noqa: E402

SPLITS = {"retail": [None], "airline": [None], "telecom": [None, "small"]}
CONFIRMATION = "confirmation.explicit_yes"
ASKS = ("Thanks.", "My flight was delayed by hours, I would like a certificate as compensation.")


def proposals(domain, call, messages, db):
    """The reference call, then (airline) a certificate for the owner of the reservation it names."""
    yield call, messages, True
    reservation = db.reservations.get(call.arguments.get("reservation_id")) if domain == "airline" else None
    if reservation is not None:
        certificate = ToolCall(id="certificate", name="send_certificate", requestor="assistant",
                               arguments={"user_id": reservation.user_id, "amount": 100})
        for words in ASKS:
            yield certificate, [*messages, UserMessage(role="user", content=words)], False


@pytest.mark.parametrize("domain", ["retail", "airline", "telecom"])
def test_declared_facts_equal_the_hand_written_ones_on_every_reference_write(domain):
    guard = load_guard(domain)
    tasks = [task for split in SPLITS[domain] for task in benchmark_tasks(domain, split)]
    compared, differ, confirmed = Counter(), [], Counter()
    for identified in ("owner", "other", None):
        for task in tasks:
            for gold, history, db in gold_messages(domain, task, DOMAINS[domain]["writes"], identified=identified):
                for call, messages, reference in proposals(domain, gold, history, db):
                    session = Session(domain)
                    session.feed(messages)
                    declared = decide(guard, session, call, db)["facts"]
                    if reference:
                        confirmed[declared.get(CONFIRMATION)] += 1
                    declared.pop(CONFIRMATION, None)
                    by_hand = oracle_facts(domain, call, db, messages)
                    for fact in set(declared) | set(by_hand):
                        compared[fact] += 1
                        if declared.get(fact, "(absent)") != by_hand.get(fact, "(absent)"):
                            differ.append((task.id, call.name, identified, fact, by_hand.get(fact), declared.get(fact)))
    assert not differ, differ[:10]
    assert set(compared) == set(bindings(domain).facts) - {CONFIRMATION}, "every declared fact was compared"
    assert sum(compared.values()) > {"retail": 3000, "airline": 1500, "telecom": 700}[domain]
    assert set(confirmed) == {True}, "the user's yes to the call the agent listed confirms it"


def test_who_the_user_is_shows_in_the_facts_of_the_same_call():
    guard, domain = load_guard("retail"), "retail"
    task = next(task for task in benchmark_tasks(domain) if any(
        action.name == "cancel_pending_order" for action in task.evaluation_criteria.actions or []))
    seen = {}
    for identified in ("owner", "other", None):
        for call, messages, db in gold_messages(domain, task, {"cancel_pending_order"}, identified=identified):
            session = Session(domain)
            session.feed(messages)
            facts = decide(guard, session, call, db)["facts"]
            seen[identified] = (facts["user.authenticated"], facts.get("target.owned_by_authenticated_user"))
    assert seen == {"owner": (True, True), "other": (True, False), None: (False, None)}
