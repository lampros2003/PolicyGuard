"""The escalation queue: a call the guard ESCALATEs waits for a person, an approved call runs once, a denied one is
blocked with the person's reason; through the guard, the gate, the HTTP gate, the MCP proxy and the command line."""
import asyncio
import json
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from policyguard import Conversation, Guard, Journal, Queue
from policyguard.adapters.gate import Gate
from policyguard.queue import Answered

from test_adapters import (ENV, OPA, STATE, Proxied, bank_files, fake, post, server_calls,  # noqa: F401 (fixture)
                           spied, text)

FREEZE = ("freeze_card", {"account_id": "a1"})
QUESTION = "Does freezing a card need the fraud desk?"
HOUR = 3600


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def held_files(folder):
    """The bank of test_adapters with a clause left open about freezing cards: every freeze_card call goes to a person."""
    Path(folder).mkdir(parents=True, exist_ok=True)
    vocabulary, bundle = bank_files(folder)
    draft = json.loads((bundle / "draft.json").read_text(encoding="utf-8"))
    draft["clauses"].append({**draft["clauses"][0], "clause_id": "fraud", "disposition": "NEEDS_CLARIFICATION",
                             "affected_tools": ["freeze_card"], "clarification": QUESTION})
    (bundle / "draft.json").write_text(json.dumps(draft), encoding="utf-8")
    return vocabulary, bundle


def held_guard(folder, log=None, clock=None, **options):
    vocabulary, bundle = held_files(folder)
    if log is None:
        log = Journal(Path(folder) / "log.sqlite3", clock or Clock())
    return Guard.from_files(vocabulary, bundle, OPA, log=log, **options)


def ana(name="c1"):
    return Conversation({"requester_id": "ana"}, id=name)


def test_an_escalated_call_waits_once_an_approval_lets_exactly_it_run_once_and_then_it_waits_again(tmp_path):
    guard = held_guard(tmp_path)
    c1 = ana()
    first = guard.decide_call(*FREEZE, STATE, c1)
    assert (first["kind"], first["rules"], first["open_clauses"]) == ("ESCALATE", [], ["fraud"])
    assert first["held"] == {"id": 1, "status": "pending"}
    told = guard.feedback(first)
    assert told.startswith("POLICY_GUARD ESCALATE: this call was NOT executed. unresolved clause fraud:")
    assert "waits for a person to approve or deny it, as queue item 1" in told and "propose the same call again" in told
    again = guard.decide_call(*FREEZE, STATE, c1)
    assert again["held"] == {"id": 1, "status": "pending"}, "the same call proposed again waits under the same item"

    [item] = guard.queue.pending()
    assert {key: item[key] for key in ("id", "status", "tool", "arguments", "conversation", "rules", "open_clauses",
                                       "error", "draft", "decision", "answer", "used")} == {
        "id": 1, "status": "pending", "tool": "freeze_card", "arguments": {"account_id": "a1"}, "conversation": "c1",
        "rules": [], "open_clauses": ["fraud"], "error": None, "draft": guard.draft_hash, "decision": first["log_id"],
        "answer": None, "used": None}
    assert item["facts"] == first["facts"] and item["at"].startswith("2027-01-15T")

    guard.journal.clock.now += 90
    approved = guard.queue.approve(1, by="rita", note="Checked with the owner on the phone.")
    assert approved["status"] == "approved" and approved["waited_seconds"] == 90
    assert approved["answer"] == {"approved": True, "by": "rita", "note": "Checked with the owner on the phone.",
                                  "at": approved["answer"]["at"], "expires": approved["answer"]["expires"]}
    assert guard.queue.pending() == []

    preview = guard.decide_call(*FREEZE, STATE, c1, record=False)
    assert preview["kind"] == "ALLOW" and guard.queue.get(1)["status"] == "approved", "a preview uses nothing"
    allowed = guard.decide_call(*FREEZE, STATE, c1)
    assert (allowed["kind"], allowed["rules"]) == ("ALLOW", [])
    assert allowed["approved"] == {"id": 1, "by": "rita", "note": "Checked with the owner on the phone."}
    assert "open_clauses" not in allowed and guard.feedback(allowed) == ""
    used = guard.queue.get(1)
    assert used["status"] == "used" and used["used"]["decision"] == allowed["log_id"]
    guard.executed(allowed, c1)

    later = guard.decide_call(*FREEZE, STATE, c1)
    assert later["kind"] == "ESCALATE" and later["held"] == {"id": 2, "status": "pending"}, "an approval is used once"
    assert [entry["kind"] for entry in guard.journal.entries()] == ["ESCALATE", "ESCALATE", "ALLOW", "ESCALATE"]
    assert guard.journal.count("freeze_card", {"account_id": "a1"}) == 1


def test_a_call_dropped_after_its_approval_gives_the_approval_back(tmp_path):
    guard = held_guard(tmp_path)
    c1 = ana()
    item = guard.decide_call(*FREEZE, STATE, c1)["held"]["id"]
    guard.queue.approve(item, by="rita")
    allowed = guard.decide_call(*FREEZE, STATE, c1)
    guard.dropped(allowed)  # the tool failed
    assert guard.queue.get(item)["status"] == "approved"
    retried = guard.decide_call(*FREEZE, STATE, c1)
    assert retried["kind"] == "ALLOW" and retried["approved"]["id"] == item
    guard.executed(retried, c1)
    assert guard.decide_call(*FREEZE, STATE, c1)["kind"] == "ESCALATE"


def test_an_approval_holds_only_for_the_same_arguments_in_the_same_conversation(tmp_path):
    guard = held_guard(tmp_path)
    item = guard.decide_call(*FREEZE, STATE, ana("c1"))["held"]["id"]
    guard.queue.approve(item, by="rita")
    other_account = guard.decide_call("freeze_card", {"account_id": "b1"}, STATE, ana("c1"))
    other_conversation = guard.decide_call(*FREEZE, STATE, ana("c2"))
    no_conversation = guard.decide_call(*FREEZE, STATE, {"requester_id": "ana"})
    assert [decision["kind"] for decision in (other_account, other_conversation, no_conversation)] == ["ESCALATE"] * 3
    assert len({decision["held"]["id"] for decision in (other_account, other_conversation, no_conversation)}) == 3
    assert guard.queue.get(no_conversation["held"]["id"])["conversation"] is None
    assert guard.decide_call(*FREEZE, STATE, Conversation({"requester_id": "ana"}, id="c1"))["kind"] == "ALLOW"


def test_a_denial_blocks_the_same_call_with_the_persons_reason_until_it_expires(tmp_path):
    clock = Clock()
    guard = held_guard(tmp_path, clock=clock)
    c1 = ana()
    item = guard.decide_call(*FREEZE, STATE, c1)["held"]["id"]
    with pytest.raises(ValueError, match="reason is required"):
        guard.queue.deny(item, by="rita", reason="  ")
    with pytest.raises(ValueError, match="by is required"):
        guard.queue.approve(item, by="")
    denied = guard.queue.deny(item, by="rita", reason="Card freezes go through the fraud desk.", hours=2)
    assert denied["status"] == "denied" and denied["answer"]["reason"] == "Card freezes go through the fraud desk."
    for _ in range(2):  # a denial is not used up
        blocked = guard.decide_call(*FREEZE, STATE, c1)
        assert blocked["kind"] == "BLOCK" and blocked["denied"] == {
            "id": item, "by": "rita", "reason": "Card freezes go through the fraud desk."}
        told = guard.feedback(blocked)
        assert told.startswith(f'POLICY_GUARD BLOCK: this call was NOT executed. A person denied exactly this call (queue '
                               f'item {item}): "Card freezes go through the fraud desk."')
        assert "do not retry it unchanged" in told and "rita" not in told
    with pytest.raises(Answered, match="already denied by rita"):
        guard.queue.approve(item, by="sam")
    clock.now += 2 * HOUR
    assert guard.queue.get(item)["status"] == "expired"
    after = guard.decide_call(*FREEZE, STATE, c1)
    assert after["kind"] == "ESCALATE" and after["held"]["id"] != item


def test_an_approval_expires_unused(tmp_path):
    clock = Clock()
    guard = held_guard(tmp_path, clock=clock)
    item = guard.decide_call(*FREEZE, STATE, ana())["held"]["id"]
    guard.queue.approve(item, by="rita")
    with pytest.raises(ValueError, match="hours"):
        guard.queue.approve(item, by="rita", hours=0)
    clock.now += 24 * HOUR - 1
    assert guard.queue.items("approved")[0]["id"] == item
    clock.now += 1
    assert guard.queue.items("approved") == [] and guard.queue.items("expired")[0]["id"] == item
    assert guard.decide_call(*FREEZE, STATE, ana())["kind"] == "ESCALATE"
    with pytest.raises(LookupError, match="No held call 99"):
        guard.queue.approve(99, by="rita")


def test_an_answer_settles_only_what_the_guard_left_to_a_person(tmp_path):
    """The owner of account zz is unknown, so a transfer from it goes to a person. Once a person approved it, the
    rules' own answers stand when the state does say who owns it; the approval waits for the call it was given for."""
    guard = held_guard(tmp_path)
    c1, call = ana(), ("transfer", {"account_id": "zz", "amount": 5})
    held = guard.decide_call(*call, STATE, c1)
    assert held["kind"] == "ESCALATE" and held["rules"] == ["owner", "confirm"]
    guard.queue.approve(held["held"]["id"], by="rita")
    bos = {"accounts": {**STATE["accounts"], "zz": {"owner": "bo"}}}
    assert guard.decide_call(*call, bos, c1)["kind"] == "BLOCK"
    assert guard.decide_call("transfer", {"account_id": "zz", "amount": 5000}, STATE, c1)["kind"] == "BLOCK"
    assert guard.queue.get(held["held"]["id"])["status"] == "approved"
    assert guard.decide_call(*call, STATE, c1)["approved"]["id"] == held["held"]["id"]


def test_a_guard_given_facts_holds_the_call_by_its_facts(tmp_path):
    guard = held_guard(tmp_path)
    facts = {"account_id": "a1", "requester.owns_account": True}
    first = guard.decide("freeze_card", facts)
    assert first["kind"] == "ESCALATE" and guard.queue.get(first["held"]["id"])["arguments"] is None
    guard.queue.approve(first["held"]["id"], by="rita")
    assert guard.decide("freeze_card", {**facts, "requester.owns_account": False})["kind"] == "ESCALATE"
    assert guard.decide("freeze_card", facts)["kind"] == "ALLOW"


def test_a_guard_without_a_log_holds_nothing(tmp_path):
    vocabulary, bundle = held_files(tmp_path)
    guard = Guard.from_files(vocabulary, bundle, OPA)
    decision = guard.decide_call(*FREEZE, STATE, ana())
    assert guard.queue is None and decision["kind"] == "ESCALATE" and "held" not in decision
    assert guard.feedback(decision).endswith("The guard could not decide; a person has to.")


ANSWER = ("import sys, time\nfrom pathlib import Path\nfrom policyguard.queue import Answered, Queue\n"
          "queue = Queue(sys.argv[1])\n"
          "while not Path(sys.argv[2]).exists():\n    time.sleep(0.01)\n"
          "try:\n"
          "    if sys.argv[3] == 'approve':\n        queue.approve(1, by=sys.argv[4])\n"
          "    else:\n        queue.deny(1, by=sys.argv[4], reason='no')\n"
          "    print('answered')\n"
          "except Answered as exc:\n    print('refused: ' + str(exc))\n")


def test_two_people_answering_one_item_at_once_from_two_processes_answer_it_once(tmp_path):
    guard = held_guard(tmp_path, log=tmp_path / "log.sqlite3")
    guard.decide_call(*FREEZE, STATE, ana())
    go = tmp_path / "go"
    people = [("approve", "rita"), ("deny", "sam"), ("approve", "kim")]
    processes = [subprocess.Popen([sys.executable, "-c", ANSWER, str(tmp_path / "log.sqlite3"), str(go), how, who],
                                  stdout=subprocess.PIPE, text=True, env=ENV) for how, who in people]
    time.sleep(0.5)
    go.touch()
    said = [process.communicate(timeout=60)[0].strip() for process in processes]
    assert sorted(line.split(":")[0] for line in said) == ["answered", "refused", "refused"], said
    winner = people[said.index("answered")][1]
    answer = guard.queue.get(1)["answer"]
    assert answer["by"] == winner
    assert all(f"already {'approved' if answer['approved'] else 'denied'} by {winner}" in line
               for line in said if line.startswith("refused"))


def test_two_guards_on_one_log_use_one_approval_once(tmp_path):
    guards = [held_guard(tmp_path, log=tmp_path / "log.sqlite3") for _ in range(2)]
    item = guards[0].decide_call(*FREEZE, STATE, ana())["held"]["id"]
    guards[1].queue.approve(item, by="rita")
    decisions, barrier = [], threading.Barrier(8)

    def propose(guard):
        barrier.wait()
        decisions.append(guard.decide_call(*FREEZE, STATE, ana()))
    workers = [threading.Thread(target=propose, args=(guards[n % 2],)) for n in range(8)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert sorted(decision["kind"] for decision in decisions) == ["ALLOW"] + ["ESCALATE"] * 7
    assert len({decision["held"]["id"] for decision in decisions if decision["kind"] == "ESCALATE"}) == 1
    assert guards[0].queue.get(item)["status"] == "used"


def answer_when_held(queue, how, *args, first=lambda: True, **kwargs):
    """A person who answers the first call that waits, once it waits and `first()` is true; returns their thread."""
    def person():
        deadline = time.monotonic() + 30
        while not (queue.pending() and first()) and time.monotonic() < deadline:
            time.sleep(0.02)
        getattr(queue, how)(queue.pending()[0]["id"], *args, **kwargs)
    thread = threading.Thread(target=person, daemon=True)
    thread.start()
    return thread


def test_a_waiting_gate_runs_a_call_approved_while_it_waits_and_tells_the_agent_when_none_came(tmp_path):
    from policyguard.adapters.functions import gate_tool, gate_tools
    guard = held_guard(tmp_path, log=tmp_path / "log.sqlite3")
    elsewhere = Queue(tmp_path / "log.sqlite3")  # the person answers from another connection, as from another process
    conversation = ana()
    tools = gate_tools(Gate(guard, STATE, {"requester_id": "ana"}, wait=20),
                       {"freeze_card": lambda account_id: f"froze {account_id}"}, session=conversation)
    person = answer_when_held(elsewhere, "approve", by="rita")
    began = time.monotonic()
    assert tools["freeze_card"](account_id="a1") == "froze a1"
    assert time.monotonic() - began < 10
    person.join(10)
    assert [entry["kind"] for entry in guard.journal.entries()] == ["ESCALATE", "ALLOW"]

    impatient = Gate(guard, STATE, {"requester_id": "ana"}, wait=0.3)
    began = time.monotonic()
    refused = impatient.decide(*FREEZE, conversation)
    assert refused["kind"] == "ESCALATE" and 0.3 <= time.monotonic() - began < 5
    assert f"queue item {refused['held']['id']}" in impatient.feedback(refused)
    with pytest.raises(ValueError, match="wait"):
        Gate(guard, STATE, wait=-1)

    async def tool(account_id: str) -> str:
        return f"froze {account_id}"
    gated = gate_tool(Gate(guard, STATE, {"requester_id": "ana"}, wait=20), tool, "freeze_card", session=conversation)
    ticks = []

    async def clock():  # the event loop goes on while the call waits for a person
        while len(ticks) < 1000:
            ticks.append(1)
            await asyncio.sleep(0.01)

    async def both():
        ticking = asyncio.create_task(clock())
        result = await gated(account_id="a1")
        ticking.cancel()
        return result
    person = answer_when_held(elsewhere, "deny", by="rita", reason="Ask the fraud desk.", first=lambda: len(ticks) >= 5)
    result = asyncio.run(both())
    person.join(10)
    assert result.startswith("POLICY_GUARD BLOCK") and '"Ask the fraud desk."' in result and len(ticks) >= 5


def test_a_shadow_guard_records_what_would_have_waited_and_nothing_waits(tmp_path):
    guard = held_guard(tmp_path, shadow=True)
    gate = Gate(guard, STATE, {"requester_id": "ana"}, wait=20)
    began = time.monotonic()
    answer = gate.decide(*FREEZE, ana())
    assert time.monotonic() - began < 5, "a shadow guard lets the call through at once"
    assert answer["kind"] == "ALLOW" and gate.waits(answer) is None
    would = answer["shadow"]
    assert would["kind"] == "ESCALATE" and would["held"] == {"id": 1, "status": "shadow"}
    assert "queue item" not in guard.feedback(would) and guard.feedback(answer) == ""
    assert guard.queue.pending() == [] and [item["id"] for item in guard.queue.items("shadow")] == [1]
    assert guard.queue.items("shadow")[0]["waited_seconds"] == 0
    with pytest.raises(Answered, match="shadow mode"):
        guard.queue.approve(1, by="rita")
    assert gate.decide(*FREEZE, ana())["shadow"]["held"]["id"] == 2, "every call that would have waited is recorded"
    report = guard.journal.report()["queue"]
    assert (report["held"], report["shadow"], report["pending"]) == (0, 2, 0)


TOKEN = "reviewers-only-7f3a9c1e5b"


@pytest.fixture
def served(tmp_path):
    from policyguard.adapters.endpoint import GateServer
    started = []

    def serve(guard, reviewer_token=TOKEN, **options):
        server = GateServer(Gate(guard, STATE, {"requester_id": "ana"}, **options), port=0, reviewer_token=reviewer_token)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"
    yield serve
    for server in started:
        server.shutdown()
        server.server_close()


def ask(url, route, body=None, authorization=None):
    """A GET (no body) or a POST to the gate, with this Authorization header; (status, JSON answer, headers)."""
    headers = {"Content-Type": "application/json", **({"Authorization": authorization} if authorization else {})}
    request = urllib.request.Request(url + route, None if body is None else json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, json.loads(answer.read()), answer.headers
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read()), error.headers


def review(url, route, body=None, token=TOKEN):
    """A reviewer's request: it shows the reviewer token."""
    return ask(url, route, body, f"Bearer {token}")[:2]


def get(url, route):
    return ask(url, route)[:2]


def test_the_http_gate_holds_lists_and_answers_calls(tmp_path, served):
    url = served(held_guard(tmp_path))
    call = {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}}
    status, held = post(url, "/decide", call)
    assert status == 200 and held["kind"] == "ESCALATE" and not held["allowed"]
    assert held["held"] == {"id": 1, "status": "pending"} and "queue item 1" in held["feedback"]
    status, listed = review(url, "/queue")
    assert status == 200 and [(item["id"], item["conversation"]) for item in listed["items"]] == [(1, "c1")]
    assert review(url, "/queue?conversation=c2")[1] == {"items": []}
    assert review(url, "/queue/1")[1]["open_clauses"] == ["fraud"] and review(url, "/queue/7")[0] == 404
    assert review(url, "/queue?status=nonsense")[0] == 400

    assert review(url, "/queue/1/approve", {})[0] == 400, "who answers is required"
    assert review(url, "/queue/7/approve", {"by": "rita"})[0] == 404
    status, approved = review(url, "/queue/1/approve", {"by": "rita", "note": "Owner called."})
    assert status == 200 and approved["status"] == "approved" and approved["answer"]["note"] == "Owner called."
    status, again = review(url, "/queue/1/deny", {"by": "sam", "reason": "no"})
    assert status == 409 and "already approved by rita" in again["error"]
    assert post(url, "/decide", {**call, "conversation": "c2"})[1]["kind"] == "ESCALATE", "another conversation waits"
    _, allowed = post(url, "/decide", call)
    assert allowed["allowed"] and allowed["approved"] == {"id": 1, "by": "rita", "note": "Owner called."}
    assert post(url, "/executed", {"decision_id": allowed["decision_id"]}) == (200, {"ok": True})

    _, waiting = post(url, "/decide", call)
    assert waiting["held"]["id"] == 3
    assert review(url, "/queue/3/deny", {"by": "rita"})[0] == 400, "a denial gives its reason"
    assert review(url, "/queue/3/deny", {"by": "rita", "reason": "Fraud desk only.", "hours": 1})[0] == 200
    _, blocked = post(url, "/decide", call)
    assert blocked["kind"] == "BLOCK" and blocked["denied"]["reason"] == "Fraud desk only."
    assert '"Fraud desk only."' in blocked["feedback"]
    assert [item["id"] for item in review(url, "/queue")[1]["items"]] == [2]
    assert [item["status"] for item in review(url, "/queue?status=all")[1]["items"]] == ["used", "pending", "denied"]

    vocabulary, bundle = held_files(tmp_path / "unlogged")
    unlogged = served(Guard.from_files(vocabulary, bundle, OPA), reviewer_token=None)
    status, said = get(unlogged, "/queue")
    assert status == 404 and "keeps no log" in said["error"]
    assert post(unlogged, "/queue/1/approve", {"by": "rita"})[0] == 404


def test_the_queue_routes_serve_only_requests_that_show_the_reviewer_token(tmp_path, served):
    guard = held_guard(tmp_path)
    url = served(guard)
    call = {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}}
    assert post(url, "/decide", call)[1]["held"]["id"] == 1, "the agent's side needs no token"
    assert get(url, "/health")[0] == 200
    shown = [None, "Bearer wrong-token-of-some-length", f"Basic {TOKEN}", f"Bearer {TOKEN}x", f"Bearer {TOKEN[:-1]}",
             "Bearer", TOKEN]
    for authorization in shown:
        for route, body in (("/queue/1/approve", {"by": "agent"}), ("/queue/1/deny", {"by": "agent", "reason": "x"}),
                            ("/queue", None), ("/queue/1", None), ("/queue?status=all", None)):
            status, said, headers = ask(url, route, body, authorization)
            assert status == 401, (authorization, route)
            assert "reviewer token" in said["error"] and headers["WWW-Authenticate"].startswith("Bearer")
    assert guard.queue.get(1)["status"] == "pending", "a refused answer changes nothing"
    assert post(url, "/decide", call)[1]["kind"] == "ESCALATE"
    assert ask(url, "/queue/1/approve", {"by": "rita"}, f"bearer  {TOKEN} ")[0] == 200
    assert post(url, "/decide", call)[1]["approved"]["by"] == "rita"


def test_a_gate_given_no_reviewer_token_keeps_the_queue_routes_off_and_the_log_file_answers(tmp_path, served):
    guard = held_guard(tmp_path, log=tmp_path / "log.sqlite3")
    url = served(guard, reviewer_token=None)
    call = {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}}
    item = post(url, "/decide", call)[1]["held"]["id"]
    for route, body in (("/queue", None), (f"/queue/{item}", None), (f"/queue/{item}/approve", {"by": "rita"}),
                        (f"/queue/{item}/deny", {"by": "rita", "reason": "no"})):
        for authorization in (None, f"Bearer {TOKEN}"):
            status, said, _ = ask(url, route, body, authorization)
            assert status == 403 and "--reviewer-token-env" in said["error"] and "policyguard queue" in said["error"]
    assert guard.queue.get(item)["status"] == "pending"
    Queue(tmp_path / "log.sqlite3").approve(item, by="rita")  # whoever can open the log file answers
    assert post(url, "/decide", call)[1]["allowed"]


def test_the_reviewer_token_is_compared_in_constant_time(tmp_path, served, monkeypatch):
    from policyguard.adapters import endpoint
    compared = []
    original = endpoint.hmac.compare_digest
    monkeypatch.setattr(endpoint.hmac, "compare_digest", lambda a, b: compared.append((a, b)) or original(a, b))
    url = served(held_guard(tmp_path))
    post(url, "/decide", {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}})
    assert ask(url, "/queue/1/approve", {"by": "x"}, "Bearer guess-guess-guess")[0] == 401
    assert ask(url, "/queue/1/approve", {"by": "x"})[0] == 401
    assert review(url, "/queue")[0] == 200
    assert compared == [(b"guess-guess-guess", TOKEN.encode()), (b"", TOKEN.encode()), (TOKEN.encode(), TOKEN.encode())]


def test_a_reviewer_token_is_long_and_needs_a_guard_with_a_log(tmp_path):
    from policyguard.adapters.endpoint import GateServer
    logged = Gate(held_guard(tmp_path), STATE)
    for short in ("", "   ", "short-token", 12345):
        with pytest.raises(ValueError, match="at least 16 characters"):
            GateServer(logged, port=0, reviewer_token=short)
    vocabulary, bundle = held_files(tmp_path / "unlogged")
    with pytest.raises(ValueError, match="with a log"):
        GateServer(Gate(Guard.from_files(vocabulary, bundle, OPA), STATE), port=0, reviewer_token=TOKEN)


def gate_command(vocabulary, bundle, folder, *options):
    return [sys.executable, "-m", "policyguard.cli", "gate", "--domain-file", str(vocabulary), "--draft", str(bundle),
            "--state-file", str(folder / "db.json"), "--session", '{"requester_id": "ana"}', "--port", "0", *options]


def test_the_gate_command_reads_the_reviewer_token_from_the_environment_never_from_its_arguments(tmp_path):
    vocabulary, bundle = held_files(tmp_path)
    log = str(tmp_path / "log.sqlite3")
    command = gate_command(vocabulary, bundle, tmp_path, "--log", log, "--reviewer-token-env", "PG_REVIEWER_TOKEN")
    process = subprocess.Popen(command, stderr=subprocess.PIPE, stdout=subprocess.PIPE,
                               env={**ENV, "PG_REVIEWER_TOKEN": TOKEN})
    try:
        url = process.stderr.readline().decode().split()[-1]
        assert not any(TOKEN in part for part in command)
        if Path("/proc").is_dir():  # where the system shows each process's arguments, read them as other users would
            assert TOKEN not in Path(f"/proc/{process.pid}/cmdline").read_bytes().decode()
        call = {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}}
        item = post(url, "/decide", call)[1]["held"]["id"]
        assert ask(url, f"/queue/{item}/approve", {"by": "agent"})[0] == 401
        assert review(url, f"/queue/{item}/approve", {"by": "rita"})[0] == 200
        assert post(url, "/decide", call)[1]["allowed"]
    finally:
        process.terminate()
        process.wait(timeout=30)
    unset = {name: value for name, value in ENV.items() if name != "PG_REVIEWER_TOKEN"}
    for options, environment, said in (
            (["--log", log], unset, "PG_REVIEWER_TOKEN, which is not set"),
            (["--log", log], {**unset, "PG_REVIEWER_TOKEN": "abc"}, "at least 16 characters"),
            ([], {**unset, "PG_REVIEWER_TOKEN": TOKEN}, "with a log")):
        done = subprocess.run(gate_command(vocabulary, bundle, tmp_path, *options, "--reviewer-token-env",
                                           "PG_REVIEWER_TOKEN"), capture_output=True, text=True, env=environment, timeout=60)
        assert done.returncode == 2 and said in done.stderr, done.stderr


def test_the_http_gate_waits_for_the_answer_without_holding_up_other_requests(tmp_path, served):
    url = served(held_guard(tmp_path, log=tmp_path / "log.sqlite3"), wait=20)
    answers = {}
    waiting = threading.Thread(target=lambda: answers.update(post(url, "/decide", {
        "conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}})[1]))
    began = time.monotonic()
    waiting.start()
    while not review(url, "/queue")[1]["items"]:
        time.sleep(0.02)
    other = post(url, "/decide", {"conversation": "c1", "tool": "transfer", "arguments": {"account_id": "a1", "amount": 5}})
    assert other[1]["kind"] == "REQUIRE" and waiting.is_alive(), "other calls are decided while one waits"
    assert ask(url, "/queue/1/approve", {"by": "agent"})[0] == 401 and waiting.is_alive(), "without the token, it waits on"
    assert review(url, "/queue/1/approve", {"by": "rita"})[0] == 200
    waiting.join(20)
    assert answers["allowed"] and answers["approved"]["id"] == 1 and time.monotonic() - began < 15


def test_the_mcp_proxy_waits_for_a_person_and_forwards_an_approved_call(tmp_path, fake):  # noqa: F811
    guard = held_guard(tmp_path, log=tmp_path / "log.sqlite3")
    told = spied(guard)
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}, wait=20), fake) as client:
        client.initialize()
        quick = {}

        def meanwhile():  # a call made while the other waits for a person is answered at once
            quick.update(client.call_tool("transfer", {"account_id": "a1", "amount": 5}))
            return True
        person = answer_when_held(guard.queue, "approve", by="rita", note="Owner called.", first=meanwhile)
        ran = client.call_tool(*FREEZE)
        person.join(10)
        assert quick["isError"] and "REQUIRE" in text(quick)
        assert not ran["isError"] and text(ran) == 'ran freeze_card {"account_id": "a1"}'

        person = answer_when_held(guard.queue, "deny", by="rita", reason="Ask the fraud desk.")
        denied = client.call_tool(*FREEZE)
        person.join(10)
        assert denied["isError"] and '"Ask the fraud desk."' in text(denied)
        assert denied["_meta"]["policyguard/decision"]["denied"]["reason"] == "Ask the fraud desk."
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}, wait=0.2), fake) as client:
        client.initialize()
        unanswered = client.call_tool(*FREEZE)
    item = unanswered["_meta"]["policyguard/decision"]["held"]["id"]
    assert unanswered["isError"] and f"queue item {item}" in text(unanswered)
    assert [call[:2] for call in server_calls(tmp_path) if call[0] == "freeze_card"] == [list(FREEZE)]
    assert told == [("ran", "freeze_card")]
    assert [item["status"] for item in guard.queue.items(None)] == ["used", "denied", "pending"]


def test_the_queue_command_lists_shows_and_answers_and_the_report_says_how_long_calls_waited(
        tmp_path, monkeypatch, capsys):
    from policyguard import cli

    def run(*arguments):
        monkeypatch.setattr("sys.argv", ["policyguard", *arguments])
        cli.main()
        return json.loads(capsys.readouterr().out)

    def refused(*arguments):
        monkeypatch.setattr("sys.argv", ["policyguard", *arguments])
        with pytest.raises(SystemExit) as stopped:
            cli.main()
        assert stopped.value.code == 2
        return capsys.readouterr().err

    log = str(tmp_path / "log.sqlite3")
    guard = held_guard(tmp_path, log=log)
    for account in ("a1", "b1", "a1"):
        guard.decide_call("freeze_card", {"account_id": account}, STATE, ana())
    assert [item["arguments"]["account_id"] for item in run("queue", "--log", log, "list")] == ["a1", "b1"]
    assert run("queue", "--log", log, "show", "2")["facts"]["requester.owns_account"] is False
    approved = run("queue", "--log", log, "approve", "1", "--by", "rita", "--note", "Owner called.", "--hours", "2")
    assert approved["status"] == "approved" and approved["answer"]["note"] == "Owner called."
    assert "already approved by rita" in refused("queue", "--log", log, "deny", "1", "--by", "sam", "--why", "no")
    assert "No held call 9" in refused("queue", "--log", log, "show", "9")
    assert "--why" in refused("queue", "--log", log, "deny", "2", "--by", "sam")
    assert run("queue", "--log", log, "deny", "2", "--by", "sam", "--why", "Not the owner's card.")["status"] == "denied"
    assert run("queue", "--log", log, "list") == []
    assert [item["status"] for item in run("queue", "--log", log, "list", "--status", "all")] == ["approved", "denied"]
    assert guard.decide_call(*FREEZE, STATE, ana())["approved"]["by"] == "rita"
    assert "No log at" in refused("queue", "--log", str(tmp_path / "missing.sqlite3"), "list")


def test_the_report_counts_held_calls_by_status_and_how_long_they_waited(tmp_path, monkeypatch, capsys):
    from policyguard import cli
    clock = Clock(time.time() - 2 * HOUR)  # the past, so the report's own clock sees how long the last one waits
    guard = held_guard(tmp_path, clock=clock)
    queue = guard.queue
    items = [guard.decide_call("freeze_card", {"account_id": account}, STATE, ana())["held"]["id"]
             for account in ("a1", "b1", "a2", "b2")]
    clock.now += 60
    queue.approve(items[0], by="rita")
    clock.now += 120
    queue.deny(items[1], by="rita", reason="no")
    queue.approve(items[2], by="rita", hours=0.01)
    guard.executed(guard.decide_call(*FREEZE, STATE, ana()))
    guard.journal.close()
    monkeypatch.setattr("sys.argv", ["policyguard", "report", "--log", str(tmp_path / "log.sqlite3")])
    cli.main()
    report = json.loads(capsys.readouterr().out)["queue"]
    assert {key: report[key] for key in ("held", "pending", "approved", "used", "denied", "expired", "shadow",
                                         "answered", "waited_seconds")} == {
        "held": 4, "pending": 1, "approved": 0, "used": 1, "denied": 1, "expired": 1, "shadow": 0, "answered": 3,
        "waited_seconds": {"median": 180.0, "longest": 180.0}}
    assert 2 * HOUR - 300 < report["pending_longest_seconds"] < 2 * HOUR + 60


def test_a_conversation_keeps_its_id_and_the_gate_names_its_conversations(tmp_path):
    saved = Conversation({"requester_id": "ana"}, id="c1")
    assert Conversation.from_json(saved.to_json()).id == "c1"
    assert Conversation().id != Conversation().id
    with pytest.raises(ValueError, match="id"):
        Conversation(id="")
    gate = Gate(held_guard(tmp_path), STATE, {"requester_id": "ana"})
    assert gate.conversation("c9").id == "c9" and gate.conversation()["requester_id"] == "ana"
