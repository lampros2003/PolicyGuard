import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from policyguard import Guard
from policyguard.adapters.gate import Gate, StateFile, load_callable
from policyguard.adapters.mcp import ASKED, McpClient, function_schemas
from policyguard.conversation import NOT_ASKED, Conversation
from policyguard.guard import CONFIRMING
from policyguard.models import SourceDocument
from policyguard.paths import OPA

ROOT = Path(__file__).resolve().parents[2]
BACKEND = str(ROOT / "backend")
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [BACKEND, str(Path(__file__).parent),
                                                                os.environ.get("PYTHONPATH")]))}
POLICY = ("The agent may move money and freeze cards for the account's owner only. "
          "Every transfer needs the owner's confirmation of that exact transfer. "
          "No transfer is ever above 1000.")
TOOLS = [
    {"type": "function", "function": {"name": "transfer", "description": "Move money out of an account.", "parameters": {
        "type": "object", "properties": {"account_id": {"type": "string"}, "amount": {"type": "integer"}},
        "required": ["account_id", "amount"]}}},
    # the fake server's freeze_card also takes the tests' own controls (sleep, fail, crash, ask)
    {"type": "function", "function": {"name": "freeze_card", "description": "Freeze an account's card.", "parameters": {
        "type": "object", "properties": {"account_id": {"type": "string"}}, "required": ["account_id"],
        "additionalProperties": True}}},
]
BINDINGS = {"facts": {
    "requester.owns_account": {"type": "bool", "meaning": "The person asking owns the account.", "tools": ["transfer", "freeze_card"],
                               "from": {"eq": [{"session": "requester_id"},
                                               {"get": {"get": {"state": "accounts"}, "key": {"arg": "account_id"}}, "key": "owner"}]}},
    "transfer.confirmed": {"type": "bool", "meaning": "The owner confirmed exactly this transfer.", "tools": ["transfer"],
                           "from": {"confirmed": "call"}}}}
STATE = {"accounts": {"a1": {"owner": "ana"}, "b1": {"owner": "bo"}}}


def _rules():
    source = SourceDocument.from_bytes("bank", POLICY.encode())

    def span(quote):
        start = POLICY.index(quote)
        return {"document_id": "bank", "document_sha256": source.sha256, "start": start, "end": start + len(quote), "quote": quote}

    sentences = [sentence + "." for sentence in POLICY.rstrip(".").split(". ")]
    clauses = [{"clause_id": f"C{n}", "source": span(sentence), "mechanisms": ["AUTHORIZATION"], "disposition": "SUPPORTED",
                "affected_tools": ["transfer", "freeze_card"] if n == 0 else ["transfer"], "scope_known": True,
                "clarification": None} for n, sentence in enumerate(sentences)]
    true = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
    rule = lambda rule_id, n, tools, kind, when, requirement=None: {
        "rule_id": rule_id, "clause_id": f"C{n}", "source": clauses[n]["source"], "tools": tools, "kind": kind,
        "when": when, "requirement": requirement}
    rules = [rule("owner", 0, ["transfer", "freeze_card"], "permission",
                  {"op": "eq", "left": {"fact": "requester.owns_account"}, "right": {"literal": True}}),
             rule("confirm", 1, ["transfer"], "requirement", true,
                  {"op": "eq", "left": {"fact": "transfer.confirmed"}, "right": {"literal": True}}),
             rule("cap", 2, ["transfer"], "prohibition", {"op": "gt", "left": {"fact": "amount"}, "right": {"literal": 1000}})]
    return source, {"change_rationale": None, "clauses": clauses, "rules": rules}


def bank_files(folder):
    """A vocabulary file and a compiled bundle for a small bank: what `policyguard compile` takes and writes."""
    folder = Path(folder)
    (folder / "bundle").mkdir(exist_ok=True)
    (folder / "bank.json").write_text(json.dumps({"name": "bank", "tool_schemas": TOOLS, "bindings": BINDINGS}), encoding="utf-8")
    source, draft = _rules()
    (folder / "bundle" / "source.json").write_text(source.model_dump_json(), encoding="utf-8")
    (folder / "bundle" / "draft.json").write_text(json.dumps(draft), encoding="utf-8")
    (folder / "db.json").write_text(json.dumps(STATE), encoding="utf-8")
    return folder / "bank.json", folder / "bundle"


def bank_guard(folder, **options):
    vocabulary, bundle = bank_files(folder)
    return Guard.from_files(vocabulary, bundle, OPA, **options)


@pytest.fixture
def guard(tmp_path):
    return bank_guard(tmp_path)


def test_the_bank_guard_decides_as_its_policy_says(guard):
    ana = Conversation({"requester_id": "ana"})
    assert guard.decide_call("freeze_card", {"account_id": "a1"}, STATE, ana)["kind"] == "ALLOW"
    assert guard.decide_call("freeze_card", {"account_id": "b1"}, STATE, ana)["kind"] != "ALLOW"
    assert guard.decide_call("transfer", {"account_id": "a1", "amount": 5}, STATE, ana)["kind"] == "REQUIRE"
    ana.confirm("transfer", {"account_id": "a1", "amount": 5})
    assert guard.decide_call("transfer", {"account_id": "a1", "amount": 5}, STATE, ana)["kind"] == "ALLOW"
    ana.confirm("transfer", {"account_id": "a1", "amount": 5000})
    assert guard.decide_call("transfer", {"account_id": "a1", "amount": 5000}, STATE, ana)["kind"] == "BLOCK"


FAKE_SERVER = r'''
import json, sys, time
TOOLS = [{"name": "transfer", "inputSchema": {"type": "object"}}, {"name": "freeze_card", "inputSchema": {"type": "object"}},
         {"name": "get_balance", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}},
         {"name": "wipe", "inputSchema": {"type": "object"}}]
calls = open(sys.argv[1], "a")
asked = {}
def send(message):
    sys.stdout.write(json.dumps(message) + "\n"); sys.stdout.flush()
sys.stdout.write("a line that is not JSON\n"); sys.stdout.flush()
print("the server's own talk", file=sys.stderr)
for line in sys.stdin:
    message = json.loads(line)
    if "method" not in message:
        send({"jsonrpc": "2.0", "id": asked.pop(json.dumps(message["id"])), "result": {"content": [
            {"type": "text", "text": "the client answered " + json.dumps(message)}]}})
        continue
    if "id" not in message:
        calls.write(json.dumps(["notification", message["method"]]) + "\n"); calls.flush()
        continue
    method, params = message["method"], message.get("params") or {}
    if method == "initialize":
        result = {"protocolVersion": params.get("protocolVersion"), "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fake", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name, arguments = params["name"], params.get("arguments") or {}
        calls.write(json.dumps([name, arguments, sorted(params)]) + "\n"); calls.flush()
        if arguments.get("crash"):
            sys.exit(3)
        if arguments.get("ask"):
            asked[json.dumps("server-1")] = message["id"]
            send({"jsonrpc": "2.0", "id": "server-1", "method": "roots/list"})
            continue
        if arguments.get("sleep"):
            time.sleep(arguments["sleep"])
        send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": name}})
        result = {"content": [{"type": "text", "text": f"ran {name} {json.dumps(arguments, sort_keys=True)}"}],
                  "isError": bool(arguments.get("fail"))}
        if "echo" in arguments:
            result["structuredContent"] = arguments["echo"]
    else:
        send({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "Method not found"}})
        continue
    send({"jsonrpc": "2.0", "id": message["id"], "result": result})
'''


@pytest.fixture
def fake(tmp_path):
    (tmp_path / "fake_server.py").write_text(FAKE_SERVER, encoding="utf-8")
    return [sys.executable, str(tmp_path / "fake_server.py"), str(tmp_path / "calls.jsonl")]


def server_calls(tmp_path):
    path = tmp_path / "calls.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


class Proxied:
    """An MCP proxy running in this process between a client and the fake server, over pipes."""

    def __init__(self, gate, command, other_tools="read-only", elicit=None):
        from policyguard.adapters.mcp import McpProxy
        to_proxy, self.into = os.pipe()
        self.out_of, from_proxy = os.pipe()
        self.said = []
        self.proxy = McpProxy(gate, command, os.fdopen(to_proxy, "rb", 0), os.fdopen(from_proxy, "wb", 0), other_tools,
                              log=self.said.append)
        self.code = []
        self.thread = threading.Thread(target=lambda: self.code.append(self.proxy.run()), daemon=True)
        self.thread.start()
        self.client = McpClient(None, elicit, timeout=20, streams=(os.fdopen(self.out_of, "rb", 0), os.fdopen(self.into, "wb", 0)))

    def __enter__(self):
        return self.client

    def __exit__(self, *_):
        self.client.close()
        self.thread.join(20)
        self.proxy.client.stream.close()


def spied(guard):
    """The guard, keeping what it was told about calls that ran and calls that were dropped."""
    told = []
    executed = guard.executed
    guard.executed = lambda decision, session=None: told.append(("ran", decision["tool"])) or executed(decision, session)
    guard.dropped = lambda decision: told.append(("dropped", decision["tool"]))
    return told


def text(result):
    return result["content"][0]["text"]


def test_the_proxy_relays_everything_but_a_call_unchanged_in_both_directions(guard, fake, tmp_path):
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        started = client.initialize()
        assert started["serverInfo"]["name"] == "fake" and started["protocolVersion"] == "2025-11-25"
        assert [tool["name"] for tool in client.list_tools()] == ["transfer", "freeze_card", "get_balance", "wipe"]
        assert "error" in client.request("prompts/list")
        asked = client.call_tool("get_balance", {"account_id": "a1", "ask": True})
        assert '"id": "server-1"' in text(asked) and '"code": -32601' in text(asked)
    calls = server_calls(tmp_path)
    assert ["notification", "notifications/initialized"] in calls and calls[-1][0] == "get_balance"


def test_requests_with_ids_of_any_json_type_come_back_with_their_own_id_even_when_they_overlap(guard, fake):
    identifiers = [7, "7", 7.5, None, "x" * 40, -1, 10**18]
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        client.list_tools()
        answers = {}

        def call(identifier, n):
            answers[json.dumps(identifier)] = client.request("tools/call", {"name": "freeze_card" if n % 2 else "get_balance",
                                                                            "arguments": {"account_id": "a1", "sleep": 0.05}},
                                                             identifier=identifier)
        threads = [threading.Thread(target=call, args=(identifier, n)) for n, identifier in enumerate(identifiers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
    assert set(answers) == {json.dumps(identifier) for identifier in identifiers}
    for key, answer in answers.items():
        assert json.dumps(answer["id"]) == key and not answer["result"]["isError"]


def test_an_allowed_call_reaches_the_server_and_a_refused_one_never_does(guard, fake, tmp_path):
    told = spied(guard)
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        ran = client.call_tool("freeze_card", {"account_id": "a1"})
        refused = client.call_tool("freeze_card", {"account_id": "b1"})
        failed = client.call_tool("freeze_card", {"account_id": "a1", "fail": True})
    assert failed["isError"] and text(failed).startswith("ran freeze_card"), "the server's own error result comes back"
    assert text(ran) == 'ran freeze_card {"account_id": "a1"}' and not ran["isError"]
    assert refused["isError"] and text(refused).startswith("POLICY_GUARD BLOCK: this call was NOT executed.")
    assert refused["_meta"]["policyguard/decision"] == {"kind": "BLOCK", "rules": []}
    assert [call[:2] for call in server_calls(tmp_path) if call[0] == "freeze_card"] == [
        ["freeze_card", {"account_id": "a1"}], ["freeze_card", {"account_id": "a1", "fail": True}]]
    assert told == [("ran", "freeze_card"), ("dropped", "freeze_card")]


def test_the_server_gets_the_call_exactly_as_the_guard_decided_it(guard, fake, tmp_path):
    """A duplicated key is read one way by the guard; the server receives the call the guard read, not the raw text."""
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        client.server.write(b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "freeze_card", '
                            b'"arguments": {"account_id": "b1", "account_id": "a1"}}}\n')
        time.sleep(0.5)
        client.server.write(b'{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "freeze_card", '
                            b'"arguments": {"account_id": NaN}}}\n')
        time.sleep(0.5)
    assert [call[:2] for call in server_calls(tmp_path) if call[0] == "freeze_card"] == [["freeze_card", {"account_id": "a1"}]]


def test_tools_outside_the_vocabulary_pass_when_the_server_marks_them_read_only_or_the_host_names_them(guard, fake, tmp_path):
    gate = Gate(guard, STATE, {"requester_id": "ana"})
    with Proxied(gate, fake) as client:
        client.initialize()
        before = client.call_tool("get_balance", {})  # not listed yet: the proxy does not know it is read-only
        client.list_tools()
        assert not client.call_tool("get_balance", {})["isError"]
        wiped = client.call_tool("wipe", {})
    assert before["isError"] and wiped["isError"] and "outside the policy's vocabulary" in text(wiped)
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}, passing=["wipe"]), fake) as client:
        client.initialize()
        assert not client.call_tool("wipe", {})["isError"]
    with Proxied(gate, fake, other_tools="block") as client:
        client.initialize()
        client.list_tools()
        assert client.call_tool("get_balance", {})["isError"]
    with Proxied(gate, fake, other_tools="pass") as client:
        client.initialize()
        assert not client.call_tool("wipe", {})["isError"]
    assert [call[0] for call in server_calls(tmp_path) if call[0] in ("get_balance", "wipe")] == ["get_balance", "wipe", "wipe"]


def test_a_missing_confirmation_is_asked_of_the_user_through_the_client_and_a_yes_lets_exactly_that_call_run(guard, fake, tmp_path):
    told = spied(guard)
    asked = []

    def user(question):
        asked.append(question)
        return {"action": "accept", "content": {"confirm": "10" in question["message"]}}
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake, elicit=user) as client:
        client.initialize()
        ran = client.call_tool("transfer", {"account_id": "a1", "amount": 10})
        again = client.call_tool("transfer", {"account_id": "a1", "amount": 10})
        declined = client.call_tool("transfer", {"account_id": "a1", "amount": 20})
        never = client.call_tool("transfer", {"account_id": "b1", "amount": 10})
    assert not ran["isError"] and text(ran).startswith("ran transfer")
    assert len(asked) == 3, "the confirmation is used up by the call that ran; a call that cannot be allowed is not asked"
    assert asked[0]["mode"] == "form" and asked[0]["requestedSchema"]["properties"]["confirm"]["type"] == "boolean"
    assert not again["isError"] and declined["isError"] and "did not" in text(declined)
    assert text(declined).endswith(f"{ASKED} {CONFIRMING}") and NOT_ASKED not in text(declined)
    assert never["isError"] and "did not" not in text(never)
    assert [call[1]["amount"] for call in server_calls(tmp_path) if call[0] == "transfer"] == [10, 10]
    assert told == [("ran", "transfer"), ("ran", "transfer")]


def test_a_client_without_elicitation_gets_the_feedback_and_is_not_asked(guard, fake, tmp_path):
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        refused = client.call_tool("transfer", {"account_id": "a1", "amount": 10})
    assert refused["isError"] and "REQUIRE" in text(refused) and "confirmation" in text(refused)
    assert not [call for call in server_calls(tmp_path) if call[0] == "transfer"]


def test_a_client_of_the_per_request_era_gets_an_input_required_result_and_its_retry_carries_the_answer(guard, fake, tmp_path):
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}}}
    call = {"name": "transfer", "arguments": {"account_id": "a1", "amount": 10}, "_meta": meta}
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        first = client.request("tools/call", call)["result"]
        assert first["resultType"] == "input_required" and set(first["inputRequests"]) == {"policyguard_confirm"}
        assert first["inputRequests"]["policyguard_confirm"]["method"] == "elicitation/create"
        yes = {"policyguard_confirm": {"action": "accept", "content": {"confirm": True}}}
        other = client.request("tools/call", {**call, "arguments": {"account_id": "a1", "amount": 11},
                                              "inputResponses": yes, "requestState": first["requestState"]})["result"]
        assert other["isError"] and other["resultType"] == "complete"
        second = client.request("tools/call", call)["result"]
        done = client.request("tools/call", {**call, "inputResponses": yes, "requestState": second["requestState"]})["result"]
        replayed = client.request("tools/call", {**call, "inputResponses": yes, "requestState": second["requestState"]})["result"]
        no_meta = client.request("tools/call", {**call, "_meta": {**meta, "io.modelcontextprotocol/clientCapabilities": {}}})
    assert not done["isError"] and text(done).startswith("ran transfer"), done
    assert replayed["isError"], "an answer counts once"
    assert no_meta["result"]["isError"] and "resultType" in no_meta["result"]
    forwarded = [call for call in server_calls(tmp_path) if call[0] == "transfer"]
    assert len(forwarded) == 1 and forwarded[0][2] == ["_meta", "arguments", "name"], "the proxy's own fields stay with it"


def test_a_server_that_exits_leaves_every_request_answered_and_the_proxy_running(guard, fake, tmp_path):
    told = spied(guard)
    proxied = Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake)
    with proxied as client:
        client.initialize()
        crashed = client.request("tools/call", {"name": "freeze_card", "arguments": {"account_id": "a1", "crash": True}})
        later = client.request("tools/list")
        refused = client.call_tool("freeze_card", {"account_id": "b1"})
    assert crashed["error"]["code"] == -32000 and "exited (code 3)" in crashed["error"]["message"]
    assert later["error"]["code"] == -32000 and refused["isError"]
    assert told == [("dropped", "freeze_card")] and proxied.code == [3]
    assert any("exited with code 3" in line for line in proxied.said)
    assert any("not JSON" in line for line in proxied.said)


def test_a_call_the_client_cancels_is_reported_as_dropped(guard, fake):
    told = spied(guard)
    with Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        waiting = threading.Thread(target=client.request, args=("tools/call", {
            "name": "freeze_card", "arguments": {"account_id": "a1", "sleep": 1}}, "slow"))
        waiting.start()
        time.sleep(0.5)
        client.notify("notifications/cancelled", {"requestId": "slow"})
        time.sleep(0.3)
        assert told == [("dropped", "freeze_card")]
        assert not client.call_tool("freeze_card", {"account_id": "a1"})["isError"], "the gate is free for the next call"


def test_wrapped_functions_run_only_the_calls_the_guard_allows_and_report_how_they_ended(guard):
    from policyguard.adapters.functions import gate_tool, gate_tools
    told, frozen = spied(guard), []

    def freeze_card(account_id):
        if account_id == "broken":
            raise RuntimeError("the card service is down")
        frozen.append(account_id)
        return f"froze {account_id}"

    state = dict(STATE, accounts={**STATE["accounts"], "broken": {"owner": "ana"}})
    tools = gate_tools(guard, {"freeze_card": freeze_card, "get_balance": lambda account_id: 42, "wipe": lambda: "wiped"},
                       state=lambda: state, session=Conversation({"requester_id": "ana"}), passing=["get_balance"])
    assert tools["freeze_card"](account_id="a1") == "froze a1" and tools["freeze_card"]("a1") == "froze a1"
    assert tools["freeze_card"](account_id="b1").startswith("POLICY_GUARD BLOCK") and frozen == ["a1", "a1"]
    assert tools["get_balance"](account_id="a1") == 42
    assert "outside the policy's vocabulary" in tools["wipe"]()
    with pytest.raises(RuntimeError):
        tools["freeze_card"](account_id="broken")
    assert told == [("ran", "freeze_card"), ("ran", "freeze_card"), ("dropped", "freeze_card")]
    assert tools["freeze_card"].__name__ == "freeze_card"

    async def transfer(account_id: str, amount: int) -> str:
        return f"moved {amount}"
    conversation = Conversation({"requester_id": "ana"})
    gated = gate_tool(guard, transfer, state=STATE, session=conversation)
    import asyncio
    assert asyncio.run(gated("a1", 10)).startswith("POLICY_GUARD REQUIRE")
    conversation.confirm("transfer", {"account_id": "a1", "amount": 10})
    assert asyncio.run(gated(account_id="a1", amount=10)) == "moved 10"
    assert not conversation.confirmed("transfer", {"account_id": "a1", "amount": 10}), "the call that ran used it up"


def test_the_state_file_is_read_again_when_it_changes_and_a_state_function_is_found_by_its_name(tmp_path):
    path = tmp_path / "db.json"
    path.write_text('{"n": 1}', encoding="utf-8")
    state = StateFile(path)
    assert state() == {"n": 1}
    path.write_text('{"n": 22}', encoding="utf-8")
    assert state() == {"n": 22}
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="not JSON"):
        state()
    assert load_callable("json:loads") is json.loads
    for wrong in ("json", "json:nothing_here"):
        with pytest.raises(ValueError):
            load_callable(wrong)


def test_a_confirmation_is_called_missing_only_when_it_is_all_the_call_lacks(guard):
    gate = Gate(guard, STATE, {"requester_id": "ana"})
    ana = gate.conversation()
    asks = lambda tool, arguments, session: gate.needs_confirmation(gate.decide(tool, arguments, session), session)
    assert asks("transfer", {"account_id": "a1", "amount": 10}, ana)
    assert not asks("transfer", {"account_id": "a1", "amount": 5000}, ana)
    assert not asks("transfer", {"account_id": "b1", "amount": 10}, ana)
    assert not asks("freeze_card", {"account_id": "a1"}, ana)
    assert not ana.confirmed("transfer", {"account_id": "a1", "amount": 10}), "asking leaves the conversation as it was"


def test_asking_whether_a_confirmation_is_missing_writes_nothing_to_the_guards_log(tmp_path):
    guard = bank_guard(tmp_path, log=tmp_path / "log.sqlite")
    gate = Gate(guard, STATE, {"requester_id": "ana"})
    ana = gate.conversation()
    decision = gate.decide("transfer", {"account_id": "a1", "amount": 10}, ana)
    assert gate.needs_confirmation(decision, ana)
    assert [entry["kind"] for entry in guard.journal.entries()] == ["REQUIRE"]
    assert guard.journal.count("transfer", {"account_id": "a1"}) == 0, "the call it tried as confirmed is not a call"


def mcp_tools_command(*server):
    return [sys.executable, "-m", "policyguard.cli", "mcp-tools", "--", *server]


def test_mcp_tools_prints_the_servers_tools_as_a_vocabulary_file_takes_them(tmp_path):
    from policyguard.facts import load_vocabulary
    printed = subprocess.run(mcp_tools_command(sys.executable, str(ROOT / "examples" / "helpdesk" / "mcp_server.py")),
                             capture_output=True, text=True, env=ENV, timeout=60, check=True).stdout
    tools = json.loads(printed)
    names = [tool["function"]["name"] for tool in tools]
    expected = [tool["function"]["name"] for tool in json.loads((ROOT / "examples" / "helpdesk" / "helpdesk.json").read_text())["tool_schemas"]]
    assert names == [*expected, "get_account"]
    (tmp_path / "vocabulary.json").write_text(json.dumps({"name": "helpdesk-mcp", "tool_schemas": tools}), encoding="utf-8")
    name, bindings = load_vocabulary(tmp_path / "vocabulary.json")
    assert name == "helpdesk-mcp" and bindings is not None
    assert function_schemas([{"name": "x"}]) == [{"type": "function", "function": {
        "name": "x", "description": "", "parameters": {"type": "object"}}}]


def proxy_command(vocabulary, bundle, *options):
    return [sys.executable, "-m", "policyguard.cli", "mcp-proxy", "--domain-file", str(vocabulary), "--draft", str(bundle),
            *options]


def test_the_proxy_command_writes_only_protocol_messages_and_reads_state_and_session_as_given(tmp_path, fake):
    vocabulary, bundle = bank_files(tmp_path)
    command = proxy_command(vocabulary, bundle, "--state-file", str(tmp_path / "db.json"),
                            "--session", '{"requester_id": "ana"}', "--", *fake)
    requests = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "freeze_card", "arguments": {"account_id": "a1"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "freeze_card", "arguments": {"account_id": "b1"}}}]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
    printed = []
    for request in requests:
        process.stdin.write((json.dumps(request) + "\n").encode())
        process.stdin.flush()
        while "id" in request and printed[-1:] != [request["id"]]:
            printed.append(json.loads(process.stdout.readline()).get("id", "notification"))
    time.sleep(0.05)  # the file's modification time moves on
    (tmp_path / "db.json").write_text(json.dumps({"accounts": {"b1": {"owner": "ana"}}}), encoding="utf-8")
    process.stdin.write(b"not json at all\n" + (json.dumps(requests[3]) + "\n").encode())
    process.stdin.close()
    rest = [json.loads(line) for line in process.stdout.read().splitlines()]
    assert process.wait(timeout=30) == 0
    assert printed == [1, "notification", 2, 3], "every line on stdout is a protocol message"
    assert [answer.get("id", "notification") for answer in rest] == [None, "notification", 3], rest
    assert rest[0]["error"]["code"] == -32700 and not rest[2]["result"]["isError"], "the changed state file was read"
    assert "the server's own talk" in process.stderr.read().decode()


def test_the_proxy_command_refuses_options_that_cannot_work(tmp_path):
    vocabulary, bundle = bank_files(tmp_path)
    for options, said in ((["--session", "[1]"], "JSON object"), (["--session", "{x"], "not JSON"),
                          (["--state", "nomodule"], "module:function"), ([], "command that starts the MCP server")):
        done = subprocess.run(proxy_command(vocabulary, bundle, *options), capture_output=True, text=True, env=ENV, timeout=60)
        assert done.returncode == 2 and said in done.stderr and not done.stdout


def test_the_helpdesk_example_drives_its_calls_through_the_proxy_and_gets_what_the_policy_says():
    done = subprocess.run([sys.executable, str(ROOT / "examples" / "helpdesk" / "mcp_demo.py")], capture_output=True,
                          text=True, env=ENV, timeout=300)
    lines = done.stdout.splitlines()
    assert done.returncode == 0, done.stdout + done.stderr
    assert "passed through" in lines[0] and lines[-1].endswith("as the policy says, through the MCP proxy")
    right, total = lines[-1].split()[0].split("/")
    assert right == total and int(total) >= 10
    assert any(line.startswith("   the agent was told: POLICY_GUARD") for line in lines)


def test_the_endpoint_of_a_shadow_guard_allows_the_call_and_says_what_it_would_have_answered(tmp_path):
    from policyguard.adapters.endpoint import GateServer
    guard = bank_guard(tmp_path, log=tmp_path / "log.sqlite", shadow=True)
    server = GateServer(Gate(guard, STATE, {"requester_id": "ana"}), port=0)
    answer = server.handle_post("/decide", {"conversation": "c1", "tool": "transfer",
                                            "arguments": {"account_id": "a1", "amount": 5000}})
    assert answer["allowed"] and answer["shadow"]["kind"] == "BLOCK" and "cap" in answer["shadow"]["rules"]
    assert answer["shadow"]["feedback"].startswith("POLICY_GUARD BLOCK")
    own = server.handle_post("/decide", {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}})
    assert own["allowed"] and own["shadow"] == {"kind": "ALLOW", "rules": [], "feedback": None}
    server.server_close()


@pytest.fixture
def endpoint(guard):
    from policyguard.adapters.endpoint import GateServer
    server = GateServer(Gate(guard, STATE, {"requester_id": "ana"}), port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", server
    server.shutdown()
    server.server_close()


def post(url, route, body):
    request = urllib.request.Request(url + route, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, json.loads(answer.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_the_http_endpoint_decides_calls_per_conversation_and_takes_reports_facts_and_confirmations(endpoint, guard):
    url, server = endpoint
    told = spied(guard)
    assert server.server_address[0] == "127.0.0.1"
    status, allowed = post(url, "/decide", {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "a1"}})
    assert status == 200 and allowed["allowed"] and allowed["feedback"] is None and allowed["kind"] == "ALLOW"
    assert post(url, "/executed", {"decision_id": allowed["decision_id"]}) == (200, {"ok": True})
    assert post(url, "/executed", {"decision_id": allowed["decision_id"]})[0] == 404, "a call is reported once"
    _, refused = post(url, "/decide", {"conversation": "c1", "tool": "freeze_card", "arguments": {"account_id": "b1"}})
    assert not refused["allowed"] and refused["feedback"].startswith("POLICY_GUARD BLOCK")
    assert post(url, "/dropped", {"decision_id": refused["decision_id"]})[0] == 400
    assert post(url, "/session", {"conversation": "c2", "facts": {"requester_id": "bo"}}) == (200, {"facts": {"requester_id": "bo"}})
    assert post(url, "/decide", {"conversation": "c2", "tool": "freeze_card", "arguments": {"account_id": "b1"}})[1]["allowed"]
    assert post(url, "/decide", {"conversation": "c2", "tool": "freeze_card", "arguments": {"account_id": "b1"},
                                 "state": {"accounts": {}}})[1]["kind"] != "ALLOW", "the request may bring its own state"
    call = {"conversation": "c1", "tool": "transfer", "arguments": {"account_id": "a1", "amount": 10}}
    _, required = post(url, "/decide", call)
    assert required["kind"] == "REQUIRE" and required["needs_confirmation"]
    assert post(url, "/user-said", {"conversation": "c1", "text": "yes"})[0] == 200
    assert post(url, "/confirm", call) == (200, {"ok": True})
    _, confirmed = post(url, "/decide", call)
    assert confirmed["allowed"] and post(url, "/dropped", {"decision_id": confirmed["decision_id"]})[0] == 200
    assert told == [("ran", "freeze_card"), ("dropped", "transfer")]
    with urllib.request.urlopen(url + "/health", timeout=10) as answer:
        health = json.loads(answer.read())
    assert health["status"] == "ok" and health["tools"] == ["freeze_card", "transfer"] and health["conversations"] == 2
    assert post(url, "/decide", {"tool": "freeze_card"})[0] == 400 and post(url, "/nowhere", {})[0] == 404


def test_over_http_a_yes_to_the_call_the_agent_showed_confirms_it_as_in_python(endpoint):
    """An agent that asks first ("Shall I transfer 10 from a1?") and calls after the user's yes: the gate hears what
    the agent said through /agent-said, so the yes confirms exactly that call and no other, and the agent need not ask
    twice. Without the agent's words the same yes confirms nothing."""
    url, _ = endpoint
    call = {"tool": "transfer", "arguments": {"account_id": "a1", "amount": 10}}
    for name, words in (("asked", "I will transfer 10 from account a1. Shall I go ahead?"), ("unheard", None)):
        post(url, "/session", {"conversation": name, "facts": {"requester_id": "ana"}})
        post(url, "/user-said", {"conversation": name, "text": "Please move 10 out of a1."})
        if words:
            assert post(url, "/agent-said", {"conversation": name, "text": words}) == (200, {"ok": True})
        assert post(url, "/user-said", {"conversation": name, "text": "Yes, go ahead."}) == (200, {"confirmed": False})
        other = post(url, "/decide", {"conversation": name, **call, "arguments": {"account_id": "a1", "amount": 900}})[1]
        assert other["kind"] == "REQUIRE", "a yes to 10 is no yes to 900"
        decided = post(url, "/decide", {"conversation": name, **call})[1]
        assert decided["kind"] == ("ALLOW" if words else "REQUIRE"), name
    assert post(url, "/agent-said", {"conversation": "asked"})[0] == 400


def test_concurrent_requests_to_the_endpoint_are_each_decided_for_their_own_conversation(endpoint):
    url, _ = endpoint
    for name, who in (("ana", "ana"), ("bo", "bo")):
        post(url, "/session", {"conversation": name, "facts": {"requester_id": who}})
    answers, errors = [], []

    def ask(n):
        try:
            conversation, account = ("ana", "a1") if n % 2 else ("bo", "a1")
            answers.append((conversation, post(url, "/decide", {"conversation": conversation, "tool": "freeze_card",
                                                                 "arguments": {"account_id": account}})[1]["allowed"]))
        except Exception as error:  # noqa: BLE001
            errors.append(error)
    threads = [threading.Thread(target=ask, args=(n,)) for n in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not errors and len(answers) == 40
    assert all(allowed == (conversation == "ana") for conversation, allowed in answers)


def test_the_gate_command_serves_on_loopback_and_passes_the_log_shadow_and_engine_options_to_the_guard(tmp_path, monkeypatch):
    import argparse

    from policyguard.adapters import commands
    vocabulary, bundle = bank_files(tmp_path)
    process = subprocess.Popen([sys.executable, "-m", "policyguard.cli", "gate", "--domain-file", str(vocabulary), "--draft",
                                str(bundle), "--state", "test_adapters:bank_state", "--port", "0"],
                               stderr=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV)
    try:
        url = process.stderr.readline().decode().split()[-1]
        assert url.startswith("http://127.0.0.1:")
        assert post(url, "/session", {"conversation": "c", "facts": {"requester_id": "ana"}})[0] == 200
        assert post(url, "/decide", {"conversation": "c", "tool": "freeze_card", "arguments": {"account_id": "a1"}})[1]["allowed"]
    finally:
        process.terminate()
        process.wait(timeout=30)
    given, made = {}, bank_guard(tmp_path)
    monkeypatch.setattr(commands.Guard, "from_files", lambda *args, **options: given.update(options) or made)
    parser = argparse.ArgumentParser()
    handlers = commands.add_commands(parser.add_subparsers(dest="command"), None)
    assert set(handlers) == {"mcp-proxy", "mcp-tools", "gate"}
    args = parser.parse_args(["gate", "--domain-file", str(vocabulary), "--draft", str(bundle), "--log", "d.sqlite3",
                              "--shadow", "--engine", "reference", "--session-file", str(tmp_path / "db.json")])
    gate = commands.gate_from_args(args)
    assert given == {"log": Path("d.sqlite3"), "shadow": True, "engine": "reference"} and gate.facts == STATE


def bank_state():
    """The state for --state test_adapters:bank_state."""
    return STATE


def test_a_call_the_gate_cannot_decide_is_answered_with_an_error_and_never_sent(guard, fake, tmp_path):
    def unreadable():
        raise OSError("the database is gone")
    with Proxied(Gate(guard, unreadable, {"requester_id": "ana"}), fake) as client:
        client.initialize()
        answer = client.request("tools/call", {"name": "freeze_card", "arguments": {"account_id": "a1"}})
    assert answer["error"]["code"] == -32603 and "the database is gone" in answer["error"]["message"]
    assert not [call for call in server_calls(tmp_path) if call[0] == "freeze_card"]


CARDS = {"cards": {"card_4419201": {"brand": "visa", "last_four": "6791"}}}
FROZEN = {"card_7730125": {"brand": "mastercard", "last_four": "2350"}}
KEPT = {"card_4419201": {"brand": "visa", "last_four": "6791"}, "card_7730125": {"brand": "mastercard", "last_four": "2350"}}


def test_what_the_calls_returned_goes_to_the_conversation_from_wrapped_functions_the_proxy_and_http(guard, fake, endpoint):
    """A passing lookup's result and an allowed call's result tell the conversation what each id is, so the judge of
    the user's yes can read which card the agent's words describe; a refused call or a failed one says nothing."""
    from policyguard.adapters.functions import gate_tools
    conversation = Conversation({"requester_id": "ana"})
    tools = gate_tools(guard, {"get_cards": lambda: CARDS, "freeze_card": lambda account_id: json.dumps(FROZEN)},
                       state=STATE, session=conversation, passing=["get_cards"])
    tools["get_cards"]()
    tools["freeze_card"](account_id="a1")
    tools["freeze_card"](account_id="b1")
    assert conversation.records == KEPT

    proxied = Proxied(Gate(guard, STATE, {"requester_id": "ana"}), fake)
    with proxied as client:
        client.initialize()
        client.list_tools()
        assert not client.call_tool("get_balance", {"echo": CARDS})["isError"]
        assert not client.call_tool("freeze_card", {"account_id": "a1", "echo": FROZEN})["isError"]
        assert client.call_tool("freeze_card", {"account_id": "a1", "fail": True, "echo": {"card_9990001": {"brand": "amex"}}})["isError"]
        assert client.call_tool("freeze_card", {"account_id": "b1", "echo": {"card_9990002": {"brand": "amex"}}})["isError"]
    assert proxied.proxy.conversation.records == KEPT and not proxied.proxy.passed

    url, server = endpoint
    assert post(url, "/returned", {"conversation": "c9", "tool": "get_cards", "result": CARDS}) == (200, {"ok": True})
    _, allowed = post(url, "/decide", {"conversation": "c9", "tool": "freeze_card", "arguments": {"account_id": "a1"}})
    assert post(url, "/executed", {"decision_id": allowed["decision_id"], "result": json.dumps(FROZEN)}) == (200, {"ok": True})
    assert post(url, "/returned", {"conversation": "c9", "tool": "get_cards"})[0] == 400
    assert server.conversations["c9"].records == KEPT
