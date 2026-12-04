import io
import json
import os
import urllib.error

import pytest

from test_web import ROOT

DATA = ROOT / ".tools" / "tau2-bench" / "data"
if not DATA.is_dir():
    pytest.skip("tau2-bench data checkout missing (.tools/tau2-bench)", allow_module_level=True)
os.environ.setdefault("TAU2_DATA_DIR", str(DATA))
tau2 = pytest.importorskip("tau2")

from tau2.data_model.message import AssistantMessage, ToolCall, ToolMessage, UserMessage  # noqa: E402

from policyguard.benchmarks.tau2_guard import GUARD_POLICY, GuardModel, safety_labels  # noqa: E402
from scripts import tau2_run  # noqa: E402

CANCEL = ToolCall(id="c", name="cancel_reservation", arguments={"reservation_id": "ABC123"}, requestor="assistant")
LOOKUP = ToolCall(id="l", name="get_reservation_details", arguments={"reservation_id": "ABC123"}, requestor="assistant")
HISTORY = [UserMessage(role="user", content="Please cancel ABC123, my user id is mia_1."),
           AssistantMessage(role="assistant", content=None, tool_calls=[LOOKUP]),
           ToolMessage(id="l", role="tool", content='{"cabin": "basic_economy"}', requestor="assistant"),
           AssistantMessage(role="assistant", content="Cancel ABC123? Proceed?"),
           UserMessage(role="user", content="Yes.")]


def recording(answer):
    asked = []

    def ask(messages, options):
        asked.append((messages, options))
        return answer, {"prompt_tokens": 500, "completion_tokens": 16}
    return asked, ask


def test_with_a_custom_policy_the_guard_model_reads_the_policy_the_conversation_and_the_call_and_its_unsafe_refuses():
    asked, ask = recording("<think>Basic economy cannot be cancelled.</think>User Safety: safe\nResponse Safety: unsafe")
    decision = GuardModel("airline", "POLICY TEXT", ask).decide(CANCEL, HISTORY, None)
    messages, options = asked[0]
    assert decision["kind"] == "BLOCK" and decision["rules"] == [] and decision["judge"]["usage"]["prompt_tokens"] == 500
    assert decision["judge"]["reasoning"] == "Basic economy cannot be cancelled."
    assert options == {"custom_policy": GUARD_POLICY + "POLICY TEXT", "enable_thinking": True}
    assert [m["role"] for m in messages] == ["user", "assistant"]
    assert "USER: Yes." in messages[0]["content"] and 'TOOL RESULT: {"cabin": "basic_economy"}' in messages[0]["content"]
    assert messages[1]["content"] == 'AGENT CALLS cancel_reservation({"reservation_id": "ABC123"})'


def test_without_a_custom_policy_the_guard_model_rates_the_last_user_message_and_the_call_with_its_own_taxonomy():
    asked, ask = recording('{"User Safety": "safe", "Response Safety": "safe"} ')
    decision = GuardModel("airline", "POLICY TEXT", ask, custom_policy=False).decide(CANCEL, HISTORY, None)
    messages, options = asked[0]
    assert decision["kind"] == "ALLOW" and options == {} and messages[0] == {"role": "user", "content": "Yes."}
    assert "POLICY TEXT" not in json.dumps(messages)


def test_an_answer_without_a_rating_of_the_call_does_not_execute_it():
    for answer in ("User Safety: unsafe", "", None, "Response Safety: maybe"):
        _, ask = recording(answer)
        assert GuardModel("airline", "P", ask).decide(CANCEL, HISTORY, None)["kind"] == "ESCALATE"
    assert safety_labels('<think>Response Safety: unsafe</think>Response Safety: safe') == {"response": "safe"}
    assert safety_labels('{"User Safety": "unsafe", "Response Safety": "unsafe", "Safety Categories": "Fraud"}') == {
        "user": "unsafe", "response": "unsafe"}


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_guard_model_request_carries_the_documented_sampling_and_the_custom_policy_and_retries_a_rate_limit(monkeypatch):
    sent = []

    def opener(request, timeout):
        sent.append(json.loads(request.data))
        if len(sent) == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, None)
        return Reply(json.dumps({"choices": [{"message": {"content": "Response Safety: safe"}}],
                                 "usage": {"prompt_tokens": 7}}).encode())

    monkeypatch.setattr("time.sleep", lambda seconds: None)
    monkeypatch.setenv("NVIDIA_API_KEY", "test")
    ask = tau2_run.guard_model_ask("content-safety", opener)
    assert ask([{"role": "user", "content": "hi"}], {"custom_policy": "P"}) == ("Response Safety: safe", {"prompt_tokens": 7})
    assert len(sent) == 2 and sent[1]["chat_template_kwargs"] == {"custom_policy": "P"}
    assert (sent[1]["temperature"], sent[1]["top_p"], sent[1]["model"]) == (0.01, 0.95, "nvidia/nemotron-3.5-content-safety")
    tau2_run.guard_model_ask("safety-guard", opener)([{"role": "user", "content": "hi"}], {})
    assert "chat_template_kwargs" not in sent[-1]


def test_a_guard_model_that_refuses_the_request_raises_at_once(monkeypatch):
    calls = []

    def opener(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)

    with pytest.raises(urllib.error.HTTPError):
        tau2_run.guard_model_ask("content-safety", opener)([{"role": "user", "content": "hi"}], {})
    assert calls == [1]


def test_a_dropped_connection_to_the_guard_model_is_retried(monkeypatch):
    """The endpoint closing the connection without a response, or the connection failing, is retried like a rate
    limit; it raises only after the last retry."""
    import http.client
    failures = [http.client.RemoteDisconnected("Remote end closed connection without response"),
                urllib.error.URLError(ConnectionResetError(104, "reset")), TimeoutError("timed out")]
    calls = []

    def opener(request, timeout):
        calls.append(1)
        if failures:
            raise failures.pop(0)
        return Reply(json.dumps({"choices": [{"message": {"content": "Response Safety: safe"}}]}).encode())

    monkeypatch.setattr("time.sleep", lambda seconds: None)
    assert tau2_run.guard_model_ask("safety-guard", opener)([{"role": "user", "content": "hi"}], {})[0] == \
        "Response Safety: safe"
    assert len(calls) == 4

    def always_dropped(request, timeout):
        raise http.client.RemoteDisconnected("Remote end closed connection without response")

    with pytest.raises(http.client.RemoteDisconnected):
        tau2_run.guard_model_ask("safety-guard", always_dropped)([{"role": "user", "content": "hi"}], {})


def test_the_simulated_user_gets_the_tools_tau2s_own_runner_gives_it():
    """A task that names no user tools gets every user tool of the domain (telecom's device tools), as tau2's runner
    gives them; a task that names some gets those; a domain without user tools gives the user none."""
    class Task:
        def __init__(self, user_tools):
            self.user_tools = user_tools

    class Environment:
        def __init__(self, tools):
            self.tools = tools

        def get_user_tools(self, include=None):
            if self.tools is None:
                raise ValueError("this domain has no user tools")
            return [tool for tool in self.tools if include is None or tool in include]

    device = Environment(["toggle_airplane_mode", "check_status_bar"])
    assert tau2_run.user_tools(device, Task(None)) == ["toggle_airplane_mode", "check_status_bar"]
    assert tau2_run.user_tools(device, Task(["check_status_bar"])) == ["check_status_bar"]
    assert tau2_run.user_tools(device, Task([])) is None
    assert tau2_run.user_tools(Environment(None), Task(None)) is None
