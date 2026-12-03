import io
import json
import tempfile
import urllib.error
from pathlib import Path

import pytest

from policyguard.authoring import AuthoringRuns
from policyguard.models import SourceDocument
from policyguard.transport import (HttpTransport, NoProvider, ProviderRefusal, listening,
                                   live_attempt_from_config, run_live_attempt)


@pytest.fixture
def run_case():
    example = Path(__file__).resolve().parents[2] / "policies/examples/refund-ir"
    source = SourceDocument.from_bytes("refund-ir-example", (example / "source.md").read_bytes())
    config = {"source": source.model_dump(), "model": "offline-fixture", "max_calls": 4,
              "max_tokens": 400, "max_cost_microusd": 40}
    with tempfile.TemporaryDirectory(prefix="policyguard-transport-") as directory:
        runs = AuthoringRuns(Path(directory) / "runs.sqlite3")
        yield runs, runs.create(config)


RESERVATION = {"tokens": 100, "cost_microusd": 10}


def test_no_provider_refuses_a_live_call():
    with pytest.raises(RuntimeError, match="PROVIDER_NOT_CONFIGURED"):
        NoProvider().send({"agent_id": "challenger"}, 100)


def test_no_provider_interrupts_the_reservation_without_a_refund(run_case):
    runs, identifier = run_case
    with pytest.raises(RuntimeError, match="PROVIDER_NOT_CONFIGURED"):
        run_live_attempt(runs, identifier, "challenger", RESERVATION, NoProvider())
    report = runs.inspect(identifier)
    assert report["status"] == "UNRESOLVED" and report["reserved_tokens"] == 100
    assert report["attempts"][0]["status"] == "INTERRUPTED"


class FakeProvider:
    name = "fake-offline"

    def __init__(self, raw_output, usage):
        self.raw_output, self.usage = raw_output, usage

    def send(self, packet, max_tokens):
        assert packet["agent_id"] == "challenger"
        return self.raw_output, self.usage


CHALLENGE = {"hypotheses": [{"hypothesis_id": "h1", "source": {
    "document_id": "refund-ir-example",
    "document_sha256": "9cc636e3467802321f90290947bd32747ec34546fa468ec5aba41a5175fc69be",
    "start": 0, "end": 50, "quote": "Support may propose refunds for its assigned case."},
    "scope": "FULL_DECISION", "assumptions": "Other refund prerequisites hold.",
    "varied_facts": ["action.amount_cents"], "proposed_case": "A confirmed small refund.",
    "expected_behavior": "Permission remains subject to independent restrictions.",
    "alternative_reading": None, "provenance": "MODEL_HYPOTHESIS"}]}


def test_successful_live_attempt_persists_telemetry_alongside_the_artifact(run_case):
    runs, identifier = run_case
    provider = FakeProvider(json.dumps(CHALLENGE), {"tokens": 60, "cost_microusd": 5})
    result = run_live_attempt(runs, identifier, "challenger", RESERVATION, provider)
    assert result["status"] == "CONTRACT_VALID"
    row = runs.inspect(identifier)["attempts"][0]
    telemetry = json.loads(row["telemetry_json"])
    assert telemetry["provider"] == "fake-offline" and telemetry["latency_ms"] >= 0


def test_telemetry_is_persisted_even_when_the_output_is_invalid(run_case):
    runs, identifier = run_case
    provider = FakeProvider("not json", {"tokens": 60, "cost_microusd": 5})
    result = run_live_attempt(runs, identifier, "challenger", RESERVATION, provider)
    assert result["status"] == "FAILED"
    row = runs.inspect(identifier)["attempts"][0]
    assert json.loads(row["telemetry_json"])["provider"] == "fake-offline"


class ScriptedProvider:
    """Returns the scripted outputs in order and records each packet it was sent."""

    name = "fake-scripted"

    def __init__(self, *outputs):
        self.outputs, self.packets = list(outputs), []

    def send(self, packet, max_tokens):
        self.packets.append(packet)
        return self.outputs.pop(0), {"tokens": 30, "cost_microusd": 2}


def test_one_contract_retry_feeds_back_only_the_validator_error(run_case):
    runs, identifier = run_case
    provider = ScriptedProvider("not json", json.dumps(CHALLENGE))
    result = run_live_attempt(runs, identifier, "challenger", RESERVATION, provider, contract_retries=1)
    assert result["status"] == "CONTRACT_VALID" and len(provider.packets) == 2
    feedback = provider.packets[1]["context"]["contract_feedback"]
    assert feedback["previous_output"] == "not json" and feedback["validation_errors"]
    assert set(provider.packets[1]["context"]) - set(provider.packets[0]["context"]) == {"contract_feedback"}
    row = runs.inspect(identifier)["attempts"][0]
    assert json.loads(row["usage_json"]) == {"tokens": 60, "cost_microusd": 4}
    assert json.loads(row["telemetry_json"])["contract_rejections"][0]["output"] == "not json"


def test_without_the_retry_or_after_it_a_rejected_output_still_fails(run_case):
    runs, identifier = run_case
    provider = ScriptedProvider("not json", "still not json")
    assert run_live_attempt(runs, identifier, "challenger", RESERVATION, provider,
                            contract_retries=1)["status"] == "FAILED"
    assert len(provider.packets) == 2
    with pytest.raises(ValueError, match="contract_retries"):
        run_live_attempt(runs, identifier, "challenger", RESERVATION, provider, contract_retries=4)


def test_further_tries_stop_at_the_first_clean_answer(run_case):
    runs, identifier = run_case
    provider = ScriptedProvider("not json", "still not json", json.dumps(CHALLENGE), "never asked for")
    result = run_live_attempt(runs, identifier, "challenger", RESERVATION, provider, contract_retries=3)
    assert result["status"] == "CONTRACT_VALID" and len(provider.packets) == 3
    assert provider.packets[2]["context"]["contract_feedback"]["previous_output"] == "still not json"
    row = runs.inspect(identifier)["attempts"][0]
    assert json.loads(row["usage_json"]) == {"tokens": 90, "cost_microusd": 6}
    assert len(json.loads(row["telemetry_json"])["contract_rejections"]) == 2



KEY_ENV = "POLICYGUARD_TEST_KEY"
CREDENTIAL = "test-credential-not-a-real-secret"
RATES = {"label": "2026-09-22-test", "input_microusd_per_million": 500_000,
         "output_microusd_per_million": 1_500_000}
PACKET = {"agent_id": "challenger", "instructions": "Compile the supplied policy source into bounded IR.",
          "context": {"input": {"untrusted": "data"}}, "output_schema": {"type": "object"}}


class FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Records every request and returns a canned response; never touches the network."""

    def __init__(self, payload=None, error=None):
        self.payload, self.error, self.calls = payload, error, []

    def __call__(self, request, timeout=None):
        self.calls.append({"url": request.full_url, "timeout": timeout,
                           "authorization": request.get_header("Authorization"),
                           "body": json.loads(request.data.decode("utf-8"))})
        if self.error is not None:
            raise self.error
        return FakeResponse(self.payload)


def completion(content="{}", prompt=1000, completion=200):
    return {"choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion}}


def transport(opener, model="test-model", extra_body=None):
    return HttpTransport("https://example.invalid/v1", model, RATES, key_env=KEY_ENV, opener=opener,
                         extra_body=extra_body)


def test_http_transport_refuses_without_a_credential_in_the_environment(monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    with pytest.raises(ProviderRefusal, match="PROVIDER_NOT_CONFIGURED"):
        transport(FakeOpener())


@pytest.mark.parametrize("rates", [
    {"input_microusd_per_million": 1, "output_microusd_per_million": 1},
    {**RATES, "label": "   "},
    {**RATES, "input_microusd_per_million": 1.5},
])
def test_http_transport_refuses_an_unpriced_rate_table(monkeypatch, rates):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    with pytest.raises(ProviderRefusal, match="PROVIDER_RATES_NOT_CONFIGURED"):
        HttpTransport("https://example.invalid/v1", "test-model", rates, key_env=KEY_ENV)


def test_http_transport_prices_usage_in_integer_micro_usd(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    opener = FakeOpener(payload=completion(content='{"ok": true}'))
    text, usage = transport(opener).send(PACKET, 128)
    assert text == '{"ok": true}'
    assert usage == {"tokens": 1200, "cost_microusd": 800}
    assert len(opener.calls) == 1
    assert opener.calls[0]["timeout"] == 60.0
    assert opener.calls[0]["authorization"] == f"Bearer {CREDENTIAL}"
    assert opener.calls[0]["body"]["max_tokens"] == 128
    assert opener.calls[0]["body"]["messages"][0]["role"] == "system"


def test_http_transport_makes_exactly_one_request(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    opener = FakeOpener(error=urllib.error.URLError("unreachable"))
    with pytest.raises(ProviderRefusal, match="PROVIDER_UNREACHABLE"):
        transport(opener).send(PACKET, 64)
    assert len(opener.calls) == 1


def test_http_transport_never_echoes_the_credential(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    error = urllib.error.HTTPError("https://example.invalid/v1/chat/completions", 429, "Too Many Requests", {},
                                   io.BytesIO(b'{"error":{"message":"rate limited"}}'))
    with pytest.raises(ProviderRefusal, match="PROVIDER_HTTP_ERROR: status 429") as refusal:
        transport(FakeOpener(error=error)).send(PACKET, 64)
    assert CREDENTIAL not in str(refusal.value)
    assert "rate limited" in str(refusal.value)

    with pytest.raises(ProviderRefusal, match="PROVIDER_MALFORMED_RESPONSE") as malformed:
        transport(FakeOpener(payload={"choices": []})).send(PACKET, 64)
    assert CREDENTIAL not in str(malformed.value)
    assert CREDENTIAL not in repr(transport(FakeOpener()))


def test_http_transport_redacts_a_credential_echoed_in_an_error_body(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    echoed = json.dumps({"error": {"message": f"bad auth: Bearer {CREDENTIAL}"}}).encode("utf-8")
    error = urllib.error.HTTPError("https://example.invalid/v1/chat/completions", 401, "Unauthorized", {},
                                   io.BytesIO(echoed))
    with pytest.raises(ProviderRefusal) as refusal:
        transport(FakeOpener(error=error)).send(PACKET, 64)
    assert CREDENTIAL not in str(refusal.value) and "<redacted>" in str(refusal.value)
    assert "bad auth" in str(refusal.value)


def test_http_transport_rejects_empty_output_and_bad_usage(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    with pytest.raises(ProviderRefusal, match="PROVIDER_EMPTY_OUTPUT"):
        transport(FakeOpener(payload=completion(content="   "))).send(PACKET, 64)
    with pytest.raises(ProviderRefusal, match="PROVIDER_MALFORMED_USAGE"):
        transport(FakeOpener(payload=completion(prompt=True))).send(PACKET, 64)


def test_empty_output_reports_why_without_dumping_untrusted_text(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    payload = {"choices": [{"finish_reason": "length", "message": {"content": "", "reasoning_content": "x" * 500}}],
               "usage": {"prompt_tokens": 2100, "completion_tokens": 6000}}
    with pytest.raises(ProviderRefusal) as refusal:
        transport(FakeOpener(payload=payload)).send(PACKET, 64)
    message = str(refusal.value)
    assert "finish_reason='length'" in message and "completion_tokens=6000" in message
    assert "reasoning_content" in message
    assert "xxx" not in message


def test_an_interrupted_dispatch_is_never_reported_as_zero_model_calls(run_case):
    runs, identifier = run_case
    with pytest.raises(RuntimeError, match="PROVIDER_NOT_CONFIGURED"):
        run_live_attempt(runs, identifier, "challenger", RESERVATION, NoProvider())
    report = runs.inspect(identifier)
    assert report["model_calls"] == 1 and report["mode"] == "LIVE_DISPATCHED"
    assert json.loads(report["attempts"][0]["telemetry_json"])["outcome"] == "ERROR"


def test_offline_supplied_output_still_reports_zero_model_calls(run_case):
    runs, identifier = run_case
    call = runs.reserve(identifier, "challenger", RESERVATION)
    runs.complete(identifier, call["attempt_id"], json.dumps(CHALLENGE), {"tokens": 60, "cost_microusd": 5})
    report = runs.inspect(identifier)
    assert report["model_calls"] == 0 and report["mode"] == "OFFLINE_SUPPLIED_OUTPUTS"


def test_live_dispatch_telemetry_records_the_rate_table(run_case, monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    runs, identifier = run_case
    provider = HttpTransport("https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV,
                             opener=FakeOpener(payload=completion(content=json.dumps(CHALLENGE), prompt=10,
                                                                  completion=2)))
    result = run_live_attempt(runs, identifier, "challenger", RESERVATION, provider)
    assert result["status"] == "CONTRACT_VALID"
    report = runs.inspect(identifier)
    assert report["model_calls"] == 1
    telemetry = json.loads(report["attempts"][0]["telemetry_json"])
    assert telemetry["provider"] == "http:test-model" and telemetry["rates"] == RATES["label"]
    assert CREDENTIAL not in json.dumps(report)



def live_config(**overrides):
    return {"base_url": "https://example.invalid/v1", "model": "test-model", "rates": RATES,
            "reservation": RESERVATION, **overrides}


def test_live_config_refuses_unknown_keys(run_case):
    runs, identifier = run_case
    with pytest.raises(ProviderRefusal, match="LIVE_CONFIG_INVALID"):
        live_attempt_from_config(runs, identifier, "challenger", live_config(api_key="oops"))


@pytest.mark.parametrize("missing", ["base_url", "model", "rates", "reservation"])
def test_live_config_refuses_a_missing_piece(run_case, missing):
    runs, identifier = run_case
    config = live_config()
    del config[missing]
    with pytest.raises(ProviderRefusal, match="LIVE_CONFIG_INVALID"):
        live_attempt_from_config(runs, identifier, "challenger", config)


@pytest.mark.parametrize("reservation", [{"tokens": 0, "cost_microusd": 1}, {"tokens": 1},
                                         {"tokens": "1", "cost_microusd": 1}])
def test_live_config_refuses_a_bad_reservation(run_case, reservation):
    runs, identifier = run_case
    with pytest.raises(ProviderRefusal, match="LIVE_CONFIG_INVALID"):
        live_attempt_from_config(runs, identifier, "challenger", live_config(reservation=reservation))


def test_live_config_dispatches_through_an_injected_transport(run_case):
    runs, identifier = run_case
    provider = FakeProvider(json.dumps(CHALLENGE), {"tokens": 60, "cost_microusd": 5})
    result = live_attempt_from_config(runs, identifier, "challenger", live_config(), transport=provider)
    assert result["status"] == "CONTRACT_VALID"
    assert runs.inspect(identifier)["model_calls"] == 1


def test_live_config_refuses_without_the_credential_in_the_environment(run_case, monkeypatch):
    runs, identifier = run_case
    monkeypatch.delenv(KEY_ENV, raising=False)
    with pytest.raises(ProviderRefusal, match="PROVIDER_NOT_CONFIGURED"):
        live_attempt_from_config(runs, identifier, "challenger", live_config(key_env=KEY_ENV))
    assert runs.inspect(identifier)["model_calls"] == 0


def test_live_config_refuses_a_bad_max_output_tokens(run_case):
    runs, identifier = run_case
    with pytest.raises(ProviderRefusal, match="LIVE_CONFIG_INVALID"):
        live_attempt_from_config(runs, identifier, "challenger",
                                 live_config(max_output_tokens=0), transport=FakeProvider("{}", {}))
    with pytest.raises(ProviderRefusal, match="LIVE_CONFIG_INVALID"):
        live_attempt_from_config(runs, identifier, "challenger",
                                 live_config(max_output_tokens="800"), transport=FakeProvider("{}", {}))


class RecordingProvider:
    """Captures the generation cap the caller asked for, then returns a valid artifact."""

    name = "recording"

    def __init__(self):
        self.seen = None

    def send(self, packet, max_tokens):
        self.seen = max_tokens
        return json.dumps(CHALLENGE), {"tokens": 60, "cost_microusd": 5}


def test_generation_cap_is_independent_of_the_reservation(run_case):
    runs, identifier = run_case
    provider = RecordingProvider()
    result = live_attempt_from_config(runs, identifier, "challenger",
                                      live_config(max_output_tokens=37), transport=provider)
    assert result["status"] == "CONTRACT_VALID" and provider.seen == 37


def test_generation_cap_defaults_to_the_reservation(run_case):
    runs, identifier = run_case
    provider = RecordingProvider()
    live_attempt_from_config(runs, identifier, "challenger", live_config(), transport=provider)
    assert provider.seen == RESERVATION["tokens"]


def test_extra_body_passes_provider_knobs_but_cannot_rewrite_the_contract(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    opener = FakeOpener(payload=completion(content="{}"))
    transport(opener, extra_body={"thinking": {"type": "disabled"}}).send(PACKET, 128)
    body = opener.calls[0]["body"]
    assert body["thinking"] == {"type": "disabled"}
    assert body["model"] == "test-model" and body["max_tokens"] == 128

    for bad in ({"model": "other"}, {"messages": []}, {"max_tokens": 9999}, "not-a-dict"):
        with pytest.raises(ProviderRefusal, match="PROVIDER_EXTRA_BODY_INVALID"):
            HttpTransport("https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV,
                          opener=FakeOpener(), extra_body=bad)


def test_strict_schema_closes_every_object_and_keeps_property_names():
    from policyguard.models import ChallengeSet, PolicyDraft
    from policyguard.transport import STRICT_UNSUPPORTED, strict_schema

    for model in (PolicyDraft, ChallengeSet):
        converted = strict_schema(model.model_json_schema())
        objects, keywords = [], set()

        def walk(value, objects, keywords, schema=True):
            if isinstance(value, list):
                for item in value:
                    walk(item, objects, keywords)
            elif isinstance(value, dict):
                if schema:
                    keywords.update(value)
                    if value.get("type") == "object" and "properties" in value:
                        objects.append(value)
                for key, item in value.items():
                    walk(item, objects, keywords, schema=key not in {"properties", "$defs"})
        walk(converted, objects, keywords)
        assert objects and all(o["additionalProperties"] is False and set(o["required"]) == set(o["properties"])
                               for o in objects)
        assert not keywords & (STRICT_UNSUPPORTED | {"const"}) and "$defs" in converted
    kept = strict_schema({"type": "object", "properties": {"title": {"type": "string", "title": "x"}}})
    assert list(kept["properties"]) == ["title"] and "title" not in kept["properties"]["title"]


def test_strict_tool_mode_forces_one_tool_and_reads_its_arguments(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    reply = lambda name: {"choices": [{"message": {"content": None, "tool_calls": [
        {"function": {"name": name, "arguments": '{"ok": true}'}}]}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
    strict = lambda opener, structured="strict_tool": HttpTransport(
        "https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV, opener=opener, structured=structured)
    opener = FakeOpener(payload=reply("submit_output"))
    assert strict(opener).send(PACKET, 64)[0] == '{"ok": true}'
    body = opener.calls[0]["body"]
    assert body["tool_choice"]["function"]["name"] == "submit_output" and body["tools"][0]["function"]["strict"] is True
    with pytest.raises(ProviderRefusal, match="PROVIDER_EMPTY_OUTPUT"):
        strict(FakeOpener(payload=reply("something_else"))).send(PACKET, 64)
    with pytest.raises(ProviderRefusal, match="PROVIDER_STRUCTURED_INVALID"):
        strict(FakeOpener(), "grammar")


class FakeStream(FakeResponse):
    def __init__(self, events):
        self._lines = [f"data: {event if isinstance(event, str) else json.dumps(event)}\n\n".encode() for event in events]

    def __iter__(self):
        return iter(self._lines)


def test_a_streamed_answer_is_put_together_and_one_cut_short_is_refused(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    piece = lambda delta, finish=None: {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    events = [piece({"role": "assistant"}), piece({"reasoning_content": "thinking"}), piece({"content": '{"ok":'}),
              piece({"content": " true}"}, "stop"), {"choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 200}},
              "[DONE]"]

    class Streaming(FakeOpener):
        def __call__(self, request, timeout=None):
            super().__call__(request, timeout)
            return FakeStream(self.payload)

    opener = Streaming(payload=events)
    text, usage = transport(opener, extra_body={"stream": True}).send(PACKET, 128)
    assert text == '{"ok": true}' and usage["tokens"] == 1200
    assert opener.calls[0]["body"]["stream"] is True and opener.calls[0]["body"]["stream_options"] == {"include_usage": True}
    with pytest.raises(ProviderRefusal, match="PROVIDER_STREAM_CUT: the stream ended after 0 s and 14 characters"):
        transport(Streaming(payload=events[:3]), extra_body={"stream": True}).send(PACKET, 128)
    with pytest.raises(ProviderRefusal, match="PROVIDER_STREAM_ERROR.*overloaded"):
        transport(Streaming(payload=[*events[:3], {"error": {"message": "overloaded"}}]), extra_body={"stream": True}).send(PACKET, 128)
    # The answer finished and only the usage line was lost: the answer is kept and charged by its length.
    opener = Streaming(payload=events[:4])
    text, usage = transport(opener, extra_body={"stream": True}).send(PACKET, 128)
    sent = len(json.dumps(opener.calls[0]["body"], allow_nan=False).encode())
    assert text == '{"ok": true}' and usage["tokens"] == -(-sent // 3) + -(-(len("thinking") + len(text)) // 3)
    cut = [*events[:3], piece({"content": " tr"}, "length"), events[4]]
    with pytest.raises(ProviderRefusal, match="PROVIDER_OUTPUT_TRUNCATED"):
        transport(Streaming(payload=cut), extra_body={"stream": True}).send(PACKET, 128)
    called = [piece({"tool_calls": [{"index": 0, "function": {"name": "submit_output", "arguments": '{"ok"'}}]}),
              piece({"tool_calls": [{"index": 0, "function": {"arguments": ": true}"}}]}, "tool_calls"), events[4]]
    strict = HttpTransport("https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV, opener=Streaming(payload=called),
                           structured="strict_tool", extra_body={"stream": True})
    assert strict.send(PACKET, 64)[0] == '{"ok": true}'
    # A caller can hear how much of a slow answer has arrived, on its own thread and only while it listens.
    heard: list[tuple[int, int]] = []
    with listening(lambda seconds, characters, answered: heard.append((characters, answered)), every=0):
        transport(Streaming(payload=events), extra_body={"stream": True}).send(PACKET, 128)
    assert heard == [(0, 0), (0, 0), (8, 0), (14, 6), (20, 12), (20, 12)], "eight characters of it are reasoning"
    transport(Streaming(payload=events), extra_body={"stream": True}).send(PACKET, 128)
    assert len(heard) == 6


def test_every_call_can_be_written_down_with_the_reasoning_and_without_the_key(monkeypatch, tmp_path):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    piece = lambda delta, finish=None: {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    events = [piece({"reasoning_content": "Clause one "}), piece({"reasoning_content": "restricts refunds."}),
              piece({"content": '{"ok":'}), piece({"content": " true}"}, "stop"),
              {"choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 200}}]

    class Streaming(FakeOpener):
        def __call__(self, request, timeout=None):
            super().__call__(request, timeout)
            return FakeStream(self.payload)

    folder = tmp_path / "said"
    sender = lambda opener, **more: HttpTransport("https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV,
                                                  opener=opener, transcripts=folder, **more)
    streamed = sender(Streaming(payload=events), extra_body={"stream": True})
    part = {**PACKET, "agent_id": "compiler", "context": {"input": {}, "part": {"number": 2, "of": 3, "text": "x"}}}
    assert streamed.send(part, 128)[0] == '{"ok": true}'
    with pytest.raises(ProviderRefusal, match="PROVIDER_STREAM_CUT"):
        sender(Streaming(payload=events[:3]), extra_body={"stream": True}).send(PACKET, 128)
    plain = completion('{"ok": 1}')
    plain["choices"][0]["message"]["reasoning_content"] = "Short thought."
    sender(FakeOpener(payload=plain)).send({**PACKET, "stage": "clause-follow-up",
                                            "context": {"clause": {"clause_id": "P04"}, "contract_feedback": {}}}, 64)
    written = {path.name: json.loads(path.read_text(encoding="utf-8")) for path in folder.iterdir()}
    assert sorted(written) == ["001-challenger.json", "001-clause-follow-up.json", "001-compiler.json"]
    whole = written["001-compiler.json"]
    assert (whole["part"], whole["reasoning"], whole["answer"], whole["error"]) == (2, "Clause one restricts refunds.", '{"ok": true}', None)
    assert whole["usage"]["tokens"] == 1200 and whole["messages"][0]["role"] == "system" and whole["seconds"] == 0
    cut = written["001-challenger.json"]
    assert cut["error"].startswith("PROVIDER_STREAM_CUT") and (cut["reasoning"], cut["answer"]) == ("Clause one restricts refunds.", '{"ok":')
    asked = written["001-clause-follow-up.json"]
    assert (asked["clause"], asked["corrections"], asked["reasoning"], asked["answer"]) == ("P04", True, "Short thought.", '{"ok": 1}')
    assert all(CREDENTIAL not in path.read_text(encoding="utf-8") for path in folder.iterdir())
    assert not (tmp_path / "none").exists() and transport(FakeOpener(payload=completion())).send(PACKET, 64)[0] == "{}"


def test_json_mode_asks_the_provider_for_a_json_object(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    opener = FakeOpener(payload=completion())
    HttpTransport("https://example.invalid/v1", "test-model", RATES, key_env=KEY_ENV, opener=opener,
                  structured="json_object").send(PACKET, 64)
    body = opener.calls[0]["body"]
    assert body["response_format"] == {"type": "json_object"} and "tools" not in body
    assert "JSON" in body["messages"][0]["content"]


def test_a_response_cut_short_is_a_provider_failure_not_a_crash(monkeypatch):
    import http.client

    from policyguard.transport import HttpTransport, ProviderRefusal

    class Truncated:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            raise http.client.IncompleteRead(b"{", 10)

    monkeypatch.setenv("POLICYGUARD_API_KEY", "k")
    transport = HttpTransport("https://example.invalid", "m", {"label": "t", "input_microusd_per_million": 1,
                                                               "output_microusd_per_million": 1},
                              opener=lambda request, timeout: Truncated())
    with pytest.raises(ProviderRefusal, match="PROVIDER_UNREACHABLE: IncompleteRead"):
        transport.send({"instructions": "x", "context": {}, "output_schema": {}}, 10)


def test_an_answer_cut_off_by_the_output_limit_is_named_as_such_with_its_usage(monkeypatch):
    monkeypatch.setenv(KEY_ENV, CREDENTIAL)
    payload = {"choices": [{"finish_reason": "length", "message": {"content": '{"clauses": [{"clause_id": "c'}}],
               "usage": {"prompt_tokens": 1_000_000, "completion_tokens": 2_000_000}}
    with pytest.raises(ProviderRefusal, match="PROVIDER_OUTPUT_TRUNCATED.*2000000 tokens.*max_output_tokens") as refusal:
        transport(FakeOpener(payload=payload)).send(PACKET, 64)
    assert refusal.value.usage == {"tokens": 3_000_000, "cost_microusd": 3_500_000}
    opener = FakeOpener(payload={**payload, "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]})
    transport(opener).send(PACKET, 64)
    assert "compactly" in opener.calls[0]["body"]["messages"][0]["content"]


def test_every_shipped_provider_file_is_a_config_the_compiler_accepts(monkeypatch):
    from policyguard.paths import ROOT
    from policyguard.transport import CONFIG_KEYS, call_limits

    files = sorted((ROOT / "providers").glob("*.json"))
    assert files
    for path in files:
        config = json.loads(path.read_text(encoding="utf-8"))
        assert not set(config) - CONFIG_KEYS, path.name
        assert {"base_url", "model", "rates", "reservation", "key_env"} <= set(config), path.name
        follow_ups, concurrency, part_characters = call_limits(config)
        assert follow_ups >= 0 and concurrency >= 1 and part_characters >= 0
        monkeypatch.setenv(config["key_env"], CREDENTIAL)
        sender = HttpTransport(config["base_url"], config["model"], config["rates"], key_env=config["key_env"],
                               timeout=config.get("timeout", 60.0), extra_body=config.get("extra_body"),
                               structured=config.get("structured"))
        assert CREDENTIAL not in repr(sender) and CREDENTIAL not in path.read_text(encoding="utf-8")
        assert not any(marker in path.read_text(encoding="utf-8") for marker in ("nvapi-", "sk-")), "no key in a provider file"
