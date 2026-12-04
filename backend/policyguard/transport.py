
import http.client
import itertools
import json
import os
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

from .agents import PART_INSTRUCTION, PATCH_INSTRUCTION, join_parts, passages, patch_schema, patchable
from .models import SourceDocument


DEFAULT_KEY_ENV = "POLICYGUARD_API_KEY"
RATE_KEYS = ("input_microusd_per_million", "output_microusd_per_million")
CONTRACT_KEYS = {"model", "messages", "max_tokens"}


STRICT_UNSUPPORTED = {"minLength", "maxLength", "minItems", "maxItems", "title", "default", "discriminator"}
STRICT_TOOL = "submit_output"
STRUCTURED = {None, "json_object", "strict_tool"}


_LISTENER = threading.local()


@contextmanager
def listening(heard, every=60.0):
    """While the block runs, an answer that arrives as a stream on this thread calls
    `heard(seconds, characters, answered)` every `every` seconds: how much has arrived, and how much of that is the
    answer rather than the model's reasoning. A caller can show that a slow answer is still coming."""
    _LISTENER.heard, _LISTENER.every = heard, every
    try:
        yield
    finally:
        _LISTENER.heard = None


def strict_schema(schema):
    def node(value):
        if isinstance(value, list):
            return [node(item) for item in value]
        if not isinstance(value, dict):
            return value
        out = {}
        for key, item in value.items():
            if key in STRICT_UNSUPPORTED:
                continue
            if key in {"properties", "$defs"}:
                out[key] = {name: node(child) for name, child in item.items()}
            elif key == "const":
                out["enum"] = [item]
            else:
                out[key] = node(item)
        if out.get("type") == "object" and "properties" in out:
            out["additionalProperties"] = False
            out["required"] = list(out["properties"])
        return out
    return node(schema)


class ProviderRefusal(RuntimeError):
    """Explicit refusal with a stable code, mirroring the gateway's GATEWAY_NOT_CONFIGURED."""


class ProviderTransport(Protocol):
    name: str

    def send(self, packet: dict, max_tokens: int) -> tuple[str, dict]:
        """Return (raw_output_text, usage). usage: {"tokens": int, "cost_microusd": int}."""


class NoProvider:
    """Trusted default: an explicit failure, never a silent no-op or a fabricated result."""

    name = "NONE"

    def send(self, packet, max_tokens):
        raise RuntimeError("PROVIDER_NOT_CONFIGURED: no live model call was made")


class HttpTransport:
    """Minimal OpenAI-compatible chat client; standard library only.

    Exactly one HTTP request per `send`. A retry has to be a new reservation, so it
    always counts against the manifest budget instead of silently exceeding it — the
    plan's one-transient-retry allowance is enforced by the caller, not hidden here.

    With `"stream": true` in `extra_body` the answer is read as it is generated. A slow model then never leaves the
    connection silent for the whole answer, and `timeout` bounds the wait for the next piece, not the whole reply.

    With `transcripts` (a folder) every call is written there as one JSON file: the messages sent, the model's
    reasoning when the provider returns it, the answer or the error, the usage and how long it took. For a stream
    that was cut, what had arrived is kept. The key is never written.
    """

    def __init__(self, base_url, model, rates, key_env=DEFAULT_KEY_ENV, path="/chat/completions",
                 timeout=60.0, opener=None, extra_body=None, structured=None, transcripts=None):
        if not isinstance(rates, dict) or set(rates) != {*RATE_KEYS, "label"}:
            raise ProviderRefusal(
                "PROVIDER_RATES_NOT_CONFIGURED: a dated rate table {label, input_microusd_per_million, "
                "output_microusd_per_million} is required")
        if any(type(rates[key]) is not int or rates[key] < 0 for key in RATE_KEYS):
            raise ProviderRefusal("PROVIDER_RATES_NOT_CONFIGURED: rates must be non-negative integer micro-USD")
        if not isinstance(rates["label"], str) or not rates["label"].strip():
            raise ProviderRefusal("PROVIDER_RATES_NOT_CONFIGURED: the rate table needs a date/version label")
        if extra_body is not None:
            if not isinstance(extra_body, dict) or set(extra_body) & CONTRACT_KEYS:
                raise ProviderRefusal(
                    f"PROVIDER_EXTRA_BODY_INVALID: an object without {sorted(CONTRACT_KEYS)} is required")
        if not os.environ.get(key_env):
            raise ProviderRefusal(f"PROVIDER_NOT_CONFIGURED: {key_env} is not set in the environment")
        self.base_url, self.model, self.path = base_url.rstrip("/"), model, path
        self.rates, self.key_env = dict(rates), key_env
        self.rates_label, self.timeout = rates["label"], timeout
        self.extra_body = dict(extra_body or {})
        if structured not in STRUCTURED or (structured and {"tools", "tool_choice", "response_format"} & set(self.extra_body)):
            raise ProviderRefusal("PROVIDER_STRUCTURED_INVALID: structured is null, 'json_object' or 'strict_tool' "
                                  "(then no tools/response_format in extra_body)")
        self.structured = structured
        self.transcripts, self._calls = Path(transcripts) if transcripts else None, itertools.count(1)
        self._opener = opener or urllib.request.urlopen
        self.name = f"http:{model}"

    def __repr__(self):
        return f"HttpTransport(base_url={self.base_url!r}, model={self.model!r}, key_env={self.key_env!r})"

    @staticmethod
    def _messages(packet):
        context = json.dumps(packet.get("context", {}), sort_keys=True, ensure_ascii=True, allow_nan=False)
        schema = json.dumps(packet.get("output_schema", {}), sort_keys=True, ensure_ascii=True, allow_nan=False)
        return [{"role": "system", "content": f"{packet['instructions']}\n\nReply with a single JSON object, written "
                                              "compactly (no indentation, no line breaks), matching this schema:\n"
                                              f"{schema}"},
                {"role": "user", "content": context}]

    def send(self, packet, max_tokens):
        if self.transcripts is None:
            return self._send(packet, max_tokens, {})
        context = packet.get("context") or {}
        record = {"call": next(self._calls), "agent": packet.get("agent_id"), "stage": packet.get("stage"),
                  "part": (context.get("part") or {}).get("number"), "clause": (context.get("clause") or {}).get("clause_id"),
                  "corrections": "contract_feedback" in context}
        started = time.monotonic()
        try:
            answer, usage = self._send(packet, max_tokens, record)
            record.update(answer=answer, usage=usage, error=None)
            return answer, usage
        except ProviderRefusal as refusal:
            record.update(error=str(refusal), **getattr(refusal, "arrived", {}))
            raise
        finally:
            record["seconds"] = round(time.monotonic() - started)
            self.transcripts.mkdir(parents=True, exist_ok=True)
            name = f"{record['call']:03d}-{record['stage'] or record['agent'] or 'call'}.json"
            (self.transcripts / name).write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    def _send(self, packet, max_tokens, record):
        key = os.environ.get(self.key_env)
        if not key:
            raise ProviderRefusal(f"PROVIDER_NOT_CONFIGURED: {self.key_env} is not set in the environment")
        if type(max_tokens) is not int or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        body = {"model": self.model, "max_tokens": max_tokens, "messages": self._messages(packet), **self.extra_body}
        if self.structured == "json_object":
            body["response_format"] = {"type": "json_object"}
        elif self.structured == "strict_tool":
            body["tools"] = [{"type": "function", "function": {
                "name": STRICT_TOOL, "strict": True, "description": "Submit the output object.",
                "parameters": strict_schema(packet.get("output_schema") or {"type": "object"})}}]
            body["tool_choice"] = {"type": "function", "function": {"name": STRICT_TOOL}}
        streamed = body.get("stream") is True
        if streamed:
            body.setdefault("stream_options", {"include_usage": True})
        record["messages"] = body["messages"]
        request = urllib.request.Request(
            self.base_url + self.path, method="POST",
            data=json.dumps(body, allow_nan=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
        try:
            with self._opener(request, timeout=self.timeout) as response:
                payload = (self._collect(response, len(request.data)) if streamed
                           else json.loads(response.read().decode("utf-8")))
        except urllib.error.HTTPError as error:
            detail = ""
            try:
                body = error.read().decode("utf-8", errors="replace")[:300].replace("\n", " ")
                detail = ": " + body.replace(key, "<redacted>")
            except (OSError, AttributeError, ValueError):
                pass
            raise ProviderRefusal(f"PROVIDER_HTTP_ERROR: status {error.code}{detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as error:
            raise ProviderRefusal(f"PROVIDER_UNREACHABLE: {type(error).__name__}") from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProviderRefusal("PROVIDER_MALFORMED_RESPONSE") from None
        try:
            record["reasoning"] = payload["choices"][0]["message"].get("reasoning_content")
        except (KeyError, IndexError, TypeError, AttributeError):
            pass
        return self._parse(payload)

    @staticmethod
    def _collect(response, sent=0):
        """The one completion a server-sent event stream spells out, in the shape of a reply that was not streamed.

        A stream that the server cut before the answer finished is refused, with how long it ran and how much had
        arrived. One that finished its answer and lost only the closing usage line is kept: its usage is then
        estimated from the `sent` request bytes and the characters received, three characters to a token, which
        charges more than the provider would have."""
        text, thoughts, arguments, name, finish, usage, started = [], [], [], None, None, None, time.monotonic()
        received, thought, told, heard = 0, 0, started, getattr(_LISTENER, "heard", None)
        for raw in response:
            if heard and time.monotonic() - told >= _LISTENER.every:
                told = time.monotonic()
                heard(round(told - started), received, received - thought)
            line = raw.decode("utf-8").strip()
            if not line.startswith("data:") or line[5:].strip() == "[DONE]":
                continue
            chunk = json.loads(line[5:])
            if not isinstance(chunk, dict):
                continue
            if chunk.get("error"):
                refusal = ProviderRefusal(f"PROVIDER_STREAM_ERROR: {json.dumps(chunk['error'], ensure_ascii=True)[:300]}")
                refusal.arrived = {"reasoning": "".join(thoughts), "answer": "".join(text) or "".join(arguments)}
                raise refusal
            usage = chunk["usage"] if isinstance(chunk.get("usage"), dict) else usage
            for choice in chunk.get("choices") or []:
                delta = choice.get("delta") or {}
                if isinstance(delta.get("content"), str):
                    text.append(delta["content"])
                    received += len(delta["content"])
                if isinstance(delta.get("reasoning_content"), str):
                    thoughts.append(delta["reasoning_content"])
                    received += len(delta["reasoning_content"])
                    thought += len(delta["reasoning_content"])
                for call in delta.get("tool_calls") or []:
                    function = call.get("function") or {}
                    name = function.get("name") or name
                    if isinstance(function.get("arguments"), str):
                        arguments.append(function["arguments"])
                        received += len(function["arguments"])
                finish = choice.get("finish_reason") or finish
        if usage is None and finish is None:
            refusal = ProviderRefusal(f"PROVIDER_STREAM_CUT: the stream ended after {round(time.monotonic() - started)} s "
                                      f"and {received} characters, before the answer was finished")
            refusal.arrived = {"reasoning": "".join(thoughts), "answer": "".join(text) or "".join(arguments)}
            raise refusal
        if usage is None:
            usage = {"prompt_tokens": -(-sent // 3), "completion_tokens": -(-received // 3)}
        message = {"content": "".join(text), "reasoning_content": "".join(thoughts) or None}
        if name:
            message["tool_calls"] = [{"function": {"name": name, "arguments": "".join(arguments)}}]
        return {"choices": [{"message": message, "finish_reason": finish}], "usage": usage}

    def _parse(self, payload):
        try:
            choice = payload["choices"][0]
            content = choice["message"]["content"]
            if self.structured == "strict_tool":
                calls = choice["message"].get("tool_calls") or []
                content = calls[0]["function"]["arguments"] if calls and calls[0]["function"]["name"] == STRICT_TOOL else ""
            prompt, completion = payload["usage"]["prompt_tokens"], payload["usage"]["completion_tokens"]
        except (KeyError, IndexError, TypeError):
            raise ProviderRefusal("PROVIDER_MALFORMED_RESPONSE: missing choices/usage") from None
        if not isinstance(content, str) or not content.strip():
            try:
                fields = sorted(choice["message"])
                note = (f" (finish_reason={choice.get('finish_reason')!r}, message fields={fields}, "
                        f"completion_tokens={completion})")
            except (KeyError, TypeError):
                note = ""
            raise ProviderRefusal(f"PROVIDER_EMPTY_OUTPUT{note}")
        if any(type(value) is not int or value < 0 for value in (prompt, completion)):
            raise ProviderRefusal("PROVIDER_MALFORMED_USAGE")
        if choice.get("finish_reason") == "length":
            error = ProviderRefusal(f"PROVIDER_OUTPUT_TRUNCATED: the answer was cut off after {completion} tokens; "
                                    "raise max_output_tokens (reasoning tokens count against it)")
            error.usage = self._usage(prompt, completion)
            raise error
        return content, self._usage(prompt, completion)

    def _usage(self, prompt, completion):
        cost = (prompt * self.rates["input_microusd_per_million"] // 1_000_000
                + completion * self.rates["output_microusd_per_million"] // 1_000_000)
        return {"tokens": prompt + completion, "cost_microusd": cost}


def _telemetry(transport, started, outcome, rejected=()):
    extra = {"contract_rejections": list(rejected)} if rejected else {}
    return {**extra, "provider": transport.name, "latency_ms": round((time.monotonic() - started) * 1000),
            "outcome": outcome,
            "rates": getattr(transport, "rates_label", None)}


CONFIG_KEYS = {"base_url", "model", "rates", "reservation", "key_env", "path", "timeout",
               "extra_body", "max_output_tokens", "contract_retries", "structured", "follow_ups", "concurrency",
               "part_characters"}
FOLLOW_UPS = 16  # clauses asked about again after a compile, unless the config says otherwise
FOLLOW_UP_TOKENS = 8000
CONCURRENCY = 6  # model calls made at once, unless the config says otherwise
PART_CHARACTERS = 12000  # a policy longer than this is compiled in passages of at most this size, one call each


def call_limits(config):
    """(follow_ups, concurrency, part_characters) of a provider config: how many clauses are asked about again after
    a compile, how many model calls are made at once, and the size of the passages a long policy is compiled in
    (0: always the whole policy in one call)."""
    follow_ups, concurrency = config.get("follow_ups", FOLLOW_UPS), config.get("concurrency", CONCURRENCY)
    part_characters = config.get("part_characters", PART_CHARACTERS)
    if type(follow_ups) is not int or not 0 <= follow_ups <= 64:
        raise ProviderRefusal("LIVE_CONFIG_INVALID: follow_ups is an integer between 0 and 64")
    if type(concurrency) is not int or not 1 <= concurrency <= 32:
        raise ProviderRefusal("LIVE_CONFIG_INVALID: concurrency is an integer between 1 and 32")
    if type(part_characters) is not int or not (part_characters == 0 or 500 <= part_characters <= 200000):
        raise ProviderRefusal("LIVE_CONFIG_INVALID: part_characters is 0 or an integer between 500 and 200000")
    return follow_ups, concurrency, part_characters


def live_attempt_from_config(runs, identifier, agent, config, transport=None, findings=None, defer_follow_ups=False):
    if not isinstance(config, dict) or set(config) - CONFIG_KEYS:
        raise ProviderRefusal(f"LIVE_CONFIG_INVALID: exactly {sorted(CONFIG_KEYS)} are accepted")
    for required in ("base_url", "model", "rates", "reservation"):
        if required not in config:
            raise ProviderRefusal(f"LIVE_CONFIG_INVALID: {required} is required")
    reservation = config["reservation"]
    if (not isinstance(reservation, dict) or set(reservation) != {"tokens", "cost_microusd"}
            or any(type(value) is not int or value <= 0 for value in reservation.values())):
        raise ProviderRefusal("LIVE_CONFIG_INVALID: reservation needs positive integer tokens/cost_microusd")
    if "max_output_tokens" in config and (type(config["max_output_tokens"]) is not int
                                          or config["max_output_tokens"] <= 0):
        raise ProviderRefusal("LIVE_CONFIG_INVALID: max_output_tokens must be a positive integer")
    follow_ups, concurrency, part_characters = call_limits(config)
    if transport is None:
        transport = HttpTransport(config["base_url"], config["model"], config["rates"],
                                  key_env=config.get("key_env", DEFAULT_KEY_ENV),
                                  path=config.get("path", "/chat/completions"),
                                  timeout=config.get("timeout", 60.0),
                                  extra_body=config.get("extra_body"), structured=config.get("structured"))
    return run_live_attempt(runs, identifier, agent, reservation, transport, findings,
                            max_output_tokens=config.get("max_output_tokens"),
                            contract_retries=config.get("contract_retries", 2), follow_ups=follow_ups,
                            concurrency=concurrency, defer_follow_ups=defer_follow_ups, part_characters=part_characters)


def _in_parts(transport, packet, source, spans, max_tokens, concurrency):
    """A whole-policy compiler answer put together from one call per passage of the policy: (text, usage).

    Each call is sent the whole policy and is asked for the clauses of its own passage. A call the provider lost, or
    whose answer is not a draft of clauses and rules (long answers slip), is sent again, up to twice. When a passage still has no answer the whole answer is
    lost, and what the other calls cost is on the refusal raised."""
    def one(job):
        number, (start, end) = job
        asked = {**packet, "instructions": f"{packet['instructions'].rstrip()}\n\n{PART_INSTRUCTION}",
                 "context": {**packet["context"],
                             "part": {"number": number, "of": len(spans), "text": source.text[start:end]}}}
        spent, lost = {"tokens": 0, "cost_microusd": 0}, None
        for _ in range(3):
            try:
                answer, cost = transport.send(asked, max_tokens)
            except ProviderRefusal as refusal:
                lost, cost = refusal, getattr(refusal, "usage", None)
            else:
                lost = None
            spent = {key: spent[key] + (cost or {}).get(key, 0) for key in spent}
            if lost is None:
                try:
                    payload = json.loads(answer)
                except (ValueError, RecursionError):
                    payload = None
                if (isinstance(payload, dict) and isinstance(payload.get("clauses"), list) and isinstance(payload.get("rules"), list)
                        and all(isinstance(item, dict) for item in (*payload["clauses"], *payload["rules"]))):
                    return payload, spent, None
                lost = ProviderRefusal("PROVIDER_MALFORMED_RESPONSE: the answer is not a draft")
        return None, spent, lost

    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, len(spans)))) as pool:
        answers = list(pool.map(one, enumerate(spans, 1)))
    usage = {key: sum(spent[key] for _, spent, _ in answers) for key in ("tokens", "cost_microusd")}
    for number, (_, _, lost) in enumerate(answers, 1):
        if lost is not None:
            refusal = ProviderRefusal(f"{lost} (part {number} of {len(spans)})")
            refusal.usage = usage if usage["tokens"] else None
            raise refusal
    draft = join_parts(source, [payload for payload, _, _ in answers], spans)
    return json.dumps(draft, ensure_ascii=False, separators=(",", ":")), usage


def run_live_attempt(runs, identifier, agent, reservation, transport, findings=None, max_output_tokens=None,
                     contract_retries=0, follow_ups=0, concurrency=CONCURRENCY, defer_follow_ups=False,
                     part_characters=0):
    """One reserved model call, with up to `contract_retries` further tries inside the same reservation.

    Each answer is reviewed before it is recorded. While tries remain, an answer with problems goes back to the model
    with those problems listed. For a draft the model then answers with a patch, only the clauses and rules that
    change, which is merged into its previous answer: what was right cannot be lost and the answer stays short. A
    call the provider lost is sent again, up to twice per attempt, without using up a try; a cut-off answer was paid
    for and costs one. The best answer that could be recorded is kept: a later try that is worse, invalid or lost
    never replaces it.

    With `follow_ups` above 0, the compiler's draft then has up to that many of its clauses asked about again, one
    small call each and `concurrency` at once, inside the same reservation (see `followup`): those it left open and
    those whose rules static analysis faulted. A draft whose only problems are such clauses is therefore not sent
    back whole. With `defer_follow_ups` the calls are left to the caller (`follow_up_draft`), who makes them once
    several drafts have settled each other.

    With `part_characters` above 0, a compiler's policy longer than that is compiled in passages of at most that
    size: one call per passage, `concurrency` at once, each with the whole policy to read and its own passage to
    write the clauses of. Their answers are put together into one draft, which is then reviewed, corrected and asked
    about again like any other. No call has to write a long policy's rules in one answer.
    """
    if contract_retries not in (0, 1, 2, 3):
        raise ValueError("contract_retries must be between 0 and 3")
    call = runs.reserve(identifier, agent, reservation, findings)
    if max_output_tokens is None:
        max_output_tokens = reservation["tokens"]
    started, rejected = time.monotonic(), []
    usage = {"tokens": 0, "cost_microusd": 0}
    packet, best, raw_output, base, lost = call["packet"], None, None, None, None
    patches = agent in {"compiler", "repair"} and getattr(transport, "structured", None) != "strict_tool"
    later = follow_ups if agent == "compiler" else 0
    tries, resends = contract_retries + 1, 2 if contract_retries else 0
    source, spans = None, []
    if agent == "compiler" and part_characters:
        source = SourceDocument.model_validate(packet["context"]["input"])
        spans = passages(source.text, part_characters)
    try:
        while tries:
            sent = time.monotonic()
            try:
                if len(spans) > 1 and packet is call["packet"]:
                    answer, spent = _in_parts(transport, packet, source, spans, max_output_tokens, concurrency)
                else:
                    answer, spent = transport.send(packet, max_output_tokens)
            except ProviderRefusal as refusal:
                lost = refusal
                spent = getattr(refusal, "usage", None)  # set when the answer was cut off: the call was still paid for
                rejected.append({"output": None, "error": str(refusal), "usage": spent,
                                 "seconds": round(time.monotonic() - sent)})
                if spent:
                    usage = {key: usage[key] + spent[key] for key in usage}
                    if any(usage[key] + spent[key] > reservation[key] for key in usage):
                        break
                if spent or not resends:
                    tries -= 1
                else:
                    resends -= 1
                continue  # the same request is sent again
            tries -= 1
            usage = {key: usage[key] + spent[key] for key in usage}
            raw_output = runs.merged(identifier, base, answer) if base is not None else answer
            if not contract_retries:
                break
            review = runs.review(identifier, agent, raw_output, later)
            if review["error"] is None:
                best = (0, raw_output)
                break
            rejected.append({"output": answer, "error": review["error"], "usage": spent,
                             "seconds": round(time.monotonic() - sent)})
            if review["acceptable"] and (best is None or review["shortfall"] < best[0]):
                best = (review["shortfall"], raw_output)
            elif best is not None:
                break
            if any(usage[key] + spent[key] > reservation[key] for key in usage):
                break  # another try of the same size would not fit the reservation
            base = _patch_base(raw_output) if patches else None
            feedback = {"previous_output": raw_output, "validation_errors": review["error"],
                        "instruction": PATCH_INSTRUCTION if base is not None else
                        "Your previous output has the problems listed. Return the complete corrected artifact, "
                        "keeping everything that was right."}
            packet = {**call["packet"], "context": {**call["packet"]["context"], "contract_feedback": feedback}}
            if base is not None:
                packet["output_schema"] = patch_schema(call["packet"].get("output_schema") or {})
        if raw_output is None:
            raise lost
    except Exception:
        runs.interrupt(identifier, call["attempt_id"], _telemetry(transport, started, "ERROR", rejected))
        raise
    chosen, notes = best[1] if best else raw_output, []
    if later and not defer_follow_ups:
        chosen, notes = follow_up_draft(runs, identifier, chosen, transport, reservation, usage, max_output_tokens,
                                        follow_ups, concurrency)
    telemetry = {**_telemetry(transport, started, "OK", rejected), **({"parts": len(spans)} if len(spans) > 1 else {})}
    return runs.complete(identifier, call["attempt_id"], chosen, usage,
                         telemetry={**telemetry, **({"follow_ups": notes} if notes else {})}, strict=True)


def follow_up_draft(runs, identifier, chosen, transport, reservation, usage, max_output_tokens, limit,
                    concurrency=CONCURRENCY, questions=None, readings=None, compiles=0):
    """The compiler draft `chosen` (text) after up to `limit` of its clauses were asked about again, and what became
    of each clause asked. `usage` grows by what the calls cost, which stays inside `reservation`. Whatever a call
    does, the draft returned is one the run can record: `chosen` itself when no sound answer came. `questions` are
    the caller's own for clauses of the draft (clause id to question), asked in the clause's call. `readings` are,
    per clause, the rules other compiles of the policy wrote for its sentence, out of `compiles` compiles in all:
    what the answer for that clause may let through (`followup.take`)."""
    kept, notes = [chosen], []
    # `kept` receives the draft after each answer that is taken, and `usage` and `notes` grow as the calls are made:
    # what was paid for and what was settled is recorded whatever a later call does.
    try:
        _follow_up(runs, identifier, kept, transport, reservation, usage, notes, max_output_tokens, limit, concurrency,
                   questions, readings or {}, compiles)
    except Exception as error:
        notes.append({"outcome": "stopped", "problem": f"{type(error).__name__}: {error}"[:400]})
    try:
        if kept[-1] != chosen and runs.review(identifier, "compiler", kept[-1], limit)["acceptable"]:
            chosen = kept[-1]
    except Exception as error:
        notes.append({"outcome": "stopped", "problem": f"{type(error).__name__}: {error}"[:400]})
    return chosen, notes


def _follow_up(runs, identifier, kept, transport, reservation, usage, notes, max_output_tokens, limit, concurrency,
               questions=None, readings=None, compiles=0):
    """Asks again about up to `limit` clauses of the draft `kept[-1]`, each in a call of its own and all at once:
    those it leaves open, then those whose rules static analysis faulted. A clause is asked once more when its answer
    was refused or lost, with twice the room for the answer: a model that thinks before it answers can spend the
    first allowance on thinking. `kept` receives the draft after each answer that is taken, `usage` grows by what
    the calls cost and `notes` by what became of each. A call is made only while the most it can cost still fits
    what is left of the reservation."""
    base, asked = runs.follow_up(identifier, kept[-1], questions)
    if base is None or not asked:
        return
    rates = getattr(transport, "rates", None) or {}

    def ceiling(packet, cap):
        prompt = len(json.dumps(packet, ensure_ascii=True)) // 3 + 64
        cost = -(-(prompt * rates.get("input_microusd_per_million", 0)
                   + cap * rates.get("output_microusd_per_million", 0)) // 1_000_000)
        return {"tokens": prompt + cap, "cost_microusd": cost}

    def ask(job, cap):
        try:
            return (*transport.send(job[1], cap), None)
        except ProviderRefusal as refusal:
            return None, getattr(refusal, "usage", None), str(refusal)

    pending = [(clause_id, None, None) for clause_id in list(asked)[:limit]]
    for last in (False, True):
        jobs, committed = [], dict(usage)
        cap = min(max_output_tokens, FOLLOW_UP_TOKENS * (2 if last else 1))
        for clause_id, previous, problems in pending:
            packet = runs.clause_packet(identifier, base, clause_id, asked[clause_id], previous, problems)
            most = ceiling(packet, cap)
            if any(committed[key] + most[key] > reservation[key] for key in committed):
                notes.append({"clause_id": clause_id, "outcome": "not asked",
                              "problem": "the reservation has no room for another call"})
                continue
            committed = {key: committed[key] + most[key] for key in committed}
            jobs.append((clause_id, packet, previous))
        if not jobs:
            break
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            answers = list(pool.map(ask, jobs, [cap] * len(jobs)))
        pending = []
        for (clause_id, _, previous), (answer, spent, lost) in zip(jobs, answers):
            for key in usage if spent else ():
                usage[key] += spent[key]
            if answer is None:
                notes.append({"clause_id": clause_id, "outcome": "lost", "problem": lost, "usage": spent})
                if not last:
                    pending.append((clause_id, previous, None))
                continue
            taken, outcome, problem = runs.take_clause(identifier, base, clause_id, answer,
                                                       (readings or {}).get(clause_id, ()), compiles)
            notes.append({"clause_id": clause_id, "outcome": outcome, "problem": problem, "usage": spent, "output": answer})
            if taken is not None:
                base = taken
                kept.append(json.dumps(base, ensure_ascii=False, separators=(",", ":")))
            elif outcome == "refused" and not last:
                pending.append((clause_id, answer, problem))


def _patch_base(raw_output):
    """The parsed draft a patch can be applied to, or None when the answer is not one."""
    try:
        payload = json.loads(raw_output)
    except (ValueError, RecursionError):
        return None
    return payload if patchable(payload) else None
