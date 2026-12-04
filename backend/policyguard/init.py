"""`policyguard init`: one guided command from a policy and the agent's tools to a running gate.

    policyguard init --policy policy.md --tools tools.json --config model.json --out gate \\
        [--state-schema state.json] [--session session.json] [--examples calls.json] [--samples 3] [--yes --by NAME]

It goes through six steps and saves each in the folder as it finishes, so that running the command again goes on
where it stopped and does not redo a finished step:

1. the vocabulary from the tool schemas (`--tools`, or `--mcp` and the command that starts an MCP server): every
   argument of every tool is a fact (`tools.json`, `vocabulary.json`);
2. the facts the policy needs beyond the arguments, drafted by the model and checked on the example calls; each is
   shown in words and the person keeps or drops it, and the kept ones join the vocabulary (`facts.json` holds the
   draft);
3. the compile of the policy over that vocabulary (`bundle/`), printing every model call as it goes;
4. every open item of the bundle with its question: the person allows or refuses a tool the policy never names,
   dismisses a clause, answers it in plain words (a model writes the rules), or skips it, and its calls then go to a
   person (`policyguard resolve` answers it later);
5. the calls a reviewer signs off (`cases.json`, and `cases.md` to read), summed up and signed with the person's name;
6. `README.md` and `run.sh` in the folder (written again when one is missing, with the paths of where the folder is
   now), and the commands that run the gate.

`--yes` asks nothing: it keeps every fact that passes the checks, leaves the open items held and signs the cases as
`--by`. `init.json` records the inputs, what the person decided and the steps that are done. An input a finished
step read that has changed since stops the command: a new folder starts over.
"""

import argparse
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .facts import (COMPARISONS, OPERATORS, Binding, Bindings, argument_bindings, check_bindings, domain_from_tools,
                    load_vocabulary)
from .paths import PROVIDERS, provider_file, shipped_providers
from .transport import CONFIG_KEYS, DEFAULT_KEY_ENV, ProviderRefusal, call_limits, listening

_PRINTING = threading.Lock()


def _print(line: str) -> None:
    """One line to the terminal, whole: the drafts run at once and each says how it is going."""
    with _PRINTING:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


FORMAT = "policyguard-init/1"
RECORD = "init.json"
FILES = ("README.md", "run.sh")  # written again when one is missing, with the paths of where the folder is now
STEPS = ("vocabulary", "facts", "compile", "open items", "cases", "files")
INPUTS = ("policy", "tools", "state_schema", "session", "examples")
READ_BY = {"policy": ("facts", "compile"), "tools": ("vocabulary",), "state_schema": ("facts",),
           "session": ("facts",), "examples": ("facts", "cases")}
"""The steps that read each input: once one of them is done, the input may not change."""
KINDS = ("ALLOW", "REQUIRE", "BLOCK", "ESCALATE")
COMPARED = {"eq": "is", "ne": "is not", "lt": "is less than", "le": "is at most", "gt": "is more than",
            "ge": "is at least"}
TYPES = {"bool": "yes/no", "int": "a whole number", "str": "text"}
SAMPLES = 3


class Stopped(Exception):
    """The person's answers ended, or they pressed Ctrl-C: what is decided so far is saved."""


def provider(config: Mapping[str, Any]) -> Any:
    """The model the provider config names, as `policyguard compile` and `draft-facts` reach it."""
    from .cli import _provider
    return _provider(config)


class _Told:
    """The model, with what each of its calls is doing said to the person: once a minute how much of a slow answer
    has arrived, and when it answered. A reasoning model can take minutes, and a step that prints nothing meanwhile
    looks stuck."""

    def __init__(self, inner: Any, say: Callable[[str], None]) -> None:
        self._inner, self._say, self._calls = inner, say, itertools.count(1)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def send(self, packet: dict[str, Any], max_tokens: int) -> tuple[str, dict[str, Any]]:
        number, started = next(self._calls), time.monotonic()
        try:
            with listening(lambda seconds, characters, answered: self._say(
                    f"   call {number}: {characters} characters after {seconds} s, {answered} of them the answer")):
                answer, usage = self._inner.send(packet, max_tokens)
        except Exception as error:
            self._say(f"   call {number}: no answer after {round(time.monotonic() - started)} s: {str(error)[:200]}")
            raise
        self._say(f"   call {number}: answered after {round(time.monotonic() - started)} s, {usage['tokens']} tokens")
        return answer, usage


class _Person:
    """The questions to the person at the terminal; with `yes`, none are asked."""

    def __init__(self, yes: bool, say: Callable[[str], None]) -> None:
        self.yes, self.say = yes, say

    def line(self, prompt: str) -> str:
        try:
            answer = input(prompt)
        except EOFError:
            raise Stopped("the answers ended") from None
        if not sys.stdin.isatty():  # answers piped in show beside their questions
            print(answer, flush=True)
        return answer.strip()

    def choose(self, prompt: str, options: str, default: str | None = None) -> str:
        shown = "/".join(option.upper() if option == default else option for option in options)
        while True:
            answer = self.line(f"{prompt} [{shown}] ").lower()
            if not answer and default:
                return default
            if answer and answer[0] in options:
                return answer[0]
            self.say(f"      Answer with one of: {', '.join(options)}")

    def text(self, prompt: str, default: str | None = None, required: bool = True) -> str:
        while True:
            answer = self.line(f"{prompt}{f' [{default}]' if default else ''} ")
            if answer or not required:
                return answer or default or ""
            if default:
                return default
            self.say("      An answer is needed here.")


# ---- the folder ----------------------------------------------------------------------------------------------------


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not JSON ({error}): {what}") from None


def _load(out: Path) -> dict[str, Any]:
    path = out / RECORD
    if not path.exists():
        if out.exists() and any(out.iterdir()):
            raise ValueError(f"{out} already holds files that policyguard init did not make: give a new --out folder")
        return {"format": FORMAT, "done": {}, "facts": {}, "skipped": [], "inputs": {}}
    record = _read_json(path, "the record policyguard init keeps")
    if not isinstance(record, dict) or record.get("format") != FORMAT:
        raise ValueError(f"{path} was not written by policyguard init: give a new --out folder")
    return record


def _save(out: Path, record: Mapping[str, Any]) -> None:
    path = out / RECORD
    written = path.with_name(RECORD + ".partial")
    written.write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    written.replace(path)


def _inputs(out: Path, record: dict[str, Any], given: Mapping[str, Path | None], mcp: str | None) -> dict[str, Any]:
    """The input files of this run: each one given now, else the one recorded. One given now that differs from the
    one a finished step read stops the command."""
    recorded = record["inputs"]
    paths: dict[str, Any] = {}
    for key in INPUTS:
        path = given.get(key)
        if key == "tools" and mcp is not None:
            entry = {"mcp": mcp, "sha256": _digest(mcp.encode())}
        elif path is not None:
            entry = {"path": str(Path(path).resolve()), "sha256": _digest(Path(path).read_bytes())}
        else:
            entry = recorded.get(key)
            paths[key] = {**entry, "path": str(_located(entry["path"], out))} if entry and "path" in entry else entry
            continue
        before = recorded.get(key)
        if before is not None and before["sha256"] != entry["sha256"]:
            finished = [step for step in READ_BY[key] if step in record["done"]]
            if finished:
                shown = entry.get("path") or f"--mcp {entry['mcp']!r}"
                raise ValueError(f"{shown} differs from the {key.replace('_', ' ')} {out} was made with, and the "
                                 f"{finished[0]} step that read it is done: start in a new --out folder, or remove "
                                 f"{out} to start over")
        paths[key] = entry
        recorded[key] = {**entry, "path": _relative(entry["path"], out)} if "path" in entry else entry
    return paths


def _config_path(entry: Mapping[str, Any] | None, out: Path) -> Path | None:
    """The provider config init.json records: one that ships with PolicyGuard by its name, any other by its path."""
    if not entry:
        return None
    return provider_file(entry["provider"]) if "provider" in entry else _located(entry["path"], out)


def _located(path: str, out: Path) -> Path:
    """An input file init.json records: relative to the gate folder, so that the folder can move with its inputs (a
    record from before holds the absolute path, which stays as it is)."""
    return (out / path).resolve()


def _config(path: Path, key: bool) -> dict[str, Any]:
    """The provider config, checked: its keys and, with `key`, that the variable which holds the model's key is set."""
    config = _read_json(path, "a provider config such as providers/nvidia-nemotron.json")
    if not isinstance(config, dict) or not isinstance(config.get("model"), str) or "base_url" not in config:
        raise ValueError(f"{path} is not a provider config: it names base_url, model, rates and reservation, as the "
                         "files in providers/ do")
    unknown = sorted(set(config) - CONFIG_KEYS)
    if unknown:
        raise ValueError(f"{path}: unknown provider config keys {unknown}")
    variable = config.get("key_env", DEFAULT_KEY_ENV)
    if key and not os.environ.get(variable):
        raise ValueError(f"{variable} is not set. {path} reads the model's key from that environment variable: "
                         f"export {variable}=<your key> and run the command again.")
    return config


def _tools(entry: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The tool schemas: from a JSON file of function-calling tool schemas (or a vocabulary file's tool_schemas, or
    an MCP tools/list result), or from the MCP server the command starts."""
    if "mcp" in entry:
        from .adapters.mcp import server_tools
        command = split(entry["mcp"])
        if not command:
            raise ValueError("--mcp is the command that starts the MCP server, in quotes")
        return server_tools(command)
    path = Path(entry["path"])
    data = _read_json(path, "a JSON list of function-calling tool schemas")
    if isinstance(data, dict):
        data = data.get("tool_schemas", data.get("tools"))
    if not isinstance(data, list) or not data or not all(isinstance(tool, dict) for tool in data):
        raise ValueError(f"{path} holds no tool schemas: give a JSON list of function-calling tool schemas "
                         '({"type": "function", "function": {"name", "description", "parameters"}})')
    if all("inputSchema" in tool for tool in data):
        from .adapters.mcp import function_schemas
        return function_schemas(data)
    return data


def split(command: str) -> list[str]:
    """The words of a command line as the shell splits them; on Windows a backslash is part of a path."""
    if os.name != "nt":
        return shlex.split(command)
    return [word[1:-1] if len(word) > 1 and word[0] == word[-1] and word[0] in "\"'" else word
            for word in shlex.split(command, posix=False)]


def _relative(path: str, start: Path) -> str:
    try:
        return os.path.relpath(path, start.resolve())
    except ValueError:  # another drive
        return path


def _examples(entry: Mapping[str, Any] | None, tools: Sequence[str]) -> list[dict[str, Any]]:
    if entry is None:
        return []
    path = Path(entry["path"])
    data = _read_json(path, "a JSON list of example calls")
    if not isinstance(data, list) or not all(isinstance(call, dict) and isinstance(call.get("tool"), str)
                                             and isinstance(call.get("arguments", {}), dict) for call in data):
        raise ValueError(f"{path}: give a JSON list of calls, each {{tool, arguments, state, session}}")
    unknown = sorted({call["tool"] for call in data} - set(tools))
    if unknown:
        raise ValueError(f"{path} has calls of {', '.join(unknown)}, which is not one of the tools")
    return data


def _name(out: Path, given: str | None) -> str:
    name = given or re.sub(r"[^A-Za-z0-9_.:-]+", "-", out.resolve().name).strip("-.") or "policy"
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", name):
        raise ValueError(f"--name {name!r}: letters, digits and _ . : - only")
    return name


# ---- words ---------------------------------------------------------------------------------------------------------


def binding_words(node: Any) -> str:
    """Where a fact is read, in words, with paths written as `state.accounts[args.account_id].manager_id`."""
    if not isinstance(node, dict):
        return json.dumps(node, ensure_ascii=False)
    operator = next((key for key in node if key in OPERATORS), None)
    if operator is None:
        return json.dumps(node, ensure_ascii=False)
    value = node[operator]
    if operator in {"arg", "session", "state"}:
        return f"{'args' if operator == 'arg' else operator}.{value}"
    if operator == "const":
        return json.dumps(value, ensure_ascii=False)
    if operator == "get":
        key, base = node.get("key"), binding_words(value)
        if isinstance(key, dict) or type(key) is int:
            return f"{base}[{binding_words(key) if isinstance(key, dict) else key}]"
        return f"{base}.{key}" if re.fullmatch(r"[A-Za-z_][\w-]*", str(key)) else f"{base}[{json.dumps(key)}]"
    if operator == "len":
        return f"the number of items in {binding_words(value)}"
    if operator == "count":
        where = f" whose {node['where']} is {binding_words(node['is'])}" if "where" in node else ""
        return f"the number of items in {binding_words(value)}{where}"
    if operator == "sum":
        return f"the sum of {node.get('field')} over {binding_words(value)}"
    if operator == "scale":
        return f"{binding_words(value)} times {node.get('by')}"
    if operator == "first":
        return "the first known of: " + "; ".join(map(binding_words, value))
    if operator in COMPARISONS:
        return f"{binding_words(value[0])} {COMPARED[operator]} {binding_words(value[1])}"
    if operator == "in":
        return f"{binding_words(value[0])} is one of {binding_words(value[1])}"
    if operator in {"all", "any"}:
        return f" {'and' if operator == 'all' else 'or'} ".join(f"({binding_words(item)})" for item in value)
    if operator == "not":
        return f"not ({binding_words(value)})"
    if operator == "history":
        same = f" with the same {', '.join(node['same'])}" if node.get("same") else ""
        held = "".join(f", whose {name} was {json.dumps(item, ensure_ascii=False)}"
                       for name, item in (node.get("with") or {}).items())
        hours = f" in the last {node['hours']} hours" if node.get("hours") else ""
        return f"how many {value} calls already ran{same}{held}{hours} (the guard's log)"
    if operator == "confirmed":
        return "whether the user confirmed exactly this call"
    if operator in {"var", "tool"}:
        return str(value) if operator == "var" else "the name of the tool called"
    if operator == "duration":
        return f"the whole {node.get('unit')} from {binding_words(value[0])} to {binding_words(value[1])}"
    if operator in {"add", "sub", "max", "min"}:
        joined = {"add": " + ", "sub": " − "}.get(operator)
        return (f"({joined.join(map(binding_words, value))})" if joined else
                f"the {'largest' if operator == 'max' else 'smallest'} of: " + "; ".join(map(binding_words, value)))
    if operator in {"list", "zip"}:
        return f"{'the list' if operator == 'list' else 'side by side'}: " + "; ".join(map(binding_words, value))
    if operator == "distinct":
        return f"the items of {binding_words(value)} without repeats"
    if operator == "map":
        return f"for each {node.get('as')} of {binding_words(value)}: {binding_words(node.get('to'))}"
    if operator == "filter":
        return f"the {node.get('as')} of {binding_words(value)} where {binding_words(node.get('where'))}"
    if operator == "let":
        named = "; ".join(f"{name} = {binding_words(bound)}" for name, bound in value.items())
        return f"{binding_words(node.get('in'))}, where {named}"
    if operator == "if":
        return f"if {binding_words(value)} then {binding_words(node.get('then'))} else {binding_words(node.get('else'))}"
    if operator == "mentioned":
        return f"whether the user wrote {binding_words(value)} in their messages"
    if operator == "stated":
        return "which of these the user's latest message says: " + "; ".join(
            f"{category} ({', '.join(phrases)})" for category, phrases in value.items())
    return json.dumps(node, ensure_ascii=False)


def _value(value: Any) -> str:
    return ("yes" if value else "no") if isinstance(value, bool) else json.dumps(value, ensure_ascii=False)


def _fact_lines(name: str, binding: Binding, examples: Sequence[Mapping[str, Any]]) -> list[str]:
    kind = TYPES[binding.type] + (f", one of {', '.join(binding.values)}" if binding.values else "")
    lines = [f"{name}: {kind}" + (f", for {', '.join(binding.tools)}" if binding.tools else ", for every tool")
             + (", a prerequisite the conversation can still meet" if binding.prerequisite else ""),
             f"    {binding.meaning}", f"    read as: {binding_words(binding.source)}"]
    if examples:
        row = check_bindings(Bindings(facts={name: binding}), examples)[name]
        seen = f"; values seen: {', '.join(map(_value, row['values']))}" if row["values"] else ""
        lines.append(f"    on the example calls: known on {row['resolved']} of {row['applicable']} calls of its tools{seen}"
                     + (f"; never known for {', '.join(row['never_for'])}" if row["never_for"] else ""))
        from .fact_authoring import recorded_later
        field = recorded_later(binding, {})
        if field and row["applicable"] and not row["resolved"]:
            lines.append(f"    no example carries the session field {field}: your host records it once it is given; until "
                         "then a call whose rules need it goes to a person to decide")
    return lines


CONFIRMS = re.compile(r"\bconfirm|\bexplicit(?:ly)? (?:yes|consent|agreement|approval)\b|\bsays? yes\b"
                      r"|\bagree(?:s|d)?\b|\bconsent(?:s|ed)?\b", re.IGNORECASE)
"""A policy that speaks of the user's yes: a confirmation, or the user agreeing or consenting to what is done."""
CONFIRMED = "user_confirmed_call"


def _confirmation(policy: str, found: Mapping[str, Binding]) -> dict[str, Binding]:
    """The conversation's own reading of the user's yes, offered when the policy speaks of a confirmation and no
    draft bound one: without it the compile has nothing to write such a sentence's rule with, and reads the sentence
    as restricting no call."""
    if not CONFIRMS.search(policy) or CONFIRMED in found or any(
            binding.source == {"confirmed": "call"} for binding in found.values()):
        return {}
    return {CONFIRMED: Binding.model_validate({
        "type": "bool", "from": {"confirmed": "call"}, "prerequisite": True,
        "meaning": "Whether the user said yes to exactly this call (this tool, these arguments) in the conversation"})}


def _plain_reason(why: Any) -> str:
    """Why the checks dropped a drafted fact, for the person: without the validation library's codes and links."""
    text = re.sub(r"\s*For further information visit \S+", "", " ".join(str(why).split()))
    text = re.sub(r"\s*\[type=[^\]]*\]", "", text)
    text = re.sub(r"^\d+ validation errors? for \w+ ", "", text)
    if len(text) <= 240:
        return text
    sentences = re.split(r"(?<=\.)\s+(?=[A-Z])", text)  # whole sentences, as many as fit; never half of one
    kept = sentences[0]
    for sentence in sentences[1:]:
        if len(kept) + 1 + len(sentence) > 240:
            break
        kept += " " + sentence
    return kept if len(kept) <= 240 else kept[:239].rsplit(" ", 1)[0] + "…"


DROPPED_ONE_BY_ONE = 6


def _dropped_lines(rejected: dict[str, Any]) -> list[str]:
    """The drafted facts the checks dropped, for the person. A few are shown one by one with their reason. Many (the
    first answers of several drafts, before each was told what failed) are shown by the kind of reason, the part
    before its first colon ("a verdict, not a reading"), with the names of the facts it dropped: a reason told once,
    not a screen of the same advice to the model before the first question."""
    if len(rejected) <= DROPPED_ONE_BY_ONE:
        return [f"   - {fact}: {_plain_reason(why)}" for fact, why in rejected.items()]
    kinds: dict[str, list[str]] = {}
    for fact, why in rejected.items():
        kinds.setdefault(re.split(r"\d+ |: ", _plain_reason(why), maxsplit=1)[0].strip(), []).append(fact)
    return [f"   - {kind} ({len(facts)}): {', '.join(facts)}" if len(facts) > 1 else
            f"   - {facts[0]}: {_plain_reason(rejected[facts[0]])}" for kind, facts in kinds.items()]


def _unsettled(bundle: Path) -> list[str]:
    """The clauses another compile read differently (`consensus.json`: disputed, overread) that asking again did not
    rewrite: the kept draft's rules for them stand."""
    path = bundle / "consensus.json"
    if not path.exists():
        return []
    found = _read_json(path, "the bundle's consensus")
    rewritten = {note.get("clause_id") for note in found.get("follow_ups") or []
                 if note.get("outcome") in {"rewritten", "resolved"}}
    return [clause_id for clause_id in dict.fromkeys([*(found.get("disputed") or []), *(found.get("overread") or [])])
            if clause_id not in rewritten]


# ---- the steps -----------------------------------------------------------------------------------------------------


class _Init:
    def __init__(self, out: Path, record: dict[str, Any], person: _Person, say: Callable[[str], None],
                 transport: Any, config: dict[str, Any] | None) -> None:
        self.out, self.record, self.person, self.say = out, record, person, say
        self.transport, self.config = transport, config

    @property
    def done(self) -> dict[str, Any]:
        return self.record["done"]

    def finish(self, step: str, summary: Any) -> None:
        self.done[step] = summary
        _save(self.out, self.record)

    def model(self, what: str) -> Any:
        if self.transport is not None:
            return self.transport
        if self.config is None:
            raise ValueError(f"{what} needs the model: give --config, the provider file that names it")
        return provider(self.config)

    def heading(self, number: int, text: str) -> None:
        self.say(f"\n{number}. {text}")

    def vocabulary(self, entry: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
        if "vocabulary" not in self.done:
            schemas = _tools(entry)
            described, given = argument_bindings(schemas)
            (self.out / "tools.json").write_text(json.dumps(schemas, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            self._vocabulary(name, schemas, None)
            self.heading(1, f"Vocabulary from the tool schemas: {len(described)} tools, {len(given.facts)} facts from "
                            "their arguments")
            for spec in (tool.get("function", tool) for tool in schemas):
                arguments = list((spec.get("parameters") or {}).get("properties") or {})
                self.say(f"   {spec['name']}({', '.join(arguments)})")
            self.finish("vocabulary", {"tools": sorted(described), "argument_facts": sorted(given.facts)})
        return list(_read_json(self.out / "tools.json", "the tool schemas"))

    def _vocabulary(self, name: str, schemas: list[dict[str, Any]], bindings: Bindings | None) -> None:
        written: dict[str, Any] = {"name": name, "tool_schemas": schemas}
        if bindings is not None:
            written["bindings"] = bindings.model_dump(mode="json", by_alias=True, exclude_defaults=True)
        (self.out / "vocabulary.json").write_text(json.dumps(written, indent=1, ensure_ascii=False) + "\n",
                                                  encoding="utf-8")

    def facts(self, name: str, schemas: list[dict[str, Any]], policy: str, state: Any, session: Any,
              examples: list[dict[str, Any]], samples: int) -> None:
        if "facts" in self.done:
            return
        from .fact_authoring import draft_bindings
        drafted_path = self.out / "facts.json"
        checked = f"checked on {len(examples)} example call(s)" if examples else "checked for form (no example calls)"
        self.heading(2, f"Facts the policy needs beyond the arguments: drafted by the model, {checked}")
        if not drafted_path.exists():
            at_once = min(samples, call_limits(self.config or {})[1])
            self.say("   Asking the model (one call, sometimes two)..." if samples == 1 else
                     f"   Asking the model for {samples} drafts, {at_once} at once (each one call, sometimes two); every "
                     "fact a draft finds that passes the checks is shown...")
            bindings, report = draft_bindings(
                _Told(self.model("Drafting the facts"), self.say), schemas, state if state is not None else {},
                session if session is not None else {}, policy=policy,
                examples=(lambda: examples) if examples else None,
                max_tokens=(self.config or {}).get("max_output_tokens", 8000), samples=samples, concurrency=at_once)
            answered = report.get("samples", samples)
            if answered < samples:
                self.say(f"   {samples - answered} of {samples} drafts got no answer from the model; the facts below come "
                         f"from the other {answered}.")
            drafted_path.write_text(json.dumps({
                "bindings": bindings.model_dump(mode="json", by_alias=True, exclude_defaults=True) if bindings else None,
                "rejected": report["rejected"], "incomplete": report["incomplete"], "usage": report["usage"],
                "samples": answered, "drafts": {fact: entry["drafts"] for fact, entry in report.get("agreement", {}).items()}},
                indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        drafted = _read_json(drafted_path, "the facts the model drafted")
        found = Bindings.model_validate(drafted["bindings"]).facts if drafted["bindings"] else {}
        offered = _confirmation(policy, found)
        found = {**found, **offered}
        if drafted["rejected"]:
            self.say(f"   The checks dropped {len(drafted['rejected'])} drafted fact(s)"
                     + (":" if len(drafted["rejected"]) <= DROPPED_ONE_BY_ONE else
                        ", by reason (facts.json keeps each one's full reason):"))
            for line in _dropped_lines(drafted["rejected"]):
                self.say(line)
        if not found:
            self.say("   No fact passed the checks: the rules read the arguments of the calls only.")
        decided: dict[str, str] = self.record["facts"]
        for number, (fact, binding) in enumerate(found.items(), 1):
            if fact in decided:
                continue
            lines = _fact_lines(fact, binding, [] if fact in offered else examples)
            if fact in offered:
                lines.insert(1, "    offered by PolicyGuard, as no draft had it: the policy speaks of a confirmation, and "
                                "the conversation hears the user's yes to the call the agent showed")
            elif drafted.get("samples", 1) > 1:
                lines.insert(1, f"    proposed by {drafted['drafts'].get(fact, 1)} of {drafted['samples']} drafts")
            self.say(f"   [{number}/{len(found)}] {lines[0]}")
            for line in lines[1:]:
                self.say(f"   {line}")
            keep = True if self.person.yes else self.person.choose("       Keep this fact?", "yn", "y") == "y"
            decided[fact] = "keep" if keep else "drop"
            _save(self.out, self.record)
        kept = {fact: binding for fact, binding in found.items() if decided.get(fact) == "keep"}
        self._vocabulary(name, schemas, Bindings(facts=kept) if kept else None)
        self.say(f"   Kept {len(kept)} of {len(found)}: {', '.join(kept) or 'none'}. Written to {self.out / 'vocabulary.json'}")
        self.finish("facts", {"kept": sorted(kept), "dropped": sorted(set(found) - set(kept))})

    def compile(self, domain: str, policy: bytes, samples: int, progress: Callable[[str], None]) -> None:
        if "compile" in self.done:
            return
        from .compile import compile_policy
        bundle, partial = self.out / "bundle", self.out / "bundle.partial"
        self.heading(3, "Compiling the policy over this vocabulary ("
                        + (f"{samples} compiles that settle each other" if samples > 1 else "one compile and a repair")
                        + "; every model call is shown as it goes)")
        if not (bundle / "manifest.json").exists():  # else it was written and the record was not
            for stale in (partial, bundle):
                if stale.exists():
                    shutil.rmtree(stale)
            runs = self.out / "runs"
            runs.mkdir(exist_ok=True)
            database = next(runs / f"compile-{n}.sqlite3" for n in itertools.count(1)
                            if not (runs / f"compile-{n}.sqlite3").exists())
            model = self.model("Compiling")
            compile_policy(policy, domain, self.config, database, partial, model, domain=domain, samples=samples,
                           progress=progress)
            partial.rename(bundle)
        manifest = _read_json(bundle / "manifest.json", "the bundle's manifest")
        draft = _read_json(bundle / "draft.json", "the bundle's draft")
        held = _read_json(bundle / "open_clauses.json", "the bundle's open clauses")
        self.say(f"   {bundle}: {len(draft['rules'])} rules from {len(draft['clauses'])} clauses, "
                 f"{len(held)} open item(s)")
        silent = [clause for clause in draft["clauses"] if clause["disposition"] == "NON_NORMATIVE"]
        if silent:
            self.say(f"   Read as restricting no call the gate decides ({len(silent)}): a sentence here that does limit "
                     "calls is enforced by no rule; the vocabulary may lack the fact it needs")
            for clause in silent:
                quote = " ".join(clause["source"]["quote"].split())
                self.say(f"   - {clause['clause_id']}: \"{quote if len(quote) <= 150 else quote[:147] + '...'}\"")
        unsettled = _unsettled(bundle)
        if unsettled:
            quotes = {clause["clause_id"]: " ".join(clause["source"]["quote"].split()) for clause in draft["clauses"]}
            self.say(f"   The compiles read {len(unsettled)} sentence(s) differently, and asking again did not settle "
                     "it; the kept compile's rules stand. Read their cases in step 5:")
            for clause_id in unsettled:
                self.say(f"   - {clause_id}: \"{quotes.get(clause_id, '')}\"")
        self.finish("compile", {"rules": len(draft["rules"]), "open_items": [item["clause_id"] for item in held],
                                "unsettled": unsettled, "draft_hash": manifest["draft_hash"]})

    def open_items(self, domain: str, drafting: Mapping[str, Any]) -> None:
        """Each open item in turn. `drafting` holds what the facts step drafted from (schemas, state, session,
        examples, policy), for a fact a person adds to settle a clause."""
        if "open items" in self.done:
            return
        from .resolve import UNSPOKEN, StillOpen, resolve_clause
        bundle = self.out / "bundle"
        skipped: list[str] = self.record["skipped"]
        waiting = [item for item in _read_json(bundle / "open_clauses.json", "the bundle's open clauses")
                   if item["clause_id"] not in skipped]
        self.heading(4, f"Open items: {len(waiting)}" + (
            "; until each is answered, the calls it holds go to a person" if waiting else
            "; the rules decide every call of every tool"))
        if self.person.yes and waiting:
            self.say("   --yes leaves them held; answer each later with `policyguard resolve`.")
            skipped += [item["clause_id"] for item in waiting]
            waiting = []
        for number, item in enumerate(waiting, 1):
            still = {held["clause_id"] for held in _read_json(bundle / "open_clauses.json", "the bundle's open clauses")}
            if item["clause_id"] not in still:  # settled along with an earlier one
                continue
            unspoken = item["clause_id"].startswith(UNSPOKEN)
            self.say(f"   [{number}/{len(waiting)}] {item['clause_id']} (holds {', '.join(item['tools'])})")
            self.say(f"       \"{' '.join(item['quote'].split())}\"")
            self.say(f"       {item['question'] or 'The compiler could not write rules for this sentence.'}")
            options = [("a", "allow every call of it"), ("r", "refuse it: its calls are blocked")] if unspoken else [
                ("d", "dismiss: the sentence restricts no call the gate decides"),
                ("f", "add the fact it lacks: the model drafts it from your state and session, you keep it or not, "
                      "then writes the sentence's rules with it")]
            options += [("w", "answer in plain words: the model writes the rules"),
                        ("s", "skip: its calls go to a person until it is answered")]
            self.say("       " + "; ".join(f"{key} = {text}" for key, text in options))
            while True:
                choice = self.person.choose("       Your choice?", "".join(key for key, _ in options))
                if choice == "s":
                    skipped.append(item["clause_id"])
                    break
                try:
                    settled = self._answer(domain, bundle, item, choice, resolve_clause, drafting)
                except (ValueError, KeyError, ProviderRefusal) as error:
                    self.say(f"       Not taken: {' '.join(str(error).split())[:600]}")
                    if isinstance(error, StillOpen) and error.question:
                        item = {**item, "question": error.question}  # what a fact added next is drafted for
                    continue
                self._settled(settled)
                break
            _save(self.out, self.record)
        remaining = _read_json(bundle / "open_clauses.json", "the bundle's open clauses")
        self.finish("open items", {"held": [item["clause_id"] for item in remaining]})

    def _answer(self, domain: str, bundle: Path, item: Mapping[str, Any], choice: str, resolve: Any,
                drafting: Mapping[str, Any]) -> dict[str, Any]:
        clause = item["clause_id"]
        if choice == "f":
            added = self._add_facts(domain, bundle, item, drafting)
            answer = ("The vocabulary now has the facts this sentence lacked: " + "; ".join(
                f"{name} ({TYPES[binding.type]}, for {', '.join(binding.tools or []) or 'every tool'}): {binding.meaning}"
                for name, binding in added.items()) + ". Write the sentence's rules with them.")
            model = _Told(self.model("Writing the rules"), self.say)
            return resolve(domain, bundle, clause, answer=answer, transport=model,
                           max_tokens=(self.config or {}).get("max_output_tokens", 16000))
        if choice == "w":
            answer = self.person.text("       Your answer:")
            model = _Told(self.model("An answer in plain words"), self.say)
            return resolve(domain, bundle, clause, answer=answer, transport=model,
                           max_tokens=(self.config or {}).get("max_output_tokens", 16000))
        if choice == "a":
            quote = " ".join(item["quote"].split())
            sentence = self.person.text("       The policy sentence the permission rests on, word for word:",
                                        default=None if quote.startswith("#") else quote)
            why = self.person.text("       Why (kept with the decision in review_log.json):")
            return resolve(domain, bundle, clause, why, allow=True, sentence=sentence)
        why = self.person.text("       Why (kept with the decision in review_log.json):")
        return resolve(domain, bundle, clause, why, refuse=choice == "r", dismiss=choice == "d")

    def _add_facts(self, domain: str, bundle: Path, item: Mapping[str, Any], drafting: Mapping[str, Any]
                   ) -> dict[str, Binding]:
        """Draft the facts an open clause lacks, show each as the facts step does and add those the person keeps to
        the vocabulary (and to the bundle's record of it). Raises ValueError when none is kept."""
        from .fact_authoring import draft_bindings
        from .incremental import VOCABULARY_FILE, vocabulary
        from .models import use_domain
        path = self.out / "vocabulary.json"
        written = _read_json(path, "the vocabulary")
        have = Bindings.model_validate(written["bindings"]).facts if written.get("bindings") else {}
        examples = drafting["examples"]
        self.say("       Asking the model for the facts this sentence lacks...")
        found, report = draft_bindings(
            _Told(self.model("Drafting a fact"), self.say), drafting["schemas"], drafting["state"] or {},
            drafting["session"] or {}, policy=drafting["policy"], examples=(lambda: examples) if examples else None,
            max_tokens=(self.config or {}).get("max_output_tokens", 8000),
            needed={"sentence": " ".join(item["quote"].split()), "missing": item["question"] or "",
                    "facts": {name: binding.meaning for name, binding in have.items()}})

        def shape(binding: Binding) -> str:
            return json.dumps(binding.model_dump(mode="json", by_alias=True, exclude={"meaning"}), sort_keys=True)

        def reading(binding: Binding) -> str:
            return json.dumps([binding.type, binding.source], sort_keys=True)
        known = {shape(binding) for binding in have.values()}
        drafted = found.facts if found else {}
        new = {name: binding for name, binding in drafted.items() if name not in have and shape(binding) not in known}
        # a fact the vocabulary has, drafted again for the calls of tools it does not reach yet: it reaches them too
        reach = {name: have[name].model_copy(update={"tools": [*(have[name].tools or []), *(
                     tool for tool in binding.tools or [] if tool not in (have[name].tools or []))]})
                 for name, binding in drafted.items() if name in have and have[name].tools and binding.tools
                 and reading(binding) == reading(have[name]) and set(binding.tools) - set(have[name].tools or [])}
        for fact, why in report["rejected"].items():
            self.say(f"       The checks dropped {fact}: {_plain_reason(why)}")
        if not new and not reach:
            raise ValueError("The model drafted no fact beyond those the vocabulary has: answer in plain words, "
                             "dismiss the sentence or skip it")
        kept: dict[str, Binding] = {}
        for fact, binding in reach.items():
            more = [tool for tool in binding.tools or [] if tool not in (have[fact].tools or [])]
            self.say(f"       {fact}, which the vocabulary has for {', '.join(have[fact].tools or [])}, for the calls of "
                     f"{', '.join(more)} as well:")
            for line in _fact_lines(fact, binding, examples)[1:]:
                self.say(f"       {line}")
            if self.person.choose("       Extend it to those calls?", "yn", "y") == "y":
                kept[fact] = binding
        for fact, binding in new.items():
            for line in _fact_lines(fact, binding, examples):
                self.say(f"       {line}")
            if self.person.choose("       Keep this fact?", "yn", "y") == "y":
                kept[fact] = binding
        if not kept:
            raise ValueError("No fact kept: the clause stays open")
        grown = Bindings(facts={**have, **kept})
        domain_from_tools(written["name"], written["tool_schemas"], grown, grows=True)
        self._vocabulary(written["name"], written["tool_schemas"], grown)
        self.record["facts"].update({fact: "keep" for fact in kept})
        self.record.setdefault("added_facts", {}).update({fact: item["clause_id"] for fact in kept})
        _save(self.out, self.record)
        with use_domain(domain):
            (bundle / VOCABULARY_FILE).write_text(json.dumps(vocabulary(), indent=1) + "\n", encoding="utf-8")
        self.say(f"       Added {', '.join(kept)} to {path}")
        return kept

    def _settled(self, result: Mapping[str, Any]) -> None:
        self.say(f"       {result['clause_id']}: {result['outcome']}"
                 + (f"; released {', '.join(result['released_tools'])}" if result["released_tools"] else ""))
        for rule in result["rules"]:
            self.say(f"       {rule['kind']} for {', '.join(rule['tools'])} when {rule['when']}"
                     + (f", requires {rule['requirement']}" if rule.get("requirement") else ""))

    def cases(self, domain: str, bindings: Bindings | None, examples: list[dict[str, Any]], by: str | None) -> None:
        if "cases" in self.done:
            return
        from .cases import load_bundle, sign_cases, write_cases
        path, sheet = self.out / "cases.json", self.out / "cases.md"
        summary = write_cases(load_bundle(domain, self.out / "bundle", bindings), path, examples or None, sheet=sheet)
        data = _read_json(path, "the cases")
        self.heading(5, f"Cases: {summary['cases']} calls that show what each rule decides, in {sheet} (to read) "
                        f"and {path}")
        per_tool: dict[str, Counter[str]] = {}
        for case in data["cases"]:
            per_tool.setdefault(case["tool"], Counter())[case["decision"]["kind"]] += 1
        width = max(map(len, per_tool), default=0)
        for tool, counts in per_tool.items():
            self.say(f"   {tool:{width}s}  " + ", ".join(f"{counts[kind]} {kind}" for kind in KINDS if counts[kind]))
        mine = [case for case in data["cases"] if case.get("arguments") is not None]
        if mine:
            self.say("   Your example calls:")
            for case in mine:
                self.say(f"   - {case['line']}")
        self.say(f"   Where a decision is not what the policy says, record what it says before you sign: `policyguard "
                 f"cases-sign --cases {path} --by NAME --case ID --expect KIND --why \"...\"` ({sheet.name} lists the ids).")
        if self.person.yes:
            signer = by or ""
        else:
            signer = self.person.text(f"   Read {sheet}. To sign the cases as reviewed, your name (empty: leave them "
                                      "unsigned):", default=by, required=False)
        if signer:
            signed = sign_cases(path, signer)
            self.say(f"   Signed {signed['signed']} case(s) as {signer}: `policyguard check` decides them again after "
                     "every compile.")
        else:
            self.say(f"   Left unsigned: sign them with `policyguard cases-sign --cases {path} --by NAME`.")
        self.finish("cases", {"cases": summary["cases"], "decisions": summary["decisions"], "signed_by": signer or None})


# ---- how to run it -------------------------------------------------------------------------------------------------


def _example_call(schemas: Sequence[Mapping[str, Any]], examples: Sequence[Mapping[str, Any]]) -> tuple[str, dict[str, Any]]:
    if examples:
        return examples[0]["tool"], dict(examples[0].get("arguments") or {})
    spec = schemas[0].get("function", schemas[0])
    properties = (spec.get("parameters") or {}).get("properties") or {}
    return spec["name"], {argument: "..." for argument in list(properties)[:3]}


def _session(session: Any, examples: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    for call in examples:
        if isinstance(call.get("session"), dict) and call["session"]:
            return dict(call["session"])
    return {field: f"<{field}>" for field in session} if isinstance(session, dict) else {}


def usage(prefix: str, inputs: Mapping[str, Any], schemas: Sequence[Mapping[str, Any]], session: Any,
          examples: Sequence[Mapping[str, Any]]) -> list[tuple[str, str, list[str], str | None]]:
    """How to run the gate of the folder, as (title, language, lines of code, note): the HTTP gate, the MCP proxy and
    the Python lines, with paths that start with `prefix`."""
    vocabulary, bundle, log = (f"{prefix}vocabulary.json", f"{prefix}bundle", f"{prefix}guard-log.sqlite3")
    state = inputs.get("state_schema") is not None
    with_state = " --state-file STATE.json" if state else ""
    facts = _session(session, examples)
    with_session = f" --session {shlex.quote(json.dumps(facts, ensure_ascii=False))}" if facts else ""
    server = inputs["tools"].get("mcp") or "<the command that starts your MCP server>"
    tool, arguments = _example_call(schemas, examples)
    where = (" STATE.json is the host's records as the state schema describes them, read again when it changes; "
             "--state module:function names a function that returns them instead.") if state else ""
    return [
        ("HTTP gate, for an agent in any language", "bash",
         [f"policyguard gate --domain-file {vocabulary} --draft {bundle}{with_state} --log {log}"],
         'Then POST /decide {"conversation", "tool", "arguments"} for each call the agent proposes, and POST '
         '/executed {"decision_id"} once an allowed call ran.' + where),
        ("MCP proxy, in front of the MCP server the agent uses", "bash",
         [f"policyguard mcp-proxy --domain-file {vocabulary} --draft {bundle}{with_state}{with_session} --log {log} "
          f"-- {server}"],
         "Put this command where the agent's MCP client starts the server."),
        ("Python, in the agent's own loop", "python",
         ["from policyguard import Conversation, Guard", "",
          f"guard = Guard.from_files({vocabulary!r}, {bundle!r}, log={log!r})",
          f"conversation = Conversation({facts!r})",
          f"decision = guard.decide_call({tool!r}, {arguments!r},{' state=state,' if state else ''} session=conversation)",
          'if decision["kind"] == "ALLOW":',
          f"    ...  # run {tool}",
          "    guard.executed(decision, conversation)",
          "else:",
          "    reply_to_agent(guard.feedback(decision))  # names the rule and quotes the policy sentence"],
         "`state` is the host's records, as for the gate." if state else None)]


def _files(out: Path, record: Mapping[str, Any], schemas: Sequence[Mapping[str, Any]], session: Any,
           examples: Sequence[Mapping[str, Any]], write: Sequence[str] = FILES) -> None:
    """Write those of README.md and run.sh that `write` names."""
    inputs = record["inputs"]
    policy = Path(_relative(str(_located(inputs["policy"]["path"], out)), out)).as_posix()  # as a shell writes it
    config = ((inputs["config"].get("provider")
               or Path(_relative(str(_config_path(inputs["config"], out)), out)).as_posix())
              if inputs.get("config") else "MODEL.json")
    held = _read_json(out / "bundle" / "open_clauses.json", "the bundle's open clauses")
    signed = record["done"]["cases"]["signed_by"]
    mcp = inputs["tools"].get("mcp")
    script = ["#!/bin/sh",
              f"# The policy gate of this folder, made by policyguard init from {policy}.",
              *(["# The MCP proxy in front of the server: point the MCP client at this script instead of the server.",
                 "# Give the host's state with --state-file FILE, the session facts with --session JSON."] if mcp else
                ["# Serve it over HTTP: ./run.sh [--state-file STATE.json] [--port 8700] [--shadow]"]),
              'here=$(dirname "$0")',
              ("exec policyguard mcp-proxy --domain-file \"$here/vocabulary.json\" --draft \"$here/bundle\" "
               f"--log \"$here/guard-log.sqlite3\" \"$@\" -- {mcp}") if mcp else
              ("exec policyguard gate --domain-file \"$here/vocabulary.json\" --draft \"$here/bundle\" "
               "--log \"$here/guard-log.sqlite3\" \"$@\"")]
    if "run.sh" in write:
        (out / "run.sh").write_text("\n".join(script) + "\n", encoding="utf-8")
        (out / "run.sh").chmod(0o755)
    readme = [f"# Policy gate: {record['name']}", "",
              f"Made by `policyguard init` from `{policy}`. Run the commands below from this folder.", "",
              "| File | What it holds |", "|---|---|",
              "| `vocabulary.json` | The tool schemas and the facts read from your state and session: `--domain-file` |",
              "| `bundle/` | The compiled rules: `--draft`. `bundle/open_clauses.json` lists what still goes to a person |",
              "| `cases.json`, `cases.md` | The calls that show what each rule decides, "
              + (f"signed by {signed}" if signed else "not signed yet") + " |",
              "| `run.sh` | " + ("The MCP proxy in front of your server" if mcp else "The HTTP gate") + " |",
              "| `init.json` | What `policyguard init` did and what was decided |", "",
              "## Run the gate", "",
              "`./run.sh` starts " + ("the MCP proxy in front of the server" if mcp else "the HTTP gate") + " with these "
              "files and passes on the options given after it" + (" (`--state-file STATE.json`)." if inputs.get(
                  "state_schema") else "."), ""]
    for title, language, code, note in usage("", inputs, schemas, session, examples):
        readme += [f"### {title}", "", f"```{language}", *code, "```", "", *([note, ""] if note else [])]
    if held:
        readme += ["## Open items", "",
                   "Until each is answered, the calls it holds go to a person:", "",
                   *(f"- `{item['clause_id']}` ({', '.join(item['tools'])}): {item['question']}" for item in held), "",
                   "```bash", "policyguard resolve --domain-file vocabulary.json --draft bundle --clause ID \\",
                   f'    --config {config} --answer "..."   # or --dismiss, or --allow --sentence "..." / --refuse',
                   "```", ""]
    if not signed:
        readme += ["## Sign the cases", "", "Read `cases.md`, then:", "", "```bash",
                   "policyguard cases-sign --cases cases.json --by NAME", "```", ""]
    readme += ["## When the policy changes", "", "```bash",
               f"policyguard compile --source {policy} --document-id {record['name']} --config {config} \\",
               f"    --database runs/compile-next.sqlite3 --samples {record['samples']} --domain-file vocabulary.json "
               "--previous bundle \\",
               "    --cases cases.json --output bundle-2", "```", "",
               "Only the sentences that changed are compiled again, and the signed cases are decided against the new "
               "bundle: the command exits non-zero when one is decided otherwise.", ""]
    if "README.md" in write:
        (out / "README.md").write_text("\n".join(readme), encoding="utf-8")


# ---- the command ---------------------------------------------------------------------------------------------------


def run_init(out: str | Path, policy: str | Path | None = None, tools: str | Path | None = None, mcp: str | None = None,
             config: str | Path | None = None, state_schema: str | Path | None = None, session: str | Path | None = None,
             examples: str | Path | None = None, samples: int | None = None, name: str | None = None, yes: bool = False,
             by: str | None = None, transport: Any = None, say: Callable[[str], None] | None = None,
             progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Go through the steps of `policyguard init` that are not done yet in the folder `out` and return its record.

    `transport` stands in for the model the provider config names (tests); `say` receives every line meant for the
    person (default: printed), `progress` every line of the compile (default: stderr, with the seconds since it
    began). Raises `Stopped` when the person's answers end; what was decided until then is saved."""
    out = Path(out)
    speak: Callable[[str], None] = say or _print
    record = _load(out)
    paths = _inputs(out, record, {"policy": _path(policy), "tools": _path(tools), "state_schema": _path(state_schema),
                                  "session": _path(session), "examples": _path(examples)}, mcp)
    done = record["done"]
    for key, option in (("policy", "--policy policy.md"), ("tools", "--tools tools.json or --mcp \"<command>\"")):
        if paths[key] is None:
            raise ValueError(f"Give {option}")
    if name is not None and record.get("name") not in (None, name) and "vocabulary" in done:
        raise ValueError(f"{out} holds the vocabulary {record['name']!r}: give that --name, or a new --out folder")
    record["name"] = record.get("name") if "vocabulary" in done else _name(out, name)
    if config is not None:
        found = provider_file(config).resolve()
        record["inputs"]["config"] = ({"provider": found.stem} if found.parent == PROVIDERS.resolve() else
                                      {"path": _relative(str(found), out)})
    config_path = _config_path(record["inputs"].get("config"), out)
    needs_model = "facts" not in done or "compile" not in done
    if needs_model and config_path is None:
        raise ValueError("Give --config: the provider file that names the model, or the name of one that ships with "
                         f"PolicyGuard ({', '.join(shipped_providers())})")
    settings = (_config(config_path, key=needs_model and transport is None)
                if config_path is not None and (needs_model or config_path.exists()) else None)
    if "compile" not in done and samples is not None:
        record["samples"] = samples
    record.setdefault("samples", SAMPLES)
    if type(record["samples"]) is not int or not 1 <= record["samples"] <= 9:
        raise ValueError("--samples is between 1 and 9")
    if yes and not by and "cases" not in done:
        raise ValueError("--yes signs the cases as --by: give the name of the person who signs")
    policy_bytes = Path(paths["policy"]["path"]).read_bytes()
    state_data = _read_json(Path(paths["state_schema"]["path"]), "a description of the host's state") \
        if paths["state_schema"] else None
    session_data = _read_json(Path(paths["session"]["path"]), "a JSON object: session field to its meaning") \
        if paths["session"] else None
    out.mkdir(parents=True, exist_ok=True)
    _save(out, record)
    if done:
        speak(f"Going on in {out}: {', '.join(step for step in STEPS if step in done)} done.")
    steps = _Init(out, record, _Person(yes, speak), speak, transport, settings)
    try:
        schemas = steps.vocabulary(paths["tools"], record["name"])
        names = [tool.get("function", tool)["name"] for tool in schemas]
        calls = _examples(paths["examples"], names)
        steps.facts(record["name"], schemas, policy_bytes.decode("utf-8"), state_data, session_data, calls,
                    record["samples"])
        domain, bindings = load_vocabulary(out / "vocabulary.json")
        if progress is None:
            from .compile import stderr_progress
            progress = stderr_progress()
        steps.compile(domain, policy_bytes, record["samples"], progress)
        steps.open_items(domain, {"schemas": schemas, "state": state_data, "session": session_data, "examples": calls,
                                  "policy": policy_bytes.decode("utf-8")})
        domain, bindings = load_vocabulary(out / "vocabulary.json")  # with any fact a person added to settle a clause
        steps.cases(domain, bindings, calls, by)
    except KeyboardInterrupt:
        raise Stopped("interrupted") from None
    missing = list(FILES) if "files" not in done else [name for name in FILES if not (out / name).exists()]
    if missing:
        _files(out, record, schemas, session_data, calls, missing)
        steps.finish("files", list(FILES))
    held = _read_json(out / "bundle" / "open_clauses.json", "the bundle's open clauses")
    speak(f"\n6. Your gate is ready in {out} ({out / 'README.md'} says the same).")
    for title, _, code, note in usage(f"{out}{os.sep}", record["inputs"], schemas, session_data, calls):
        speak(f"   {title}:")
        for line in code:
            speak(f"       {line}".rstrip())
        if note:
            speak(f"   {note}")
    if held:
        speak(f"   Still held for a person: {', '.join(item['clause_id'] for item in held)}; answer each with "
              f"`policyguard resolve --domain-file {out / 'vocabulary.json'} --draft {out / 'bundle'} --clause ID ...`")
    return record


def _path(value: str | Path | None) -> Path | None:
    return None if value is None else Path(value)


def _command(args: argparse.Namespace, domain: Any) -> None:
    try:
        run_init(args.out, args.policy, args.tools, args.mcp, args.config, args.state_schema, args.session,
                 args.examples, args.samples, args.name, args.yes, args.by)
    except Stopped as stop:
        sys.stderr.write(f"\nStopped ({stop}). What is done is saved in {args.out}: run the same command again to go on "
                         "where it stopped.\n")
        raise SystemExit(1) from None


def add_commands(commands: Any, with_vocabulary: Any) -> dict[str, Any]:
    """`policyguard init`: {command name: handler(args, domain)}."""
    init = commands.add_parser("init", help="From a policy and your agent's tools to a running gate, step by step; "
                                            "run it again to go on where it stopped",
                               description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    init.add_argument("--policy", type=Path, help="The policy document")
    tools = init.add_mutually_exclusive_group()
    tools.add_argument("--tools", type=Path, help="JSON list of the agent's function-calling tool schemas (a "
                                                  "vocabulary file's tool_schemas do too)")
    tools.add_argument("--mcp", metavar="COMMAND", help="The command that starts the MCP server the agent uses, in "
                                                         "quotes: its tools are the agent's tools")
    init.add_argument("--config", help="Provider config naming the model: a JSON file, or the name of one that ships "
                                       f"with PolicyGuard ({', '.join(shipped_providers())})")
    init.add_argument("--state-schema", type=Path, help="JSON description of the host's state the facts are read from")
    init.add_argument("--session", type=Path, help="JSON object: session field name to its meaning")
    init.add_argument("--examples", type=Path, help="JSON list of real calls {tool, arguments, state, session}: the "
                                                    "drafted facts are checked on them, and they join the cases")
    init.add_argument("--out", type=Path, required=True, help="The folder for everything init makes")
    init.add_argument("--samples", type=int, help=f"Drafts of the facts, every fact found kept, and compiles that "
                      f"settle each other (default {SAMPLES})")
    init.add_argument("--name", help="The vocabulary's name (default: the folder's name)")
    init.add_argument("--yes", action="store_true", help="Ask nothing: keep every fact that passes the checks, leave "
                                                         "open items held, sign the cases as --by")
    init.add_argument("--by", help="Who signs the cases (needed with --yes)")
    return {"init": _command}
