"""PolicyGuard: a gate that enforces a written policy on every tool call of an AI agent.

Start with `policyguard init`: from a policy and your agent's tools to a running gate, one step at a time."""

import argparse
import importlib
import json
import subprocess
from pathlib import Path

from .facts import load_vocabulary
from .models import use_domain
from .paths import provider_file, shipped_providers
from .transport import ProviderRefusal, call_limits


def load_domain(path):
    """Register the vocabulary in a JSON file (see `facts.load_vocabulary`) and return its name. The bindings of a
    vocabulary made from tool schemas are kept in BINDINGS[name], to compute the facts of a call."""
    name, bindings = load_vocabulary(path)
    if bindings is not None:
        BINDINGS[name] = bindings
    return name


BINDINGS: dict = {}
# Modules that bring their own commands: `add_commands(commands, with_vocabulary)` adds the subparsers (calling
# `with_vocabulary(parser)` on one that takes --domain / --domain-file) and returns {command name: handler}. A handler
# gets (args, domain) and returns what the command prints as JSON, or None when it printed for itself.
COMMAND_MODULES = ("journal", "queue", "cases", "release", "adapters.commands")
CONFIG_HELP = ("The provider config naming the model: a JSON file, or the name of one that ships with PolicyGuard "
               f"({', '.join(shipped_providers())})")
# The order of the commands in `policyguard --help`; a command not named here comes after them. `policyguard lab`
# (the research and demonstration commands) is not listed.
SHOWN = ("init", "compile", "draft-facts", "lint", "resolve", "cases", "cases-sign", "check", "release-check",
         "diff", "decide", "gate",
         "mcp-proxy", "mcp-tools", "queue", "report", "install-opa")


def _read_config(given):
    """The provider config `--config` names: a JSON file, or the name of one that ships with PolicyGuard."""
    path = provider_file(given)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not JSON ({error}): a provider config such as nvidia-nemotron") from None


def _provider(config):
    from .transport import HttpTransport
    return HttpTransport(config["base_url"], config["model"], config["rates"],
                         key_env=config.get("key_env", "POLICYGUARD_API_KEY"),
                         path=config.get("path", "/chat/completions"), timeout=config.get("timeout", 60.0),
                         extra_body=config.get("extra_body"), structured=config.get("structured"))


def main():
    parser = argparse.ArgumentParser(prog="policyguard", description=__doc__,
                                     epilog="Research and demonstration commands: policyguard lab --help")
    commands = parser.add_subparsers(dest="command", required=True, metavar="<command>")
    commands.add_parser("install-opa", help="Download the pinned, checksum-verified OPA binary")
    compiling = commands.add_parser("compile", help="Compile a policy document into a reviewable rule bundle (live model)")
    for name in ("source", "document-id", "database", "output"):
        compiling.add_argument(f"--{name}", required=True)
    compiling.add_argument("--config", required=True, help=CONFIG_HELP)
    compiling.add_argument("--samples", type=int, default=1,
                           help="Compile this many times and deliver the draft that agrees most with the others")
    compiling.add_argument("--previous", type=Path,
                           help="An earlier bundle of this document: compile only the sentences that changed since")
    compiling.add_argument("--cases", type=Path,
                           help="Signed cases (policyguard cases): check the new bundle against them, exit 1 if one differs")
    compiling.add_argument("--transcripts", type=Path,
                           help="Folder for one file per model call: what was sent, the reasoning and the answer")
    linting = commands.add_parser("lint", help="Static analysis of a draft: defects shown without a model or a test")
    linting.add_argument("--draft", type=Path, required=True, help="A recorded draft file, or a compiled bundle folder")
    linting.add_argument("--policy", type=Path, help="The policy document a recorded draft file quotes")
    drafting = commands.add_parser("draft-facts", help="Have a model draft fact bindings, keep those that pass checks")
    drafting.add_argument("--tools", type=Path, required=True, help="JSON list of function-calling tool schemas")
    drafting.add_argument("--state-schema", type=Path, required=True, help="JSON description of the host's state")
    drafting.add_argument("--session", type=Path, help="JSON object: session field name to its meaning")
    wanted = drafting.add_mutually_exclusive_group(required=True)
    wanted.add_argument("--vocabulary", type=Path, help="JSON object {fact: [type, meaning]} to bind")
    wanted.add_argument("--policy", type=Path, help="Policy text to propose facts for")
    drafting.add_argument("--examples", type=Path, help="JSON list of real calls {tool, arguments, state, session}")
    drafting.add_argument("--config", required=True, help=CONFIG_HELP)
    drafting.add_argument("--samples", type=int, default=1,
                          help="Draft this many times, as many at once as the config's concurrency: with --vocabulary "
                               "(and --examples) keep, per fact, the binding the drafts agree on; with --policy keep "
                               "every fact a draft found that passes the checks")
    drafting.add_argument("--name", help="Write the whole vocabulary file under this name (the tool schemas and the "
                                         "bindings), ready for --domain-file and Guard.from_files")
    drafting.add_argument("--output", type=Path, required=True)
    deciding = commands.add_parser("decide", help="Decide one tool call against a draft")
    deciding.add_argument("--draft", type=Path, required=True, help="A recorded draft file, or a compiled bundle folder")
    deciding.add_argument("--policy", type=Path, help="The policy document a recorded draft file quotes")
    deciding.add_argument("--tool", required=True)
    given = deciding.add_mutually_exclusive_group(required=True)
    given.add_argument("--facts", type=Path, help="JSON object of trusted facts")
    given.add_argument("--arguments", type=Path, help="JSON arguments of the call: the domain's bindings compute the facts")
    deciding.add_argument("--state", type=Path, help="With --arguments: JSON state the bindings read")
    deciding.add_argument("--session", type=Path, help="With --arguments: JSON session values the bindings read")
    deciding.add_argument("--opa", type=Path, help="The OPA binary (default: the installed one)")
    deciding.add_argument("--engine", choices=["auto", "opa", "python"], default="auto",
                          help="What evaluates the rules: OPA, this process, or OPA when it is installed (default)")
    deciding.add_argument("--log", type=Path, help="The guard's log: the decision is kept in it, and facts about "
                                                   "earlier calls are counted from it")
    resolving = commands.add_parser("resolve", help="Record a person's answer to an open clause of a compiled bundle")
    resolving.add_argument("--draft", type=Path, required=True, help="The compiled bundle folder")
    resolving.add_argument("--clause", required=True, help="The open clause, as open_clauses.json names it")
    answered = resolving.add_mutually_exclusive_group(required=True)
    answered.add_argument("--dismiss", action="store_true", help="The sentence restricts no call the gate decides")
    answered.add_argument("--rules", type=Path, help="JSON list of the clause's rules: {kind, tools, when, requirement}")
    answered.add_argument("--answer", help="The answer to the clause's question in plain words; a model writes its rules")
    answered.add_argument("--allow", action="store_true",
                          help="For a tool the policy never speaks about: permit every call of it (with --sentence)")
    answered.add_argument("--refuse", action="store_true",
                          help="For a tool the policy never speaks about: keep it refused, so its calls are blocked")
    resolving.add_argument("--sentence", help="For a tool the policy never speaks about: the policy sentence, word for "
                                              "word, that its permission rests on")
    resolving.add_argument("--config", help="With --answer: " + CONFIG_HELP)
    resolving.add_argument("--why", help="The reason; it stays with the clause and in review_log.json")
    def with_vocabulary(command):
        vocabulary = command.add_mutually_exclusive_group()
        vocabulary.add_argument("--domain", default="refund", help="A built-in domain (default: refund)")
        vocabulary.add_argument("--domain-file", type=Path, help="JSON vocabulary of your own to register and use")

    for command in (compiling, deciding, linting, resolving):
        with_vocabulary(command)
    handlers = {}
    for module in ("init", *COMMAND_MODULES, "lab"):  # each adds its own commands and returns {command: handler}
        handlers.update(importlib.import_module(f"{__package__}.{module}").add_commands(commands, with_vocabulary))
    commands._choices_actions.sort(key=lambda shown: SHOWN.index(shown.dest) if shown.dest in SHOWN else len(SHOWN))
    args = parser.parse_args()
    try:
        domain = load_domain(args.domain_file) if getattr(args, "domain_file", None) else getattr(args, "domain", None)
        if args.command in handlers:
            output = handlers[args.command](args, domain)
            if output is None:  # the command printed for itself, or ran until it was stopped
                return
        elif args.command == "install-opa":
            from .opa_install import VERSION, install
            output = {"opa": VERSION, "path": str(install()), "sha256": "verified"}
        elif args.command == "compile":
            from .compile import compile_policy, stderr_progress
            output = compile_policy(Path(args.source).read_bytes(), args.document_id,
                                    _read_config(args.config),
                                    Path(args.database), Path(args.output), domain=domain, samples=args.samples,
                                    transcripts=args.transcripts, previous=args.previous, progress=stderr_progress())
            if args.cases:
                from .cases import check_bundle
                output["cases"] = check_bundle(domain, args.output, args.cases, BINDINGS.get(domain))
                if not output["cases"]["ok"]:
                    print(json.dumps(output, indent=2, ensure_ascii=False))
                    parser.exit(1, "the bundle decides signed cases otherwise than signed: see \"cases\"\n")
        elif args.command == "lint":
            from .analysis import analyse
            from .guard import Guard
            if not args.draft.is_dir() and args.policy is None:
                raise ValueError("--policy is required with a draft file")
            guard = (Guard.from_bundle(domain, args.draft, server=False) if args.draft.is_dir()
                     else Guard.load(domain, args.draft, args.policy, server=False))
            with use_domain(domain):
                found = analyse(guard.draft, guard.source)
            output = {"errors": sum(finding.severity == "error" for finding in found),
                      "warnings": sum(finding.severity == "warning" for finding in found),
                      "findings": [{"severity": f.severity, "code": f.code, "subject": f.subject, "message": f.message}
                                   for f in found]}
        elif args.command == "resolve":
            from .resolve import resolve_clause
            if not args.draft.is_dir():
                raise ValueError("--draft is the bundle folder `policyguard compile` wrote")
            if (args.answer is None) != (args.config is None):
                raise ValueError("--answer and --config go together: the model in --config writes the rules for the answer")
            config = _read_config(args.config) if args.config else {}
            output = resolve_clause(domain, args.draft, args.clause, args.why, dismiss=args.dismiss,
                                    rules=json.loads(args.rules.read_text(encoding="utf-8")) if args.rules else None,
                                    answer=args.answer, transport=_provider(config) if args.config else None,
                                    max_tokens=config.get("max_output_tokens", 16000), allow=args.allow,
                                    refuse=args.refuse, sentence=args.sentence)
        elif args.command == "draft-facts":
            from .fact_authoring import draft_bindings
            read = lambda path: json.loads(Path(path).read_text(encoding="utf-8"))
            config = _read_config(args.config)
            transport = _provider(config)
            examples = read(args.examples) if args.examples else None
            bindings, report = draft_bindings(
                transport, read(args.tools), read(args.state_schema), read(args.session) if args.session else {},
                vocabulary={fact: tuple(described) for fact, described in read(args.vocabulary).items()} if args.vocabulary else None,
                policy=args.policy.read_text(encoding="utf-8") if args.policy else None,
                examples=(lambda: examples) if examples else None, max_tokens=config.get("max_output_tokens", 8000),
                samples=args.samples, concurrency=call_limits(config)[1])
            if bindings is not None:
                written = bindings.model_dump(mode="json", by_alias=True, exclude_defaults=True)
                if args.name:
                    written = {"name": args.name, "tool_schemas": read(args.tools), "bindings": written}
                args.output.write_text(json.dumps(written, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            output = {**report, "prerequisites": bindings.prerequisites() if bindings is not None else [],
                      "output": str(args.output) if bindings is not None else None}
        elif args.command == "decide":
            from .guard import Guard
            from .journal import reads_history
            if args.arguments and domain not in BINDINGS:
                raise ValueError("--arguments needs a --domain-file with tool_schemas, whose bindings compute the facts")
            options = {"server": False, "engine": args.engine, "log": args.log,
                       "bindings": BINDINGS[domain] if args.arguments else None}
            if reads_history(options["bindings"]) and args.log is None:
                raise ValueError(f"The facts {', '.join(reads_history(options['bindings']))} count earlier calls: "
                                 "give --log, the file the guard keeps its decisions in")
            if args.draft.is_dir():
                guard = Guard.from_bundle(domain, args.draft, args.opa, **options)
            elif args.policy is None:
                raise ValueError("--policy is required with a draft file")
            else:
                guard = Guard.load(domain, args.draft, args.policy, args.opa, **options)
            read = lambda path: json.loads(path.read_text(encoding="utf-8")) if path else None
            if args.facts:
                decision = guard.decide(args.tool, read(args.facts))
            else:
                decision = guard.decide_call(args.tool, read(args.arguments), read(args.state), read(args.session))
            output = {**decision, "feedback": None if decision["kind"] == "ALLOW" else guard.feedback(decision)}
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError, ProviderRefusal) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
