"""PolicyGuard command line: install OPA, compile a policy, decide a call, run the demo application."""

import argparse
import importlib
import json
import subprocess
import sys
import time
from pathlib import Path

from .agents import load_agents, prepare, prepare_authoring, validate_output
from .facts import load_vocabulary
from .models import PolicyDraft, SourceDocument, TOOL_MODELS, use_domain
from .paths import OPA, POLICIES
from .transport import ProviderRefusal


def demo():
    source = SourceDocument.from_bytes("refund-demo", (
        b"A refund making cumulative refunds for the case exceed EUR 500 requires "
        b"manager approval for that exact operation."
    ))
    compiler = prepare_authoring("compiler", source)
    challenger = prepare_authoring("challenger", source)
    return {
        "mode": "OFFLINE_CONTRACT_DEMO", "model_calls": 0, "effects": 0,
        "source_sha256": source.sha256,
        "compiler_packet_sha256": compiler["packet_sha256"],
        "challenger_packet_sha256": challenger["packet_sha256"],
        "challenger_context_fields": sorted(challenger["context"]),
        "next_gate": "An explicit live-run budget decision with a rotated credential supplied through the environment; "
                     "no provider is verified and cost remains unpriced",
    }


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
COMMAND_MODULES = ("journal", "queue", "cases", "adapters.commands")


def _provider(config):
    from .transport import HttpTransport
    return HttpTransport(config["base_url"], config["model"], config["rates"],
                         key_env=config.get("key_env", "POLICYGUARD_API_KEY"),
                         path=config.get("path", "/chat/completions"), timeout=config.get("timeout", 60.0),
                         extra_body=config.get("extra_body"), structured=config.get("structured"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install-opa", help="Download the pinned, checksum-verified OPA binary")
    compiling = commands.add_parser("compile", help="Compile a policy document into a reviewable rule bundle (live model)")
    for name in ("source", "document-id", "config", "database", "output"):
        compiling.add_argument(f"--{name}", required=True)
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
    drafting.add_argument("--config", type=Path, required=True, help="Provider config, as for compile")
    drafting.add_argument("--samples", type=int, default=1,
                          help="Draft this many times and keep, per fact, the binding the drafts agree on "
                               "(needs --vocabulary and --examples)")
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
    resolving.add_argument("--config", type=Path, help="With --answer: provider config, as for compile")
    resolving.add_argument("--why", help="The reason; it stays with the clause and in review_log.json")
    def with_vocabulary(command):
        vocabulary = command.add_mutually_exclusive_group()
        vocabulary.add_argument("--domain", default="refund", help="A built-in domain (default: refund)")
        vocabulary.add_argument("--domain-file", type=Path, help="JSON vocabulary of your own to register and use")

    for command in (compiling, deciding, linting, resolving):
        with_vocabulary(command)
    handlers = {}
    for module in COMMAND_MODULES:  # each adds its own commands and returns {command: handler(args, domain)}
        handlers.update(importlib.import_module(f"{__package__}.{module}").add_commands(commands, with_vocabulary))
    commands.add_parser("agents", help="List actual agent/tool contracts")
    commands.add_parser("demo", help="Prepare offline compiler/challenger packets")
    authoring = commands.add_parser("authoring", help="Manage durable offline authoring attempts; no provider calls")
    authoring.add_argument("operation", choices=["create", "reserve", "complete", "interrupt", "inspect"])
    authoring.add_argument("--database", type=Path, required=True)
    authoring.add_argument("--input", type=Path, required=True, help="JSON keyword arguments for the selected operation")
    refund = commands.add_parser("refund-demo", help="Run scripted local refunds against real OPA")
    refund.add_argument("--opa", type=Path, default=OPA)
    serve = commands.add_parser("serve", help="Run the synthetic web demo on loopback with a fresh database")
    serve.add_argument("--database", type=Path, required=True, help="Must not exist yet")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--opa", type=Path, default=refund.get_default("opa"))
    serve.add_argument("--agent-config", type=Path, help="Live support agent config; omit for no agent")
    serve.add_argument("--scripted-agent", action="store_true",
                       help="Fixed offline support-agent script (EUR 400, then EUR 300), labelled SCRIPTED")
    for name in ("lower", "check-ir"):
        command = commands.add_parser(name, help="Lower validated IR" if name == "lower" else "Compare IR and real OPA decisions")
        command.add_argument("--draft", type=Path, required=True)
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--document-id", default="supportops-v1")
        if name == "lower":
            command.add_argument("--output", type=Path, required=True)
        else:
            command.add_argument("--facts", type=Path, required=True)
            command.add_argument("--tool", choices=list(TOOL_MODELS), required=True)
            command.add_argument("--opa", type=Path, default=OPA)
    packet = commands.add_parser("prepare", help="Print an offline invocation packet")
    packet.add_argument("agent", choices=list(load_agents()))
    inputs = packet.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path, help="Strict JSON input contract")
    inputs.add_argument("--source", type=Path, help="UTF-8 source for compiler/challenger")
    packet.add_argument("--document-id", default="supportops-v1")
    validate = commands.add_parser("validate-output", help="Validate an artifact without activation")
    validate.add_argument("agent", choices=list(load_agents()))
    validate.add_argument("--input", type=Path, required=True)
    validate.add_argument("--source", type=Path)
    validate.add_argument("--document-id", default="supportops-v1")
    args = parser.parse_args()
    try:
        domain = load_domain(args.domain_file) if getattr(args, "domain_file", None) else getattr(args, "domain", None)
        if args.command in handlers:
            output = handlers[args.command](args, domain)
            if output is None:  # the command printed for itself, or ran until it was stopped
                return
        elif args.command == "agents":
            output = [spec.model_dump(exclude={"instructions"}) for spec in load_agents().values()]
        elif args.command == "install-opa":
            from .opa_install import VERSION, install
            output = {"opa": VERSION, "path": str(install()), "sha256": "verified"}
        elif args.command == "compile":
            from .compile import compile_policy
            began = time.monotonic()
            output = compile_policy(Path(args.source).read_bytes(), args.document_id,
                                    json.loads(Path(args.config).read_text(encoding="utf-8")),
                                    Path(args.database), Path(args.output), domain=domain, samples=args.samples,
                                    transcripts=args.transcripts, previous=args.previous,
                                    progress=lambda line: sys.stderr.write(  # one write: calls report from threads
                                        f"[{round(time.monotonic() - began):5d} s] {line}\n") and sys.stderr.flush())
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
            config = json.loads(args.config.read_text(encoding="utf-8")) if args.config else {}
            output = resolve_clause(domain, args.draft, args.clause, args.why, dismiss=args.dismiss,
                                    rules=json.loads(args.rules.read_text(encoding="utf-8")) if args.rules else None,
                                    answer=args.answer, transport=_provider(config) if args.config else None,
                                    max_tokens=config.get("max_output_tokens", 16000), allow=args.allow,
                                    refuse=args.refuse, sentence=args.sentence)
        elif args.command == "draft-facts":
            from .fact_authoring import draft_bindings
            read = lambda path: json.loads(Path(path).read_text(encoding="utf-8"))
            config = read(args.config)
            transport = _provider(config)
            examples = read(args.examples) if args.examples else None
            bindings, report = draft_bindings(
                transport, read(args.tools), read(args.state_schema), read(args.session) if args.session else {},
                vocabulary={fact: tuple(described) for fact, described in read(args.vocabulary).items()} if args.vocabulary else None,
                policy=args.policy.read_text(encoding="utf-8") if args.policy else None,
                examples=(lambda: examples) if examples else None, max_tokens=config.get("max_output_tokens", 8000),
                samples=args.samples)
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
        elif args.command == "demo":
            output = demo()
        elif args.command == "authoring":
            from .authoring import AuthoringRuns
            runs = AuthoringRuns(args.database)
            request = json.loads(args.input.read_text(encoding="utf-8"))
            output = getattr(runs, args.operation)(**request)
        elif args.command == "refund-demo":
            from .demo import refund_demo
            output = refund_demo(args.opa)
        elif args.command == "serve":
            try:
                import uvicorn
                from .web.app import demo_app
            except ImportError as exc:
                parser.exit(2, f"serve needs the web extra ({exc.name} is missing): install policyguard[web]\n")
            if args.database.exists():
                raise ValueError("serve needs a fresh --database path")
            args.database.parent.mkdir(parents=True, exist_ok=True)
            transport, options = None, None
            if args.agent_config:
                from .agent_loop import agent_from_config
                transport, options = agent_from_config(json.loads(args.agent_config.read_text(encoding="utf-8")))
            elif args.scripted_agent:
                from .agent_loop import ScriptedTransport, refund_demo_script
                transport = ScriptedTransport(refund_demo_script())
                options = {"reservation_microusd": 10, "max_output_tokens": 500, "cap_microusd": 10_000}
            policy_text = (POLICIES / "supportops" / "v1" / "policy.md").read_text(encoding="utf-8")
            app, passwords = demo_app(args.database, args.opa, transport, policy_text, options)
            print("Demo accounts: " + ", ".join(f"{a}={p}" for a, p in passwords.items()), file=sys.stderr)
            uvicorn.run(app, host="127.0.0.1", port=args.port)
            return
        elif args.command in {"lower", "check-ir"}:
            from .lowering import evaluate_lowered, save_lowered
            from .reference import evaluate_reference
            draft = PolicyDraft.model_validate_json(args.draft.read_bytes())
            source = SourceDocument.from_bytes(args.document_id, args.source.read_bytes())
            if args.command == "lower":
                output = save_lowered(draft, source, args.output)
            else:
                facts = json.loads(args.facts.read_text(encoding="utf-8"))
                actual = evaluate_lowered(draft, source, args.tool, facts, args.opa)
                expected = evaluate_reference(draft, source, args.tool, facts)
                if {k: actual[k] for k in ("kind", "rules")} != expected:
                    raise ValueError("IR/OPA mismatch; promotion blocked")
                output = {"mode": "OFFLINE_DIFFERENTIAL_CHECK", "parity": True,
                          "activated": False, "decision": actual}
        elif args.command == "prepare":
            if args.source:
                output = prepare_authoring(args.agent, SourceDocument.from_bytes(
                    args.document_id, args.source.read_bytes()))
            else:
                output = prepare(args.agent, json.loads(args.input.read_text(encoding="utf-8")))
        else:
            source = (SourceDocument.from_bytes(args.document_id, args.source.read_bytes())
                      if args.source else None)
            result = validate_output(args.agent, json.loads(args.input.read_text(encoding="utf-8")), source)
            output = {"status": "CONTRACT_VALID_ONLY", "activated": False,
                      "artifact": result.model_dump(mode="json")}
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError, ProviderRefusal) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
