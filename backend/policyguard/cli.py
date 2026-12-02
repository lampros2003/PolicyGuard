"""PolicyGuard command line: install OPA, compile a policy, decide a call, run the demo application."""

import argparse
import json
import subprocess
from pathlib import Path

from .agents import load_agents, prepare, prepare_authoring, validate_output
from .models import PolicyDraft, SourceDocument, TOOL_MODELS, register_domain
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
    """Register the vocabulary in a JSON file: {"name": ..., "facts": {name: [type, meaning]}, "tools": {name: text}}."""
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(spec, dict) or set(spec) - {"name", "facts", "tools", "platform_constraints"}:
        raise ValueError("A domain file holds name, facts, tools and optionally platform_constraints")
    register_domain(spec["name"], {fact: tuple(described) for fact, described in spec["facts"].items()},
                    spec["tools"], spec.get("platform_constraints"))
    return spec["name"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install-opa", help="Download the pinned, checksum-verified OPA binary")
    compiling = commands.add_parser("compile", help="Compile a policy document into a reviewable rule bundle (live model)")
    for name in ("source", "document-id", "config", "database", "output"):
        compiling.add_argument(f"--{name}", required=True)
    deciding = commands.add_parser("decide", help="Decide one tool call against a draft with OPA")
    deciding.add_argument("--draft", type=Path, required=True, help="A recorded draft file, or a compiled bundle folder")
    deciding.add_argument("--policy", type=Path, help="The policy document a recorded draft file quotes")
    deciding.add_argument("--tool", required=True)
    deciding.add_argument("--facts", type=Path, required=True, help="JSON object of trusted facts")
    deciding.add_argument("--opa", type=Path, default=OPA)
    for command in (compiling, deciding):
        vocabulary = command.add_mutually_exclusive_group()
        vocabulary.add_argument("--domain", default="refund", help="A built-in domain (default: refund)")
        vocabulary.add_argument("--domain-file", type=Path, help="JSON vocabulary of your own to register and use")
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
        if args.command == "agents":
            output = [spec.model_dump(exclude={"instructions"}) for spec in load_agents().values()]
        elif args.command == "install-opa":
            from .opa_install import VERSION, install
            output = {"opa": VERSION, "path": str(install()), "sha256": "verified"}
        elif args.command == "compile":
            from .compile import compile_policy
            output = compile_policy(Path(args.source).read_bytes(), args.document_id,
                                    json.loads(Path(args.config).read_text(encoding="utf-8")),
                                    Path(args.database), Path(args.output), domain=domain)
        elif args.command == "decide":
            from .guard import Guard
            if args.draft.is_dir():
                guard = Guard.from_bundle(domain, args.draft, args.opa, server=False)
            elif args.policy is None:
                raise ValueError("--policy is required with a draft file")
            else:
                guard = Guard.load(domain, args.draft, args.policy, args.opa, server=False)
            decision = guard.decide(args.tool, json.loads(args.facts.read_text(encoding="utf-8")))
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
            import sys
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
