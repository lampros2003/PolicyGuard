"""Offline tools for inspecting the agent collection and its contracts."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from .agents import load_agents, prepare, prepare_authoring, validate_output
from .models import PolicyDraft, SourceDocument, TOOL_MODELS


def demo():
    source = SourceDocument.from_bytes("refund-demo", (
        "A refund making cumulative refunds for the case exceed EUR 500 requires "
        "manager approval for that exact operation."
    ).encode("utf-8"))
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("agents", help="List actual agent/tool contracts")
    commands.add_parser("demo", help="Prepare offline compiler/challenger packets")
    authoring = commands.add_parser("authoring", help="Manage durable offline authoring attempts; no provider calls")
    authoring.add_argument("operation", choices=["create", "reserve", "complete", "interrupt", "inspect"])
    authoring.add_argument("--database", type=Path, required=True)
    authoring.add_argument("--input", type=Path, required=True, help="JSON keyword arguments for the selected operation")
    refund = commands.add_parser("refund-demo", help="Run scripted local refunds against real OPA")
    refund.add_argument("--opa", type=Path, default=Path(".tools") / (
        "opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static"))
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
            command.add_argument("--opa", type=Path, default=Path(".tools") / (
                "opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static"))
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
        if args.command == "agents":
            output = [spec.model_dump(exclude={"instructions"}) for spec in load_agents().values()]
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
            import uvicorn
            from .web.app import demo_app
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
            policy_text = (Path("policies") / "supportops" / "v1" / "policy.md").read_text(encoding="utf-8")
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
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
