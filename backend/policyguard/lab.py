"""Research and demonstration commands, under `policyguard lab`: the refund demo application, the offline agent
packets and contracts, and the checks of the lowered rules."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .agents import load_agents, prepare, prepare_authoring, validate_output
from .models import PolicyDraft, SourceDocument, TOOL_MODELS
from .paths import OPA, POLICIES


def demo() -> dict[str, Any]:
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


def add_commands(commands: Any, with_vocabulary: Any) -> dict[str, Any]:
    """`policyguard lab` and its commands: {"lab": handler(args, domain)}. The lab parser is added without a help
    line, so the list of commands `policyguard --help` shows leaves it out."""
    lab = commands.add_parser("lab", description=__doc__)
    inner = lab.add_subparsers(dest="lab_command", required=True, metavar="<command>")
    refund = inner.add_parser("refund-demo", help="Run scripted local refunds against real OPA")
    refund.add_argument("--opa", type=Path, default=OPA)
    serve = inner.add_parser("serve", help="Run the synthetic web demo on loopback with a fresh database")
    serve.add_argument("--database", type=Path, required=True, help="Must not exist yet")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--opa", type=Path, default=OPA)
    serve.add_argument("--agent-config", type=Path, help="Live support agent config; omit for no agent")
    serve.add_argument("--scripted-agent", action="store_true",
                       help="Fixed offline support-agent script (EUR 400, then EUR 300), labelled SCRIPTED")
    inner.add_parser("demo", help="Prepare offline compiler/challenger packets")
    authoring = inner.add_parser("authoring", help="Manage durable offline authoring attempts; no provider calls")
    authoring.add_argument("operation", choices=["create", "reserve", "complete", "interrupt", "inspect"])
    authoring.add_argument("--database", type=Path, required=True)
    authoring.add_argument("--input", type=Path, required=True, help="JSON keyword arguments for the selected operation")
    packet = inner.add_parser("prepare", help="Print an offline invocation packet")
    packet.add_argument("agent", choices=list(load_agents()))
    inputs = packet.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path, help="Strict JSON input contract")
    inputs.add_argument("--source", type=Path, help="UTF-8 source for compiler/challenger")
    packet.add_argument("--document-id", default="supportops-v1")
    for name in ("lower", "check-ir"):
        command = inner.add_parser(name, help="Lower validated IR" if name == "lower" else "Compare IR and real OPA decisions")
        command.add_argument("--draft", type=Path, required=True)
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--document-id", default="supportops-v1")
        if name == "lower":
            command.add_argument("--output", type=Path, required=True)
        else:
            command.add_argument("--facts", type=Path, required=True)
            command.add_argument("--tool", choices=list(TOOL_MODELS), required=True)
            command.add_argument("--opa", type=Path, default=OPA)
    validate = inner.add_parser("validate-output", help="Validate an artifact without activation")
    validate.add_argument("agent", choices=list(load_agents()))
    validate.add_argument("--input", type=Path, required=True)
    validate.add_argument("--source", type=Path)
    validate.add_argument("--document-id", default="supportops-v1")
    inner.add_parser("agents", help="List actual agent/tool contracts")
    return {"lab": run}


def run(args: argparse.Namespace, domain: Any = None) -> Any:
    """What a lab command prints as JSON, or None when it printed for itself or ran until it was stopped."""
    command = args.lab_command
    if command == "agents":
        return [spec.model_dump(exclude={"instructions"}) for spec in load_agents().values()]
    if command == "demo":
        return demo()
    if command == "authoring":
        from .authoring import AuthoringRuns
        runs = AuthoringRuns(args.database)
        request = json.loads(args.input.read_text(encoding="utf-8"))
        return getattr(runs, args.operation)(**request)
    if command == "refund-demo":
        from .demo import refund_demo
        return refund_demo(args.opa)
    if command == "serve":
        return _serve(args)
    if command in {"lower", "check-ir"}:
        from .lowering import evaluate_lowered, save_lowered
        from .reference import evaluate_reference
        draft = PolicyDraft.model_validate_json(args.draft.read_bytes())
        source = SourceDocument.from_bytes(args.document_id, args.source.read_bytes())
        if command == "lower":
            return save_lowered(draft, source, args.output)
        facts = json.loads(args.facts.read_text(encoding="utf-8"))
        actual = evaluate_lowered(draft, source, args.tool, facts, args.opa)
        expected = evaluate_reference(draft, source, args.tool, facts)
        if {k: actual[k] for k in ("kind", "rules")} != expected:
            raise ValueError("IR/OPA mismatch; promotion blocked")
        return {"mode": "OFFLINE_DIFFERENTIAL_CHECK", "parity": True, "activated": False, "decision": actual}
    if command == "prepare":
        if args.source:
            return prepare_authoring(args.agent, SourceDocument.from_bytes(args.document_id, args.source.read_bytes()))
        return prepare(args.agent, json.loads(args.input.read_text(encoding="utf-8")))
    given = SourceDocument.from_bytes(args.document_id, args.source.read_bytes()) if args.source else None
    result = validate_output(args.agent, json.loads(args.input.read_text(encoding="utf-8")), given)
    return {"status": "CONTRACT_VALID_ONLY", "activated": False, "artifact": result.model_dump(mode="json")}


def _serve(args: argparse.Namespace) -> None:
    try:
        import uvicorn
        from .web.app import demo_app
    except ImportError as exc:
        sys.stderr.write(f"serve needs the web extra ({exc.name} is missing): install policyguard[web]\n")
        raise SystemExit(2) from exc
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
