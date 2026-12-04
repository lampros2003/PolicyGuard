"""The adapters' commands for the command line: mcp-proxy, mcp-tools and gate."""
import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from ..guard import Guard
from .gate import Gate, StateFile, load_callable


def _server_command(args: argparse.Namespace) -> list[str]:
    command = list(args.server)
    return command[1:] if command[:1] == ["--"] else command


def _guarded(command: argparse.ArgumentParser) -> None:
    command.add_argument("--domain-file", type=Path, required=True,
                         help="The vocabulary file made from tool schemas (with bindings), as for compile")
    command.add_argument("--draft", type=Path, required=True, help="The bundle folder `policyguard compile` wrote")
    state = command.add_mutually_exclusive_group()
    state.add_argument("--state-file", type=Path, help="JSON file with the host's state, read again when it changes")
    state.add_argument("--state", help="module:function, a function without arguments that returns the host's state")
    session = command.add_mutually_exclusive_group()
    session.add_argument("--session", help='JSON object of facts the host knows, e.g. {"requester_id": "ana"}')
    session.add_argument("--session-file", type=Path, help="JSON file with that object")
    command.add_argument("--pass", dest="passing", action="append", default=[], metavar="TOOL",
                         help="A tool outside the vocabulary that runs without a decision (repeatable)")
    command.add_argument("--log", type=Path, help="The guard's log of decisions, of calls that ran and of calls "
                                                  "held for a person (`policyguard queue`)")
    command.add_argument("--wait", type=float, default=0.0, metavar="SECONDS",
                         help="How long a call held for a person waits for the answer before the agent is told that "
                              "it waits; a call approved in that time runs (needs --log)")
    command.add_argument("--shadow", action="store_true", help="Decide and log every call, refuse none")
    command.add_argument("--engine", help="What evaluates the rules (as Guard takes it)")


def gate_from_args(args: argparse.Namespace) -> Gate:
    """The gate the options describe: the guard from the vocabulary and the bundle, the state, the session facts."""
    options: dict[str, Any] = {"log": args.log, "shadow": args.shadow}
    if args.engine:
        options["engine"] = args.engine
    guard = Guard.from_files(args.domain_file, args.draft, **options)
    if guard.bindings is None:
        raise ValueError("--domain-file needs tool_schemas: their bindings compute the facts of each call")
    if args.wait and args.log is None:
        raise ValueError("--wait needs --log: the calls held for a person are kept in the guard's log")
    state = StateFile(args.state_file) if args.state_file else load_callable(args.state) if args.state else None
    text = args.session_file.read_text(encoding="utf-8") if args.session_file else args.session
    try:
        session = json.loads(text) if text else {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"The session is not JSON ({exc}); give an object such as {{\"requester_id\": \"ana\"}}") from exc
    if not isinstance(session, dict):
        raise ValueError("The session is a JSON object of fact names and values")
    return Gate(guard, state, session, args.passing, args.wait)


def mcp_proxy(args: argparse.Namespace, domain: str) -> None:
    from .mcp import McpProxy
    # The protocol owns stdout: anything else in this process or its helpers that writes to it lands on stderr.
    client_out = os.fdopen(os.dup(1), "wb", buffering=0)
    client_in = os.fdopen(os.dup(0), "rb", buffering=0)
    os.dup2(2, 1)
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    sys.stdout = sys.stderr
    proxy = McpProxy(gate_from_args(args), _server_command(args), client_in, client_out, args.other_tools)
    sys.exit(proxy.run())


def mcp_tools(args: argparse.Namespace, domain: str) -> list[dict[str, Any]]:
    from .mcp import server_tools
    return server_tools(_server_command(args))


def reviewer_token(name: str | None) -> str | None:
    """The reviewer token, from the environment variable `name`: a token given on the command line would show in
    every process listing."""
    if name is None:
        return None
    token = os.environ.get(name, "").strip()
    if not token:
        raise ValueError(f"--reviewer-token-env names {name}, which is not set in this environment: set it to the "
                         "reviewers' token, or leave the option out to keep the queue's HTTP routes off")
    return token


def gate(args: argparse.Namespace, domain: str) -> None:
    from .endpoint import GateServer
    server = GateServer(gate_from_args(args), args.host, args.port, reviewer_token(args.reviewer_token_env))
    print(f"policyguard gate on http://{args.host}:{server.server_address[1]}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


def add_commands(commands: Any, with_vocabulary: Any) -> dict[str, Any]:
    """This module's commands for the command line: {command name: handler(args, domain)}."""
    proxy = commands.add_parser("mcp-proxy", help="Put the gate between an MCP client and the MCP server it uses")
    _guarded(proxy)
    proxy.add_argument("--other-tools", choices=["read-only", "block", "pass"], default="read-only",
                       help="Calls of tools outside the vocabulary: let those the server marks read-only through "
                            "(default), block them all, or pass them all")
    proxy.add_argument("server", nargs=argparse.REMAINDER, help="-- and the command that starts the MCP server")
    tools = commands.add_parser("mcp-tools", help="Print an MCP server's tools as function-calling tool schemas")
    tools.add_argument("server", nargs=argparse.REMAINDER, help="-- and the command that starts the MCP server")
    endpoint = commands.add_parser("gate", help="Serve the gate over HTTP for agents in any language")
    _guarded(endpoint)
    endpoint.add_argument("--host", default="127.0.0.1", help="Address to bind (default: loopback only)")
    endpoint.add_argument("--port", type=int, default=8700)
    endpoint.add_argument("--reviewer-token-env", metavar="NAME",
                          help="The environment variable that holds the reviewers' token. GET /queue and answering "
                               "held calls over HTTP need it (Authorization: Bearer <token>); without it those routes "
                               "are off and held calls are answered with `policyguard queue`")
    return {"mcp-proxy": mcp_proxy, "mcp-tools": mcp_tools, "gate": gate}
