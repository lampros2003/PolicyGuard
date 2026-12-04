"""The helpdesk's tools as an MCP server over stdio, standard library only: the tools of helpdesk.json acting on the
accounts of db.json (kept in memory), and one read-only tool, get_account, that the policy does not speak about.

Run: python mcp_server.py [db.json]   (an MCP client starts it and speaks JSON-RPC on its stdin and stdout)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
LOOKUP = {"name": "get_account", "description": "Read an account's record.", "annotations": {"readOnlyHint": True},
          "inputSchema": {"type": "object", "properties": {"account_id": {"type": "string"}}, "required": ["account_id"]}}


def tools():
    schemas = json.loads((HERE / "helpdesk.json").read_text(encoding="utf-8"))["tool_schemas"]
    return [{"name": schema["function"]["name"], "description": schema["function"].get("description", ""),
             "inputSchema": schema["function"]["parameters"]} for schema in schemas] + [LOOKUP]


def run(tool, arguments, database):
    """What the tool does, on the in-memory copy of the database: (text, is_error)."""
    known = {entry["name"]: entry for entry in tools()}
    if tool not in known:
        return f"Unknown tool: {tool}", True
    missing = [name for name in known[tool]["inputSchema"].get("required", []) if name not in arguments]
    if missing:
        return f"Missing arguments: {', '.join(missing)}", True
    accounts = database.get("accounts", {})
    if tool == "get_account":
        account = accounts.get(arguments["account_id"])
        return (json.dumps(account), False) if account is not None else (f"No account {arguments['account_id']}", True)
    if tool == "reset_password" and arguments["account_id"] in accounts:
        accounts[arguments["account_id"]]["password_resets_today"] += 1
    if tool == "close_account" and arguments["account_id"] in accounts:
        accounts[arguments["account_id"]]["status"] = "closed"
    return f"Done: {tool} {json.dumps(arguments, sort_keys=True)}", False


def answer(message, database):
    method, params = message.get("method"), message.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        return {"protocolVersion": asked if asked in VERSIONS else VERSIONS[-1], "capabilities": {"tools": {}},
                "serverInfo": {"name": "helpdesk", "version": "1"}}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": tools()}
    if method == "tools/call":
        text, failed = run(params.get("name"), params.get("arguments") or {}, database)
        return {"content": [{"type": "text", "text": text}], "isError": failed}
    raise LookupError(method)


def main(path):
    database = json.loads(Path(path).read_text(encoding="utf-8"))
    for line in sys.stdin:
        message = json.loads(line)
        if "id" not in message or "method" not in message:
            continue  # notifications and responses
        try:
            reply = {"result": answer(message, database)}
        except LookupError:
            reply = {"error": {"code": -32601, "message": f"Method not found: {message['method']}"}}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], **reply}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else HERE / "db.json")
