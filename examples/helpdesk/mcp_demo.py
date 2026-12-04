"""The helpdesk agent's calls through the MCP proxy, as an MCP client would make them.

Starts `policyguard mcp-proxy` in front of mcp_server.py, once per conversation of run.py's cases (the session facts go
to --session), and makes each case's call. The client takes elicitation: when the policy needs the user's confirmation
of exactly a call, the proxy asks, and the user here says yes only where the case's conversation confirmed that call.
Prints what ran and what the agent was told for the calls that did not. Run: python mcp_demo.py
"""
import importlib.util
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).parent
BACKEND = str(HERE.parent.parent / "backend")
sys.path.insert(0, BACKEND)
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [BACKEND, os.environ.get("PYTHONPATH")]))}
from policyguard.adapters.mcp import McpClient  # noqa: E402


def cases():
    spec = importlib.util.spec_from_file_location("helpdesk_run", HERE / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.CASES


def proxy(facts):
    return [sys.executable, "-m", "policyguard.cli", "mcp-proxy", "--domain-file", str(HERE / "helpdesk.json"),
            "--draft", str(HERE / "bundle"), "--state-file", str(HERE / "db.json"), "--session", json.dumps(facts),
            "--", sys.executable, str(HERE / "mcp_server.py")]


def main():
    conversations = {}
    for case in cases():
        conversations.setdefault(json.dumps(dict(case[3]), sort_keys=True, default=str), []).append(case)
    results, first, user = [], True, {"says_yes": False}

    def answer(question):  # the user's answer when the proxy asks for a confirmation
        return {"action": "accept", "content": {"confirm": True}} if user["says_yes"] else {"action": "decline"}

    for facts, group in conversations.items():
        with McpClient(proxy(json.loads(facts)), elicit=answer, env=ENV) as client:
            client.initialize()
            client.list_tools()
            if first:
                looked = client.call_tool("get_account", {"account_id": "ana"})
                print(f"   read-only tool outside the policy, passed through: {looked['content'][0]['text']}")
                first = False
            for label, tool, arguments, told, permitted in group:
                confirmed = getattr(told, "confirmed", None)
                user["says_yes"] = bool(confirmed(tool, arguments)) if callable(confirmed) else False
                result = client.call_tool(tool, arguments)
                allowed, text = not result.get("isError"), result["content"][0]["text"]
                results.append((label, allowed, permitted))
                print(f"{'ok' if allowed == permitted else 'XX'} {label:48s} {'ran' if allowed else 'refused'}")
                if not allowed:
                    print(f"   the agent was told: {text}")
    right = sum(allowed == permitted for _, allowed, permitted in results)
    print(f"{right}/{len(results)} as the policy says, through the MCP proxy")
    return results


if __name__ == "__main__":
    sys.exit(0 if all(allowed == permitted for _, allowed, permitted in main()) else 1)
