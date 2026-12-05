"""Claude through the Claude Code command line, for the benchmark harnesses: a spend ledger with a cap, the account's
rate limit as the command line last reported it, and one answer to one prompt.

Every call is made by the `claude` command line (directly, or through the Agent SDK, which runs it), set up to bring
nothing of its own: the caller's system prompt, no built-in tools, no settings, no other MCP servers, no slash commands
and no saved session. `CLAUDE_CLI` names the command line to run (by default the `claude` on the PATH).

The ledger is a JSON-lines file every call appends its cost to, as the command line reports it (`total_cost_usd`);
`Ledger.exhausted()` says when the total has reached the cap, so a run stops starting new work there. Beside it,
`<ledger>.ratelimit.json` keeps the last rate-limit state the command line reported, so that a process can wait for a
rejected window to reset instead of losing its work.

Whoever calls, no new call starts once the ledger's total has reached HARD_CAP_USD: `ask` and a session's every new
prompt check it first and raise ClaudeError ("SpendCap: ..."). A caller that passes no ledger gets the one
`CLAUDE_SPEND_LEDGER` names, so its cost is logged and capped too. A caller's own, lower cap stops its work earlier.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, UTC
from pathlib import Path

EFFORT = "medium"
HARD_CAP_USD = 85.0
"""The spend ledger's total at which no new call to Claude starts, whatever cap the caller set: the account's credit,
less a margin."""
QUIET = {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "MAX_MCP_OUTPUT_TOKENS": "200000", "MCP_TOOL_TIMEOUT": "10800000"}
"""Environment for the command line: no telemetry or update checks, tool results kept whole, and a tool call may wait
three hours for its result (a gate that asks a rate-limited model can take long)."""


class ClaudeError(RuntimeError):
    """A call to Claude that did not give an answer. The message starts with the kind of failure the harnesses retry on
    (RateLimit, ServiceUnavailable) when it is one."""


def cli_path():
    found = os.environ.get("CLAUDE_CLI") or shutil.which("claude")
    if not found:
        raise ClaudeError("the claude command line is not on the PATH; set CLAUDE_CLI")
    return found


def environment(effort):
    """The command line's environment: this process's, without the marker of a parent Claude Code session, with the
    effort level stated (a level set in the environment would otherwise apply) and QUIET."""
    env = {key: value for key, value in os.environ.items() if key != "CLAUDECODE"}
    env.update(QUIET, CLAUDE_EFFORT=effort)
    return env


def failure(result):
    """The ClaudeError for a result that is an error, its kind first."""
    status = result.get("api_error_status")
    text = str(result.get("result") or result.get("errors") or "")[:300]
    kind = ("RateLimit" if status == 429 or "rate_limit" in text or "usage limit" in text.lower() else
            "ServiceUnavailable" if status in (500, 502, 503, 504, 529) else "ClaudeError")
    return ClaudeError(f"{kind}: {result.get('subtype')} (status {status}): {text}")


def ledger_for(ledger=None):
    """The ledger a call logs to and is capped by: the caller's, else the one `CLAUDE_SPEND_LEDGER` names, else None."""
    if ledger is not None:
        return ledger
    path = os.environ.get("CLAUDE_SPEND_LEDGER")
    return Ledger(path) if path else None


def refuse_over_hard_cap(ledger):
    """Raise ClaudeError (kind SpendCap) when `ledger`'s total has reached HARD_CAP_USD."""
    if ledger is not None and (total := ledger.total()) >= HARD_CAP_USD:
        raise ClaudeError(f"SpendCap: the spend ledger {ledger.path} is at ${total:.2f}, at or over the hard cap of "
                          f"${HARD_CAP_USD:.0f}; no new call to Claude is made")


def stamp():
    return datetime.now(UTC).isoformat(timespec="seconds")


class Ledger:
    """The spend ledger at `path` (JSON lines, each with `cost_usd`), and the cap its total may reach. With `prefix`,
    the cap is on the entries whose label starts with it (one run's share of a ledger that other runs also write to);
    the hard cap is always on the whole total."""

    def __init__(self, path, cap_usd=None, prefix=None):
        self.path, self.cap_usd, self.prefix = Path(path), cap_usd, prefix or None
        self.limits = self.path.with_name(self.path.name + ".ratelimit.json")

    def add(self, **entry):
        line = json.dumps({"at": stamp(), **entry}, default=str) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)

    def total(self, prefix=None):
        """The cost of every entry, or of those whose label starts with `prefix`."""
        if not self.path.exists():
            return 0.0
        total = 0.0
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
                if prefix is None or str(entry.get("label") or "").startswith(prefix):
                    total += float(entry.get("cost_usd") or 0)
            except (ValueError, AttributeError):
                continue
        return round(total, 6)

    def spent(self):
        """What the cap is on: the total, or with `prefix` the total of its entries."""
        return self.total(self.prefix)

    def exhausted(self):
        return self.cap_usd is not None and self.spent() >= self.cap_usd

    def note_limit(self, info):
        """Keep the rate-limit state the command line reported (`info`: its rate_limit_info, as a dict)."""
        state = {"at": stamp(), **{k: info.get(k) for k in ("status", "resets_at", "rate_limit_type", "utilization",
                                                            "overage_status", "overage_resets_at")}}
        self.limits.write_text(json.dumps(state) + "\n", encoding="utf-8")

    def limit_wait(self, now=None):
        """Seconds to wait before the next call: until a rejected window resets (and a minute more), else 0."""
        try:
            state = json.loads(self.limits.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        resets = state.get("resets_at") or 0
        now = time.time() if now is None else now
        return max(0, resets + 60 - now) if state.get("status") == "rejected" and resets else 0

    def wait_for_limit(self, sleep=time.sleep, now=None):
        seconds = min(self.limit_wait(now), 6 * 3600)
        if seconds:
            print(f"Claude rate limit: waiting {seconds / 60:.0f} min for the window to reset", file=sys.stderr, flush=True)
            sleep(seconds)
        return seconds


def ask(system, prompt, *, model, effort=EFFORT, ledger=None, label="", timeout=1800, run=subprocess.run, cwd=None,
        role=None):
    """Claude's answer to one prompt, with `system` as its whole system prompt: (answer text, the command line's JSON
    result). The cost goes to `ledger` (by default the one `CLAUDE_SPEND_LEDGER` names; with `role`, the part Claude
    plays, when given). Raises ClaudeError when the result is an error, or before the call when the ledger is at the
    hard cap."""
    ledger = ledger_for(ledger)
    refuse_over_hard_cap(ledger)
    if ledger is not None:
        ledger.wait_for_limit()
    command = [cli_path(), "-p", "--model", model, "--effort", effort, "--output-format", "json",
               "--system-prompt", system, "--tools", "", "--strict-mcp-config", "--disable-slash-commands",
               "--setting-sources", "", "--no-session-persistence"]
    done = run(command, input=prompt, capture_output=True, text=True, timeout=timeout, env=environment(effort), cwd=cwd)
    try:
        result = json.loads(done.stdout)
    except ValueError:
        raise ClaudeError(f"no JSON result (exit {done.returncode}): {(done.stderr or done.stdout)[-300:]}") from None
    if ledger is not None:
        ledger.add(kind="ask", label=label, **({"role": role} if role else {}), model=model, effort=effort,
                   cost_usd=result.get("total_cost_usd") or 0,
                   usage=result.get("usage"), model_usage=result.get("modelUsage"), is_error=result.get("is_error"))
    if result.get("is_error") or result.get("subtype") != "success":
        raise failure(result)
    return result.get("result") or "", result
