
import atexit
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field

from .models import Digest, StrictModel, carried_facts, names_prerequisites, prerequisite_facts


ENGINE_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, http.client.HTTPException)
FIRING = frozenset({"BLOCK", "REQUIRE", "UNKNOWN", "ERROR"})


def fired_rules(result: Mapping[str, Any]) -> list[str]:
    """The rules that stopped or held a decision (BLOCK, REQUIRE, UNKNOWN, ERROR), in draft order."""
    return [row["rule_id"] for row in result["rules"] if row["outcome"] in FIRING]


def guard_decision(evaluate: Callable[[str, dict[str, Any]], Mapping[str, Any]], tool: str,
                   facts: dict[str, Any]) -> dict[str, Any]:
    """Decide one call at an enforcement boundary. Any engine failure becomes ESCALATE: nothing here can allow.
    An `evaluate` that names its engine (an `engine_name` attribute) has the decision carry it as "engine"."""
    named = getattr(evaluate, "engine_name", None)
    engine = {"engine": named} if named else {}
    try:
        result = evaluate(tool, facts)
    except ENGINE_ERRORS as exc:
        return {"kind": "ESCALATE", "rules": [], "facts": facts, "error": str(exc)[:200], **engine}
    return {"kind": result["kind"], "rules": fired_rules(result), "facts": facts, **engine}


def lasting_rules(evaluate: Callable[[str, dict[str, Any]], Mapping[str, Any]], tool: str, facts: dict[str, Any],
                  decision: Mapping[str, Any]) -> list[str] | None:
    """For a BLOCK that cites rules, the rules it cites that would still stop the call once every prerequisite the
    call carries holds: the call decided again with each of the active vocabulary's prerequisite facts (what the agent
    or user can still make true in the conversation) set to true. Those reasons stay whatever happens next in the
    conversation. An empty list means no rule it cites stays, and the call is still refused because no rule permits it.

    None when there is nothing to say: the decision is not such a BLOCK, the vocabulary does not name its
    prerequisites, the call would then not be blocked (the conversation can still lift the refusal), it would be
    blocked only by a rule that does not stop it now, or the second decision fails. Only reads the rules: the
    decision is never changed."""
    if decision["kind"] != "BLOCK" or not decision["rules"] or "error" in decision or not names_prerequisites():
        return None
    carried = carried_facts(tool)
    wanted = sorted(fact for fact in prerequisite_facts() if carried is None or fact in carried)
    if all(facts.get(fact) is True for fact in wanted):  # each already holds, or there is none: every reason stays
        return list(decision["rules"])
    try:
        result = evaluate(tool, {**facts, **dict.fromkeys(wanted, True)})
        outcomes = {row["rule_id"]: row["outcome"] for row in result["rules"]}
        kind = result["kind"]
    except ENGINE_ERRORS:
        return None
    blocking = {rule for rule, outcome in outcomes.items() if outcome == "BLOCK"}
    if kind != "BLOCK" or (blocking and not blocking & set(decision["rules"])):
        return None
    return [rule for rule in decision["rules"] if outcomes.get(rule) in FIRING]


class Snapshot(StrictModel):
    tool: str
    bundle_hash: Digest
    amount_cents: Annotated[int, Field(ge=0, le=2**63 - 1)] = 0
    remaining_cents: Annotated[int, Field(ge=0, le=2**63 - 1)] = 0
    cumulative_after_cents: Annotated[int, Field(ge=0, le=2**64 - 2)] = 0
    payment_is_original: bool | None = None
    confirmed: bool | None = None
    approved: bool | None = None
    pending_obligations: Annotated[int, Field(ge=0)] = 0
    notification_valid: bool = False
    disclosure_authorized: bool | None = None
    partner_delivery_applicable: bool = False
    partner_delivery_authorized: bool | None = None


class Decision(StrictModel):
    kind: Literal["ALLOW", "BLOCK", "REQUIRE", "ESCALATE"]
    reasons: list[str]
    bundle_hash: Digest


def run_opa(executable: str | Path, path: str | Path, payload: Mapping[str, Any], query: str, timeout: float) -> Any:
    """Evaluate one query with `opa eval` and return its single value; raises on any error or ambiguity."""
    result = subprocess.run(
        [str(Path(executable).resolve()), "eval", "--strict-builtin-errors", "--format=json",
         "--data", str(path), "--stdin-input", query],
        input=json.dumps(payload, allow_nan=False), text=True, capture_output=True,
        timeout=timeout, check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
    )
    body = json.loads(result.stdout)
    if not isinstance(body, dict) or body.get("errors") or len(body.get("result", [])) != 1:
        raise ValueError("Missing or ambiguous OPA result")
    expressions = body["result"][0]["expressions"]
    if len(expressions) != 1:
        raise ValueError("Ambiguous OPA expressions")
    return expressions[0]["value"]


class OpaServer:
    """One long-lived `opa run --server`: a decision costs a local HTTP request instead of starting a process.

    The server listens on loopback only and refuses every request that lacks the random token generated here, so no
    other local process can read, replace or query the policies. It is started on first use, restarted once if it
    dies, and stopped when the interpreter exits. Only Rego generated in this process is ever loaded into it.
    """

    MAX_MODULES = 256

    def __init__(self, executable: str | Path, timeout: float = 3.0, startup: float = 10.0) -> None:
        self.executable = Path(executable).resolve()
        self.timeout, self.startup = timeout, startup
        self.artifacts: dict[Any, Any] = {}
        self._lock = threading.RLock()
        self._process: subprocess.Popen[bytes] | None = None
        self._folder: str | None = None
        self._port = 0
        self._token = ""
        self._modules: dict[str, str] = {}
        self._registered = False
        self._connections = threading.local()

    @property
    def pid(self) -> int | None:
        return self._process.pid if self._process is not None and self._process.poll() is None else None

    def _http(self, method: str, path: str, body: bytes | None = None, kind: str = "application/json") -> tuple[int, bytes]:
        """One request on this thread's connection to the server, which stays open between requests: a decision
        costs no new socket. A connection the server has closed in the meantime is opened again, once."""
        headers = {"Authorization": f"Bearer {self._token}", "Content-Type": kind}
        kept = self._connections
        for fresh in (False, True):
            if fresh or getattr(kept, "port", None) != self._port:
                self._hang_up()
                kept.connection = http.client.HTTPConnection("127.0.0.1", self._port, timeout=self.timeout)
                kept.port, fresh = self._port, True
            try:
                kept.connection.request(method, path, body=body, headers=headers)
                response = kept.connection.getresponse()
                return response.status, response.read()
            except (OSError, http.client.HTTPException) as exc:
                self._hang_up()
                # every request here can be repeated, so only a new connection that fails, or a server that is too
                # slow, is a failure
                if fresh or isinstance(exc, TimeoutError):
                    raise exc if isinstance(exc, OSError) else ConnectionError(f"OPA server: {exc!r}") from exc
        raise ConnectionError("OPA server: no answer")

    def _hang_up(self) -> None:
        connection = getattr(self._connections, "connection", None)
        if connection is not None:
            connection.close()
        self._connections.connection, self._connections.port = None, None

    def _start(self) -> None:
        self._stop()
        self._folder = tempfile.mkdtemp(prefix="policyguard-opa-")
        self._token = secrets.token_urlsafe(32)
        authz = Path(self._folder) / "authz.rego"
        authz.write_text("package system.authz\n\nimport rego.v1\n\ndefault allow := false\n\n"
                         f'allow if input.identity == "{self._token}"\n', encoding="utf-8", newline="\n")
        for _ in range(3):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                self._port = probe.getsockname()[1]
            self._process = subprocess.Popen(
                [str(self.executable), "run", "--server", "--addr", f"127.0.0.1:{self._port}", "--authentication=token",
                 "--authorization=basic", "--log-level=error", "--skip-version-check", str(authz)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0)
            deadline = time.monotonic() + self.startup
            while time.monotonic() < deadline and self._process.poll() is None:
                try:
                    if self._http("GET", "/health")[0] == 200:
                        if not self._registered:
                            atexit.register(self.close)
                            self._registered = True
                        return
                except OSError:
                    pass
                time.sleep(0.01)
            self._kill()
        raise OSError("The OPA server did not start")

    def _kill(self) -> None:
        if self._process is not None:
            if self._process.poll() is None:
                self._process.terminate()
                try:
                    self._process.wait(2)
                except subprocess.TimeoutExpired:
                    self._process.kill()
                    self._process.wait(2)
            self._process = None

    def _stop(self) -> None:
        self._kill()
        self._modules.clear()
        if self._folder is not None:
            shutil.rmtree(self._folder, ignore_errors=True)
            self._folder = None

    def close(self) -> None:
        with self._lock:
            self._stop()

    def _ensure(self, module: str, rego: str) -> None:
        with self._lock:
            if self._process is None or self._process.poll() is not None:
                self._start()
            if self._modules.get(module) == rego:
                return
            status, raw = self._http("PUT", f"/v1/policies/{module}", rego.encode("utf-8"), "text/plain")
            if status != 200:
                raise ValueError(f"OPA refused the policy: {raw[:200]!r}")
            self._modules.pop(module, None)
            self._modules[module] = rego
            while len(self._modules) > self.MAX_MODULES:
                oldest = next(iter(self._modules))
                self._http("DELETE", f"/v1/policies/{oldest}")
                del self._modules[oldest]

    def query(self, module: str, rego: str, path: str, payload: Mapping[str, Any]) -> Any:
        """The value of `data.<path>` for `payload`, with `rego` loaded as `module` (loading is done once)."""
        body = json.dumps({"input": payload}, allow_nan=False).encode("utf-8")
        for attempt in (0, 1):
            try:
                self._ensure(module, rego)
                status, raw = self._http("POST", f"/v1/data/{path}?strict-builtin-errors=true", body)
                break
            except ConnectionError:
                if attempt:
                    raise
                self.close()
        answer = json.loads(raw)
        if status != 200 or not isinstance(answer, dict) or "result" not in answer:
            raise ValueError("Missing or refused OPA result")
        return answer["result"]


_SERVERS: dict[str, OpaServer] = {}
_SERVERS_LOCK = threading.Lock()


def opa_server(executable: str | Path, timeout: float = 3.0) -> OpaServer:
    """The shared server for this OPA binary (one per process)."""
    key = str(Path(executable).resolve())
    with _SERVERS_LOCK:
        if key not in _SERVERS:
            _SERVERS[key] = OpaServer(key, timeout)
        return _SERVERS[key]


class OpaPolicy:
    """The hand-written refund policy. `server=True` (or an OpaServer) decides through the long-lived engine."""

    def __init__(self, executable: Path | OpaServer, timeout: float = 3.0, server: bool = False) -> None:
        self.server: OpaServer | None = (executable if isinstance(executable, OpaServer)
                                         else opa_server(executable, timeout) if server else None)
        self.executable = executable.executable if isinstance(executable, OpaServer) else executable.resolve()
        self.timeout = timeout
        self.path = Path(str(files("policyguard").joinpath("refund.rego")))
        self.bundle_hash = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.rego = self.path.read_text(encoding="utf-8")

    @property
    def backend(self) -> "Path | OpaServer":
        """What decides: the server when there is one, else the binary to run per decision."""
        return self.server or self.executable

    def evaluate(self, facts: Snapshot) -> Decision:
        try:
            if (facts.bundle_hash != self.bundle_hash
                    or hashlib.sha256(self.path.read_bytes()).hexdigest() != self.bundle_hash):
                raise ValueError("Policy artifact mismatch")
            decision = Decision.model_validate(
                self.server.query("refund-floor", self.rego, "policyguard/decision", facts.model_dump()) if self.server
                else run_opa(self.executable, self.path, facts.model_dump(), "data.policyguard.decision", self.timeout))
            if decision.bundle_hash != facts.bundle_hash:
                raise ValueError("OPA bundle mismatch")
            return decision
        except ENGINE_ERRORS:
            return Decision(kind="ESCALATE", reasons=["POLICY_ENGINE_ERROR"], bundle_hash=facts.bundle_hash)
