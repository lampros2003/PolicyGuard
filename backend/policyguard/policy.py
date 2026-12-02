
import hashlib
import json
import os
import subprocess
from collections.abc import Callable, Mapping
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field

from .models import Digest, StrictModel


ENGINE_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)
FIRING = frozenset({"BLOCK", "REQUIRE", "UNKNOWN", "ERROR"})


def fired_rules(result: Mapping[str, Any]) -> list[str]:
    """The rules that stopped or held a decision (BLOCK, REQUIRE, UNKNOWN, ERROR), in draft order."""
    return [row["rule_id"] for row in result["rules"] if row["outcome"] in FIRING]


def guard_decision(evaluate: Callable[[str, dict[str, Any]], Mapping[str, Any]], tool: str,
                   facts: dict[str, Any]) -> dict[str, Any]:
    """Decide one call at an enforcement boundary. Any engine failure becomes ESCALATE: nothing here can allow."""
    try:
        result = evaluate(tool, facts)
    except ENGINE_ERRORS as exc:
        return {"kind": "ESCALATE", "rules": [], "facts": facts, "error": str(exc)[:200]}
    return {"kind": result["kind"], "rules": fired_rules(result), "facts": facts}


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


class OpaPolicy:
    def __init__(self, executable: Path, timeout: float = 3.0) -> None:
        self.executable = executable.resolve()
        self.timeout = timeout
        self.path = Path(str(files("policyguard").joinpath("refund.rego")))
        self.bundle_hash = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def evaluate(self, facts: Snapshot) -> Decision:
        try:
            if (facts.bundle_hash != self.bundle_hash
                    or hashlib.sha256(self.path.read_bytes()).hexdigest() != self.bundle_hash):
                raise ValueError("Policy artifact mismatch")
            decision = Decision.model_validate(run_opa(
                self.executable, self.path, facts.model_dump(), "data.policyguard.decision", self.timeout))
            if decision.bundle_hash != facts.bundle_hash:
                raise ValueError("OPA bundle mismatch")
            return decision
        except ENGINE_ERRORS:
            return Decision(kind="ESCALATE", reasons=["POLICY_ENGINE_ERROR"], bundle_hash=facts.bundle_hash)
