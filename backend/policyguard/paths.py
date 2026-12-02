"""Where things live.

Shipped data (policies, recorded results) sits at the root of a source checkout and inside the package once installed.
Writable state (the OPA binary, benchmark checkouts, reviewed drafts) goes to `.tools` under POLICYGUARD_HOME when that
is set, else under the checkout, else under ~/.policyguard.
"""

import os
import shutil
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent


def _checkout() -> Path | None:
    candidate = PACKAGE.parents[1]
    return candidate if (candidate / "pyproject.toml").is_file() and (candidate / "policies").is_dir() else None


_CHECKOUT = _checkout()
ROOT = _CHECKOUT or PACKAGE
POLICIES = ROOT / "policies"
DOCS = ROOT / "docs"
HOME = Path(os.environ["POLICYGUARD_HOME"]).resolve() if os.environ.get("POLICYGUARD_HOME") else (
    _CHECKOUT or Path.home() / ".policyguard")
TOOLS = HOME / ".tools"
PINNED_OPA = TOOLS / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")


def _opa() -> Path:
    """The pinned binary once `policyguard install-opa` has run, else an `opa` on PATH, else where the pinned one goes."""
    found = None if PINNED_OPA.is_file() else shutil.which("opa")
    return Path(found) if found else PINNED_OPA


OPA = _opa()
