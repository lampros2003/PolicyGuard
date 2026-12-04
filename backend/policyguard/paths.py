"""Where things live.

Shipped data (policies, recorded results) sits at the root of a source checkout and inside the package once installed.
Writable state (the OPA binary, benchmark checkouts, reviewed drafts) goes to `.tools` under POLICYGUARD_HOME when that
is set, else under the checkout, else under ~/.policyguard.
"""

import argparse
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
PROVIDERS = ROOT / "providers"
HOME = Path(os.environ["POLICYGUARD_HOME"]).resolve() if os.environ.get("POLICYGUARD_HOME") else (
    _CHECKOUT or Path.home() / ".policyguard")
TOOLS = HOME / ".tools"
PINNED_OPA = TOOLS / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")


class NoProvider(ValueError, argparse.ArgumentTypeError):
    """No provider config of that name; on the command line its message is the error shown."""


def shipped_providers() -> list[str]:
    """The names of the provider configs that ship with PolicyGuard (`providers/<name>.json`)."""
    return sorted(path.stem for path in PROVIDERS.glob("*.json")) if PROVIDERS.is_dir() else []


def provider_file(given: str | Path) -> Path:
    """The provider config `--config` names: a JSON file, or one that ships with PolicyGuard, by its name
    (`nvidia-nemotron`) or as `providers/<name>.json` from wherever the command runs."""
    path = Path(given)
    if path.is_file():
        return path
    text = str(given).replace("\\", "/")
    name = text.removeprefix("providers/").removesuffix(".json")
    if "/" not in name and name in shipped_providers():
        return PROVIDERS / f"{name}.json"
    names = ", ".join(shipped_providers()) or "none"
    raise NoProvider(f"No provider config at {given}: give a JSON file that names base_url, model, rates and "
                     f"reservation, or the name of one that ships with PolicyGuard ({names})")


def _opa() -> Path:
    """The pinned binary once `policyguard install-opa` has run, else an `opa` on PATH, else where the pinned one goes."""
    found = None if PINNED_OPA.is_file() else shutil.which("opa")
    return Path(found) if found else PINNED_OPA


OPA = _opa()


def find_opa(executable: str | Path | None = None) -> Path | None:
    """The OPA binary to run, or None when there is none: `executable` when it is given, else the pinned one, else an
    `opa` on PATH."""
    if executable is not None:
        return Path(executable) if Path(executable).is_file() else None
    return next((Path(candidate) for candidate in (OPA, PINNED_OPA, shutil.which("opa"))
                 if candidate and Path(candidate).is_file()), None)
