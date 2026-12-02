"""Where the project's data lives: policies, recorded results and the tools fetched into `.tools`.

The rule language, gateway and review code need none of it. The benchmark adapters, the web demo and the CLI read
policy documents and recorded drafts from the source checkout; set POLICYGUARD_HOME to point an installed package at one.
"""

import os
from pathlib import Path

ROOT = Path(os.environ["POLICYGUARD_HOME"]).resolve() if os.environ.get("POLICYGUARD_HOME") else Path(__file__).resolve().parents[2]
POLICIES = ROOT / "policies"
DOCS = ROOT / "docs"
TOOLS = ROOT / ".tools"
OPA = TOOLS / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
