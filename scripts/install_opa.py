
import hashlib
import os
import platform
import urllib.request
from pathlib import Path


VERSION = "1.20.2"
ASSETS = {
    "Windows": ("opa_windows_amd64.exe", "e2f2e2b735ab98f316171ca47a6b352288cdeb5a616e31aa16335b8934748453"),
    "Linux": ("opa_linux_amd64_static", "69da5179ee403d10fa11bab6cfb4ffb0d23dba5f9b682fa977db772a1da5670f"),
}


def main():
    if platform.machine().lower() not in {"amd64", "x86_64"}:
        raise SystemExit("Only pinned x86_64 binaries are supported")
    asset, expected = ASSETS[platform.system()]
    target = Path(__file__).resolve().parents[1] / ".tools" / asset
    target.parent.mkdir(exist_ok=True)
    if target.exists():
        raw = target.read_bytes()
    else:
        url = f"https://github.com/open-policy-agent/opa/releases/download/v{VERSION}/{asset}"
        with urllib.request.urlopen(url, timeout=60) as response:
            raw = response.read()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit("OPA checksum mismatch; nothing installed")
    if not target.exists():
        temporary = target.with_suffix(".download")
        temporary.write_bytes(raw)
        temporary.replace(target)
    if os.name != "nt":
        target.chmod(0o755)
    print(f"OPA {VERSION}: {target.name} (SHA-256 verified)")


if __name__ == "__main__":
    main()

