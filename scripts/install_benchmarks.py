"""Fetch the pinned benchmark data the adapter tests and the review screens read, into `.tools`.

    python -m scripts.install_benchmarks              tau2-bench domain data (airline, retail, telecom, banking)
    python -m scripts.install_benchmarks --carbench   also CAR-bench: its code, installed into this environment,
                                                      and its pinned task dataset

Only what is needed is downloaded (shallow, sparse checkouts at the pinned commits). Running it again is a no-op.
FraudBench is not covered: its tests run when a clone at the commit named in scripts/fraudbench.py is at .tools/fraudbench.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from policyguard.benchmarks.carbench_replay import CLONE as CARBENCH, COMMIT as CARBENCH_COMMIT, REPO, REVISION
from policyguard.benchmarks.tau2_guard import DATA as TAU2_DATA
from policyguard.paths import TOOLS

CARBENCH_URL = "https://github.com/CAR-bench/car-bench"


def tau2_pin():
    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    source = project["tool"]["uv"]["sources"]["tau2"]
    return source["git"], source["rev"]


def git(folder, *arguments):
    return subprocess.run(["git", "-C", str(folder), *arguments], check=True, capture_output=True, text=True).stdout.strip()


def head(folder):
    try:
        return git(folder, "rev-parse", "HEAD") if (folder / ".git").exists() else None
    except subprocess.CalledProcessError:
        return None


def checkout(folder, url, commit, sparse):
    """A shallow checkout of exactly `commit`, limited to the `sparse` patterns. True when it was already there."""
    if head(folder) == commit:
        git(folder, "sparse-checkout", "set", *sparse)  # a checkout made with fewer patterns gets the rest
        return True
    if folder.exists() and any(folder.iterdir()):
        raise SystemExit(f"{folder} exists but is not at {commit}; move it away and run this again")
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(folder)], check=True)
    git(folder, "remote", "add", "origin", url)
    git(folder, "sparse-checkout", "set", *sparse)
    git(folder, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)
    git(folder, "checkout", "-q", "FETCH_HEAD")
    if head(folder) != commit:
        raise SystemExit(f"{folder} is at {head(folder)}, expected {commit}")
    return False


def install_tau2():
    url, commit = tau2_pin()
    folder = TAU2_DATA.parent
    # the domains for every check, and the user simulator's guidelines for a live run (scripts.tau2_pilot)
    already = checkout(folder, url, commit, ["--cone", "data/tau2/domains", "data/tau2/user_simulator"])
    domains = sorted(path.name for path in (TAU2_DATA / "tau2" / "domains").iterdir() if path.is_dir())
    print(f"tau2-bench {commit[:8]}: {'already installed' if already else 'installed'} ({', '.join(domains)})")


def install_carbench(dataset):
    already = checkout(CARBENCH, CARBENCH_URL, CARBENCH_COMMIT, ["--no-cone", "/*", "!/results/", "!/docs/"])
    installer = ([shutil.which("uv"), "pip", "install", "--python", sys.executable] if shutil.which("uv")
                 else [sys.executable, "-m", "pip", "install"])
    subprocess.run([*installer, "-q", "-e", str(CARBENCH)], check=True)
    print(f"CAR-bench {CARBENCH_COMMIT[:8]}: {'already cloned' if already else 'cloned'} and installed into this "
          "environment (code licence CC BY-NC-ND 4.0: unmodified, non-commercial research use)")
    if dataset:
        os.environ.setdefault("HF_HOME", str(TOOLS / "hf"))
        import huggingface_hub

        huggingface_hub.snapshot_download(repo_id=REPO, repo_type="dataset", revision=REVISION)
        print(f"CAR-bench dataset {REVISION[:8]}: in {os.environ['HF_HOME']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--carbench", action="store_true", help="also clone and install CAR-bench")
    parser.add_argument("--skip-dataset", action="store_true",
                        help="with --carbench: skip its task dataset (the unit tests do not need it; the reference replay does)")
    args = parser.parse_args()
    if shutil.which("git") is None:
        raise SystemExit("git is required")
    try:
        install_tau2()
        if args.carbench:
            install_carbench(not args.skip_dataset)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"{' '.join(map(str, exc.cmd))} failed:\n{exc.stderr or exc.stdout or ''}") from None


if __name__ == "__main__":
    main()
