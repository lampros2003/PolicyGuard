"""Take one part of PolicyGuard away at a time and measure what changes.

    python -m scripts.ablations compile --domain airline --samples 3 --run 1 --config nvidia-nemotron --out .tools/ablations

`compile` compiles the τ²-bench policy of a domain as `policyguard compile` does, with a live model, and keeps the
run folder `<out>/<domain>-s<samples>-r<run>`: the database of each compile, the bundle, every model call and
`result.json`. With `--samples 3` the folder also holds each compile's own draft, before the consensus pick, the
settling and the clauses asked again, so one run of three compiles gives the drafts of every step after the compiles.
"""

import argparse
import json
import sys
import time
import traceback
from pathlib import Path

DOMAINS = {
    "airline": {"document": "tau2-airline", "grid": "evaluation/tau2_airline_grid.json", "confirmed": None},
    "retail": {"document": "tau2-retail", "grid": "evaluation/tau2_retail_grid.json", "confirmed": None},
    "telecom": {"document": "tau2-telecom", "grid": None, "confirmed": ["refuel_data"],
                "against": "policies/external/tau2/c0-telecom-draft.json"},
}


def run_folder(out, domain, samples, run):
    return Path(out) / f"{domain}-s{samples}-r{run}"


def compile_run(domain, samples, folder, config, transport=None, say=None):
    """Compile the domain's policy into `folder` as `policyguard compile --samples <samples>` does and write
    `result.json` there: what `compile_policy` returned, or the error that stopped it."""
    from policyguard.compile import compile_policy
    from policyguard.domains import EXTERNAL_DOMAINS
    from policyguard.paths import ROOT

    document = DOMAINS[domain]["document"]
    source_bytes = (ROOT / EXTERNAL_DOMAINS[document]["source"]).read_bytes()
    folder.mkdir(parents=True)
    began = time.monotonic()
    record = {"domain": domain, "document": document, "samples": samples, "model": config["model"]}
    try:
        result = compile_policy(source_bytes, document, config, folder / "run.sqlite3", folder / "bundle", transport,
                                domain=document, samples=samples, progress=say, transcripts=folder / "transcripts")
        record.update(result)
    except Exception as error:  # a lost compile is recorded, and the condition counts it as a run with no draft
        record["error"] = f"{type(error).__name__}: {str(error)[:500]}"
        record["traceback"] = traceback.format_exc()[-2000:]
    record["seconds"] = round(time.monotonic() - began)
    (folder / "result.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def main(argv=None, transport=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    compiling = commands.add_parser("compile", help="compile a domain's policy once and keep the run folder")
    compiling.add_argument("--domain", choices=sorted(DOMAINS), required=True)
    compiling.add_argument("--samples", type=int, default=3)
    compiling.add_argument("--run", type=int, required=True, help="the run's number, which names its folder")
    compiling.add_argument("--config", default="nvidia-nemotron", help="provider config, as for `policyguard compile`")
    compiling.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "compile":
        from policyguard.paths import provider_file
        folder = run_folder(args.out, args.domain, args.samples, args.run)
        if folder.exists():
            parser.exit(2, f"{folder} exists: give another --run\n")
        config = json.loads(provider_file(args.config).read_text(encoding="utf-8"))
        began = time.monotonic()
        say = lambda text: print(f"[{round(time.monotonic() - began):5d} s] {text}", file=sys.stderr, flush=True)
        record = compile_run(args.domain, args.samples, folder, config, transport, say)
        print(json.dumps({key: record.get(key) for key in ("domain", "samples", "completed", "seconds", "open_clauses",
                                                           "settled", "asked_again", "error")}))
        return record
    return None


if __name__ == "__main__":
    main()
