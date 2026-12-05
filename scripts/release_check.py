"""Compatibility wrapper for ``policyguard release-check``.

Usage: python -m scripts.release_check examples/larkspur
       python -m scripts.release_check examples/dot-refunds

"""

import argparse
import json
from pathlib import Path

from policyguard.release import evaluate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("example", type=Path, help="Folder with labelled.json, db.json and gate/")
    parser.add_argument("--gate", type=Path, help="Another gate folder to check against these cases")
    parser.add_argument("--strict-kinds", action="store_true", help="Also fail on the wrong kind of refusal")
    args = parser.parse_args()
    result = evaluate(args.example, args.gate, strict_kinds=args.strict_kinds)
    print(json.dumps(result, indent=2))
    if not result["release_pass"]:
        parser.exit(1)


if __name__ == "__main__":
    main()
