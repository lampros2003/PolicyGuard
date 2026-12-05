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
    args = parser.parse_args()
    result = evaluate(args.example, args.gate)
    print(json.dumps(result, indent=2))
    if not result["release_pass"]:
        parser.exit(1)


if __name__ == "__main__":
    main()
