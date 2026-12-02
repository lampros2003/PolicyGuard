"""Compile a policy into a reviewable rule bundle (the same as `policyguard compile`)."""

import sys

from policyguard.cli import main
from policyguard.compile import compile_policy  # noqa: F401 (imported by the tests and by other scripts)

if __name__ == "__main__":
    sys.argv.insert(1, "compile")
    main()
