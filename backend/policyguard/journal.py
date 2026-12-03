"""The guard's own log: every decision it made and every call that ran.

Facts about earlier calls ("at most three resets a day", "an order is modified once") are counted from it, shadow mode
writes what would have been refused into it, and `policyguard report` reads it.
"""
from collections.abc import Mapping
from pathlib import Path
from typing import Any


class Journal:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def decided(self, decision: Mapping[str, Any]) -> None:
        """Keep one decision of `Guard.decide_call`: its tool, arguments, facts, kind and rules."""
        raise NotImplementedError

    def executed(self, decision: Mapping[str, Any]) -> None:
        """Keep that the call of this decision (its "tool" and "arguments") has run."""
        raise NotImplementedError

    def count(self, tool: str, same: Mapping[str, Any], hours: float | None = None) -> int:
        """How many calls of `tool` have run whose arguments have these values, in the last `hours` (None: ever)."""
        raise NotImplementedError


def add_commands(commands, with_vocabulary):
    """This module's commands for the command line: {command name: handler(args, domain)}."""
    return {}
