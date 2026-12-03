"""What the host knows of one conversation, given to the guard as `session`.

It holds the facts the host established (who is asking, that they passed the identity check) and the user's
confirmations, each of exactly one call: this tool with these arguments.
"""
import json
from collections.abc import Iterator, Mapping
from typing import Any


def _call(tool: str, arguments: Mapping[str, Any]) -> str:
    return json.dumps([tool, arguments], sort_keys=True, default=str)


class Conversation(Mapping[str, Any]):
    def __init__(self, facts: Mapping[str, Any] | None = None) -> None:
        self.facts: dict[str, Any] = dict(facts or {})
        self._confirmed: set[str] = set()

    def __getitem__(self, name: str) -> Any:
        return self.facts[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.facts)

    def __len__(self) -> int:
        return len(self.facts)

    def set(self, name: str, value: Any) -> None:
        """A fact the host established about this conversation."""
        self.facts[name] = value

    def confirm(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The host saw the user say yes to exactly this call."""
        self._confirmed.add(_call(tool, arguments))

    def user_said(self, text: str) -> bool:
        """The user's next message. True when it confirmed the call the guard last asked a confirmation for."""
        return False

    def confirmed(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        """Whether the user confirmed exactly this call. The `confirmed` binding reads it."""
        return _call(tool, arguments) in self._confirmed

    def executed(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """The call ran: its confirmation is used up."""
        self._confirmed.discard(_call(tool, arguments))
