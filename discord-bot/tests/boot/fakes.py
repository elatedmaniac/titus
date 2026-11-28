"""Just enough Discord to test the approval card offline (interrupt_test)."""

from __future__ import annotations

from typing import Any


class FakeMessage:
    """A posted card. Counts edits so a test can tell "once" from "not at all"."""

    def __init__(self) -> None:
        self.edits = 0
        self.last_content: str = ""
        self.last_view: Any = "unset"  # distinct from None, which means "removed"

    async def edit(self, *, content: str = "", view: Any = None) -> None:
        self.edits += 1
        self.last_content = content
        self.last_view = view


class _Response:
    def __init__(self, parent: FakeInteraction) -> None:
        self._parent = parent

    async def edit_message(self, *, content: str = "", view: Any = None) -> None:
        self._parent.acknowledged = True
        self._parent.content = content

    async def send_message(self, content: str = "", *, ephemeral: bool = False) -> None:
        self._parent.acknowledged = True
        self._parent.ephemeral = ephemeral
        self._parent.content = content


class FakeUser:
    def __init__(self, user_id: int) -> None:
        self.id = user_id


class FakeInteraction:
    """One button click."""

    def __init__(self, user_id: int) -> None:
        self.user = FakeUser(user_id)
        self.acknowledged = False
        self.ephemeral = False
        self.content = ""
        self.response = _Response(self)


def declare_tools(**tiers: str) -> None:
    """Make tools that exist only inside a test visible to the Cedar policy."""
    from app import toolauthz

    known = {  # noqa: SLF001 — register synthetic tool fixtures
        e["uid"]["id"] for e in toolauthz._TOOL_ENTITIES if e["uid"]["type"] == "Tool"
    }
    toolauthz._TOOL_ENTITIES.extend(  # noqa: SLF001
        {
            "uid": {"type": "Tool", "id": name},
            "attrs": {},
            "parents": [{"type": "ToolGroup", "id": tier}],
        }
        for name, tier in tiers.items()
        if name not in known
    )


def setting(name: str, value):
    """`patch.object(settings, name, value)` that refuses a value the field would refuse:
    a raw string the Settings type does not allow is how an illegal mode stayed green."""
    from unittest.mock import patch

    from pydantic import TypeAdapter

    from app.config import Settings, settings

    field = Settings.model_fields[name]
    checked = TypeAdapter(field.annotation).validate_python(value)
    return patch.object(settings, name, checked)
