"""The goal lifecycle vocabulary, in a module with no imports so every goal module can use it."""

from enum import StrEnum


class GoalState(StrEnum):
    """A goal's lifecycle, as the control-plane goal store (control-plane/src/ticket/goal.rs)
    writes it. StrEnum members compare equal to the stored strings."""

    PLANNING = "planning"
    READY = "ready"
    RUNNING = "running"
    COMPLETION_PROPOSED = "completion_proposed"
    CANCELLED = "cancelled"
