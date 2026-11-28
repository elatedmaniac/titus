"""One ordered registry for what runs around a tool call.

`before` hooks run in order ahead of the handler. The first that returns a Failure
refuses the call in its place; an Approval it returns becomes the card the human sees,
whether or not the tool asks for one on its own. `after` hooks run on every call that
reached a result, in order, and one may hand back a replacement result text.

A hook registers for one tool or for every tool ("*"). Within a stage, hooks run by
`order`, then by registration. `registered()` lists a stage for tests and docs: what runs
for a tool is readable from one table rather than from scattered membership checks.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("discord-bot.tool-hooks")

EVERY = "*"


@dataclass
class Call:
    """One tool call as the hooks see it; `args` is the dict the handler receives."""

    name: str
    args: dict[str, Any]
    ctx: Any = None  # the RequestContext, or None outside a request
    resumed: bool = False  # the call continues after a human answered
    use_id: str = ""
    stopped_by: str = ""  # the before hook that refused or asked, once one has


@dataclass(order=True)
class _Hook:
    order: int
    seq: int
    tool: str = field(compare=False)
    fn: Callable[..., Any] = field(compare=False)


# Orders below FLOOR belong to the core guards: authority and the egress watch ahead of
# every handler, the result screens and the operation watch right after it. Anything
# else registering there could run before (or instead of) the guards, so it is refused.
FLOOR = 10
CORE = frozenset(
    {
        "app.tools._access",
        "app.tools._egress_watch",
        "app.text_guard._screen_tool_result",
        "app.guardrails._guardrails_tool_result",
        "app.agent._watch_operation",
    }
)


def _qualified(fn) -> str:
    return f"{getattr(fn, '__module__', '?')}.{getattr(fn, '__qualname__', repr(fn))}"


_before: list[_Hook] = []
_after: list[_Hook] = []
_seq = 0


def _register(stage: list[_Hook], tool: str, order: int):
    def decorate(fn):
        global _seq
        if order < FLOOR and _qualified(fn) not in CORE:
            raise ValueError(
                f"tool hook {_qualified(fn)} asks for order {order}; orders below {FLOOR} "
                "are reserved for the core guards (tool_hooks.CORE)"
            )
        _seq += 1
        stage.append(_Hook(order, _seq, tool, fn))
        return fn

    return decorate


def before(tool: str = EVERY, *, order: int = 50):
    """Register `fn(call) -> Failure | Approval | None` ahead of `tool`'s handler."""
    return _register(_before, tool, order)


def after(tool: str = EVERY, *, order: int = 50):
    """Register `fn(call, result, outcome) -> str | None` after `tool` produced a result."""
    return _register(_after, tool, order)


def _matching(stage: list[_Hook], tool: str) -> list[_Hook]:
    return sorted(h for h in stage if h.tool in (EVERY, tool))


async def _call(fn: Callable[..., Any], *args: Any) -> Any:
    out = fn(*args)
    if inspect.isawaitable(out):
        out = await out
    return out


async def run_before(call: Call) -> Any:
    """The first hook result that is not None, or None when every hook let the call pass."""
    for hook in _matching(_before, call.name):
        found = await _call(hook.fn, call)
        if found is not None:
            call.stopped_by = hook.fn.__name__
            return found
    return None


async def run_after(call: Call, result: str, outcome: str) -> str:
    """Every after hook, in order; a string a hook returns replaces the result."""
    for hook in _matching(_after, call.name):
        out = await _call(hook.fn, call, result, outcome)
        if isinstance(out, str):
            result = out
    return result


def registered(stage: str, tool: str | None = None) -> list[tuple[str, int, str]]:
    """(tool, order, hook name) for a stage, in the order they run; `tool` narrows it."""
    hooks = {"before": _before, "after": _after}[stage]
    picked = sorted(hooks) if tool is None else _matching(hooks, tool)
    return [(h.tool, h.order, h.fn.__name__) for h in picked]
