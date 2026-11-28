"""A scripted model for agent-loop suites: `from _scripted import ScriptedModel, tool_turn, text_turn`.

A turn is a list of strands stream events (`tool_turn`, `text_turn`), or `Raise(exc)` /
`Sleep(seconds, turn)` around one. When the script runs out the model answers `final`.
What the loop sent is kept for assertions: `calls`, `seen` (each request's messages as
JSON), `prompts` (each request's last message) and `seen_specs` (the last tool specs).
`structured=fn` answers a structured-output call with `fn(output_model)`; each such call's
(system_prompt, prompt) is kept in `structured_prompts`.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field

from strands.models import Model


def tool_turn(name: str, args: dict, tid: str = "t1") -> list[dict]:
    return [
        {"messageStart": {"role": "assistant"}},
        {"contentBlockStart": {"start": {"toolUse": {"toolUseId": tid, "name": name}}}},
        {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}},
        {"contentBlockStop": {}},
        {"messageStop": {"stopReason": "tool_use"}},
    ]


def text_turn(text: str) -> list[dict]:
    return [
        {"messageStart": {"role": "assistant"}},
        {"contentBlockDelta": {"delta": {"text": text}}},
        {"contentBlockStop": {}},
        {"messageStop": {"stopReason": "end_turn"}},
    ]


@dataclass
class Raise:
    exc: BaseException = field(default_factory=lambda: RuntimeError("model backend exploded"))


@dataclass
class Sleep:
    seconds: float
    turn: list = field(default_factory=lambda: text_turn("done"))


class ScriptedModel(Model):
    """Plays its turns in order, then answers `final`.

    `raise_on=n` raises on the n-th request and `delay` sleeps before every turn; both are
    kept for the suites that used them, and are the same as Raise()/Sleep() in the script.
    """

    def __init__(
        self,
        turns=(),
        *,
        final: str = "done",
        raise_on: int | None = None,
        delay=0.0,
        structured=None,
    ):
        self._turns = list(turns)
        self._final = final
        self._raise_on = raise_on
        self._delay = delay
        self.calls = 0
        self.seen: list[str] = []
        self.prompts: list = []
        self.seen_specs = None
        self._structured = structured
        self.structured_prompts: list = []

    def get_config(self):
        return {}

    def update_config(self, **kw):
        return None

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        self.structured_prompts.append((system_prompt, prompt))
        yield {"output": self._structured(output_model) if self._structured else {}}

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        self.calls += 1
        self.seen.append(json.dumps(messages, default=str))
        self.prompts.append(messages[-1] if messages else None)
        self.seen_specs = tool_specs
        if self._raise_on is not None and self.calls == self._raise_on:
            raise RuntimeError("model backend exploded")
        if self._delay:
            await asyncio.sleep(self._delay)
        turn = self._turns.pop(0) if self._turns else text_turn(self._final)
        if isinstance(turn, Raise):
            raise turn.exc
        if isinstance(turn, Sleep):
            await asyncio.sleep(turn.seconds)
            turn = turn.turn
        for event in turn:
            yield event
