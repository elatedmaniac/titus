"""`/keys set|list|clear` (app/key_commands): the key is taken in a modal and answered
ephemerally, its shape is checked, the provider is probed once, a refused key is not stored,
and the listing shows names and states only."""

from _check import run_unittest  # noqa: E402

import os
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import key_commands as kc  # noqa: E402
from app import user_credentials as uc  # noqa: E402
from app.context import RequestContext  # noqa: E402

EMAIL = "person@example.com"


def context():
    return RequestContext(
        google_email=EMAIL,
        discord_id="100000000000001",
        channel_id="1",
        thread_id="dm-1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=True),
        emit_file=AsyncMock(),
        request_id="req-1",
        tier="reader",
    )


class Interaction:
    def __init__(self):
        self.user = NS(id=7)
        self.edits: list[str] = []
        self.modal = None
        self.sent: list[tuple[str, bool]] = []
        self.response = NS(
            send_modal=self._send_modal,
            send_message=self._send_message,
            is_done=lambda: bool(self.edits),
            defer=AsyncMock(),
        )

    async def _send_modal(self, modal):
        self.modal = modal

    async def _send_message(self, content, ephemeral=False):
        self.sent.append((content, ephemeral))

    async def edit_original_response(self, *, content, **_kw):
        self.edits.append(content)


class Commands(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store: dict[str, str] = {}
        self.verified: list[str] = []

        async def remember(email, name, value):
            self.store[name] = value
            return {"name": name}

        async def clear(email, name="*"):
            if name == "*":
                n, self.store = len(self.store), {}
                return n
            return int(self.store.pop(name, None) is not None)

        async def listing(email):
            return [
                {"name": n, "created_ns": 1_700_000_000 * 10**9, "verified_ns": None}
                for n in sorted(self.store)
            ]

        async def set_status(email, name, status):
            self.verified.append(name)

        for p in (
            patch.object(uc, "remember", remember),
            patch.object(uc, "clear", clear),
            patch.object(uc, "listing", listing),
            patch.object(uc, "set_status", set_status),
            patch.object(uc, "probe_allowed", lambda email, name, now=None: True),
            patch.object(kc, "identity", AsyncMock(return_value=context())),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_choices_cover_providers_and_keyed_sources(self):
        values = {c.value for c in kc.choices()}
        self.assertTrue({"serpapi", "quiverquant", "fred", "tavily"} <= values)
        self.assertIn("source:comtrade", values)
        self.assertTrue(all(uc.valid_name(v) for v in values))

    async def test_set_opens_a_modal_and_stores_a_verified_key(self):
        it = Interaction()
        await kc.set_cmd.callback(it, NS(value="fred"))
        self.assertIsInstance(it.modal, kc.KeyModal)
        self.assertEqual(it.edits, [])  # nothing said in the channel yet
        it.modal.value._value = "fred-key-123456"
        with patch.object(uc, "probe", AsyncMock(return_value=True)):
            await it.modal.on_submit(it)
        self.assertEqual(self.store, {"fred": "fred-key-123456"})
        self.assertEqual(self.verified, ["fred"])
        self.assertIn("verified against the provider", it.edits[-1])
        self.assertIn("**fred**", it.edits[-1])
        self.assertNotIn("fred-key-123456", it.edits[-1])

    async def test_a_refused_or_malformed_key_is_not_stored(self):
        it = Interaction()
        modal = kc.KeyModal("tavily")
        modal.value._value = "tvly-refused-key"
        with (
            patch.object(uc, "probe", AsyncMock(return_value=False)),
            self.assertRaises(ValueError) as refused,
        ):
            await modal.on_submit(it)
        self.assertIn("refused", str(refused.exception))
        modal.value._value = "has space in it"
        with self.assertRaises(ValueError):
            await modal.on_submit(it)
        self.assertEqual(self.store, {})
        # The modal's own error hook answers ephemerally when nothing was sent yet.
        await modal.on_error(it, ValueError("Not stored: nope."))
        self.assertEqual(it.sent, [("Not stored: nope.", True)])

    async def test_unreachable_provider_stores_without_verifying(self):
        it = Interaction()
        modal = kc.KeyModal("source:comtrade")
        modal.value._value = "comtrade-key-1234"
        with patch.object(uc, "probe", AsyncMock(return_value=None)):
            await modal.on_submit(it)
        self.assertEqual(self.store, {"source:comtrade": "comtrade-key-1234"})
        self.assertEqual(self.verified, [])
        self.assertIn("could not be reached", it.edits[-1])

    async def test_list_and_clear(self):
        self.store = {"fred": "x", "serpapi": "y"}
        it = Interaction()
        await kc.list_cmd.callback(it)
        self.assertIn("**fred**", it.edits[-1])
        self.assertIn("stored, not verified", it.edits[-1])
        self.assertNotIn("x", it.edits[-1].split("**fred**")[1][:3])
        await kc.clear_cmd.callback(it, NS(value="fred"))
        self.assertIn("Removed 1 key(s)", it.edits[-1])
        self.assertEqual(set(self.store), {"serpapi"})
        await kc.clear_cmd.callback(it, None)
        self.assertIn("Removed 1 key(s)", it.edits[-1])
        self.assertIn("No API keys on file", it.edits[-1])


if __name__ == "__main__":
    raise SystemExit(run_unittest(Commands))
