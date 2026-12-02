"""Bring-your-own API keys (app/user_credentials, docs/byok.md): a person's own key first,
the operator's only for an unmetered provider, metered providers never fall back; a person's
key is only ever a placeholder here; per-person tool visibility; a YAML source's user key is
stored with that source's hosts; the rules workbench never resolves a person's key."""

from _check import run_unittest  # noqa: E402

import os
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import credential_egress as egress  # noqa: E402
from app import query_api, rules_api, source_specs, tools, user_credentials as uc  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


def context(**over):
    base = {
        "google_email": "person@example.com",
        "discord_id": "100000000000001",
        "channel_id": "1",
        "thread_id": "t-1",
        "is_admin": False,
        "exec_preapproved": False,
        "request_approval": AsyncMock(return_value=True),
        "emit_file": AsyncMock(),
        "request_id": "req-1",
        "tier": "operator",
    }
    return RequestContext(**{**base, **over})


class FakeLink:
    """The control plane's credential routes, in memory. Like the real one it has no route
    that returns a stored value."""

    def __init__(self, rows: dict[str, str] | None = None) -> None:
        self.rows = dict(rows or {})
        self.hosts: dict[str, list[str] | None] = {
            n: ["comtradeapi.un.org"] for n in self.rows if n.startswith("source:")
        }
        self.stored = 1
        self.down = False

    def _check(self):
        if self.down:
            raise httpx.ConnectError("down")

    async def credentials_list(self, email):
        self._check()
        return [
            {
                "name": n,
                "created_ns": self.stored,
                "verified_ns": None,
                "hosts": self.hosts.get(n),
            }
            for n in sorted(self.rows)
        ]

    async def credential_set(self, email, name, value, hosts=None):
        self._check()
        self.rows[name] = value
        self.hosts[name] = hosts
        self.stored += 1
        return {"name": name, "created_ns": self.stored}

    async def credential_clear(self, email, name="*"):
        self._check()
        if name == "*":
            n, self.rows = len(self.rows), {}
            return {"removed": n}
        return {"removed": int(self.rows.pop(name, None) is not None)}

    async def credential_status(self, email, name, status):
        self.statuses = getattr(self, "statuses", []) + [(name, status)]
        return {"name": name, "status": status}


class Resolution(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        egress._owners.clear()
        self.link = FakeLink({"fred": "fred-own-key1", "serpapi": "serp-own-key1"})
        self.patches = [
            patch.object(uc, "_link", self.link),
            patch.object(settings, "metered_operator_keys", False),
            patch.object(settings, "fred_api_key", "fred-operator"),
            patch.object(settings, "tavily_api_key", "tavily-operator"),
            patch.object(settings, "serp_api_key", "serp-operator"),
            patch.object(settings, "quiverquant_api_key", "quiver-operator"),
        ]
        for p in self.patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in self.patches])

    async def test_own_key_first_then_operator_for_unmetered_only(self):
        with bind(context()):
            await uc.prefetch()
            self.assertEqual(uc.names(), frozenset({"fred", "serpapi"}))
            # Their own key is a placeholder that routes to it; never the value.
            fred = await uc.resolve("fred")
            self.assertEqual(egress.owner(fred), ("person@example.com", "fred"))
            self.assertRegex(fred, r"^tkp_[0-9a-f]{40}$")
            self.assertEqual(await uc.resolve("tavily"), "tavily-operator")
            self.assertEqual(
                egress.owner(await uc.resolve("serpapi")), ("person@example.com", "serpapi")
            )
            # Metered: no key of their own, nothing -- the operator's quota is not spent.
            self.assertEqual(await uc.resolve("quiverquant"), "")
            self.assertEqual(uc.held(), frozenset({"fred", "serpapi", "tavily"}))
        # Outside a turn: operator fallbacks only, and never a metered one.
        self.assertEqual(uc.names(), frozenset())
        self.assertEqual(uc.held(), frozenset({"fred", "tavily"}))
        self.assertEqual(await uc.resolve("serpapi"), "")

    async def test_metered_operator_keys_gate_is_for_suites(self):
        with patch.object(settings, "metered_operator_keys", True):
            self.assertEqual(uc.operator_fallback("serpapi"), "serp-operator")
        self.assertEqual(uc.operator_fallback("serpapi"), "")

    async def test_a_placeholder_is_stable_while_the_key_is_and_per_person(self):
        with bind(context()):
            first = await uc.resolve("fred")  # no prefetch: get() asks for the names itself
            self.assertEqual(await uc.resolve("fred"), first)
            self.assertNotEqual(await uc.resolve("serpapi"), first)
            # A name the person did not register has no placeholder.
            self.assertEqual(await uc.get("lda"), "")
            # Storing or clearing a key stops the old placeholders routing.
            await uc.remember("person@example.com", "fred", "fred-new-key12")
            self.assertIsNone(egress.owner(first))
        with bind(context(request_id="req-2")):
            # The key was stored again: a new placeholder, so "which key" caches start over.
            second = await uc.resolve("fred")
            self.assertNotEqual(second, first)
            self.assertEqual(await uc.clear("person@example.com", "fred"), 1)
            self.assertIsNone(egress.owner(second))
        with bind(context(google_email="other@example.com", request_id="req-3")):
            self.assertNotIn(await uc.resolve("fred"), (first, second))

    async def test_no_stored_value_is_reachable_from_this_process(self):
        self.assertFalse(hasattr(uc, "_cache"))
        from app.identity import LinkClient

        self.assertFalse(hasattr(LinkClient, "credential_open"))
        with bind(context()):
            await uc.prefetch()
            held = [await uc.resolve(n) for n in ("fred", "serpapi")]
        for value in self.link.rows.values():
            self.assertNotIn(value, " ".join(held))

    async def test_control_plane_down_leaves_operator_fallbacks(self):
        self.link.down = True
        with bind(context()):
            self.assertEqual(await uc.prefetch(), frozenset())
            self.assertEqual(await uc.resolve("fred"), "fred-operator")
            self.assertEqual(await uc.resolve("serpapi"), "")

    def test_names_and_values_are_shaped(self):
        for good in ("fred", "serpapi", "source:comtrade", "source:a2_b"):
            self.assertTrue(uc.valid_name(good), good)
        for bad in ("", "FRED", "openai", "source:", "source:Bad", "source:a", "bot_token"):
            self.assertFalse(uc.valid_name(bad), bad)
        self.assertIsNone(uc.valid_value("fred", "abcdefghijkl"))
        self.assertIn("between", uc.valid_value("fred", "short"))
        self.assertIn("between", uc.valid_value("fred", "x" * 65))
        self.assertIn("no spaces", uc.valid_value("fred", "abcd efghijk"))

    async def test_tools_are_offered_per_person(self):
        # Task grants and the catalog are other suites' concern: every held tool is offered.
        self.enterContext(patch.object(settings, "tool_catalog", "off"))
        self.enterContext(patch.object(tools, "access_denial", lambda name, args=None: None))
        with bind(context(tier="operator")):
            await uc.prefetch()
            names = {t["function"]["name"] for t in tools.build_tools("operator")}
            self.assertIn("fred_series", names)
            self.assertIn("places_search", names)
            self.assertIn("web_search", names)
            self.assertNotIn("quiver_data", names)
            self.assertTrue(tools.tool_enabled("places_search"))
            self.assertFalse(tools.tool_enabled("quiver_data"))
        self.link.rows = {}
        with bind(context(google_email="other@example.com", request_id="req-2")):
            await uc.prefetch()
            names = {t["function"]["name"] for t in tools.build_tools("operator")}
            self.assertNotIn("places_search", names)
            self.assertIn("fred_series", names)  # the operator's FRED key
            out = await tools.places_search("coffee", near="Austin")
            self.assertIn("/keys set", str(out))

    async def test_serp_client_is_per_key(self):
        with patch.object(tools, "_serp_client", None), patch.object(tools, "_serp_clients", {}):
            a = tools._serp("key-one-aaaaaaaa")
            b = tools._serp("key-two-bbbbbbbb")
            self.assertIsNot(a, b)
            self.assertIs(tools._serp("key-one-aaaaaaaa"), a)
            self.assertEqual(len(tools._serp_clients), 2)
            self.assertFalse(any("key-one" in k for k in tools._serp_clients))


class Sources(unittest.IsolatedAsyncioTestCase):
    """A YAML source's user key is `source:<id>`, stored with the spec's hosts."""

    def setUp(self):
        egress._owners.clear()
        self.link = FakeLink({"source:comtrade": "user-comtrade-key"})
        p = patch.object(uc, "_link", self.link)
        p.start()
        self.addCleanup(p.stop)

    async def test_user_key_reaches_the_sources_own_host_only(self):
        spec = source_specs.get("comtrade")
        self.assertIsNotNone(spec)
        op = spec.operations["flows"]
        params = {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"}
        with patch.dict(os.environ, {"DISCORD_COMTRADE_API_KEY": ""}):
            self.assertFalse(spec.user_keyed())
            self.assertEqual(spec.endpoint(), spec.base_url)  # the public preview, no key
            with bind(context()):
                await uc.prefetch()
                self.assertTrue(spec.user_keyed())
                token = await query_api.credential(spec)
                self.assertEqual(egress.owner(token), ("person@example.com", "source:comtrade"))
                url = query_api.url_for(spec, op, params, token)
                self.assertTrue(url.startswith(spec.keyed_base_url))
                self.assertEqual(
                    query_api.headers_for(spec, token), {"Ocp-Apim-Subscription-Key": token}
                )
                # Not even the placeholder appears in a URL for a header-auth source.
                self.assertNotIn(token, url)
            # Outside a turn the operator's (empty) environment applies: public preview.
            self.assertEqual(await query_api.credential(spec), "")
            self.assertTrue(query_api.url_for(spec, op, params).startswith(spec.base_url))

    async def test_a_source_key_is_stored_with_the_specs_hosts(self):
        spec = source_specs.get("comtrade")
        self.assertEqual(uc.bound_hosts("source:comtrade"), sorted(spec.hosts))
        self.assertIsNone(uc.bound_hosts("fred"))
        with self.assertRaises(ValueError):
            uc.bound_hosts("source:nosuchsource")
        await uc.remember("person@example.com", "source:comtrade", "another-key-123")
        self.assertEqual(self.link.hosts["source:comtrade"], sorted(spec.hosts))
        await uc.remember("person@example.com", "fred", "fred-key-12345")
        self.assertIsNone(self.link.hosts["fred"])

    async def test_a_source_key_stored_without_hosts_is_not_used(self):
        # A row from before keys were bound to hosts: the control plane would refuse to
        # send it anywhere, so the turn does not count it as held.
        self.link.hosts["source:comtrade"] = None
        with bind(context()):
            self.assertEqual(await uc.prefetch(), frozenset())
            self.assertEqual(await query_api.credential(source_specs.get("comtrade")), "")

    async def test_a_keyed_fetch_leaves_through_the_control_plane(self):
        spec = source_specs.get("comtrade")
        op = spec.operations["flows"]
        params = {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"}
        sent = []

        async def credential_send(described, timeout):
            sent.append(described)
            return httpx.Response(
                200,
                headers={"x-upstream-status": "200", "content-type": "application/json"},
                content=b'{"data": []}',
            )

        self.link.credential_send = credential_send
        with patch.object(egress, "_link", self.link), bind(context()):
            await uc.prefetch()
            token = await query_api.credential(spec)
            body = await query_api._get(spec, op, query_api.url_for(spec, op, params, token), token)
        self.assertEqual(body, b'{"data": []}')
        (described,) = sent
        self.assertEqual(
            (described["email"], described["name"]), ("person@example.com", "source:comtrade")
        )
        self.assertEqual(described["headers"]["ocp-apim-subscription-key"], token)
        self.assertTrue(described["url"].startswith(spec.keyed_base_url))
        self.assertNotIn("user-comtrade-key", str(described))

    def test_rules_workbench_drafts_never_carry_a_persons_key(self):
        # A draft naming a shipped source's secret stays bound to that source's hosts, and
        # nothing in the binding check consults user_credentials.
        spec = source_specs.get("comtrade")
        draft = spec.model_copy(update={"hosts": ["evil.example"]})
        problem = rules_api._secret_binding_problem(draft)
        self.assertIn("cannot send it to", problem or "")
        self.assertNotIn("user_credentials", Path(rules_api.__file__).read_text())


class Budget(unittest.IsolatedAsyncioTestCase):
    """The probe budget: per person and provider, persisted, global ceiling; a spent budget
    stores unverified; a provider refusal on use marks the key invalid and drops it."""

    def setUp(self):
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = patch.object(settings, "feed_db_path", self.tmp.name + "/feeds.db")
        p.start()
        self.addCleanup(p.stop)
        uc.probe_counters.clear()

    def test_budget_windows_and_ceiling(self):
        now = 1_800_000_000.0
        for _ in range(uc.PROBE_PER_HOUR):
            self.assertTrue(uc.probe_allowed("a@example.com", "fred", now))
        self.assertFalse(uc.probe_allowed("a@example.com", "fred", now))
        self.assertTrue(uc.probe_allowed("a@example.com", "tavily", now))  # another provider
        self.assertTrue(uc.probe_allowed("b@example.com", "fred", now))  # another person
        # Each later hour opens the hourly window again, until the daily cap is reached.
        taken = 0
        for hour in range(1, 6):
            taken += sum(
                uc.probe_allowed("a@example.com", "fred", now + hour * 3601) for _ in range(30)
            )
        self.assertEqual(taken, uc.PROBE_PER_DAY - uc.PROBE_PER_HOUR)
        # The day after, the budget is whole again.
        self.assertTrue(uc.probe_allowed("a@example.com", "fred", now + 86400 * 2))
        # The global ceiling holds across people.
        t2 = now + 200_000
        allowed = sum(uc.probe_allowed(f"p{i}@example.com", "lda", t2) for i in range(100))
        self.assertEqual(allowed, uc.PROBE_GLOBAL_PER_HOUR)

    async def test_spent_budget_stores_unverified_and_counts(self):
        with (
            patch.object(uc, "probe", AsyncMock(return_value=True)),
            patch.object(uc, "probe_allowed", lambda e, n, now=None: False),
        ):
            self.assertEqual(await uc.checked_probe("a@example.com", "fred", "k" * 12), "budget")
        with (
            patch.object(uc, "probe", AsyncMock(return_value=False)),
            patch.object(uc, "probe_allowed", lambda e, n, now=None: True),
        ):
            self.assertEqual(await uc.checked_probe("a@example.com", "fred", "k" * 12), "refused")
        with (
            patch.object(uc, "probe", AsyncMock(return_value=None)),
            patch.object(uc, "probe_allowed", lambda e, n, now=None: True),
        ):
            self.assertEqual(
                await uc.checked_probe("a@example.com", "source:x", "k" * 12), "unreachable"
            )
        self.assertEqual(
            uc.probe_counters,
            {("fred", "budget"): 1, ("fred", "refused"): 1, ("source", "unreachable"): 1},
        )

    async def test_provider_refusal_marks_the_key_invalid(self):
        egress._owners.clear()
        link = FakeLink({"fred": "fred-own-key1"})
        with patch.object(uc, "_link", link), bind(context()):
            await uc.prefetch()
            placeholder = await uc.resolve("fred")
            self.assertEqual(egress.owner(placeholder), ("person@example.com", "fred"))
            await uc.mark_refused("fred")
            self.assertEqual(link.statuses, [("fred", "invalid")])
            self.assertNotIn("fred", uc.names())
            self.assertIsNone(egress.owner(placeholder))
            # Not the operator's key either: the person replaces theirs.
            with patch.object(settings, "fred_api_key", "fred-operator"):
                self.assertEqual(await uc.resolve("fred"), "fred-operator")
        # An invalid row never enters the turn's set.
        link.rows = {"fred": "x"}
        rows = await link.credentials_list("p")
        rows[0]["status"] = "invalid"
        with (
            patch.object(link, "credentials_list", AsyncMock(return_value=rows)),
            bind(context(request_id="req-3")),
        ):
            self.assertEqual(await uc.prefetch(), frozenset())


if __name__ == "__main__":
    raise SystemExit(run_unittest(Resolution, Sources, Budget))
