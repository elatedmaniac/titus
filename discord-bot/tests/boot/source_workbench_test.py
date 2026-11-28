"""The source workbench (app/rules_api.py `/api/rules/source/*`) and the registration it
shares with boot (source_specs.register): a draft goes through the same transport checks as
a baked spec, never carries a literal secret, previews its facts without touching the
vocabulary, and a registered spec is served, and gated, exactly like a file spec."""

from _check import run_unittest  # noqa: E402

import contextlib
import json
import os
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from rules_api_test import client_for  # noqa: E402

from app import (  # noqa: E402
    data_catalog,
    data_sources,
    query_api,
    reasoning,
    source_specs,
    tools,
)
from app.context import RequestContext, bind  # noqa: E402

DRAFT = """\
id: demo_src
class: query_api
title: Demo source
coverage: A demo source for the workbench tests, nothing real.
domain: demo_domain
base_url: https://api.demo.example/v1
hosts: [api.demo.example]
operations:
  lookup:
    description: One thing by id.
    path: /things.json
    params:
      q: {type: string, required: true, description: "words"}
    response: {format: json, records: things}
    columns: [id, label, size]
    facts:
      demo_size:
        meaning: the size the demo source gives a thing
        args: {thing: id, size: size}
        kinds: {thing: entity, size: count}
        prefix: {thing: "demo:"}
"""
BODY = json.dumps(
    {
        "things": [
            {"id": 1, "label": "one", "size": 3},
            {"id": 2, "label": "two"},
            {"id": 3, "size": "lots"},
        ]
    }
).encode()


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self.body = status, body
        self.headers = {"content-type": "application/json"}

    async def aiter_raw(self):
        yield self.body


def transport(pages, calls):
    @contextlib.asynccontextmanager
    async def response(provider, url, credential=None, *, headers=None, statuses=(200,)):
        data_sources.check_url(provider, url)  # the real host/https/port rules
        calls.append((provider, url, set(data_sources.HOSTS.get(provider, ()))))
        status, body = pages.pop(0)
        if status not in statuses:
            raise ValueError(f"Provider refused the request (HTTP {status}).")
        yield FakeResponse(status, body)

    return response


def context():
    return RequestContext(
        "owner@example.com", "1", "1", "thread-1", False, False,
        AsyncMock(return_value=True), AsyncMock(), request_id="request", tier="operator",
    )  # fmt: skip


def old_loop(op, records):
    """tools.source_fetch's inline loop before project_facts, verbatim."""
    for pred, fact in op.facts.items():
        for row in records:
            values = []
            for arg, column in fact.args.items():
                v = query_api.dig(row, column)
                if v is not None and v != "":
                    if arg in fact.prefix:
                        v = f"{fact.prefix[arg]}{v}"
                    elif reasoning.KINDS[reasoning.ARG_KIND[arg]].family == "date":
                        v = str(v)
                values.append(v)
            reasoning.record(pred, *values)
            if fact.as_of:
                reasoning.as_of(query_api.dig(row, fact.as_of))


def registries(spec_id: str, domain: str) -> dict:
    return {
        "spec": source_specs.get(spec_id) is not None,
        "hosts": spec_id in data_sources.HOSTS,
        "provider": spec_id in data_catalog.PROVIDERS,
        "vocabulary": "demo_size" in reasoning.VOCABULARY,
        "domain": "source_fetch" in tools.DOMAIN_TOOLS.get(domain, ()),
    }


class Projection(unittest.TestCase):
    def test_project_facts_matches_the_old_loop_on_propublica(self):
        spec = source_specs.load()["propublica_nonprofits"]
        records = {
            "organization": [
                {"ein": 530196605, "name": "American National Red Cross", "state": "DC",
                 "ruling_date": "1938-12-01", "tax_period": "2025-06-01",
                 "asset_amount": 5052941623, "income_amount": 4608946426,
                 "revenue_amount": 3916983933, "updated_at": "2026-10-21T13:28:56.771Z"},
                {"ein": 1, "name": "", "state": "Nowhere"},
            ],
            "filings": [
                {"ein": 530196605, "tax_prd_yr": 2023, "totrevenue": 3217077611,
                 "totfuncexpns": 2971106889, "totassetsend": 4028321133,
                 "totliabend": 1008326202, "updated": "2025-08-05T16:09:45.876Z"},
                {"ein": 530196605, "tax_prd_yr": None},
            ],
        }  # fmt: skip
        for name, rows in records.items():
            op = spec.operations[name]
            with reasoning.collecting() as old, contextlib.ExitStack() as s:
                old_as_of = s.enter_context(_as_of_sink())
                old_loop(op, rows)
            with reasoning.collecting() as new, contextlib.ExitStack() as s:
                new_as_of = s.enter_context(_as_of_sink())
                got = source_specs.project_facts(op, rows)
            self.assertTrue(old, name)
            self.assertEqual(new, old, name)
            self.assertEqual(new_as_of, old_as_of, name)
            self.assertEqual(sorted(got.facts, key=repr), sorted(new, key=repr), name)
            dry = source_specs.project_facts(op, rows, dry=True)
            self.assertEqual(sorted(dry.facts, key=repr), sorted(new, key=repr), name)
            self.assertTrue(dry.dropped, name)

    def test_dry_previews_a_draft_predicate_and_says_why_rows_drop(self):
        spec = source_specs.SourceSpec.model_validate(__import__("yaml").safe_load(DRAFT))
        op = spec.operations["lookup"]
        rows = json.loads(BODY)["things"]
        got = source_specs.project_facts(op, rows, dry=True)
        self.assertNotIn("demo_size", reasoning.VOCABULARY)
        self.assertEqual(got.facts, [("demo_size", ("demo:1", 3.0))])
        self.assertEqual(got.rows_seen, 3)
        reasons = {d["row"]: d for d in got.dropped}
        self.assertEqual(reasons[1]["reason"], "missing column size")
        self.assertEqual(reasons[1]["column"], "size")
        self.assertIn("size is not a count", reasons[2]["reason"])
        self.assertEqual(reasons[2]["column"], "size")


@contextlib.contextmanager
def _as_of_sink():
    sink: list[str] = []
    token = reasoning.AS_OF.set(sink)
    try:
        yield sink
    finally:
        reasoning.AS_OF.reset(token)


class Registration(unittest.IsolatedAsyncioTestCase):
    def tearDown(self):
        with contextlib.suppress(KeyError):
            source_specs.unregister("demo_src")

    def test_register_and_unregister_reverse_every_registry(self):
        spec = source_specs.SourceSpec.model_validate(__import__("yaml").safe_load(DRAFT))
        off = dict.fromkeys(("spec", "hosts", "provider", "vocabulary", "domain"), False)
        self.assertEqual(registries("demo_src", "demo_domain"), off)
        self.assertEqual(source_specs.register(spec), "live")
        self.assertEqual(registries("demo_src", "demo_domain"), dict.fromkeys(off, True))
        self.assertEqual(data_sources.HOSTS["demo_src"], {"api.demo.example"})
        self.assertEqual(reasoning.EXTENSIONS["demo_size"], "spec:demo_src")
        self.assertIn("demo_size", reasoning.extension_decls())
        self.assertEqual(source_specs.register(spec), "replaced")
        source_specs.unregister("demo_src")
        self.assertEqual(registries("demo_src", "demo_domain"), off)
        self.assertNotIn("demo_size", reasoning.extension_decls())
        with self.assertRaises(KeyError):
            source_specs.unregister("demo_src")

    def test_a_baked_id_changes_only_by_rebuild(self):
        baked = source_specs.load()["propublica_nonprofits"]
        before = (dict(data_sources.HOSTS), dict(data_catalog.PROVIDERS), dict(tools.DOMAIN_TOOLS))
        self.assertEqual(source_specs.register(baked), "live")  # identical: a no-op
        self.assertEqual(
            (dict(data_sources.HOSTS), dict(data_catalog.PROVIDERS), dict(tools.DOMAIN_TOOLS)),
            before,
        )
        changed = baked.model_copy(update={"title": "Something else entirely"})
        with self.assertRaises(ValueError):
            source_specs.register(changed)
        with self.assertRaises(ValueError):
            source_specs.unregister("propublica_nonprofits")
        self.assertEqual(data_catalog.PROVIDERS["propublica_nonprofits"], baked.title)

    def test_boot_registries_hold_every_file_spec(self):
        for spec in source_specs._files().values():
            self.assertEqual(data_sources.HOSTS[spec.id], set(spec.hosts))
            self.assertEqual(data_catalog.PROVIDERS[spec.id], spec.title)
            for op in spec.operations.values():
                for pred in op.facts:
                    self.assertIn(pred, reasoning.VOCABULARY)
            if any(op.facts for op in spec.operations.values()):
                self.assertIn("source_fetch", tools.DOMAIN_TOOLS[spec.fact_domain()])

    async def test_a_registered_spec_is_served_and_still_gated(self):
        spec = source_specs.SourceSpec.model_validate(__import__("yaml").safe_load(DRAFT))
        source_specs.register(spec)
        text = await tools.source_describe("demo_src")
        self.assertIn("Operation lookup", text)
        calls = []
        policy = patch.object(data_catalog, "policy", wraps=data_catalog.policy)
        with (
            bind(context()),
            policy as gate,
            patch.object(
                data_sources, "stage_bytes", AsyncMock(side_effect=ValueError("no sandbox"))
            ),
            patch.object(data_sources, "response", transport([(200, BODY)], calls)),
            reasoning.collecting() as facts,
        ):
            text = await tools.source_fetch("demo_src", "lookup", {"q": "x"})
        self.assertNotIsInstance(text, tools.Failure, text)
        gate.assert_called_with("demo_src")
        self.assertEqual(calls[0][0], "demo_src")
        self.assertIn(("demo_size", ("demo:1", 3.0)), facts)


class Workbench(unittest.IsolatedAsyncioTestCase):
    def tearDown(self):
        with contextlib.suppress(KeyError):
            source_specs.unregister("demo_src")

    async def send(self, client, spec_yaml=DRAFT, params=None, pages=None, calls=None):
        calls = [] if calls is None else calls
        with patch.object(data_sources, "response", transport(pages or [(200, BODY)], calls)):
            return await client.post(
                "/api/rules/source/send",
                json={
                    "spec_yaml": spec_yaml,
                    "operation": "lookup",
                    "params": params or {"q": "x"},
                },
            )

    async def test_send_projects_and_removes_its_hosts(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                calls = []
                r = await self.send(client, calls=calls)
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual(body["shown_url"], "https://api.demo.example/v1/things.json")
                self.assertEqual((body["status"], body["rows_seen"]), (200, 3))
                self.assertEqual(
                    body["facts"], [["demo_size", ["demo:1", 3.0], "S1 demo_src.lookup(q=x)"]]
                )
                self.assertEqual(body["decls"], {"demo_size": 2})
                self.assertEqual(body["columns"], ["id", "label", "size"])
                self.assertEqual(body["rows"][0], {"id": 1, "label": "one", "size": 3})
                self.assertFalse(body["raw"]["truncated"])
                provider, url, hosts_then = calls[0]
                self.assertTrue(provider.startswith("workbench:"))
                self.assertEqual(hosts_then, {"api.demo.example"})
                self.assertNotIn("?", body["shown_url"])
                self.assertFalse([k for k in data_sources.HOSTS if k.startswith("workbench:")])
                self.assertNotIn("demo_size", reasoning.VOCABULARY)
                # A non-2xx upstream is shown, not raised.
                r = await self.send(client, pages=[(404, b'{"error": "none"}')])
                self.assertEqual(
                    (r.status_code, r.json()["status"], r.json()["facts"]), (200, 404, [])
                )

    async def test_send_refusals(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                off_host = DRAFT.replace("example/v1", "example").replace(
                    "path: /things.json", 'path: "@evil.example/x"'
                )
                r = await self.send(client, off_host)
                self.assertEqual((r.status_code, r.json()), (400, {"error": "host not listed"}))
                r = await self.send(client, DRAFT.replace("https://api.demo", "http://api.demo"))
                self.assertEqual((r.status_code, r.json()), (400, {"error": "https only"}))
                r = await self.send(client, params={"q": "bucket.oss-cn-hangzhou.aliyuncs.com"})
                self.assertEqual(
                    (r.status_code, r.json()), (400, {"error": "refused by egress watch"})
                )
                secret = DRAFT.replace(
                    "hosts: [api.demo.example]",
                    "hosts: [api.demo.example]\nauth: {kind: bearer, secret: sk-live-0123456789abcdef}",
                )
                r = await self.send(client, secret)
                self.assertEqual(r.status_code, 400)
                self.assertEqual(r.json()["error"], "invalid spec")
                self.assertIn("auth.secret", {d["path"] for d in r.json()["diagnostics"]})
                r = await client.post("/api/rules/source/check", json={"spec_yaml": secret})
                body = r.json()
                self.assertFalse(body["ok"])
                bad = [d for d in body["diagnostics"] if d["path"] == "auth.secret"]
                self.assertEqual(bad[0]["severity"], "error")
                self.assertEqual(bad[0]["line"], 8)
                self.assertFalse([k for k in data_sources.HOSTS if k.startswith("workbench:")])
                # A named secret is forwarded only from the SOURCE_* namespace or as a shipped
                # source's own secret to that source's hosts: a draft is not a way to carry the
                # bot token or a hand tool's key to a host of its choosing.
                for name, hosts, want in (
                    ("DISCORD_BOT_TOKEN", "[api.demo.example]", "never any other"),
                    ("DEMO_KEY", "[api.demo.example]", "never any other"),
                    ("COMTRADE_API_KEY", "[api.demo.example]", "bound to"),
                ):
                    draft = DRAFT.replace(
                        "hosts: [api.demo.example]",
                        f"hosts: {hosts}\nauth: {{kind: bearer, secret: {name}}}",
                    )
                    r = await self.send(client, draft)
                    self.assertEqual(r.status_code, 400, name)
                    bad = [d for d in r.json()["diagnostics"] if d["path"] == "auth.secret"]
                    self.assertIn(want, bad[0]["message"], name)
                    self.assertFalse([k for k in data_sources.HOSTS if k.startswith("workbench:")])
                r = await client.post("/api/rules/source/check", json={"spec_yaml": "x" * 64_001})
                self.assertEqual(r.status_code, 413)

    async def test_check_describes_a_valid_draft(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post("/api/rules/source/check", json={"spec_yaml": DRAFT})
                body = r.json()
                self.assertTrue(body["ok"], body)
                self.assertEqual(body["spec"]["id"], "demo_src")
                self.assertEqual(body["spec"]["operations"]["lookup"]["params"]["q"]["in"], "query")
                self.assertIn("Operation lookup", body["describe"])
                self.assertIsNone(body["secret"])
                keyed = DRAFT.replace(
                    "hosts: [api.demo.example]",
                    "hosts: [api.demo.example]\nauth: {kind: bearer, secret: SOURCE_DEMO_KEY}",
                )
                body = (
                    await client.post("/api/rules/source/check", json={"spec_yaml": keyed})
                ).json()
                self.assertTrue(body["ok"], body["diagnostics"])
                self.assertEqual(body["secret"], {"name": "SOURCE_DEMO_KEY", "set": False})
                # A shipped source's secret may go to that source's own hosts.
                comtrade = source_specs.load()["comtrade"]
                bound = DRAFT.replace(
                    "hosts: [api.demo.example]",
                    f"hosts: [{sorted(comtrade.hosts)[0]}]\n"
                    f"auth: {{kind: header, name: X-Key, secret: {comtrade.auth.secret}}}",
                ).replace("https://api.demo.example", f"https://{sorted(comtrade.hosts)[0]}")
                body = (
                    await client.post("/api/rules/source/check", json={"spec_yaml": bound})
                ).json()
                self.assertFalse(
                    [d for d in body["diagnostics"] if d["path"] == "auth.secret"], body
                )
                broken = DRAFT.replace("type: string", "type: text")
                body = (
                    await client.post("/api/rules/source/check", json={"spec_yaml": broken})
                ).json()
                self.assertFalse(body["ok"])
                self.assertIsNone(body["spec"])
                path = "operations.lookup.params.q.type"
                hit = [d for d in body["diagnostics"] if d["path"] == path]
                self.assertEqual(hit[0]["line"], 13, body["diagnostics"])

    async def test_project_reports_drop_reasons_without_network(self):
        op_yaml = DRAFT.split("  lookup:\n", 1)[1]
        op_yaml = "\n".join(line[4:] for line in op_yaml.splitlines())
        with ExitStack() as stack:
            async with client_for(stack) as client:
                with patch.object(data_sources, "response", side_effect=AssertionError("network")):
                    r = await client.post(
                        "/api/rules/source/project",
                        json={"operation_yaml": op_yaml, "text": BODY.decode()},
                    )
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual(body["facts"], [["demo_size", ["demo:1", 3.0], "S1 paste"]])
                self.assertEqual(
                    [(d["row"], d["column"]) for d in body["dropped"]], [(1, "size"), (2, "size")]
                )
                csv = "id,label,size\n7,seven,9\n"
                r = await client.post(
                    "/api/rules/source/project",
                    json={"operation_yaml": op_yaml, "text": csv, "format": "csv"},
                )
                self.assertEqual(r.json()["facts"], [["demo_size", ["demo:7", 9.0], "S1 paste"]])
                r = await client.post(
                    "/api/rules/source/project",
                    json={"operation_yaml": "description: x\n", "text": "{}"},
                )
                self.assertEqual(r.status_code, 400)
                self.assertEqual(r.json()["error"], "invalid operation")

    async def test_register_routes(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post("/api/rules/source/register", json={"spec_yaml": DRAFT})
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual(
                    (body["id"], body["status"], body["durable"], body["domain"], body["facts"]),
                    ("demo_src", "live", False, "demo_domain", ["demo_size"]),
                )
                self.assertIn("demo_size", reasoning.VOCABULARY)
                r = await client.post("/api/rules/source/register", json={"spec_yaml": DRAFT})
                self.assertEqual(r.json()["status"], "replaced")
                r = await client.delete("/api/rules/source/register/demo_src")
                self.assertEqual(r.json(), {"id": "demo_src", "status": "removed"})
                self.assertNotIn("demo_size", reasoning.VOCABULARY)
                r = await client.delete("/api/rules/source/register/demo_src")
                self.assertEqual(r.status_code, 404)
                r = await client.delete("/api/rules/source/register/propublica_nonprofits")
                self.assertEqual(r.status_code, 409)
                baked = Path(source_specs.SOURCES_DIR, "propublica_nonprofits.yaml").read_text()
                r = await client.post("/api/rules/source/register", json={"spec_yaml": baked})
                self.assertEqual((r.status_code, r.json()["status"]), (200, "live"))
                other = baked.replace(
                    "title: ProPublica Nonprofit Explorer", "title: Another title"
                )
                r = await client.post("/api/rules/source/register", json={"spec_yaml": other})
                self.assertEqual(r.status_code, 409, r.text)
                r = await client.post(
                    "/api/rules/source/register",
                    json={
                        "spec_yaml": DRAFT.replace(
                            "kinds: {thing: entity, size: count}",
                            "kinds: {thing: entity, size: nope}",
                        )
                    },
                )
                self.assertEqual(r.status_code, 400)
                self.assertEqual(r.json()["error"], "invalid spec")
                self.assertIsNone(source_specs.get("demo_src"))


if __name__ == "__main__":
    raise SystemExit(run_unittest(Projection, Registration, Workbench))
