"""Declarative data sources: specs validate at boot, the query-API class builds exact,
bounded requests from them, and the generic tools register everywhere a tool must."""

import contextlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import agent, data_catalog, data_sources, query_api, source_specs, tool_provider, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


def context():
    return RequestContext(
        "owner@example.com",
        "1",
        "1",
        "thread-1",
        False,
        False,
        AsyncMock(return_value=True),
        AsyncMock(),
        request_id="request",
        tier="operator",
    )


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    async def aiter_raw(self):
        yield self.body


def fake_transport(pages, calls):
    @contextlib.asynccontextmanager
    async def response(provider, url, credential=None, *, headers=None, statuses=(200,)):
        calls.append((provider, url, headers))
        status, body = pages.pop(0)
        if status not in statuses:
            raise ValueError(f"Provider refused the request (HTTP {status}).")
        yield FakeResponse(status, body)

    return response

    return response


class Specs(unittest.IsolatedAsyncioTestCase):
    def test_comtrade_spec_loads_and_registers_everywhere(self):
        specs = source_specs.load()
        self.assertIn("comtrade", specs)
        spec = specs["comtrade"]
        self.assertEqual(spec.class_, "query_api")
        self.assertIn("flows", spec.operations)
        self.assertTrue(spec.available(), "the public preview needs no key")
        self.assertIn("comtrade", data_catalog.PROVIDERS)
        self.assertEqual(data_sources.HOSTS["comtrade"], {"comtradeapi.un.org"})
        self.assertTrue(any("comtrade" in line for line in source_specs.summary_lines()))
        self.assertIn("Registered data sources", agent.SYSTEM)
        for name in ("source_describe", "source_fetch"):
            self.assertIn(name, tools.DISPATCH)
            self.assertIn(name, tools.TOOL_TIER)
            self.assertIn(name, tool_provider.CORE)
        entities = {
            e["uid"]["id"]
            for e in json.loads(Path("policies/tools.entities.json").read_text())
            if e["uid"]["type"] == "Tool"
        }
        self.assertLessEqual({"source_describe", "source_fetch"}, entities)
        text = source_specs.describe(spec)
        self.assertIn("Operation flows", text)
        self.assertIn("reporterCode (string, required)", text)
        self.assertIn("netWgt=kg", text)
        self.assertIn("period: a comma list is fetched 1 value(s) per call", text)

    def test_propublica_spec_declares_facts_and_registers_predicates(self):
        """A spec's `facts:` reach the vocabulary, the claim domains, the prompt and the
        feedback hints without code; a core predicate it records into stays the core's."""
        from app import reasoning

        spec = source_specs.load()["propublica_nonprofits"]
        self.assertEqual(spec.fact_domain(), "nonprofits")
        for pred in (
            "nonprofit_revenue",
            "nonprofit_assets",
            "nonprofit_ruling",
            "nonprofit_state",
        ):
            self.assertIn(pred, reasoning.VOCABULARY)
            self.assertEqual(reasoning.EXTENSIONS[pred], "spec:propublica_nonprofits")
            self.assertEqual(reasoning._domain(pred), "nonprofits")
            self.assertIn(pred, reasoning.CLAIMABLE)
            self.assertIn(pred, reasoning.TYPED)
        self.assertEqual(reasoning.VOCABULARY["nonprofit_revenue"][0], ("id", "period", "usd"))
        self.assertEqual(reasoning.VOCABULARY["nonprofit_revenue"][3], 2)  # usd is single-valued
        self.assertEqual(reasoning.ARG_KIND["usd"], "money")
        self.assertNotIn("name", reasoning.EXTENSIONS)  # recorded into the core predicate
        self.assertIn("name", spec.operations["search"].facts)
        self.assertEqual(reasoning.extension_decls()["nonprofit_revenue"], 3)
        self.assertEqual(tools.DOMAIN_TOOLS["nonprofits"], ("source_fetch",))
        self.assertIn("nonprofit_revenue", agent.SYSTEM)
        self.assertIn("nonprofit_revenue", reasoning.extract_system())
        self.assertIn(
            "records facts: name(id, name), nonprofit_state(id, state)", source_specs.describe(spec)
        )
        self.assertIn("propublica_nonprofits", data_catalog.PROVIDERS)
        self.assertEqual(data_sources.HOSTS["propublica_nonprofits"], {"projects.propublica.org"})

    def test_rows_keep_every_column_within_the_caps(self):
        """A wide record (a Form 990 extract has sixty columns) loses no column: the rule a
        developer writes may want the last one. Rows and cells in all are capped."""
        from app import reasoning

        wide = [{f"c{i}": i for i in range(90)} | {"name": "x", "flag": True, "none": None}]
        with reasoning.collecting_rows() as raw:
            n = reasoning.observe_rows("t", wide)
        self.assertEqual(n, 92)
        self.assertIn(("cell", (raw[0][1][0], "c89", 89.0)), raw)
        self.assertIn(("cell", (raw[0][1][0], "flag", "yes")), raw)
        with reasoning.collecting_rows() as raw:
            n = reasoning.observe_rows("t", [{f"c{i}": i for i in range(100)}] * 300)
        self.assertEqual(n, reasoning.CELLS_CAP)
        self.assertLessEqual(sum(p == "row" for p, _ in raw), reasoning.ROWS_CAP)

    def test_a_spec_cannot_redefine_the_core(self):
        from app import reasoning

        self.assertIn("core wins", reasoning.extension_problem("kev", ("cve",), {}, "x" * 12) or "")
        self.assertIn(
            "core wins",
            reasoning.extension_problem(
                "nonprofit_x", ("cve", "score"), {"score": "text"}, "x" * 12
            ),
        )
        self.assertIsNone(reasoning.extension_problem("name", ("id", "name"), {}, ""))
        self.assertIn(
            "unknown kind", reasoning.extension_problem("x_y_z", ("q",), {"q": "nope"}, "x" * 12)
        )

    async def test_source_fetch_records_the_declared_facts(self):
        """Rows become ground facts through the spec alone: prefixed ids, dates read as dates,
        a one-record body as one row, the brief listing them as premises."""
        from app import reasoning

        organisation = {
            "organization": {
                "ein": 530196605,
                "name": "American National Red Cross",
                "city": "Washington",
                "state": "DC",
                "ntee_code": "P210",
                "subsection_code": 3,
                "ruling_date": "1938-12-01",
                "tax_period": "2025-06-01",
                "asset_amount": 5052941623,
                "income_amount": 4608946426,
                "revenue_amount": 3916983933,
                "updated_at": "2026-10-21T13:28:56.771Z",
            },
            "filings_with_data": [
                {
                    "ein": 530196605,
                    "tax_prd_yr": 2023,
                    "tax_prd": 202306,
                    "formtype": 0,
                    "totrevenue": 3217077611,
                    "totfuncexpns": 2971106889,
                    "totassetsend": 4028321133,
                    "totliabend": 1008326202,
                    "updated": "2025-08-05T16:09:45.876Z",
                    "pdf_url": None,
                }
            ],
        }
        body = json.dumps(organisation).encode()
        recorded = []
        with (
            bind(context()),
            patch.object(data_catalog, "policy", lambda _p: "1"),
            patch.object(
                data_sources, "stage_bytes", AsyncMock(side_effect=ValueError("no sandbox"))
            ),
            patch.object(data_sources, "response", fake_transport([(200, body), (200, body)], [])),
            reasoning.collecting() as facts,
            reasoning.collecting_rows() as raw,
        ):
            text = await tools.source_fetch(
                "propublica_nonprofits", "organization", {"ein": "530196605"}
            )
            self.assertNotIsInstance(text, tools.Failure)
            self.assertIn("1 row(s) for organization", text)
            recorded += facts + raw
            text = await tools.source_fetch(
                "propublica_nonprofits", "filings", {"ein": "530196605"}
            )
            self.assertNotIsInstance(text, tools.Failure)
            recorded += facts + raw
        self.assertIn(("name", ("ein:530196605", "American National Red Cross")), recorded)
        self.assertIn(("nonprofit_state", ("ein:530196605", "DC")), recorded)
        self.assertIn(("nonprofit_ruling", ("ein:530196605", "1938-12-01")), recorded)
        self.assertIn(
            ("nonprofit_revenue", ("ein:530196605", "2025-06-01", 3916983933.0)), recorded
        )
        self.assertIn(("nonprofit_revenue", ("ein:530196605", "2023", 3217077611.0)), recorded)
        self.assertIn(("nonprofit_liabilities", ("ein:530196605", "2023", 1008326202.0)), recorded)
        research = reasoning.Research(
            [(p, a, "S1 source_fetch(source=propublica_nonprofits)") for p, a in recorded]
        )
        m = research.model()
        self.assertEqual(len(m.facts["nonprofit_revenue"]), 2)
        # Every scalar is on file as cells too: ground for a rule before any predicate exists.
        self.assertEqual(len(m.facts["row"]), 2)
        cells = {(c, v) for _r, c, v in m.facts["cell"]}
        self.assertIn(("totliabend", 1008326202.0), cells)
        self.assertIn(("name", "American National Red Cross"), cells)
        brief = reasoning.brief(research)
        self.assertIn("Rows on file: 2 record(s) with", brief)
        self.assertNotIn("P1. cell(", brief)
        self.assertIn("nonprofit_revenue(ein:530196605, 2023, 3217077611)", brief)
        self.assertIn("Names: ein:530196605 = American National Red Cross", brief)
        claim = reasoning.Claim(
            predicate="nonprofit_revenue",
            args=["ein:530196605", "2023", 3217077611],
            sentence="The Red Cross reported $3,217,077,611 in revenue for 2023.",
        )
        checked = reasoning.check(research, [claim])[0]
        self.assertEqual(checked.verdict, "proved", checked.because)
        wrong = reasoning.Claim(
            predicate="nonprofit_revenue",
            args=["ein:530196605", "2023", 2000000000],
            sentence="The Red Cross reported $2,000,000,000 in revenue for 2023.",
        )
        checked = reasoning.check(research, [wrong])[0]
        self.assertEqual(checked.verdict, "contradicted", checked.because)

    def test_a_bad_spec_is_refused_at_load(self):
        with tempfile.TemporaryDirectory() as d:
            bad = {
                "id": "x",
                "class": "query_api",
                "title": "Broken source",
                "coverage": "ten chars min",
                "base_url": "http://plain.example",
                "hosts": ["plain.example"],
                "operations": {"q": {"description": "d", "path": "/{missing}"}},
            }
            Path(d, "x.yaml").write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                source_specs.load(d)
            bad["base_url"] = "https://plain.example"
            Path(d, "x.yaml").write_text(json.dumps(bad))
            with self.assertRaises(ValueError):  # path placeholder without a parameter
                source_specs.load(d + "/")
        source_specs.load.cache_clear()

    def test_urls_are_built_from_validated_parameters_only(self):
        spec = source_specs.load()["comtrade"]
        op = spec.operations["flows"]
        url = query_api.url_for(
            spec,
            op,
            {"reporterCode": "156", "cmdCode": "0201,0202", "flowCode": "M", "period": "2023"},
        )
        self.assertTrue(url.startswith("https://comtradeapi.un.org/public/v1/preview/C/A/HS?"))
        for piece in (
            "reporterCode=156",
            "cmdCode=0201%2C0202",
            "flowCode=M",
            "period=2023",
            "partnerCode=0",
            "typeCode=C",
            "motCode=0",
        ):
            self.assertIn(piece, url)
        for params, message in [
            ({"reporterCode": "156", "cmdCode": "0201", "flowCode": "M"}, "period is required"),
            (
                {"reporterCode": "156", "cmdCode": "0201", "flowCode": "Z", "period": "2023"},
                "flowCode must be one of",
            ),
            (
                {"reporterCode": "China", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
                "reporterCode does not match",
            ),
            (
                {
                    "reporterCode": "156",
                    "cmdCode": "0201",
                    "flowCode": "M",
                    "period": "2023",
                    "evil": "1",
                },
                "Unknown parameter",
            ),
            ("not a dict", "params must be an object"),
        ]:
            with self.assertRaises(query_api.SourceError) as caught:
                query_api.url_for(spec, op, params)
            self.assertIn(message, str(caught.exception))
        # A key switches to the keyed endpoint and travels as the named header, never in the URL.
        with patch.dict(os.environ, {"DISCORD_COMTRADE_API_KEY": "sekrit"}):
            keyed = query_api.url_for(
                spec,
                op,
                {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
            )
            self.assertTrue(keyed.startswith("https://comtradeapi.un.org/data/v1/get/"))
            self.assertNotIn("sekrit", keyed)
            self.assertEqual(query_api.headers_for(spec), {"Ocp-Apim-Subscription-Key": "sekrit"})
        self.assertEqual(query_api.headers_for(spec), {})

    async def test_fetch_reads_records_reports_errors_and_pages_within_limits(self):
        spec = source_specs.load()["comtrade"]
        row = {
            "period": "2023",
            "reporterCode": 156,
            "partnerCode": 76,
            "cmdCode": "0201",
            "flowCode": "M",
            "netWgt": 1234.5,
            "primaryValue": 9e6,
            "junk": 1,
        }
        calls = []
        with patch.object(
            data_sources,
            "response",
            fake_transport([(200, json.dumps({"data": [row, row]}).encode())], calls),
        ):
            result = await query_api.fetch(
                spec,
                "flows",
                {
                    "reporterCode": "156",
                    "partnerCode": "76",
                    "cmdCode": "0201",
                    "flowCode": "M",
                    "period": "2023",
                },
            )
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["columns"][0], "period")
        self.assertNotIn("junk", result["columns"])
        self.assertEqual(calls[0][0], "comtrade")
        self.assertNotIn("?", result["shown_url"])
        with patch.object(
            data_sources,
            "response",
            fake_transport([(200, json.dumps({"errorMessage": "Invalid reporter"}).encode())], []),
        ):
            with self.assertRaises(query_api.SourceError) as caught:
                await query_api.fetch(
                    spec,
                    "flows",
                    {"reporterCode": "999", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
                )
            self.assertIn("Invalid reporter", str(caught.exception))
        with patch.object(data_sources, "response", fake_transport([(429, b"")], [])):
            with self.assertRaises(query_api.SourceError) as caught:
                await query_api.fetch(
                    spec,
                    "flows",
                    {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
                )
            self.assertIn("rate limiting", str(caught.exception))
        with self.assertRaises(query_api.SourceError):
            await query_api.fetch(spec, "nope", {})
        # A 400 carries the source's own message (Comtrade: {"error": ...}).
        with patch.object(
            data_sources,
            "response",
            fake_transport(
                [
                    (
                        400,
                        json.dumps(
                            {"error": "Maximum number of periods for preview is 1"}
                        ).encode(),
                    )
                ],
                [],
            ),
        ):
            with self.assertRaises(query_api.SourceError) as caught:
                await query_api.fetch(
                    spec,
                    "flows",
                    {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
                )
            self.assertIn("Maximum number of periods", str(caught.exception))
        # Paging: a spec with page settings asks for page 1, 2, ... until a short page or the row cap.
        paged = spec.model_copy(deep=True)
        paged.operations["flows"].response.page = {"param": "page", "size": 2, "max": 5}
        paged.limits.rows = 3
        calls = []
        pages = [
            (200, json.dumps({"data": [row, row]}).encode()),
            (200, json.dumps({"data": [row, row]}).encode()),
        ]
        with patch.object(data_sources, "response", fake_transport(pages, calls)):
            result = await query_api.fetch(
                paged,
                "flows",
                {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2023"},
            )
        self.assertEqual(result["count"], 3, "capped at limits.rows")
        self.assertEqual(len(calls), 2)
        self.assertIn("page=2", calls[1][1])

    async def test_split_fetches_one_period_per_call_and_keeps_partial_rows_on_a_rate_limit(self):
        spec = source_specs.load()["comtrade"]
        row = lambda year: {
            "period": year,
            "reporterCode": 156,
            "partnerCode": 76,
            "cmdCode": "0201",
            "flowCode": "M",
            "netWgt": 1.0,
            "primaryValue": 2.0,
        }  # noqa: E731
        calls = []
        pages = [
            (200, json.dumps({"data": [row("2021")]}).encode()),
            (200, json.dumps({"data": [row("2022")]}).encode()),
            (200, json.dumps({"data": [row("2023")]}).encode()),
        ]
        with (
            patch.object(data_sources, "response", fake_transport(pages, calls)),
            patch.object(query_api.asyncio, "sleep", AsyncMock()) as nap,
        ):
            result = await query_api.fetch(
                spec,
                "flows",
                {
                    "reporterCode": "156",
                    "cmdCode": "0201",
                    "flowCode": "M",
                    "period": "2021,2022,2023",
                },
            )
        self.assertEqual([r[0] for r in result["rows"]], ["2021", "2022", "2023"])
        self.assertEqual(result["calls"], 3)
        self.assertEqual(
            [("period=2021" in c[1], "period=2022" in c[1]) for c in calls],
            [(True, False), (False, True), (False, False)],
        )
        self.assertEqual(nap.await_count, 2, "a gap between calls, none before the first")
        self.assertEqual(result["warnings"], [])
        # With a key the whole list goes in one call.
        with (
            patch.dict(os.environ, {"DISCORD_COMTRADE_API_KEY": "k"}),
            patch.object(
                data_sources,
                "response",
                fake_transport(
                    [(200, json.dumps({"data": [row("2021"), row("2022")]}).encode())], calls := []
                ),
            ),
        ):
            result = await query_api.fetch(
                spec,
                "flows",
                {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2021,2022"},
            )
        self.assertEqual((result["calls"], len(calls)), (1, 1))
        self.assertIn("period=2021%2C2022", calls[0][1])
        # Rate limited after the first value: the rows so far come back with a warning.
        pages = [(200, json.dumps({"data": [row("2021")]}).encode()), (429, b"")]
        with (
            patch.object(data_sources, "response", fake_transport(pages, [])),
            patch.object(query_api.asyncio, "sleep", AsyncMock()),
        ):
            result = await query_api.fetch(
                spec,
                "flows",
                {"reporterCode": "156", "cmdCode": "0201", "flowCode": "M", "period": "2021,2022"},
            )
        self.assertEqual(result["count"], 1)
        self.assertIn("Rate limited after 2021", result["warnings"][0])
        with self.assertRaises(query_api.SourceError):  # too many values for the call cap
            await query_api.fetch(
                spec,
                "flows",
                {
                    "reporterCode": "156",
                    "cmdCode": "0201",
                    "flowCode": "M",
                    "period": ",".join(str(y) for y in range(2000, 2014)),
                },
            )

    async def test_source_fetch_tool_stages_rows_with_a_receipt_or_says_why_not(self):
        rows = [["2023", 156, "China", 76, "Brazil", "0201", "Beef, fresh", "M", 1234.5, 9000000.0]]
        columns = [
            "period",
            "reporterCode",
            "reporterDesc",
            "partnerCode",
            "partnerDesc",
            "cmdCode",
            "cmdDesc",
            "flowCode",
            "netWgt",
            "primaryValue",
        ]
        fetched = {
            "url": "https://x/?a=1",
            "shown_url": "https://comtradeapi.un.org/public/v1/preview/C/A/HS",
            "columns": columns,
            "rows": rows,
            "count": 1,
        }
        staged = AsyncMock(
            return_value={"id": "abc123", "path": "/workspace/asset-abc123.csv", "bytes": 120}
        )
        params = {
            "reporterCode": "156",
            "partnerCode": "76",
            "cmdCode": "0201",
            "flowCode": "M",
            "period": "2023",
        }
        with (
            bind(context()),
            patch.object(query_api, "fetch", AsyncMock(return_value=fetched)),
            patch.object(data_sources, "stage_bytes", staged),
            patch.object(data_catalog, "policy", return_value=1),
        ):
            out = await tools.source_fetch("comtrade", "flows", params)
            self.assertIn("UN Comtrade bilateral trade flows: 1 row(s)", out)
            self.assertIn("China\tBrazil", out.replace("156\t", "").replace("76\t", ""))
            self.assertIn("1,234", out)
            self.assertIn("Staged as asset abc123 at /workspace/asset-abc123.csv", out)
            self.assertIn("Cite as: UN Comtrade", out)
            receipt = staged.call_args.args[4]
            self.assertEqual(
                (receipt["rows"], receipt["units"]["netWgt"], receipt["params"]["period"]),
                (1, "kg", "2023"),
            )
            self.assertEqual(
                staged.call_args.args[1],
                "flows?cmdCode=0201&flowCode=M&partnerCode=76&period=2023&reporterCode=156",
            )
            self.assertTrue(staged.call_args.args[3].startswith(b"period,reporterCode"))
            staged.side_effect = PermissionError(
                "Session membership is required before staging data."
            )
            out = await tools.source_fetch("comtrade", "flows", params)
            self.assertIn("Not staged in the sandbox (Session membership", out)
            self.assertIn("China", out)
        with bind(context()), patch.object(data_catalog, "policy", return_value=1):
            self.assertEqual((await tools.source_fetch("nope", "flows", {})).outcome, "invalid")
            with patch.object(
                query_api,
                "fetch",
                AsyncMock(side_effect=query_api.SourceError("period is required")),
            ):
                refused = await tools.source_fetch("comtrade", "flows", {})
                self.assertEqual((refused.outcome, str(refused)), ("invalid", "period is required"))
            with patch.object(
                query_api, "fetch", AsyncMock(return_value={**fetched, "rows": [], "count": 0})
            ):
                self.assertEqual(
                    (await tools.source_fetch("comtrade", "flows", params)).outcome, "empty"
                )
        with (
            bind(context()),
            patch.object(
                data_catalog,
                "policy",
                side_effect=ValueError("This provider is disabled by the owner."),
            ),
        ):
            self.assertEqual(
                (await tools.source_fetch("comtrade", "flows", params)).outcome, "refused"
            )
        listing = await tools.source_describe("")
        self.assertIn("comtrade", listing)
        self.assertEqual((await tools.source_describe("nope")).outcome, "invalid")

    async def test_precheck_asks_only_when_the_spec_says_always(self):
        self.assertIsNone(
            await tools._precheck_source_fetch(
                {"source": "comtrade", "operation": "flows", "params": {}}
            )
        )
        self.assertIsNone(await tools._precheck_source_fetch({"source": "kaggle"}))
        strict = source_specs.load()["comtrade"].model_copy(update={"approval": "always"})
        with patch.object(source_specs, "get", return_value=strict):
            card = await tools._precheck_source_fetch(
                {"source": "comtrade", "operation": "flows", "params": {"period": "2023"}}
            )
        self.assertIn("Query UN Comtrade", card.title)
        self.assertIn('"period": "2023"', card.detail)


class SingleRecord(unittest.TestCase):
    def test_a_single_record_body_is_opt_in(self):
        op = source_specs.load()["propublica_nonprofits"].operations["organization"]
        self.assertTrue(op.response.single)
        self.assertEqual(query_api.records_of(op, b'{"organization": {"ein": 1}}'), [{"ein": 1}])
        listy = source_specs.load()["propublica_nonprofits"].operations["search"]
        with self.assertRaises(query_api.SourceError):
            query_api.records_of(listy, b'{"organizations": {"message": "rate limited"}}')


if __name__ == "__main__":
    from _check import run_unittest

    raise SystemExit(run_unittest(Specs, SingleRecord))
