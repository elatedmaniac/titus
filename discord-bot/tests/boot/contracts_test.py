"""Evidence contracts, table-driven: each adapter, given one request, projects exactly the
facts its record states and leaves a receipt; a mismatched, malformed or incomplete record
admits nothing and is never read as absence. The generic contract core (schema, identity,
mutation, cancellation) first, then the providers (KEV, GLEIF, NVD, integrity records,
QuiverQuant rows), then what the travel, video, economy, CVE and ATT&CK tools record from
their structured data only. Every case collects through `_evidence.collecting`."""

from _check import check, run_cases, summary  # noqa: E402

import asyncio
from dataclasses import replace
from datetime import date, timedelta
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402
from pydantic import BaseModel, ConfigDict  # noqa: E402

from _evidence import (  # noqa: E402
    MANUEL,
    QUIVER_ROWS,
    VIDEO,
    FakeClient,
    acollect,
    collect,
    collecting,
    fred_client,
)
from app import agent, evidence, integrity_evidence as ie, reasoning, tools  # noqa: E402
from app import lookup_evidence as contracts  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app.evidence import EvidenceError  # noqa: E402
from app.lookup_evidence import cve_observation  # noqa: E402
from app import serp_evidence  # noqa: E402

tmp = tempfile.TemporaryDirectory()


# ── 1. The generic contract core ─────────────────────────────────────────────


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key: str


class Result(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key: str
    complete: bool
    value: float | None


CONTRACT = evidence.Contract(
    "test.score",
    "1",
    "fixture",
    Request,
    Result,
    "key",
    "key",
    "complete",
    (evidence.Projection("cvss", ("key", "value")),),
)
CVE = "CVE-2024-1234"


class Filing(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    year: int
    revenue: float | None


class OrgResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key: str
    complete: bool
    filings: list[Filing]


class Contracts(unittest.IsolatedAsyncioTestCase):
    def test_a_projection_declares_its_predicate_and_reads_rows(self):
        """One contract line declares a predicate (registered beside the core) and reads one
        fact per row of a list field; every scalar also lands as row/cell facts."""
        contract = evidence.Contract(
            "test.org",
            "1",
            "fixture",
            Request,
            OrgResult,
            "key",
            "key",
            "complete",
            (
                evidence.Projection(
                    "fixture_revenue",
                    ("key", "year", "revenue"),
                    rows="filings",
                    meaning="the organisation's revenue for a tax year, from the fixture",
                    kinds={"key": "entity", "year": "date", "revenue": "money"},
                    single="revenue",
                    prefix={"key": "ein:"},
                ),
            ),
        )

        @evidence.observed(contract)
        def adapter(request):
            return OrgResult(
                key=request.key,
                complete=True,
                filings=[Filing(year=2023, revenue=5.0), Filing(year=2022, revenue=None)],
            )

        self.assertEqual(reasoning.EXTENSIONS["fixture_revenue"], "contract:test.org")
        self.assertEqual(reasoning.VOCABULARY["fixture_revenue"][3], 2)
        with collecting() as (facts, receipts), reasoning.collecting_rows() as raw:
            adapter(Request(key="530196605"))
        self.assertEqual(
            facts, [("fixture_revenue", ("ein:530196605", "2023", 5.0))]
        )  # the None row: unknown
        self.assertEqual(receipts[0].fields[0].state, "valid")
        rows = [a for p, a in raw if p == "row"]
        cells = {(a[1], a[2]) for p, a in raw if p == "cell"}
        self.assertEqual(len(rows), 3)  # the output itself and its two filings
        self.assertIn(("year", 2023.0), cells)
        self.assertIn(("key", "530196605"), cells)
        self.assertIn(("complete", "yes"), cells)
        # A declaration the core would lose to is refused at wrap time.
        with self.assertRaises(ValueError):
            evidence.observed(
                evidence.Contract(
                    "test.bad",
                    "1",
                    "fixture",
                    Request,
                    Result,
                    "key",
                    "key",
                    "complete",
                    (
                        evidence.Projection(
                            "cvss", ("key", "value"), meaning="x" * 12, kinds={"value": "text"}
                        ),
                    ),
                )
            )
        reasoning.forget_extension("fixture_revenue")

    def test_positive(self):
        @evidence.observed(CONTRACT)
        def adapter(request):
            return Result(key=request.key, complete=True, value=9.4)

        with collecting() as (facts, receipts):
            adapter({"key": CVE})
        self.assertEqual(facts, [("cvss", (CVE, 9.4))])
        self.assertEqual(receipts[0].fields[0].state, "valid")
        self.assertEqual(adapter.__name__, "adapter")
        self.assertEqual(len(receipts[0].contract_sha256), 64)
        self.assertEqual(receipts[0].committed("S1", "ok").outcome, "ok")
        self.assertEqual(receipts[0].outcome, "")

    def test_invalid_input_never_invokes(self):
        adapter = evidence.observed(CONTRACT)(lambda _: self.fail("executed"))
        for request in ({"key": 1}, {"key": CVE, "extra": True}, Request.model_construct(key=1)):
            with self.subTest(request=request), collecting() as (facts, receipts):
                with self.assertRaises(evidence.EvidenceError):
                    adapter(request)
                self.assertEqual(facts, [])
                self.assertEqual(receipts[0].status, "invalid")

    def test_output_identity_and_schema(self):
        for output in (
            {"key": "CVE-2024-9999", "complete": True, "value": 5.0},
            {"key": CVE, "complete": "true", "value": 5.0},
            {"key": CVE, "complete": True, "value": "5"},
            Result.model_construct(key=CVE, complete=True, value="5"),
            Result(key=CVE, complete=True, value=float("nan")),
        ):
            with self.subTest(output=output), collecting() as (facts, receipts):
                adapter = evidence.observed(CONTRACT)(lambda _, output=output: output)
                with self.assertRaises(evidence.EvidenceError):
                    adapter({"key": CVE})
                self.assertEqual(facts, [])
                self.assertEqual(receipts[0].status, "invalid")

    def test_kind_rejection_is_not_absence(self):
        adapter = evidence.observed(CONTRACT)(lambda r: Result(key=r.key, complete=True, value=99))
        with collecting() as (facts, receipts):
            adapter({"key": CVE})
        self.assertEqual(facts, [])
        self.assertEqual(receipts[0].fields[0].state, "invalid")

    def test_null_is_unknown_even_when_complete(self):
        for complete in (True, False):
            adapter = evidence.observed(CONTRACT)(
                lambda r, complete=complete: Result(key=r.key, complete=complete, value=None)
            )
            with collecting() as (facts, receipts):
                adapter({"key": CVE})
            self.assertEqual(facts, [])
            self.assertEqual(receipts[0].fields[0].state, "unknown")

    def test_mutation_rejected_and_caller_unchanged(self):
        @evidence.observed(CONTRACT)
        def adapter(request):
            request.key = "CVE-2024-9999"
            return Result(key=request.key, complete=True, value=5)

        request = Request(key=CVE)
        with collecting() as (facts, receipts), self.assertRaises(evidence.EvidenceError):
            adapter(request)
        self.assertEqual(request.key, CVE)
        self.assertEqual(facts, [])
        self.assertEqual(receipts[0].subject, CVE)

    def test_contract_rejects_invention_and_derived_facts(self):
        for predicate, fields in (
            ("invented", ("key",)),
            ("urgent", ("key",)),
            ("no_match", ("key", "key")),
            ("cvss", ("missing", "value")),
        ):
            with self.subTest(predicate=predicate), self.assertRaises(ValueError):
                evidence.observed(
                    replace(CONTRACT, projections=(evidence.Projection(predicate, fields),))
                )
        with self.assertRaises(ValueError):
            evidence.observed(replace(CONTRACT, projections=CONTRACT.projections * 2))

    async def test_async_isolation(self):
        @evidence.observed(CONTRACT)
        async def adapter(request):
            await asyncio.sleep(0)
            return Result(key=request.key, complete=True, value=5)

        async def call(key):
            with collecting() as results:
                await adapter({"key": key})
                return results

        first, second = await asyncio.gather(call(CVE), call("CVE-2024-9999"))
        self.assertEqual(first[0], [("cvss", (CVE, 5.0))])
        self.assertEqual(second[1][0].subject, "CVE-2024-9999")
        self.assertIsNone(evidence.SINK.get())

    async def test_cancellation_receipt(self):
        @evidence.observed(CONTRACT)
        async def adapter(_):
            raise asyncio.CancelledError()

        with collecting() as (facts, receipts), self.assertRaises(asyncio.CancelledError):
            await adapter({"key": CVE})
        self.assertEqual(facts, [])
        self.assertEqual(receipts[0].status, "execution_failed")

    async def test_harness_commits_only_successful_facts(self):
        adapter = evidence.observed(CONTRACT)(lambda r: Result(key=r.key, complete=True, value=5))
        for outcome in ("ok", "invalid"):

            async def tool(outcome=outcome):
                adapter({"key": CVE})
                return "ok" if outcome == "ok" else tools.Failure("failed", outcome)

            context = RequestContext(
                google_email="tester@example.invalid",
                discord_id="1",
                channel_id="1",
                thread_id="1",
                is_admin=False,
                exec_preapproved=False,
                request_approval=AsyncMock(return_value=False),
                emit_file=AsyncMock(),
            )
            with (
                bind(context),
                patch.dict(agent.DISPATCH, {"observation_fixture": tool}),
                patch.object(tools, "authorize", AsyncMock(return_value=None)),
                patch.object(tools, "access_denial", return_value=None),
            ):
                await agent._run_tool("observation_fixture", {})
            projected = [f for f in context.loop.facts if f[0] not in reasoning.RAW]
            self.assertEqual(len(projected), int(outcome == "ok"))
            if outcome == "ok":  # the harness files the call's row/cell facts apart from them
                self.assertTrue(any(f[0] == "row" for f in context.loop.rows))
                self.assertFalse(any(f[0] in reasoning.RAW for f in context.loop.facts))
            self.assertEqual(context.loop.observations[0].outcome, outcome)
            self.assertTrue(context.loop.observations[0].call_source.startswith("S1 "))
            self.assertIsNone(evidence.SINK.get())
            self.assertIsNone(reasoning.SINK.get())

    def test_different_domain_and_field_names(self):
        class Country(BaseModel):
            subject: str
            full: bool
            country: str

        contract = replace(
            CONTRACT,
            name="test.country",
            provider="registry",
            output_schema=Country,
            output_subject="subject",
            completeness="full",
            projections=(evidence.Projection("jurisdiction", ("subject", "country")),),
        )
        adapter = evidence.observed(contract)(
            lambda r: {"country": "US", "full": True, "subject": r.key}
        )
        with collecting() as (facts, receipts):
            adapter({"key": "Example Corporation"})
        self.assertEqual(facts, [("jurisdiction", ("Example Corporation", "US"))])
        self.assertEqual(receipts[0].provider, "registry")

    def test_nvd_identity(self):
        with collecting() as (facts, receipts), self.assertRaises(evidence.EvidenceError):
            cve_observation(
                {"subject": CVE, "payload": {"vulnerabilities": [{"cve": {"id": "CVE-2024-9999"}}]}}
            )
        self.assertEqual(facts, [])
        self.assertEqual(receipts[0].status, "invalid")

    async def test_nvd_invalid_or_incomplete_not_no_match(self):
        for payload in (
            {},
            {"vulnerabilities": []},
            {"vulnerabilities": [], "totalResults": 1},
            {"vulnerabilities": [{"cve": {"id": "CVE-2024-9999"}}]},
        ):
            client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda _, payload=payload: httpx.Response(200, json=payload)
                ),
                base_url="https://example.invalid",
            )
            async with client:
                with (
                    patch.object(tools, "_nvd_http", client),
                    patch.object(tools._nvd_bucket, "wait", AsyncMock()),
                    collecting() as (facts, _),
                ):
                    result = await tools._cve_lookup(CVE)
                self.assertIsInstance(result, tools.Failure)
                self.assertEqual(facts, [])

    async def test_nvd_explicit_empty(self):
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(200, json={"vulnerabilities": [], "totalResults": 0})
            ),
            base_url="https://example.invalid",
        )
        async with client:
            with (
                patch.object(tools, "_nvd_http", client),
                patch.object(tools._nvd_bucket, "wait", AsyncMock()),
                collecting() as (facts, receipts),
            ):
                await tools._cve_lookup(CVE)
        self.assertEqual(facts, [("no_match", ("nvd", CVE))])
        self.assertTrue(receipts[0].complete)

    async def test_nvd_zero_score_and_null_publication(self):
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": CVE,
                        "published": None,
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 0, "baseSeverity": "NONE"}}
                            ]
                        },
                    }
                }
            ]
        }
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload)),
            base_url="https://example.invalid",
        )
        async with client:
            with (
                patch.object(tools, "_nvd_http", client),
                patch.object(tools._nvd_bucket, "wait", AsyncMock()),
                patch.object(tools, "_kev_index", AsyncMock(return_value={})),
                patch.object(tools, "_epss_for", AsyncMock(return_value={})),
                collecting() as (facts, _),
            ):
                result = await tools._cve_lookup(CVE)
        self.assertNotIsInstance(result, tools.Failure)
        self.assertIn("CVSS: 0.0 NONE", result)
        self.assertIn(("cvss", (CVE, 0.0)), facts)
        self.assertFalse(any(pred == "published" for pred, _ in facts))

    def test_missing_nvd_attribute_is_not_proof(self):
        research = reasoning.Research([("cvss", (CVE, 5.0), "S1")])
        claim = reasoning.Claim(
            predicate="unrecorded", args=[CVE, "epss"], sentence="No EPSS score"
        )
        checked = reasoning._unrecorded(claim, [CVE, "epss"], research.model(), {})
        self.assertEqual(checked.verdict, "unsupported")


# ── 2. Providers: KEV, GLEIF, NVD ────────────────────────────────────────────

CVE = "CVE-2024-1234"
LEI = "5493001KJTIIGC8Y1R12"


def entity():
    return {
        "id": LEI,
        "attributes": {
            "lei": LEI,
            "entity": {
                "legalName": {"name": "Example"},
                "jurisdiction": "US",
                "creationDate": "2000-01-02",
                "status": "ACTIVE",
            },
            "registration": {"status": "LAPSED", "initialRegistrationDate": "2010-02-03"},
        },
    }


class Providers(unittest.IsolatedAsyncioTestCase):
    def test_kev_valid_catalogue_and_projection(self):
        row = {
            "cveID": CVE,
            "dateAdded": "2024-06-01",
            "dueDate": "2024-06-21",
            "knownRansomwareCampaignUse": "Known",
        }
        with collecting() as (facts, receipts):
            index = contracts.kev_index({"count": 1, "vulnerabilities": [row]})
            contracts.kev_observation({"subject": CVE, "payload": index[CVE]})
        self.assertIn(("kev", (CVE, "2024-06-01", "2024-06-21")), facts)
        self.assertEqual(receipts[0].contract, "cisa.kev")

    def test_kev_malformed_catalogues_cannot_mean_absence(self):
        row = {"cveID": CVE, "dateAdded": "2024-06-01", "dueDate": "2024-06-21"}
        for payload in (
            {},
            {"vulnerabilities": []},
            {"count": True, "vulnerabilities": []},
            {"count": 1, "vulnerabilities": []},
            {"count": 2, "vulnerabilities": [row, row]},
            {"count": 1, "vulnerabilities": [{**row, "cveID": "wrong"}]},
        ):
            with self.subTest(payload=payload), collecting() as (facts, _):
                with self.assertRaises(ValueError):
                    contracts.kev_index(payload)
                self.assertFalse(facts)
        self.assertEqual(contracts.kev_index({"count": 0, "vulnerabilities": []}), {})

    def test_kev_subject_mismatch(self):
        with collecting() as (facts, receipts), self.assertRaises(EvidenceError):
            contracts.kev_observation(
                {
                    "subject": CVE,
                    "payload": {
                        "cveID": "CVE-2024-9999",
                        "dateAdded": "2024-06-01",
                        "dueDate": "2024-06-21",
                    },
                }
            )
        self.assertFalse(facts)
        self.assertEqual(receipts[0].status, "invalid")

    async def test_kev_bad_feed_is_not_cached_or_negative(self):
        nvd = httpx.AsyncClient(
            base_url="https://example.test",
            transport=httpx.MockTransport(
                lambda _: httpx.Response(200, json={"vulnerabilities": [{"cve": {"id": CVE}}]})
            ),
        )
        kev = httpx.AsyncClient(
            base_url="https://example.test",
            transport=httpx.MockTransport(
                lambda _: httpx.Response(200, json={"count": 3, "vulnerabilities": []})
            ),
        )
        cache = {"at": 0.0, "rows": {}}
        try:
            with (
                patch.object(tools, "_nvd_http", nvd),
                patch.object(tools, "_kev_http", kev),
                patch.object(tools, "_kev_cache", cache),
                patch.object(tools, "_epss_for", AsyncMock(return_value={})),
                patch.object(tools._nvd_bucket, "wait", AsyncMock()),
                collecting() as (facts, _),
            ):
                output = await tools._cve_lookup(CVE)
            self.assertIn("listing status unknown", output)
            self.assertFalse({p for p, _ in facts} & {"kev", "not_in_kev"})
            self.assertEqual(cache, {"at": 0.0, "rows": {}})
        finally:
            await nvd.aclose()
            await kev.aclose()

    def test_lei_dates_and_statuses_separate(self):
        with collecting() as (facts, receipts):
            contracts.lei_observation({"subject": f"lei:{LEI}", "payload": entity()})
        self.assertIn(("created", (f"lei:{LEI}", "2000-01-02")), facts)
        self.assertIn(("lei_issued", (f"lei:{LEI}", "2010-02-03")), facts)
        self.assertIn(("lei_status", (f"lei:{LEI}", "LAPSED")), facts)
        self.assertEqual(receipts[0].provider, "gleif")

    def test_lei_identity_mismatch(self):
        for subject, record in (
            ("lei:765LHXWGK1KXCLTFYQ30", entity()),
            (f"lei:{LEI}", {**entity(), "id": "765LHXWGK1KXCLTFYQ30"}),
        ):
            with collecting() as (facts, receipts):
                with self.assertRaises(EvidenceError):
                    contracts.lei_observation({"subject": subject, "payload": record})
                self.assertFalse(facts)
                self.assertEqual(receipts[0].status, "invalid")

    def test_missing_and_invalid_fields_are_not_absence(self):
        record = entity()
        record["attributes"]["entity"]["creationDate"] = "not-a-date"
        record["attributes"]["entity"]["jurisdiction"] = None
        with collecting() as (facts, receipts):
            contracts.lei_observation({"subject": f"lei:{LEI}", "payload": record})
        states = {f.predicate: f.state for f in receipts[0].fields}
        self.assertEqual(states["created"], "invalid")
        self.assertEqual(states["jurisdiction"], "unknown")
        research = reasoning.Research([(p, a, "S1") for p, a in facts])
        claim = reasoning.Claim(
            sentence="No creation date", predicate="unrecorded", args=[f"lei:{LEI}", "created"]
        )
        result = reasoning._unrecorded(claim, claim.args, research.model(), {})
        self.assertEqual(result.verdict, "unsupported")

    def test_epss_string_zero_and_subset(self):
        with collecting() as (facts, receipts):
            result = contracts.epss_batch(
                [CVE, "CVE-2024-9999"], {"data": [{"cve": CVE, "epss": "0"}]}
            )
        self.assertEqual(result, {CVE: 0.0})
        self.assertEqual(facts, [("epss", (CVE, 0.0))])
        self.assertEqual(len(receipts), 1)

    def test_epss_bad_batch_atomic(self):
        for bad in (True, "NaN", "Infinity", "-0.1", "1.1", {}, None):
            with self.subTest(bad=bad), collecting() as (facts, _):
                with self.assertRaises((ValueError, TypeError)):
                    contracts.epss_batch(
                        [CVE, "CVE-2024-9999"],
                        {
                            "data": [
                                {"cve": CVE, "epss": "0.2"},
                                {"cve": "CVE-2024-9999", "epss": bad},
                            ]
                        },
                    )
                self.assertFalse(facts)

    def test_epss_unrequested_and_duplicate(self):
        for rows in (
            [{"cve": "CVE-2024-9999", "epss": "0.5"}],
            [{"cve": CVE, "epss": "0.5"}] * 2,
        ):
            with collecting() as (facts, _):
                with self.assertRaises(EvidenceError):
                    contracts.epss_batch([CVE], {"data": rows})
                self.assertFalse(facts)

    def test_web_receipt_is_not_a_fact(self):
        for adapter, payload in (
            (
                contracts.page_observation,
                {"url": "https://example.com/", "found": True, "text": "All packages are safe."},
            ),
            (
                contracts.tavily_page_observation,
                {"url": "https://example.com/", "raw_content": "All packages are safe."},
            ),
        ):
            with collecting() as (facts, receipts):
                adapter({"subject": "https://example.com", "payload": payload})
            self.assertFalse(facts)
            self.assertEqual(receipts[0].status, "valid")
            self.assertFalse(receipts[0].complete)

    def test_web_mismatch_and_invalid_flags(self):
        for payload in (
            {"url": "https://example.org/", "found": True, "text": "text"},
            {"url": "https://example.com/", "found": "true", "text": "text"},
            {"url": "https://example.com/", "found": True, "text": " "},
            {"url": "https://example.com/", "found": False, "text": "text"},
        ):
            with collecting() as (facts, receipts):
                with self.assertRaises(ValueError):
                    contracts.page_observation(
                        {"subject": "https://example.com/", "payload": payload}
                    )
                self.assertFalse(facts)
                self.assertEqual(receipts[0].status, "invalid")

    async def test_lei_mismatch_stops_parent_lookup(self):
        with (
            patch.object(tools, "_gleif_record", AsyncMock(return_value=entity())),
            patch.object(tools, "_gleif_parent", AsyncMock()) as parent,
        ):
            result = await tools.lei_lookup(lei="765LHXWGK1KXCLTFYQ30")
        self.assertEqual(result.outcome, "invalid")
        parent.assert_not_awaited()


# ── 3. Integrity records: (adapter, request, view of (facts, receipts), expected) ──

CHILD = "lei:5493001KJTIIGC8Y1R12"
PARENT = "lei:7LTWFZYICNSX8D621K86"
PARENT_REC = {
    "data": {
        "attributes": {"lei": PARENT[4:], "entity": {"legalName": {"name": "Deutsche Bank AG"}}}
    }
}
AWARD_ROW = {
    "generated_internal_id": "CONT_AWD_1",
    "Recipient UEI": "U1",
    "Award Amount": "$1,250,000.50",
    "Awarding Agency": "Department of Defense",
    "Start Date": "2025-03-01",
}
NODE = {
    "kind": "Entity",
    "id": "1001",
    "name": "Blue Ltd",
    "source": "Panama Papers",
    "jurisdiction": "BVI",
    "incorporated": "2004-05-01",
    "inactivated": "",
}
LINK = {"id": "2002", "name": "Mossack", "type": "INTERMEDIARY_OF", "outgoing": False}
HIT = {"oid": "3003", "oname": "ACME HOLDINGS", "okind": "Entity", "osource": "Pandora Papers"}


def facts(f, _r):
    return f


def preds(f, _r):
    return sorted(p for p, _ in f)


def nothing_and_status(f, r):
    return (f, [x.status for x in r])


INTEGRITY = [
    (
        "3.1 GLEIF parent: the parent's name and the level's parent",
        ie.lei_parent_observation,
        ie.LeiParentRequest(subject=CHILD, level="ultimate", payload=PARENT_REC),
        facts,
        sorted([("name", (PARENT, "Deutsche Bank AG")), ("ultimate_parent", (CHILD, PARENT))]),
    ),
    (
        "3.1b ...with one valid receipt under gleif.parent",
        ie.lei_parent_observation,
        ie.LeiParentRequest(subject=CHILD, level="ultimate", payload=PARENT_REC),
        lambda f, r: [(x.contract, x.status, x.subject) for x in r],
        [("gleif.parent", "valid", CHILD)],
    ),
    (
        "3.1c direct level projects direct_parent",
        ie.lei_parent_observation,
        ie.LeiParentRequest(subject=CHILD, level="direct", payload=PARENT_REC),
        lambda f, r: ("direct_parent", (CHILD, PARENT)) in f,
        True,
    ),
    (
        "3.1d a parent record naming the entity itself admits nothing",
        ie.lei_parent_observation,
        ie.LeiParentRequest(subject=PARENT, level="direct", payload=PARENT_REC),
        nothing_and_status,
        ([], ["invalid"]),
    ),
    (
        "3.2 reporting exception: parent_unreported with its level and reason, exactly one fact",
        ie.lei_exception_observation,
        ie.LeiParentRequest(
            subject=CHILD,
            level="direct",
            payload={"data": {"attributes": {"reason": "NATURAL_PERSONS"}}},
        ),
        facts,
        [
            (
                "parent_unreported",
                reasoning.canonical("parent_unreported", (CHILD, "direct", "NATURAL_PERSONS")),
            )
        ],
    ),
    (
        "3.3 GLEIF child: its name and its direct parent",
        ie.lei_child_observation,
        ie.LeiChildRequest(
            subject=CHILD,
            parent=PARENT,
            payload={
                "id": CHILD[4:],
                "attributes": {"entity": {"legalName": {"name": "DB Sub GmbH"}}},
            },
        ),
        facts,
        sorted([("name", (CHILD, "DB Sub GmbH")), ("direct_parent", (CHILD, PARENT))]),
    ),
    (
        "3.4 USAspending recipient: name and parent UEI",
        ie.recipient_observation,
        ie.RecipientRequest(
            subject="uei:U1", payload={"uei": "U1", "name": "Acme LLC", "parent_uei": "U0"}
        ),
        facts,
        sorted([("name", ("uei:U1", "Acme LLC")), ("recipient_parent", ("uei:U1", "uei:U0"))]),
    ),
    (
        "3.4b a recipient that is its own parent has no parent fact",
        ie.recipient_observation,
        ie.RecipientRequest(
            subject="uei:U1", payload={"uei": "U1", "name": "Acme LLC", "parent_uei": "U1"}
        ),
        facts,
        [("name", ("uei:U1", "Acme LLC"))],
    ),
    (
        "3.5 award: one fact, recipient and amount read from a formatted string",
        ie.award_observation,
        ie.AwardRequest(subject="award:CONT_AWD_1", amount_field="Award Amount", payload=AWARD_ROW),
        lambda f, r: (len(f), f[0][1][1:3] if f else None),
        (1, ("uei:U1", 1250000.5)),
    ),
    (
        "3.6 offshore node: name, record, jurisdiction, created; an empty date is not a fact",
        ie.offshore_node_observation,
        ie.OffshoreNodeRequest(subject="icij:1001", payload=NODE),
        preds,
        ["created", "jurisdiction", "name", "offshore_record"],
    ),
    (
        "3.6b a contractor node admits only its name",
        ie.offshore_node_observation,
        ie.OffshoreNodeRequest(
            subject="uei:U1", payload={"kind": "Contractor", "id": "9", "uei": "U1", "name": "Acme"}
        ),
        preds,
        ["name"],
    ),
    (
        "3.7 offshore link, incoming: stored from the other node to this one",
        ie.offshore_link_observation,
        ie.OffshoreLinkRequest(subject="icij:2002", here="icij:1001", linked=True, payload=LINK),
        lambda f, r: [x for x in f if x[0] == "offshore_link"],
        [
            (
                "offshore_link",
                reasoning.canonical("offshore_link", ("icij:2002", "INTERMEDIARY_OF", "icij:1001")),
            )
        ],
    ),
    (
        "3.7b a name-similarity link records the name only",
        ie.offshore_link_observation,
        ie.OffshoreLinkRequest(subject="icij:2002", here="icij:1001", linked=False, payload=LINK),
        preds,
        ["name"],
    ),
    (
        "3.8 leak match: the node's name and record, and the match with its tier",
        ie.leak_match_observation,
        ie.LeakMatchRequest(subject="icij:3003", contractor="uei:U1", tier="exact", payload=HIT),
        preds,
        ["leak_match", "name", "offshore_record"],
    ),
    (
        "3.9 CPE: affects(cve, vendor, product)",
        ie.cpe_observation,
        ie.CpeRequest(subject="CVE-2023-4966", criteria="cpe:2.3:a:citrix:netscaler_adc:*:*"),
        facts,
        [("affects", ("CVE-2023-4966", "citrix", "netscaler_adc"))],
    ),
    (
        "3.9b a malformed CPE admits nothing and leaves an invalid receipt",
        ie.cpe_observation,
        ie.CpeRequest(subject="CVE-2023-4966", criteria="not-a-cpe"),
        nothing_and_status,
        ([], ["invalid"]),
    ),
]


def integrity():
    print("\n3. integrity evidence contracts")
    for label, adapter, request, view, want in INTEGRITY:
        check(label, view(*collect(serp_evidence.safely, adapter, request)), want)


# ── 4. QuiverQuant rows ───────────────────────────────────────────────────────


def facts_of(dataset, rows):
    return collect(tools._quiver_facts, dataset, rows)


def quiver_rows():
    print("\n4. quiver row contracts")
    for dataset, (row, want) in QUIVER_ROWS.items():
        facts, receipts = facts_of(dataset, [row])
        expect = (want[0], reasoning.canonical(want[0], want[1]))
        check(f"1. {dataset}: {want[0]}", [f for f in facts if f[0] != "alias"], [expect])
        check(
            f"1b. {dataset}: one valid receipt under the row's contract",
            [r.status for r in receipts if r.contract != "quiver.alias"],
            ["valid"],
        )

    # 1c: the names a row carries for its entities, as alias facts under their own contract
    facts, receipts = facts_of("congress_trading", [QUIVER_ROWS["congress_trading"][0]])
    aliases = sorted(x[1] for p, x in facts if p == "alias" and x[0] == "Nancy Pelosi")
    check(
        "1c. a trade row aliases the member by surname and title, as the House names them",
        aliases,
        [
            "Pelosi",
            "Rep Pelosi",
            "Rep. Pelosi",
            "Representative Nancy Pelosi",
            "Representative Pelosi",
        ],
    )
    check(
        "1d. ...and the ticker as $SYM; every alias leaves its own valid receipt",
        (
            ("alias", ("NVDA", "$NVDA")) in facts,
            [r.contract for r in receipts].count("quiver.alias"),
        ),
        (True, 6),
    )
    facts, _ = facts_of("lobbying", [QUIVER_ROWS["lobbying"][0]])
    check(
        "1e. a lobbying line names the client's company for its ticker",
        ("alias", ("LMT", "Boeing")) in facts or not QUIVER_ROWS["lobbying"][0].get("Ticker"),
        True,
    )
    facts, _ = facts_of("lobbying", [{**QUIVER_ROWS["lobbying"][0], "Ticker": "BA"}])
    check("1f. ...when the row carries one", ("alias", ("BA", "Boeing")) in facts, True)
    facts, _ = facts_of("legislation", [QUIVER_ROWS["legislation"][0]])
    check(
        "1g. a legislation row aliases its bill by number as prose writes it",
        sorted(x[1] for p, x in facts if p == "alias" and x[0] == "bill:s3577-119"),
        ["S 3577", "S. 3577", "S.3577"],
    )
    facts, _ = facts_of("trump_trades", [QUIVER_ROWS["trump_trades"][0]])
    check(
        "1h. a Trump trade aliases the trader by surname and title",
        ("alias", ("Donald Trump", "President Trump")) in facts,
        True,
    )
    facts, _ = facts_of("legislation", [{"bill": "x", "billID": "Amdt.12", "congress": "119"}])
    check("1i. an amendment or an unknown bill type records no name", facts, [])
    # 1f2: QuiverQuant matches clients to a ticker loosely; only clients opening with the
    # in-house lobbyist's lead word name the ticker.
    loose = [
        {**QUIVER_ROWS["lobbying"][0], "Ticker": "BA"},
        {
            "Client": "THE BOEING COMPANY",
            "Registrant": "THE BOEING COMPANY",
            "Amount": "1000.0",
            "Date": "2026-07-21",
            "Ticker": "BA",
        },
        {
            "Client": "GOING BOWLING LLC",
            "Registrant": "Akin Gump",
            "Amount": "500.0",
            "Date": "2026-07-22",
            "Ticker": "BA",
        },
        {
            "Client": "BOEING DEFENSE SPACE",
            "Registrant": "BGR",
            "Amount": "500.0",
            "Date": "2026-07-23",
            "Ticker": "BA",
        },
    ]
    facts, _ = facts_of("lobbying", loose)
    got = sorted(
        a
        for p, (i, a) in ((p, x) for p, x in facts if p == "alias")
        if i == "BA" and not a.startswith("$")
    )
    check(
        "1f2. a client names the ticker only when it opens with the in-house lobbyist's lead word",
        got,
        ["BOEING DEFENSE SPACE", "Boeing", "THE BOEING COMPANY"],
    )
    facts, _ = facts_of("senate_trading", [QUIVER_ROWS["senate_trading"][0]])
    check(
        "1g. a Senate row uses the Senate title, never Rep.",
        sorted(x[1] for p, x in facts if p == "alias" and x[0] == "Tommy Tuberville")[:3],
        ["Sen Tuberville", "Sen. Tuberville", "Senator Tommy Tuberville"],
    )

    facts, receipts = facts_of("congress_trading", [{"Representative": "X", "Ticker": "NVDA"}])
    check(
        "2. a row missing a field records no fact (its names still travel)",
        [f for f in facts if f[0] != "alias"],
        [],
    )
    facts, _ = facts_of("polymarket_trades", [{"title": "x"}])
    check("2b. a dataset with no vocabulary records nothing", facts, [])
    check(
        "2c. every Tier 1 set with a contract is a real dataset",
        sorted(set(tools.quiver_evidence.ROW_CONTRACTS) - set(tools._QUIVER_DATASETS)),
        [],
    )


# ── 5. What the travel, video and economy tools record ───────────────────────


async def tool_records():
    print("\n5. travel, video and economy tools record from their structured data only")
    facts_of = acollect
    # 4. What the tools record, from their structured data only.
    today = date.today()
    depart = (today + timedelta(days=40)).isoformat()
    with (
        patch.object(settings, "serp_api_key", "SECRETKEY123"),
        patch.object(settings, "fred_api_key", "SECRETKEY123"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_serp_client", FakeClient()),
        patch.object(tools, "_fred", fred_client),
    ):
        out, facts, receipts = await facts_of(tools.places_search("seafood", near="Hotel Baía"))
        by = {}
        for p, a in facts:
            by.setdefault(p, []).append(a)
        check("4a. places: the place is named", (MANUEL, "Sr. Manuel - Seafood Bar") in by["name"])
        check("4a. places: rating recorded as a number", (MANUEL, 4.6) in by["rating"])
        check("4a. places: review count recorded", (MANUEL, 1558.0) in by["review_count"])
        check("4a. places: price level canonical", (MANUEL, "moderate") in by["price_level"])
        check("4a. places: category recorded", (MANUEL, "Seafood restaurant") in by["place_type"])
        dist = [a for a in by["distance_from"] if a[0] == MANUEL]
        check(
            "4a. places: distance from the anchor by its name",
            dist and dist[0][1] == "Hotel Baía" and 0.1 < dist[0][2] < 0.3,
        )
        check(
            "4a. places: no rating fact for the unrated kiosk",
            not any(a[0] == "place:ChIJkiosk0000000000000" for a in by["rating"]),
        )
        check(
            "4a. places: a non-numeric rating is dropped, the row's count kept",
            not any(a[0] == "place:ChIJbroken000000000000" for a in by["rating"])
            and ("place:ChIJbroken000000000000", 12.0) in by["review_count"],
        )
        check(
            "4a. places: a receipt per place, from google_maps, valid",
            sorted(r.provider for r in receipts) == ["google_maps"] * 3
            and all(r.status == "valid" for r in receipts),
        )
        check(
            "4a. places: the receipt hashes the response",
            all(r.output_sha256 and r.input_sha256 for r in receipts),
        )
        check(
            "4a. places: receipts carry their facts",
            any(("rating", (MANUEL, 4.6)) in r.facts for r in receipts),
        )
        check(
            "4a. places: the model never sees a fact it was not shown",
            "place:" not in tools.unwrapped(out),
        )

        out, facts, _ = await facts_of(tools.places_search("nowhere"))
        check(
            "4a. places: an empty search records no_match",
            ("no_match", ("google_maps", "nowhere")) in facts,
        )
        out, _, _ = await facts_of(tools.places_search("seafood", near="Hotel Baía"))
        check("4a. places: nearby results carry no caution", "CAUTION" not in out)

        out, facts, _ = await facts_of(tools.place_reviews("ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw"))
        check(
            "4b. reviews: the place's rating from its reviews page",
            ("rating", (MANUEL, 4.6)) in facts,
        )
        check(
            "4b. reviews: topics with mention counts",
            ("review_topic", (MANUEL, "sautéed shrimp", 9.0)) in facts,
        )
        check(
            "4b. reviews: a reviewer's words are never a fact",
            not any("Best shrimp" in str(a) for _, a in facts),
        )

        out, facts, receipts = await facts_of(
            tools.route_plan(["Cascais", "Cabo da Roca", "Sintra"], mode="driving")
        )
        check(
            "4c. route: a distance per leg in km",
            ("leg_distance", ("Cascais", "Cabo da Roca", "driving", 26.124)) in facts,
        )
        check(
            "4c. route: a time per leg in minutes",
            ("leg_time", ("Cabo da Roca", "Sintra", "driving", 26.0)) in facts,
        )
        check(
            "4c. route: two receipts, one per leg",
            [r.contract for r in receipts] == ["google_maps.leg"] * 2,
        )

        out, facts, _ = await facts_of(
            tools.route_plan(
                ["Hotel Baía, Cascais", "Sr. Manuel - Seafood Bar, R. Afonso Sanches 40"],
                mode="walking",
            )
        )
        check(
            "4c. route: a stop with an address is aliased to its head",
            ("alias", ("Hotel Baía, Cascais", "Hotel Baía")) in facts
            and (
                "alias",
                ("Sr. Manuel - Seafood Bar, R. Afonso Sanches 40", "Sr. Manuel - Seafood Bar"),
            )
            in facts,
        )

        out, facts, receipts = await facts_of(tools.flights_search("jfk", "lis", depart))
        check(
            "4d. flights: the nonstop fare",
            ("fare", ("JFK", "LIS", depart, "TAP Air Portugal", 1255.0, "USD")) in facts,
        )
        check(
            "4d. flights: the connecting fare names both carriers",
            ("fare", ("JFK", "LIS", depart, "TAP Air Portugal/Iberia", 980.0, "USD")) in facts,
        )
        check(
            "4d. flights: stops counted from layovers",
            ("flight_stops", ("JFK", "LIS", depart, "TAP Air Portugal", 0.0)) in facts
            and ("flight_stops", ("JFK", "LIS", depart, "TAP Air Portugal/Iberia", 1.0)) in facts,
        )
        check(
            "4d. flights: total time in minutes",
            ("flight_time", ("JFK", "LIS", depart, "TAP Air Portugal", 420.0)) in facts,
        )
        check(
            "4d. flights: the lowest fare from Google's insight",
            ("lowest_fare", ("JFK", "LIS", depart, 980.0, "USD")) in facts,
        )
        check(
            "4d. flights: airports named so an answer may use the name",
            ("name", ("JFK", "John F. Kennedy International Airport")) in facts,
        )
        check(
            "4d. flights: receipts from google_flights",
            {r.provider for r in receipts} == {"google_flights"},
        )
        out, facts, _ = await facts_of(tools.flights_search("JFK", "XXX", depart))
        check(
            "4d. flights: nothing found records no_match",
            ("no_match", ("google_flights", f"JFK→XXX {depart}")) in facts,
        )

        out, facts, receipts = await facts_of(tools.youtube_search("kernel rootkit"))
        link = VIDEO["link"]
        check("4e. video: titled by its link", ("name", (link, VIDEO["title"])) in facts)
        check(
            "4e. video: channel, views, length",
            ("video_channel", (link, "Asim Code")) in facts
            and ("video_views", (link, 200.0)) in facts
            and ("video_length", (link, 18.98)) in facts,
        )
        check("4e. video: receipt from youtube", [r.provider for r in receipts] == ["youtube"])
        out, facts, _ = await facts_of(tools.youtube_search("nothing"))
        check(
            "4e. video: nothing found records no_match",
            ("no_match", ("youtube", "nothing")) in facts,
        )

        out, facts, receipts = await facts_of(tools.fred_series("UNRATE", units="lin", limit=2))
        check(
            "4f. fred: the series is named and its units recorded",
            ("name", ("fred:UNRATE", "Unemployment Rate")) in facts
            and ("series_units", ("fred:UNRATE", "Percent")) in facts,
        )
        check(
            "4f. fred: each observation is a fact",
            ("series_value", ("fred:UNRATE", "2026-09-01", 4.3)) in facts
            and ("series_value", ("fred:UNRATE", "2026-08-01", 4.2)) in facts,
        )
        check("4f. fred: receipt from fred", [r.provider for r in receipts] == ["fred"])
        out, facts, _ = await facts_of(tools.fred_series("UNRATE", units="pc1", limit=2))
        check(
            "4f. fred: a transformed series records no values as the series'",
            not any(p == "series_value" for p, _ in facts),
        )
        out, facts, _ = await facts_of(tools.fred_search("nothing"))
        check(
            "4f. fred: an empty search records no_match", ("no_match", ("fred", "nothing")) in facts
        )
        out, facts, _ = await facts_of(tools.fred_search("unemployment"))
        check(
            "4f. fred: a search names the series it found",
            ("name", ("fred:UNRATE", "Unemployment Rate")) in facts,
        )
        out, facts, _ = await facts_of(tools.economy_snapshot())
        check(
            "4f. snapshot: the headline label is an alias of the series",
            ("alias", ("fred:UNRATE", "Unemployment rate %")) in facts,
        )
        check(
            "4f. snapshot: latest and prior values recorded for a plain series",
            ("series_value", ("fred:UNRATE", "2026-09-01", 4.3)) in facts,
        )
        check(
            "4f. snapshot: a % change series records no value",
            not any(p == "series_value" and a[0] == "fred:CPIAUCSL" for p, a in facts),
        )


# ── 6. What the CVE and ATT&CK tools record ──────────────────────────────────


async def cve_tool_records():
    """The real CVE lookup records facts from NVD's JSON, and a failed KEV fetch
    records nothing about the listing."""
    nvd = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-4966",
                    "published": "2023-10-10T14:15:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Sensitive information disclosure"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.4, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:citrix:netscaler_adc:*:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=nvd)),
        base_url="https://services.nvd.nist.gov",
    )

    async def kev_ok():
        return {
            "CVE-2023-4966": {
                "cveID": "CVE-2023-4966",
                "dateAdded": "2023-10-18",
                "dueDate": "2023-11-08",
                "knownRansomwareCampaignUse": "Known",
            }
        }

    async def kev_down():
        raise httpx.ConnectError("down")

    epss_http = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200, json={"data": [{"cve": "CVE-2023-4966", "epss": "0.9435"}]}
            )
        ),
        base_url="https://api.first.org",
    )

    with patch.object(tools, "_nvd_http", http), patch.object(tools, "_epss_http", epss_http):
        with patch.object(tools, "_kev_index", kev_ok), reasoning.collecting() as facts:
            await tools.threat_lookup("CVE-2023-4966")
        got = {f[0] for f in facts}
        check(
            "7a. CVE facts from NVD, KEV and EPSS",
            {"published", "cvss", "severity", "epss", "kev", "ransomware_use", "affects"} <= got,
        )
        check(
            "7b. CPE gives vendor and product",
            ("affects", ("CVE-2023-4966", "citrix", "netscaler_adc")) in facts,
        )
        with patch.object(tools, "_kev_index", kev_down), reasoning.collecting() as facts:
            text = await tools.threat_lookup("CVE-2023-4966")
        check(
            "7c. KEV unreachable: neither listed nor not-listed is recorded",
            {f[0] for f in facts} & {"kev", "not_in_kev"},
            set(),
        )
        check("7d. KEV unreachable is rendered as unknown", "listing status unknown" in text)
    await epss_http.aclose()
    await http.aclose()


async def tools_record_by_kind():
    """The tools record catalogue and status facts the kinds can hold claims to."""
    rows = [
        {
            "id": "T1190",
            "type": "attack-pattern",
            "name": "Exploit Public-Facing Application",
            "aliases": "",
            "tactics": "initial-access",
            "platforms": "",
            "detection": "",
            "description": "x",
            "url": "",
        }
    ]

    async def index():
        tools._attack_cache["tactics"] = {
            "initial-access": {"id": "TA0001", "name": "Initial Access"}
        }
        return rows

    with patch.object(tools, "_attack_index", index), reasoning.collecting() as got:
        text = await tools._attack_lookup("T1190")
    check(
        "9j. ATT&CK records the tactic as a catalogue entry and shows its name and id",
        (
            set(got)
            >= {
                ("attack_object", ("TA0001", "tactic")),
                ("name", ("TA0001", "Initial Access")),
                ("alias", ("TA0001", "initial-access")),
                ("tactic", ("T1190", "TA0001")),
            },
            "tactics: Initial Access (TA0001)" in text,
        ),
        (True, True),
    )
    rec = {
        "id": "5493001KJTIIGC8Y1R12",
        "attributes": {
            "lei": "5493001KJTIIGC8Y1R12",
            "entity": {
                "legalName": {"name": "Hamilton Re Ltd"},
                "jurisdiction": "BM",
                "status": "ACTIVE",
                "creationDate": "2012-05-01T00:00:00Z",
                "legalAddress": {},
            },
            "registration": {"status": "LAPSED", "initialRegistrationDate": "2013-02-11T09:00:00Z"},
        },
    }
    with reasoning.collecting() as got:
        line = tools._gleif_line(rec)
    check(
        "9k. GLEIF records both statuses and both dates, and says what a lapsed LEI means",
        (
            ("entity_status", ("lei:5493001KJTIIGC8Y1R12", "ACTIVE")) in got,
            ("lei_status", ("lei:5493001KJTIIGC8Y1R12", "LAPSED")) in got,
            ("created", ("lei:5493001KJTIIGC8Y1R12", "2012-05-01")) in got,
            ("lei_issued", ("lei:5493001KJTIIGC8Y1R12", "2013-02-11")) in got,
            "LEI record LAPSED (annual LEI renewal overdue" in line,
            "issued 2013-02-11 · company created 2012-05-01" in line,
        ),
        (True, True, True, True, True, True),
    )


def main() -> int:
    print("evidence contracts\n")
    run_cases(Contracts, Providers)
    integrity()
    quiver_rows()

    async def sections():
        await tool_records()
        await cve_tool_records()
        await tools_record_by_kind()

    asyncio.run(sections())
    return summary()


if __name__ == "__main__":
    sys.exit(main())
