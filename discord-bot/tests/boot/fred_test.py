"""FRED tools: series, search, snapshot, refusals, and the key never reaching a log line."""

from _check import check_true, summary  # noqa: E402

import asyncio
import io
import logging
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

from app import tools
from app.config import settings

tmp = tempfile.TemporaryDirectory()
seen: list[httpx.Request] = []

META = {
    "seriess": [
        {
            "id": "UNRATE",
            "title": "Unemployment Rate",
            "units": "Percent",
            "frequency": "Monthly",
            "seasonal_adjustment_short": "SA",
            "last_updated": "2026-10-03 07:48:02-05",
        }
    ]
}


def handler(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path, q = request.url.path, request.url.params
    if path.endswith("/series") and q["series_id"] == "UNRATE":
        return httpx.Response(200, json=META)
    if path.endswith("/series"):
        return httpx.Response(
            400,
            json={"error_code": 400, "error_message": "Bad Request.  The series does not exist."},
        )
    if path.endswith("/series/observations"):
        if q["series_id"] == "PSAVERT":
            return httpx.Response(500, json={"error_message": "boom"})
        obs = [
            {"date": "2026-09-01", "value": "4.3"},
            {"date": "2026-08-01", "value": "."},
            {"date": "2026-07-01", "value": "4.2"},
        ]
        return httpx.Response(200, json={"observations": obs[: int(q.get("limit", 24))]})
    if path.endswith("/series/search"):
        if q["search_text"] == "nothing":
            return httpx.Response(200, json={"seriess": []})
        return httpx.Response(
            200,
            json={
                "seriess": [
                    {
                        "id": "MEHOINUSA672N",
                        "title": "Real Median Household Income",
                        "units_short": "2024 CPI-U-RS Adjusted $",
                        "frequency_short": "A",
                        "observation_start": "1984-01-01",
                        "observation_end": "2025-01-01",
                    }
                ]
            },
        )
    return httpx.Response(404)


client = httpx.AsyncClient(
    transport=httpx.MockTransport(handler), base_url="https://api.stlouisfed.org/fred/"
)


async def main():
    with patch.object(settings, "fred_api_key", ""):
        check_true("unconfigured snapshot", "not configured" in await tools.economy_snapshot())
        check_true(
            "hidden without key",
            "fred_series" not in [t["function"]["name"] for t in tools.build_tools("admin")],
        )

    with (
        patch.object(settings, "fred_api_key", "SECRETKEY123"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_fred", client),
    ):
        names = [t["function"]["name"] for t in tools.build_tools("admin")]
        check_true(
            "offered with key", {"economy_snapshot", "fred_series", "fred_search"} <= set(names)
        )

        out = tools.unwrapped(await tools.fred_series("unrate", units="lin", limit=3))
        check_true(
            "series + values", "FRED UNRATE: Unemployment Rate" in out and "2026-09-01 4.3" in out
        )
        check_true("FRED's '.' missing value is skipped", "2026-08-01" not in out)
        check_true(
            "citable source", "fred.stlouisfed.org/series/UNRATE" in out and "last updated" in out
        )
        check_true(
            "key + json",
            seen[-1].url.params["api_key"] == "SECRETKEY123"
            and seen[-1].url.params["file_type"] == "json",
        )

        out = tools.unwrapped(await tools.fred_series("UNRATE", units="pc1"))
        check_true("transformed units are named", "% change from a year ago of Percent" in out)

        for bad, why in (
            ({"series_id": "DROP TABLE"}, "not a FRED series id"),
            ({"series_id": "UNRATE", "units": "zz"}, "units must be"),
            ({"series_id": "UNRATE", "since": "last year"}, "YYYY-MM-DD"),
            ({"series_id": "NOPE"}, "does not exist"),
        ):
            out = await tools.fred_series(**bad)
            check_true(f"refuses {bad}", isinstance(out, tools.Failure) and why in out)

        out = tools.unwrapped(await tools.fred_search("median household income"))
        check_true("search returns ids", "MEHOINUSA672N" in out)
        check_true(
            "empty search is a failure",
            isinstance(await tools.fred_search("nothing"), tools.Failure),
        )

        out = tools.unwrapped(await tools.economy_snapshot())
        check_true("snapshot line", "Unemployment rate % [UNRATE]: 4.3 for 2026-09-01" in out)
        check_true("one failing series does not sink the snapshot", "[PSAVERT]: unavailable" in out)
        check_true("every indicator reported", out.count("[") >= len(tools._ECONOMY))
        check_true("quarterly series name the quarter", "[A191RL1Q225SBEA]: 4.3 for 2026 Q3" in out)
        check_true(
            "period labels",
            tools._period("X", "2026-04-01") == "2026-04-01"
            and tools._period("LES1252881600Q", "2026-04-01") == "2026 Q2",
        )
        check_true("real series are flagged as already adjusted", "never net CPI" in out)

    # The key never reaches a log line, even though FRED requires it in the URL.
    buf = io.StringIO()
    handler_ = logging.StreamHandler(buf)
    log = logging.getLogger("httpx")
    log.addHandler(handler_)
    log.setLevel(logging.INFO)
    log.info(
        'HTTP Request: %s %s "%s"',
        "GET",
        "https://api.stlouisfed.org/fred/series?series_id=X&api_key=SECRETKEY123&file_type=json",
        "HTTP/1.1 200 OK",
    )
    log.removeHandler(handler_)
    check_true(
        "key redacted in httpx log",
        "SECRETKEY123" not in buf.getvalue() and "api_key=***" in buf.getvalue(),
    )

    raise SystemExit(summary())


asyncio.run(main())
