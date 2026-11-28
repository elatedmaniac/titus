"""What an evidence contract leaves, collected one way: `from _evidence import collect, acollect`.

`collecting()` gathers the projected facts and the receipts (evidence.Observation) one
adapter or tool call leaves; the row/cell facts every structured result also leaves go to
their own sink (reasoning.collecting_rows). Also the provider fixtures (SerpApi, FRED and
QuiverQuant rows) that contracts_test, grounding_test and quiver_facts_test share.
"""

from __future__ import annotations

from contextlib import contextmanager

import httpx

from app import evidence, reasoning


@contextmanager
def collecting():
    """(facts, receipts) lists that fill while the block runs."""
    observations: list[evidence.Observation] = []
    mark = evidence.SINK.set(observations)
    try:
        with reasoning.collecting() as facts:
            yield facts, observations
    finally:
        evidence.SINK.reset(mark)


def collect(fn, *args, **kw):
    """(sorted facts, receipts) one synchronous call leaves."""
    with collecting() as (facts, receipts):
        fn(*args, **kw)
    return sorted(facts), receipts


async def acollect(coro):
    """(tool output, facts, receipts) one awaited tool call leaves."""
    with collecting() as (facts, receipts):
        out = await coro
    return out, list(facts), receipts


# ── fixtures: what SerpApi and FRED answer ───────────────────────────────────

MANUEL = "place:ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw"
HOTEL = {
    "title": "Hotel Baía",
    "address": "Av. Marginal, Cascais",
    "gps_coordinates": {"latitude": 38.6970, "longitude": -9.4200},
    "place_id": "ChIJhotel000000000000",
}
PLACES = [
    {
        "title": "Sr. Manuel - Seafood Bar",
        "place_id": "ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw",
        "rating": 4.6,
        "reviews": 1558,
        "type": "Seafood restaurant",
        "price": "€€",
        "address": "R. Afonso Sanches 40, Cascais",
        "gps_coordinates": {"latitude": 38.6983, "longitude": -9.4218},
    },
    {
        "title": "Unrated Kiosk",
        "place_id": "ChIJkiosk0000000000000",
        "gps_coordinates": {"latitude": 38.6975, "longitude": -9.4210},
    },
    {
        "title": "Broken Row",
        "place_id": "ChIJbroken000000000000",
        "rating": "five stars",  # not a rating: recorded as nothing, never as a value
        "reviews": 12,
        "gps_coordinates": {"latitude": 38.6975, "longitude": -9.4210},
    },
]
LEG = {"distance": 26124, "duration": 1560, "formatted_distance": "26.1 km", "via": "A37"}
SEG = {
    "departure_airport": {
        "id": "JFK",
        "name": "John F. Kennedy International Airport",
        "time": "x",
    },
    "arrival_airport": {"id": "LIS", "name": "Humberto Delgado Airport", "time": "y"},
    "airline": "TAP Air Portugal",
    "flight_number": "TP 210",
}
FLIGHTS = {
    "best_flights": [{"flights": [SEG], "layovers": [], "total_duration": 420, "price": 1255}],
    "other_flights": [
        {
            "flights": [
                {**SEG, "arrival_airport": {"id": "MAD", "time": "z"}},
                {**SEG, "departure_airport": {"id": "MAD", "time": "w"}, "airline": "Iberia"},
            ],
            "layovers": [{"id": "MAD", "duration": 95}],
            "total_duration": 600,
            "price": 980,
        }
    ],
    "price_insights": {"lowest_price": 980, "price_level": "typical"},
}
VIDEO = {
    "title": "Windows Kernel Rootkit Detection In Python",
    "link": "https://www.youtube.com/watch?v=1EO_pburfZw",
    "channel": {"name": "Asim Code"},
    "published_date": "2y ago",
    "views": 200,
    "length": "18:59",
}


class FakeClient:
    def search(self, params):
        engine = params.get("engine")
        if engine == "google_maps":
            q = params.get("q", "")
            if q == "Hotel Baía":
                return {"local_results": [HOTEL]}
            if q == "nowhere":
                return {"local_results": []}
            return {"local_results": PLACES}
        if engine == "google_maps_reviews":
            return {
                "place_info": {
                    "title": "Sr. Manuel - Seafood Bar",
                    "rating": 4.6,
                    "reviews": 1560,  # Google's two pages disagree by two reviews
                    "type": "Seafood restaurant",
                },
                "topics": [{"keyword": "sautéed shrimp", "mentions": 9}],
                "reviews": [{"rating": 5.0, "date": "2 months ago", "snippet": "Best shrimp."}],
            }
        if engine == "google_maps_directions":
            return {"directions": [LEG]}
        if engine == "google_flights":
            if params["arrival_id"] == "XXX":
                return {"error": "Google hasn't returned any results for this query."}
            return FLIGHTS
        if engine == "youtube":
            if params["search_query"] == "nothing":
                return {"video_results": []}
            return {"video_results": [VIDEO]}
        raise AssertionError(engine)


FRED_META = {
    "seriess": [
        {"id": "UNRATE", "title": "Unemployment Rate", "units": "Percent", "frequency": "Monthly"}
    ]
}


def fred_handler(request: httpx.Request) -> httpx.Response:
    path, q = request.url.path, request.url.params
    if path.endswith("/series"):
        return httpx.Response(200, json=FRED_META)
    if path.endswith("/series/observations"):
        obs = [{"date": "2026-09-01", "value": "4.3"}, {"date": "2026-08-01", "value": "4.2"}]
        return httpx.Response(200, json={"observations": obs[: int(q.get("limit", 24))]})
    if path.endswith("/series/search"):
        if q["search_text"] == "nothing":
            return httpx.Response(200, json={"seriess": []})
        return httpx.Response(200, json=FRED_META)
    return httpx.Response(404)


fred_client = httpx.AsyncClient(
    transport=httpx.MockTransport(fred_handler), base_url="https://api.stlouisfed.org/fred/"
)


QUIVER_ROWS = {
    "trump_trades": (
        {
            "Ticker": "MRNA",
            "Company": "MODERNA INC",
            "Transaction": "Purchase",
            "Amount": "$1,001 - $15,000",
            "Filed": "2026-10-08",
            "Traded": "2026-08-28 00:00:00",
        },
        (
            "stock_trade",
            ("Donald Trump", "MRNA", "buy", "2026-08-28", "$1,001 - $15,000", "9486fb1a1dc4"),
        ),
    ),
    "legislation": (
        {
            "bill": "A bill to provide funding to State and local law enforcement",
            "billID": "S.3577",
            "congress": "119",
            "chamber": "Senate",
            "actionDate": "2025-12-18",
        },
        (
            "name",
            ("bill:s3577-119", "A bill to provide funding to State and local law enforcement"),
        ),
    ),
    "bill_summaries": (
        {
            "title": "Expressing support for tax policies that support working families.",
            "congress": 119,
            "number": "1156",
            "billType": "HRES",
            "summary": "<p>This resolution expresses support.</p>",
        },
        (
            "name",
            (
                "bill:hres1156-119",
                "Expressing support for tax policies that support working families.",
            ),
        ),
    ),
    "congress_trading": (
        {
            "Representative": "Nancy Pelosi",
            "Ticker": "NVDA",
            "Transaction": "Purchase",
            "TransactionDate": "2026-09-12",
            "ReportDate": "2026-10-01",
            "Range": "$1,001 - $15,000",
        },
        (
            "stock_trade",
            ("Nancy Pelosi", "NVDA", "buy", "2026-09-12", "$1,001 - $15,000", "13d60f7a77ff"),
        ),
    ),
    "senate_trading": (
        {
            "Senator": "Tommy Tuberville",
            "Ticker": "XOM",
            "Transaction": "Sale (Partial)",
            "Date": "2026-08-03",
        },
        (
            "stock_trade",
            ("Tommy Tuberville", "XOM", "sell", "2026-08-03", "unstated", "57d24fb020dd"),
        ),
    ),
    "lobbying": (
        {
            "Client": "Boeing",
            "Registrant": "Akin Gump",
            "Amount": "80000.0",
            "Date": "2026-07-20",
            "Issue": "Defense",
        },
        ("lobbying_spend", ("Boeing", "Akin Gump", 80000.0, "2026-07-20")),
    ),
    "gov_contracts": (
        {"Ticker": "LMT", "Amount": "2500000000.0", "Year": 2026, "Qtr": 2},
        ("contract_quarter", ("LMT", "2026-04-01", 2500000000.0)),
    ),
    "gov_contract_awards": (
        {
            "Ticker": "RTX",
            "Agency": "Department of the Navy",
            "Amount": -1500.0,
            "action_date": "2026-10-02",
            "Date": "2026-10-03",
        },
        ("contract_action", ("RTX", "Department of the Navy", -1500.0, "2026-10-02")),
    ),
    "off_exchange": (
        {"Ticker": "AAPL", "Date": "2026-10-24", "OTC_Short": 450, "OTC_Total": 1000, "DPI": 0.45},
        ("dark_pool", ("AAPL", "2026-10-24", 0.45)),
    ),
    "daily_prices": (
        {"Ticker": "AAPL", "Date": "2026-10-24T00:00:00", "Close": 231.5, "Open": 229.0},
        ("close_price", ("AAPL", "2026-10-24", 231.5)),
    ),
    "corporate_donors": (
        {
            "Ticker": "LMT",
            "CandidateName": "Jane Doe",
            "TransactionAmount": 5000,
            "TransactionDate": "2026-03-15",
        },
        ("pac_donation", ("LMT", "Jane Doe", 5000.0, "2026-03-15")),
    ),
    "revolving_door": (
        {
            "LobbyistFirstName": "John",
            "LobbyistLastName": "Smith",
            "FormerEmployer": "Senate Armed Services Committee",
            "Client": "General Dynamics",
        },
        (
            "revolving_lobbyist",
            ("John Smith", "Senate Armed Services Committee", "General Dynamics"),
        ),
    ),
    "congress_stock_holdings": (
        {"Name": "Ro Khanna", "Ticker": "MSFT", "CurrentHolding": 250000.0},
        ("member_holding", ("Ro Khanna", "MSFT", 250000.0)),
    ),
    "congress_politicians": (
        {"Name": "Ro Khanna", "TradeCount": 1200, "Party": "D"},
        ("member_trade_count", ("Ro Khanna", 1200)),
    ),
}
