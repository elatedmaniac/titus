"""SerpApi tools (places, reviews, routes, flights, YouTube): shapes, refusals, metering,
and the key never reaching a result or a log line."""

from _check import check_true, summary  # noqa: E402

import asyncio
import json
import tempfile
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

import serpapi

from app import tools
from app.config import settings

tmp = tempfile.TemporaryDirectory()
calls: list[dict] = []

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
        "open_state": "Open ⋅ Closes 11 PM",
        "gps_coordinates": {"latitude": 38.6983, "longitude": -9.4218},
    },
    {
        "title": "Far Fish",
        "place_id": "ChIJfar00000000000000",
        "rating": 4.8,
        "reviews": 40,
        "type": "Seafood restaurant",
        "gps_coordinates": {"latitude": 38.7900, "longitude": -9.3900},
    },
    {
        "title": "Meh Grill",
        "place_id": "ChIJmeh00000000000000",
        "rating": 3.9,
        "reviews": 900,
        "gps_coordinates": {"latitude": 38.6975, "longitude": -9.4210},
    },
]
LEG = {
    "travel_mode": "Driving",
    "via": "A37",
    "distance": 26124,
    "duration": 1560,
    "typical_duration_range": "23–36 min",
    "formatted_distance": "26.1 km",
    "formatted_duration": "26 min",
    "extensions": ["Fastest route now"],
}
DURATIONS = [
    {"travel_mode": "Driving", "duration": 1560, "formatted_duration": "26 min"},
    {"travel_mode": "Transit", "duration": 2400, "formatted_duration": "40 min"},
    {"travel_mode": "Walking", "duration": 18000, "formatted_duration": "5 hr"},
]
ITINERARY = {
    "flights": [
        {
            "departure_airport": {"id": "JFK", "time": "2030-12-05 22:00"},
            "arrival_airport": {"id": "LIS", "time": "2030-12-06 10:00"},
            "airline": "Tap Air Portugal",
            "flight_number": "TP 210",
            "travel_class": "Economy",
        }
    ],
    "layovers": [],
    "total_duration": 420,
    "price": 1255,
    "type": "Round trip",
}
VIDEO = {
    "title": "Windows Kernel Rootkit Detection In Python",
    "link": "https://www.youtube.com/watch?v=1EO_pburfZw",
    "channel": {"name": "Asim Code"},
    "published_date": "2y ago",
    "views": 200,
    "length": "18:59",
    "description": "Detecting kernel rootkits on Windows. Code: ...",
}


class FakeHTTPError(serpapi.HTTPError):
    def __init__(self, status, error):
        self.status_code, self.error = status, error
        Exception.__init__(
            self, f"{status} for url: https://serpapi.com/search?api_key=SECRETKEY123"
        )


class FakeClient:
    """Answers by engine; records every params dict it was asked."""

    def search(self, params):
        calls.append(dict(params))
        engine, q = params.get("engine"), params.get("q", "")
        if engine == "google_maps":
            if q == "Hotel Baía":
                return {"local_results": [HOTEL]}
            if q == "nowhere":
                return {"local_results": []}
            if q == "boom":
                raise FakeHTTPError(429, "Your account has run out of searches.")
            if q == "badkey":
                raise FakeHTTPError(401, "Invalid API key")
            return {"local_results": PLACES}
        if engine == "google_maps_reviews":
            if params["place_id"] == "ChIJnoreviews000000000":
                return {"place_info": {"title": "Quiet"}, "reviews": []}
            return {
                "place_info": {
                    "title": "Sr. Manuel - Seafood Bar",
                    "address": "R. Afonso Sanches 40",
                    "rating": 4.6,
                    "reviews": 1558,
                    "type": "Seafood restaurant",
                },
                "topics": [{"keyword": "sautéed shrimp", "mentions": 9}],
                "reviews": [
                    {
                        "rating": 5.0,
                        "date": "2 months ago",
                        "snippet": "Best shrimp ever.",
                        "user": {"name": "Jane Q"},
                    },
                    {
                        "rating": 2.0,
                        "date": "a year ago",
                        "extracted_snippet": {"original": "Slow service."},
                    },
                ],
            }
        if engine == "google_maps_directions":
            if params["end_addr"] == "Atlantis":
                return {"directions": []}
            if params["end_addr"] == "Reykjavik":  # Google's answer when one mode has none
                return {
                    "error": "Google hasn't returned any results for this query.",
                    "durations": DURATIONS,
                }
            if params["travel_mode"] == 6:
                return {"directions": [{**LEG, "travel_mode": "Transit"}], "durations": DURATIONS}
            return {"directions": [LEG, {**LEG, "via": "N9"}], "durations": DURATIONS}
        if engine == "google_flights":
            if params["arrival_id"] == "XXX":
                return {"error": "Google hasn't returned any results for this query."}
            return {
                "best_flights": [ITINERARY],
                "other_flights": [
                    {
                        **ITINERARY,
                        "price": 980,
                        "layovers": [{"id": "MAD", "duration": 95}],
                        "total_duration": 600,
                        "flights": [
                            {
                                **ITINERARY["flights"][0],
                                "arrival_airport": {"id": "MAD", "time": "x"},
                            },
                            {
                                **ITINERARY["flights"][0],
                                "departure_airport": {"id": "MAD", "time": "y"},
                                "airline": "Iberia",
                                "flight_number": "IB 3",
                            },
                        ],
                    }
                ],
                "price_insights": {
                    "lowest_price": 980,
                    "price_level": "typical",
                    "typical_price_range": [880, 3050],
                },
            }
        if engine == "youtube":
            return {
                "video_results": [VIDEO, {**VIDEO, "title": "Second", "link": "https://youtu.be/2"}]
            }
        raise AssertionError(f"unexpected engine {engine}")


async def main():
    with patch.object(settings, "serp_api_key", ""):
        check_true("unconfigured refusal", "not configured" in await tools.places_search("x"))
        names = {t["function"]["name"] for t in tools.build_tools("admin")}
        check_true("hidden without key", not (tools._SERP_TOOLS & names))

    with (
        patch.object(settings, "serp_api_key", "SECRETKEY123"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_serp_client", FakeClient()),
    ):
        names = {t["function"]["name"] for t in tools.build_tools("admin")}
        check_true("offered with key", names >= tools._SERP_TOOLS)
        check_true("every SerpApi search is metered", tools._SERP_TOOLS <= tools._METERED)
        check_true(
            "operator tier", all(tools.TOOL_TIER[n] == "operator" for n in tools._SERP_TOOLS)
        )
        schemas = json.dumps(tools.build_tools("admin"))
        check_true(
            "no identity words in the schemas",
            not any(k in schemas for k in ("google_email", "caller", "ingested_by", "discord_id")),
        )

        # places: anchored search, distance, rating order, min_rating filter
        calls.clear()
        out = tools.unwrapped(
            await tools.places_search("seafood", near="Hotel Baía", min_rating=4.0)
        )
        check_true(
            "anchor resolved then searched around it",
            len(calls) == 2 and calls[1]["ll"].startswith("@38.697000,-9.420000"),
        )
        check_true("highest rating first", out.index("Far Fish") < out.index("Sr. Manuel"))
        check_true("min_rating filters", "Meh Grill" not in out)
        check_true(
            "straight-line distances",
            "0.2 km from Hotel Baía" in out and "10.7 km from Hotel Baía" in out,
        )
        check_true(
            "place_id and citable link",
            "place_id=ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw" in out and "maps/place/?q=place_id:" in out,
        )
        check_true("opening state and price shown", "Open ⋅ Closes 11 PM" in out and "€€" in out)
        out = await tools.places_search("seafood", near="nowhere")
        check_true(
            "unplaceable anchor is empty", isinstance(out, tools.Failure) and out.outcome == "empty"
        )
        out = await tools.places_search("seafood", min_rating=4.9)
        check_true(
            "no match above the bar", isinstance(out, tools.Failure) and "rating ≥ 4.9" in out
        )
        out = await tools.places_search("boom")
        check_true(
            "429 is unavailable",
            isinstance(out, tools.Failure) and out.outcome == "unavailable" and "429" in out,
        )
        out = await tools.places_search("badkey")
        check_true("401 is refused", isinstance(out, tools.Failure) and out.outcome == "refused")
        check_true("key scrubbed from the error", "SECRETKEY123" not in out)

        # reviews
        out = tools.unwrapped(
            await tools.place_reviews("ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw", sort="newest")
        )
        check_true("sort mapped", calls[-1]["sort_by"] == "newestFirst")
        check_true(
            "summary and topics",
            "4.6★ from 1,558 Google reviews" in out and "sautéed shrimp (9)" in out,
        )
        check_true(
            "both snippet shapes",
            "5★ · 2 months ago · Best shrimp ever." in out and "Slow service." in out,
        )
        check_true("reviewer names are not passed on", "Jane Q" not in out)
        check_true(
            "no reviews is a failure",
            isinstance(await tools.place_reviews("ChIJnoreviews000000000"), tools.Failure),
        )
        check_true("bad id refused", isinstance(await tools.place_reviews("x"), tools.Failure))
        check_true(
            "bad sort refused",
            isinstance(
                await tools.place_reviews("ChIJp1Qyl0nFHg0RJ8SOE9Hgsdw", sort="zz"), tools.Failure
            ),
        )

        # routes
        calls.clear()
        out = tools.unwrapped(
            await tools.route_plan(["Lisbon", "Cascais", "Sintra"], mode="driving")
        )
        check_true(
            "one directions search per leg, driving code 0 (6 is Google's best)",
            len(calls) == 2 and calls[0]["travel_mode"] == 0,
        )
        check_true(
            "every mode's time per leg, fastest named",
            "by mode: driving 26 min · transit 40 min · walking 5 hr (fastest: driving)" in out,
        )
        check_true(
            "leg line",
            "1. Lisbon → Cascais: 26.1 km, 26 min · typically 23–36 min · via A37" in out,
        )
        check_true("alternatives counted", "1 alternative route(s)" in out)
        check_true("totals", "Total: 52.2 km, about 52 min" in out)
        check_true(
            "maps link",
            "maps/dir/?api=1&origin=Lisbon&destination=Sintra&waypoints=Cascais&travelmode=driving"
            in out,
        )
        out = tools.unwrapped(await tools.route_plan("Lisbon -> Atlantis", mode="walking"))
        check_true(
            "a leg with no mode at all points to flights, string stops split",
            "no ground route by any mode" in out
            and "flights_search" in out
            and "Total: no complete route" in out,
        )
        calls.clear()
        out = tools.unwrapped(await tools.route_plan(["Lisbon", "Cascais"]))
        check_true("best is the default", calls[0]["travel_mode"] == 6)
        check_true(
            "under best the leg names the mode Google chose",
            "26 min by transit" in out
            and "Google's choice per leg: transit" in out
            and "travelmode=" not in out,
        )
        calls.clear()
        out = tools.unwrapped(await tools.route_plan(["Lisbon", "Cascais"], mode="transit"))
        check_true("transit is code 3 (9 is two-wheeler)", calls[0]["travel_mode"] == 3)
        out = tools.unwrapped(await tools.route_plan(["Lisbon", "Reykjavik"], mode="cycling"))
        check_true(
            "no route in the asked mode lists the modes that have one",
            "no cycling route; Google Maps has other modes, by mode: driving 26 min" in out,
        )
        check_true(
            "one stop refused", isinstance(await tools.route_plan(["Lisbon"]), tools.Failure)
        )
        check_true(
            "too many stops refused", isinstance(await tools.route_plan(["a"] * 7), tools.Failure)
        )
        check_true(
            "bad mode refused",
            isinstance(await tools.route_plan(["a", "b"], mode="teleport"), tools.Failure),
        )

        # flights
        soon = (date.today() + timedelta(days=40)).isoformat()
        later = (date.today() + timedelta(days=47)).isoformat()
        calls.clear()
        out = tools.unwrapped(
            await tools.flights_search("jfk", "lis", soon, return_date=later, adults=2)
        )
        p = calls[-1]
        check_true(
            "params mapped",
            p["departure_id"] == "JFK" and p["type"] == 1 and p["adults"] == 2 and "stops" not in p,
        )
        check_true(
            "itinerary line",
            "1. USD 1,255 · Tap Air Portugal (TP 210) · JFK 2030-12-05 22:00 → LIS 2030-12-06 10:00 · 7h00 · nonstop · Economy"
            in out,
        )
        check_true(
            "connection line",
            "2. USD 980 · Iberia/Tap Air Portugal (TP 210, IB 3)" in out
            and "1 stop(s): MAD 1h35" in out,
        )
        check_true(
            "price insight", "lowest USD 980, level typical, typical range USD 880–3050" in out
        )
        check_true("booking link", "travel/flights?q=Flights%20to%20LIS%20from%20JFK" in out)
        out = tools.unwrapped(await tools.flights_search("JFK", "LIS", soon, stops="nonstop"))
        check_true("one way and nonstop mapped", calls[-1]["type"] == 2 and calls[-1]["stops"] == 1)
        check_true(
            "no results is a failure",
            isinstance(await tools.flights_search("JFK", "XXX", soon), tools.Failure),
        )
        for bad in (
            {"origin": "New York", "destination": "LIS", "depart": soon},
            {"origin": "JFK", "destination": "JFK", "depart": soon},
            {"origin": "JFK", "destination": "LIS", "depart": "2020-01-01"},
            {"origin": "JFK", "destination": "LIS", "depart": soon, "return_date": "2020-01-01"},
            {"origin": "JFK", "destination": "LIS", "depart": "next friday"},
            {"origin": "JFK", "destination": "LIS", "depart": soon, "cabin": "coach"},
        ):
            check_true(
                f"refuses {bad}", isinstance(await tools.flights_search(**bad), tools.Failure)
            )

        # youtube
        out = tools.unwrapped(await tools.youtube_search("kernel rootkit", limit=1))
        check_true(
            "video line",
            "Windows Kernel Rootkit Detection In Python — Asim Code · 18:59 · 200 views · 2y ago"
            in out,
        )
        check_true(
            "link, limit honoured", "youtube.com/watch?v=1EO_pburfZw" in out and "Second" not in out
        )
        check_true(
            "empty query refused", isinstance(await tools.youtube_search("  "), tools.Failure)
        )

        # budget: every upstream search is charged, not every tool call
        from app.context import RequestContext, bind

        asked = []

        async def refuse(item):
            asked.append(item)
            return False

        async def no_file(name, data):
            pass

        rc = RequestContext(
            google_email="eval@example.com",
            discord_id="eval",
            channel_id="eval",
            thread_id="eval",
            is_admin=True,
            exec_preapproved=False,
            request_approval=refuse,
            emit_file=no_file,
            request_id="serp-test",
            tier="admin",
        )
        with bind(rc):
            rc.spend["metered"] = (
                settings.metered_calls_per_run - 1
            )  # the hook's unit for this call
            out = await tools.route_plan(["a", "b", "c", "d"])
            check_true(
                "legs past the allowance need a nod",
                isinstance(out, tools.Failure) and out.outcome == "declined",
            )
            check_true(
                "asked once, for the extra legs",
                len(asked) == 1 and "2 more paid search" in asked[0].title,
            )
            check_true(
                "a declined charge is reverted",
                rc.spend["metered"] == settings.metered_calls_per_run - 1,
            )
            out = await tools.places_search("seafood", near="Hotel Baía")
            check_true(
                "a declined budget is not asked again this turn",
                isinstance(out, tools.Failure) and len(asked) == 1,
            )
        with bind(rc):
            rc.declined.clear()
            rc.spend["metered"] = 0
            out = tools.unwrapped(await tools.route_plan(["a", "b", "c", "d"]))
            check_true(
                "within the allowance the extra legs are charged silently",
                "Total:" in out and rc.spend["metered"] == 2,
            )

        # caching: a repeat of the same search does not reach SerpApi
        calls.clear()
        await tools.youtube_search("kernel rootkit", limit=1)
        check_true("second identical search served from cache", calls == [])

    raise SystemExit(summary())


asyncio.run(main())
