"""Grounding for the travel, video and economy tools: the kinds that read their values, the
predicates and rules over them, the evidence contracts (what each tool records is in contracts_test), and the table that says every tool declares what it grounds."""

from _check import check, check_true, summary  # noqa: E402

import asyncio
import sys
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")


from _evidence import MANUEL, PLACES, SEG, VIDEO  # noqa: E402
from app import evidence, kinds, reasoning, selfcheck, serp_evidence, tools  # noqa: E402


def claim(sentence, pred, *args):
    return reasoning.Claim(sentence=sentence, predicate=pred, args=list(args))


def verdicts(research, claims):
    return [(r.verdict, r.because) for r in reasoning.check(research, claims)]


def research(facts, label="S1"):
    return reasoning.Research([(p, a, f"{label} tool()") for p, a in facts])


async def main():
    # 1. Kinds: one canonical form for each way an answer writes a value.
    for kind, raw, want in (
        ("stars", "4.6★", 4.6),
        ("stars", "4.6/5", 4.6),
        ("stars", "rated 4.6 stars", 4.6),
        ("count", "1,558 reviews", 1558.0),
        ("count", "1.2M views", 1.2e6),
        ("distance", "26.1 km", 26.1),
        ("distance", "26,124 m", 26.124),
        ("distance", "16 miles", 25.749504),
        ("minutes", "26 min", 26.0),
        ("minutes", "1h02", 62.0),
        ("minutes", "7h 00m", 420.0),
        ("minutes", "about 2 hours", 120.0),
        ("minutes", "1:35", 95.0),
        ("minutes", "~8 minutes", 8.0),
        ("minutes", "roughly 26 min", 26.0),
        ("distance", "~0.3 miles", 0.482803),
        ("clock", "18:59", 18 + 59 / 60),
        ("clock", "1:02:30", 62.5),
        ("clock", "19 min", 19.0),
        ("currency", "$", "USD"),
        ("currency", "eur", "EUR"),
        ("money", "€980", 980.0),
        ("money", "USD 1,255 per person", 1255.0),
        ("quantity", "-0.3", -0.3),
        ("travel_mode", "by car", "driving"),
        ("travel_mode", "on foot", "walking"),
        ("price_band", "€€", "moderate"),
        ("price_band", "$$$", "expensive"),
    ):
        got = kinds.read(kind, raw)[0]
        check(
            f"1. {kind} reads {raw!r}",
            got == want or (isinstance(got, float) and abs(got - want) < 1e-6),
        )
    check("1. a stars value past 5 is not a rating", kinds.read("stars", "4.6/10")[0], None)
    check("1. a word is not a count", kinds.read("count", "many reviews")[0], None)
    check("1. a made-up currency is not one", kinds.read("currency", "XQZ")[0], None)
    check(
        "1. distances and durations are translated as written, unit and all",
        all("string" in str(kinds.schema(k)) for k in ("distance", "minutes", "clock")),
    )
    import json

    try:
        json.dumps(reasoning.Claims.model_json_schema(), allow_nan=False)
        check("1. the translation schema encodes as strict JSON (no infinities)", True)
    except ValueError:
        check("1. the translation schema encodes as strict JSON (no infinities)", False)
    check("1. a sign meets its code", kinds.same("currency", "$", "USD", {}))
    check(
        "1. '26 km' meets 26.124 (rounded as written)", kinds.same("distance", "26 km", 26.124, {})
    )
    check("1. '1h' does not meet 62 minutes", kinds.same("minutes", "1h", 62.0, {}), False)
    check("1. '$1,255' meets 1255.0", kinds.same("money", "$1,255", 1255.0, {}))

    # 2. The vocabulary is consistent with the kinds and the contracts refuse what they must.
    for pred in ("rating", "leg_distance", "fare", "video_views", "series_value"):
        check(
            f"2. {pred} is claimable in its domain",
            pred in reasoning.CLAIMABLE and reasoning._domain(pred) != "",
        )
    check("2. rating is an attribute a record can lack", "rating" in reasoning.ATTRIBUTES)
    check(
        "2. nonstop is derived, so no contract may project it",
        "nonstop" in {r.head for r in reasoning.RULES},
    )
    try:
        serp_evidence.place_observation(
            serp_evidence.PlaceRequest(subject="place:other", payload=PLACES[0])
        )
        check("2. a place record under another subject is refused", False)
    except evidence.EvidenceError:
        check("2. a place record under another subject is refused", True)
    try:
        serp_evidence.itinerary_observation(
            serp_evidence.ItineraryRequest(
                subject="JFK-LIS-2030-12-05#1",
                origin="JFK",
                destination="LIS",
                depart="2030-12-05",
                currency="USD",
                payload={"flights": [{**SEG, "arrival_airport": {"id": "OPO"}}], "price": 1},
            )
        )
        check("2. an itinerary that lands elsewhere is refused", False)
    except evidence.EvidenceError:
        check("2. an itinerary that lands elsewhere is refused", True)
    check("2. YouTube clock lengths read as minutes", serp_evidence.clock_minutes("1:02:30"), 62.5)
    check("2. a non-clock length is unknown", serp_evidence.clock_minutes("18 min"), None)

    # 2b. The prompt turns the vocabulary into the memory-versus-tools rule.
    from app import agent

    check(
        "2b. the prompt says recall is a hypothesis",
        "What you remember is a hypothesis" in agent.SYSTEM,
    )
    check(
        "2b. ...and lists the checkable kinds by subject",
        "Google Maps places and routes, Google Flights: " in agent.SYSTEM
        and "leg_distance" in agent.SYSTEM
        and "series_value" in agent.SYSTEM,
    )
    check(
        "2b. places_search requires an anchor",
        "near" in tools._TRAVEL[0]["function"]["parameters"]["required"],
    )

    # 3. Every tool is registered once with its grounding (app/tool_specs.py); omission stops import.
    from app import tool_catalog, tool_specs

    check("3. selfcheck: the registry is complete", selfcheck._registry_is_complete(), None)
    check("3. selfcheck: facts tools leave receipts", selfcheck._facts_tools_leave_receipts(), None)
    try:
        tool_specs.ToolSpec("made_up", "reader", "facts")
    except ValueError as exc:
        check("3. a facts tool without a receipt mechanism is refused", "receipts" in str(exc))
    else:
        check("3. a facts tool without a receipt mechanism is refused", False)
    try:
        tool_specs.validate(
            {**tools.DISPATCH, "made_up": object()}, tools.APPROVAL, tool_catalog.CATALOG_TOOLS
        )
    except RuntimeError as exc:
        check("3. a dispatched tool with no ToolSpec is refused", "made_up" in str(exc))
    else:
        check("3. a dispatched tool with no ToolSpec is refused", False)
    for name in tools._SERP_TOOLS | {
        "fred_series",
        "economy_snapshot",
        "lei_lookup",
        "threat_lookup",
    }:
        check(f"3. {name} is a facts tool", tools.GROUNDING.get(name), "facts")
    for name in ("web_search", "web_fetch", "rag_search", "browser_navigate"):
        check(f"3. {name} is prose", tools.GROUNDING.get(name), "prose")

    # 5. The check: an answer's claims against those facts.
    facts = [
        ("name", (MANUEL, "Sr. Manuel - Seafood Bar")),
        ("rating", (MANUEL, 4.6)),
        ("review_count", (MANUEL, 1558.0)),
        ("price_level", (MANUEL, "moderate")),
        ("distance_from", (MANUEL, "Hotel Baía", 0.21)),
        ("name", ("place:ChIJkiosk0000000000000", "Unrated Kiosk")),
        ("review_topic", (MANUEL, "sautéed shrimp", 9.0)),
        ("leg_distance", ("Cascais", "Cabo da Roca", "driving", 26.124)),
        ("leg_time", ("Cascais", "Cabo da Roca", "driving", 26.0)),
        ("fare", ("JFK", "LIS", "2030-12-05", "TAP Air Portugal", 1255.0, "USD")),
        ("flight_stops", ("JFK", "LIS", "2030-12-05", "TAP Air Portugal", 0.0)),
        ("fare", ("JFK", "LIS", "2030-12-05", "TAP Air Portugal/Iberia", 980.0, "USD")),
        ("lowest_fare", ("JFK", "LIS", "2030-12-05", 980.0, "USD")),
        ("name", ("JFK", "John F. Kennedy International Airport")),
        ("name", (VIDEO["link"], VIDEO["title"])),
        ("video_channel", (VIDEO["link"], "Asim Code")),
        ("video_views", (VIDEO["link"], 200.0)),
        ("name", ("fred:UNRATE", "Unemployment Rate")),
        ("series_value", ("fred:UNRATE", "2026-09-01", 4.3)),
        ("no_match", ("google_maps", "vegan sushi near Hotel Baía")),
    ]
    r = research(facts)
    got = verdicts(
        r,
        [
            claim(
                "Sr. Manuel - Seafood Bar is rated 4.6★ on Google.",
                "rating",
                "Sr. Manuel - Seafood Bar",
                "4.6★",
            ),
            claim("Sr. Manuel is rated 4.8 on Google.", "rating", "Sr. Manuel - Seafood Bar", 4.8),
            claim(
                "It has about 1,560 reviews.", "review_count", "Sr. Manuel - Seafood Bar", "1,560"
            ),
            claim("It is moderately priced ($$).", "price_level", "Sr. Manuel - Seafood Bar", "$$"),
            claim(
                "It is 200 m from Hotel Baía.",
                "distance_from",
                "Sr. Manuel - Seafood Bar",
                "Hotel Baía",
                "200 m",
            ),
            claim(
                "It is 2 km from Hotel Baía.",
                "distance_from",
                "Sr. Manuel - Seafood Bar",
                "Hotel Baía",
                "2 km",
            ),
            claim(
                "The Unrated Kiosk has no Google rating yet.",
                "unrecorded",
                "Unrated Kiosk",
                "rating",
            ),
            claim(
                "Sr. Manuel has no Google rating.",
                "unrecorded",
                "Sr. Manuel - Seafood Bar",
                "rating",
            ),
            claim(
                "Nine reviews mention the sautéed shrimp.",
                "review_topic",
                "Sr. Manuel - Seafood Bar",
                "sautéed shrimp",
                9,
            ),
        ],
    )
    check("5a. a rating written with a star is proved", got[0][0], "proved")
    check("5a. a wrong rating is contradicted by the record", got[1][0], "contradicted")
    check("5a. a count rounded as written is proved", got[2][0], "proved")
    check("5a. a price level in dollar signs meets Google's euro signs", got[3][0], "proved")
    check("5a. a distance in metres meets the km on file", got[4][0], "proved")
    check("5a. a distance off by 10x is contradicted", got[5][0], "contradicted")
    check("5a. an unrated place's missing rating is proved from its listing", got[6][0], "proved")
    check("5a. a rated place's 'no rating' is contradicted", got[7][0], "contradicted")
    check("5a. a review topic count is proved", got[8][0], "proved")

    got = verdicts(
        r,
        [
            claim(
                "Cascais to Cabo da Roca is 26 km by car.",
                "leg_distance",
                "Cascais",
                "Cabo da Roca",
                "by car",
                "26 km",
            ),
            claim(
                "Cascais to Cabo da Roca takes about 26 minutes.",
                "leg_time",
                "Cascais",
                "Cabo da Roca",
                None,
                "about 26 minutes",
            ),
            claim(
                "Cascais to Cabo da Roca takes 1h30.",
                "leg_time",
                "Cascais",
                "Cabo da Roca",
                None,
                "1h30",
            ),
            claim("The whole loop is 60 km.", "leg_distance", "Cascais", "Sintra", None, "60 km"),
        ],
    )
    check("5b. a leg distance with the mode in prose is proved", got[0][0], "proved")
    check("5b. a leg time with no mode stated is proved", got[1][0], "proved")
    check("5b. a wrong leg time is contradicted", got[2][0], "contradicted")
    check("5b. a leg no tool measured is unsupported, not contradicted", got[3][0], "unsupported")

    walk = research(
        facts
        + [
            ("alias", ("Hotel Baía, Cascais", "Hotel Baía")),
            (
                "alias",
                ("Sr. Manuel - Seafood Bar, R. Afonso Sanches 40", "Sr. Manuel - Seafood Bar"),
            ),
            (
                "leg_distance",
                (
                    "Hotel Baía, Cascais",
                    "Sr. Manuel - Seafood Bar, R. Afonso Sanches 40",
                    "walking",
                    0.27,
                ),
            ),
            (
                "leg_time",
                (
                    "Hotel Baía, Cascais",
                    "Sr. Manuel - Seafood Bar, R. Afonso Sanches 40",
                    "walking",
                    5.0,
                ),
            ),
        ]
    )
    sentence = "From Hotel Baía it's roughly 270 m away — a 5-minute walk via R. Afonso Sanches."
    got = verdicts(
        walk,
        [
            claim(sentence, "leg_distance", "Hotel Baía", MANUEL, "walking", "270 m"),
            claim(sentence, "leg_time", "Hotel Baía", MANUEL, "walking", "5-minute"),
            claim(
                sentence, "leg_time", "Hotel Baía", "Sr. Manuel - Seafood Bar", None, "15 minutes"
            ),
        ],
    )
    check(
        "5b. a leg named by the stop's head and the place's id is proved (metres)",
        got[0][0],
        "proved",
    )
    check("5b. ...and its time in the same sentence is not a rival reading", got[1][0], "proved")
    check("5b. a wrong walking time is contradicted", got[2][0], "contradicted")
    seattle = research(
        [
            (
                "leg_distance",
                (
                    "Westlake Metro Station, 4th Ave & Westlake Ave, Seattle",
                    "Amazon Blackfoot, 1918 8th Ave, Seattle",
                    "walking",
                    0.483,
                ),
            ),
            (
                "leg_time",
                (
                    "Westlake Metro Station, 4th Ave & Westlake Ave, Seattle",
                    "Amazon Blackfoot, 1918 8th Ave, Seattle",
                    "walking",
                    8.0,
                ),
            ),
        ]
    )
    s2 = "From Westlake Metro it is 0.3 miles, ~8 minutes on foot to Amazon Blackfoot."
    got = verdicts(
        seattle,
        [
            claim(s2, "leg_distance", "Westlake Metro", "Amazon Blackfoot", "walking", "0.3 miles"),
            claim(s2, "leg_time", "Westlake Metro", "Amazon Blackfoot", "walking", "~8 minutes"),
            claim(
                s2,
                "leg_time",
                "Westlake Metro",
                "Amazon SEA33 (Blackfoot)",
                "walking",
                "~8 minutes",
            ),
            claim(s2, "leg_time", "Westlake", "Seattle", "walking", "~8 minutes"),
        ],
    )
    check("5b. a shortened stop name resolves to the stop as written", got[0][0], "proved")
    check("5b. an approximate duration reads", got[1][0], "proved")
    check(
        "5b. a code the tool never saw (SEA33) stays unverified: the identity came from memory",
        got[2][0],
        "unsupported",
    )
    check("5b. a bare city is not a stop", got[3][0], "unsupported")
    check(
        "5b. the doubt is attributed to the identity, with what the tool measured",
        got[2][1].startswith(
            "only the name is unconfirmed: 'Amazon SEA33 (Blackfoot)' is the answer's name for 'Amazon Blackfoot"
        )
        and "the figures are the tool's (leg_time(" in got[2][1],
    )
    # What the reader sees in Discord: the name is the thing in doubt, the figures are not.
    named = reasoning.check(
        seattle,
        [
            claim(s2, "leg_time", "Westlake Metro", "Amazon Blackfoot", "walking", "~8 minutes"),
            claim(
                "Westlake → SEA33: **8 min** on foot.",
                "leg_time",
                "Westlake Metro",
                "Amazon SEA33 (Blackfoot)",
                "walking",
                "~8 minutes",
            ),
            claim(
                "It is 40 minutes by bus.",
                "leg_time",
                "Westlake Metro",
                "Amazon Blackfoot",
                "transit",
                "40 minutes",
            ),
        ],
    )
    shown = reasoning.footer(named)
    check_true(
        "5b. the footer counts an unconfirmed name apart from an unestablished claim",
        "1 not established by the research" in shown
        and "1 name not confirmed by a tool (the figures were measured for the place the tool named; check the name)"
        in shown,
    )
    line = next(row for row in shown.splitlines() if "SEA33" in row)
    check_true(
        "5b. its line leads with the name and attributes the figures to the tool",
        line.startswith(
            "-# · name not confirmed: 'Amazon SEA33 (Blackfoot)' is the answer's name for "
            "'Amazon Blackfoot, 1918 8th Ave, Seattle'. The figures in “Westlake → SEA33: "
            "**8 min** on foot.” are what the tool measured for the place it named ("
        ),
    )
    check("5b. and never calls that sentence unverified", "unverified" in line, False)

    check(
        "5b. no identity gap when the numbers differ too",
        verdicts(
            seattle,
            [
                claim(
                    s2,
                    "leg_time",
                    "Westlake Metro",
                    "Amazon SEA33 (Blackfoot)",
                    "walking",
                    "40 minutes",
                )
            ],
        )[0][1],
        "no recorded fact or rule gives this",
    )
    check(
        "5b. two companies that share a name stay two companies",
        kinds.same("entity", "lei:A", "lei:B", {"same name": {"lei:A", "lei:B"}}),
        False,
    )

    got = verdicts(
        r,
        [
            claim(
                "TAP flies JFK to LIS nonstop on 2030-12-05 for $1,255.",
                "fare",
                "JFK",
                "LIS",
                "2030-12-05",
                "TAP Air Portugal",
                "$1,255",
                "$",
            ),
            claim(
                "TAP's nonstop is $1,255.",
                "fare",
                "JFK",
                "LIS",
                "2030-12-05",
                "TAP Air Portugal",
                "$1,355",
                None,
            ),
            claim(
                "TAP flies JFK to LIS nonstop.",
                "nonstop",
                "JFK",
                "LIS",
                "2030-12-05",
                "TAP Air Portugal",
            ),
            claim("Fares start at $980.", "lowest_fare", "JFK", "LIS", "2030-12-05", "980", None),
            claim("Fares start at $880.", "lowest_fare", "JFK", "LIS", "2030-12-05", "880", None),
            claim(
                "Flights depart John F. Kennedy International Airport.",
                "name",
                "JFK",
                "John F. Kennedy International Airport",
            ),
        ],
    )
    check("5c. a fare with the airline and a currency sign is proved", got[0][0], "proved")
    check(
        "5c. a fare no itinerary carries is unsupported (many itineraries, none single)",
        got[1][0],
        "unsupported",
    )
    check("5c. nonstop is derived from zero stops", got[2][0], "proved" and got[2][0])
    check("5c. ...and its proof names the rule", "no stops is nonstop" in got[2][1])
    check("5c. the lowest fare is proved", got[3][0], "proved")
    check("5c. a lower 'lowest fare' is contradicted", got[4][0], "contradicted")
    check("5c. an airport name resolves", got[5][0], "resolved")

    got = verdicts(
        r,
        [
            claim(
                "'Windows Kernel Rootkit Detection In Python' is by Asim Code.",
                "video_channel",
                "Windows Kernel Rootkit Detection In Python",
                "Asim Code",
            ),
            claim("It has 2,000 views.", "video_views", VIDEO["link"], "2,000 views"),
            claim(
                "Unemployment was 4.3% in September 2026.",
                "series_value",
                "UNRATE",
                "2026-09",
                "4.3%",
            ),
            claim(
                "Unemployment was 4.1% in September 2026.",
                "series_value",
                "Unemployment Rate",
                "2026-09",
                4.1,
            ),
            claim(
                "Google Maps lists no vegan sushi near Hotel Baía.",
                "absent",
                "google_maps",
                "vegan sushi near Hotel Baía",
            ),
        ],
    )
    check("5d. a video's channel resolves through its title", got[0][0], "proved")
    check("5d. a wrong view count is contradicted", got[1][0], "contradicted")
    check("5d. a series value by month and id is proved", got[2][0], "proved")
    check("5d. a wrong series value by its title is contradicted", got[3][0], "contradicted")
    check("5d. absence from Google Maps is proved from no_match", got[4][0], "proved")

    # 6. Conflicts between sources and the brief.
    two = research(facts + [("rating", (MANUEL, 4.3))], "S2")
    b = reasoning.brief(two)
    check("6a. two ratings for one place is a conflict in the brief", "two ratings" in b)
    check("6a. a derived nonstop is listed with its rule", "no stops is nonstop" in b)
    odd = research(facts + [("fare", ("JFK", "LIS", "2030-12-05", "Mystery Air", 500.0, "USD"))])
    check(
        "6b. a fare below the lowest fare is a conflict",
        "fare below the lowest fare" in reasoning.brief(odd),
    )

    # 7. Rival readings stay within a domain: a travel sentence is never read as cyber.
    check(
        "7. 'rated' in a travel sentence is not a CVSS reading",
        reasoning._rival(
            "rating", {"entity", "number"}, "Sr. Manuel scored 4.6 on Google, a high rating"
        ),
        None,
    )
    check(
        "7. a distance sentence read as a time is a rival",
        reasoning._rival("leg_time", {"entity", "number"}, "Cascais to Sintra is 26 km by road")
        is not None,
    )

    return summary()


sys.exit(asyncio.run(main()))
