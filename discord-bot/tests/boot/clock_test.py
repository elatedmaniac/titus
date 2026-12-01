"""The time tool: now in a zone, a date some offset away, a weekday, a clock time, a duration.

Every case fixes the instant, so the suite reads no clock; the zone rules come from the
image's time zone database.
"""

from _check import run_unittest  # noqa: E402

import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

from app import clock, preferences, tools
from app.config import settings
from app.context import RequestContext, bind

# Monday 30 November 2026, 21:42 UTC: 13:42 in Seattle, 16:42 in New York, Tuesday 06:42 in Tokyo.
NOW = datetime(2026, 11, 30, 21, 42, 10, tzinfo=UTC)
LA, NYC = "America/Los_Angeles", "America/New_York"


def context(**over):
    base = {
        "google_email": "owner@example.com",
        "discord_id": "1",
        "channel_id": "1",
        "thread_id": "dm-1",
        "is_admin": False,
        "exec_preapproved": False,
        "request_approval": AsyncMock(return_value=True),
        "emit_file": AsyncMock(),
        "request_id": "req-1",
        "tier": "reader",
    }
    return RequestContext(**{**base, **over})


class Resolve(unittest.TestCase):
    def test_now_is_the_same_instant_in_each_zone(self):
        for zone, date, day, time, offset in (
            (LA, "2026-11-30", "Monday", "13:42", "-08:00"),
            (NYC, "2026-11-30", "Monday", "16:42", "-05:00"),
            ("Asia/Tokyo", "2026-12-01", "Tuesday", "06:42", "+09:00"),
            ("UTC", "2026-11-30", "Monday", "21:42", "+00:00"),
        ):
            with self.subTest(zone=zone):
                now = clock.resolve(NOW, zone)["now"]
                self.assertEqual((now["date"], now["weekday"], now["time"]), (date, day, time))
                self.assertEqual(now["utc_offset"], offset)
                self.assertEqual(datetime.fromisoformat(now["iso"]), NOW)

    def test_nothing_asked_resolves_nothing(self):
        self.assertEqual(set(clock.resolve(NOW, LA)), {"zone", "now"})

    def test_two_weeks_from_now(self):
        then = clock.resolve(NOW, LA, weeks=2)["then"]
        self.assertEqual(
            (then["date"], then["weekday"], then["time"]), ("2026-12-14", "Monday", "13:42")
        )
        self.assertEqual(then["days_from_today"], 14)
        self.assertEqual(then["asked"], "now + 2 weeks")

    def test_an_offset_can_go_back(self):
        then = clock.resolve(NOW, LA, days=-3)["then"]
        self.assertEqual((then["date"], then["days_from_today"]), ("2026-11-27", -3))

    def test_a_month_keeps_the_day_or_takes_the_last_one(self):
        january = datetime(2027, 1, 31, 12, tzinfo=UTC)
        self.assertEqual(clock.resolve(january, "UTC", months=1)["then"]["date"], "2027-02-28")
        self.assertEqual(clock.resolve(january, "UTC", months=2)["then"]["date"], "2027-03-31")
        leap = datetime(2028, 2, 29, 12, tzinfo=UTC)
        self.assertEqual(clock.resolve(leap, "UTC", years=1)["then"]["date"], "2029-02-28")
        self.assertEqual(clock.resolve(NOW, "UTC", months=-11)["then"]["date"], "2025-12-30")

    def test_a_day_is_a_calendar_day_across_a_clock_change(self):
        # US clocks go forward on 8 March 2026: the day after 09:00 is 09:00, 23 hours later.
        before = datetime(2026, 3, 7, 17, 0, tzinfo=UTC)  # 09:00 PST
        then = clock.resolve(before, LA, days=1)["then"]
        self.assertEqual(
            (then["date"], then["time"], then["utc_offset"]), ("2026-03-08", "09:00", "-07:00")
        )
        # Hours are elapsed time: 24 of them land an hour later on the clock.
        then = clock.resolve(before, LA, hours=24)["then"]
        self.assertEqual((then["date"], then["time"]), ("2026-03-08", "10:00"))

    def test_a_weekday_is_the_first_one_on_or_after_the_date(self):
        friday = clock.resolve(NOW, LA, weekday="friday")["then"]
        self.assertEqual(
            (friday["date"], friday["weekday"], friday["days_from_today"]),
            ("2026-12-04", "Friday", 4),
        )
        today = clock.resolve(NOW, LA, weekday="Monday")
        self.assertEqual(today["then"]["date"], "2026-11-30")
        self.assertEqual(today["following"]["date"], "2026-12-07")
        later = clock.resolve(NOW, LA, weeks=2, weekday="saturday")["then"]
        self.assertEqual(later["date"], "2026-12-19")

    def test_a_clock_time_that_has_passed_names_the_next_one(self):
        # 19:00 in New York is still ahead at 16:42 there.
        tonight = clock.resolve(NOW, NYC, at="19:00")
        self.assertEqual(
            (tonight["then"]["date"], tonight["then"]["time"]), ("2026-11-30", "19:00")
        )
        self.assertFalse(tonight["then"]["passed"])
        self.assertEqual(tonight["then"]["from_now"], "in 2 hours 17 minutes")
        self.assertNotIn("following", tonight)
        # 09:00 there has gone.
        morning = clock.resolve(NOW, NYC, at="09:00")
        self.assertTrue(morning["then"]["passed"])
        self.assertEqual(morning["following"]["date"], "2026-12-01")
        self.assertEqual(morning["following"]["time"], "09:00")

    def test_until_measures_from_now(self):
        until = clock.resolve(NOW, LA, until="2026-12-25")["until"]
        self.assertEqual(
            (until["date"], until["weekday"], until["days_from_today"]),
            ("2026-12-25", "Friday", 25),
        )
        self.assertEqual(until["from_now"], "in 24 days 10 hours")
        past = clock.resolve(NOW, LA, until="2026-11-01T12:00")["until"]
        self.assertEqual(past["days_from_today"], -29)
        self.assertEqual(past["from_now"], "29 days 1 hour ago")
        zoned = clock.resolve(NOW, LA, until="2026-11-30T22:42:10+00:00")["until"]
        self.assertEqual(zoned["from_now"], "in 1 hour")

    def test_what_cannot_be_resolved_is_refused(self):
        for bad in (
            {"zone": "Mars/Olympus"},
            {"zone": "../etc/passwd"},
            {"weekday": "someday"},
            {"at": "25:00"},
            {"at": "7pm"},
            {"until": "next week"},
            {"years": 100_000},
            {"days": 10**9},
            {"weeks": 1.5},
            {"days": True},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                clock.resolve(NOW, bad.pop("zone", LA), **bad)

    def test_the_text_states_each_date_in_iso_form(self):
        text = clock.render(clock.resolve(NOW, LA, weeks=2, until="2026-12-25"))
        self.assertIn("Now: Monday 2026-11-30 13:42 PST (UTC-08:00), America/Los_Angeles", text)
        self.assertIn("now + 2 weeks: Monday 2026-12-14 13:42 PST, 14 days from today", text)
        self.assertIn("Until 2026-12-25: Friday 2026-12-25 00:00 PST, in 24 days 10 hours", text)


class Tool(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = patch.object(settings, "feed_db_path", str(Path(self.tmp.name) / "feeds.db"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        fixed = patch.object(clock, "now", return_value=NOW)
        fixed.start()
        self.addCleanup(fixed.stop)

    async def test_the_zone_is_the_one_asked_for_then_the_stated_one_then_utc(self):
        with bind(context()):
            self.assertIn("no time zone stated", await tools.time_now())
            self.assertIn("21:42 UTC", await tools.time_now())
            preferences.remember(
                "owner@example.com", preferences.Preference(key="timezone", value=LA)
            )
            stated = await tools.time_now()
            self.assertIn("13:42 PST", stated)
            self.assertIn("your stated time zone", stated)
            self.assertIn("16:42 EST", await tools.time_now(zone=NYC))

    async def test_two_weeks_from_now_is_a_date_a_fare_search_can_take(self):
        with bind(context()):
            out = await tools.time_now(zone=LA, weeks=2)
        self.assertIn("2026-12-14", out)
        self.assertNotIsInstance(out, tools.Failure)

    async def test_a_bad_argument_is_an_invalid_call(self):
        with bind(context()):
            out = await tools.time_now(zone="Mars/Olympus")
        self.assertIsInstance(out, tools.Failure)
        self.assertEqual(out.outcome, "invalid")

    def test_it_is_always_offered_to_every_tier_without_a_card(self):
        from app import tool_provider

        self.assertIn("time_now", tool_provider.CORE)
        self.assertEqual(tools.TOOL_TIER["time_now"], "reader")
        self.assertEqual(tools.GROUNDING["time_now"], "internal")
        self.assertIn("time_now", {s["name"] for s in tools.all_schemas()})


if __name__ == "__main__":
    raise SystemExit(run_unittest(Resolve, Tool))
