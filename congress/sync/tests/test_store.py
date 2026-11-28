"""Loads against a real Postgres (CONGRESS_TEST_DB_URL): the swap, the gates, the checksum
short cut, and the scheduler's due rule. Skipped without a database."""

import datetime as dt
import os
import unittest
import unittest.mock

from congress_sync import __main__ as main, db, jobs, legislators as L
from tests.fixtures import TODAY, files

URL = os.environ.get("CONGRESS_TEST_DB_URL")


def run(conn, data, digest):
    tables, unmatched = L.build(data, TODAY)
    total = sum(len(v) for v in data["committee-membership-current.json"].values())
    return db.load(conn, job="legislators", source_id=L.SOURCE, digest=digest, specs=jobs.LEGISLATOR_SPECS,
                   tables=tables, unmatched=unmatched,
                   gates=[jobs.seats_gate(TODAY), jobs.unmatched_gate(len(unmatched), total)])  # fmt: skip


@unittest.skipUnless(URL, "CONGRESS_TEST_DB_URL not set")
class Store(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(URL)
        self.conn.execute("DROP SCHEMA IF EXISTS congress CASCADE")
        self.conn.commit()
        db.ensure_schema(self.conn)

    def tearDown(self):
        self.conn.close()

    def count(self, q):
        n = self.conn.execute(q).fetchone()[0]
        self.conn.commit()
        return n

    def test_load_then_unchanged_then_change(self):
        first = run(self.conn, files(), "a")
        self.assertEqual(first.status, "ok", first.reason)
        self.assertEqual(self.count("SELECT count(*) FROM congress.member"), 532)
        self.assertEqual(run(self.conn, files(), "a").status, "unchanged")
        again = run(self.conn, files(), "b")  # new bytes, same rows
        self.assertEqual((again.status, again.rows_changed), ("ok", 0))
        data = files()
        data["committee-membership-current.json"]["SSAS"][0]["title"] = "Ranking Member"
        changed = run(self.conn, data, "c")
        self.assertEqual((changed.status, changed.rows_changed), ("ok", 1))

    def test_shrink_and_seats_gates_keep_the_old_data(self):
        run(self.conn, files(), "a")
        shrunk = run(self.conn, files(house=380), "b")
        self.assertEqual(shrunk.status, "refused")
        self.assertIn("would shrink", shrunk.reason)
        self.assertEqual(self.count("SELECT count(*) FROM congress.member"), 532)
        self.conn.execute("DROP SCHEMA congress CASCADE")
        self.conn.commit()
        db.ensure_schema(self.conn)
        empty = run(self.conn, files(house=300), "c")
        self.assertEqual(empty.status, "refused")
        self.assertIn("sitting house members", empty.reason)

    def test_social_first_seen_survives_and_old_handles_stay(self):
        run(self.conn, files(), "a")
        self.conn.execute("UPDATE congress.social_account SET seen_first = '2020-01-01'")
        self.conn.commit()
        data = files()
        data["legislators-social-media.json"][0]["social"]["twitter"] = "NewHandle"
        run(self.conn, data, "b")
        rows = self.conn.execute(
            "SELECT handle, seen_first FROM congress.social_account ORDER BY handle"
        ).fetchall()
        self.conn.commit()
        self.assertEqual([(h, str(d)) for h, d in rows],
                         [("CongressmanJVD", "2020-01-01"), ("NewHandle", str(TODAY))])  # fmt: skip

    def test_a_multi_load_job_records_its_own_row(self):
        calls = []

        def run(conn, client, today):
            calls.append(today)
            return db.Result("unchanged")

        job = jobs.Job("several", run, hour=0, source=L.SOURCE)
        now = dt.datetime.now(dt.UTC)
        with unittest.mock.patch.object(jobs, "JOBS", [job]):
            main.tick(self.conn, None, now)
            main.tick(self.conn, None, now)  # done for this slot: not run again
        self.assertEqual(len(calls), 1)

    def test_due_and_backoff(self):
        job = jobs.Job("legislators", jobs.run_legislators, hour=4)
        now = dt.datetime(2026, 11, 2, 10, tzinfo=dt.UTC)
        slot = job.slot(now)
        self.assertTrue(main.due(job, now, None, 0, None))
        self.assertFalse(main.due(job, now, slot + dt.timedelta(minutes=5), 0, None))
        self.assertFalse(main.due(job, now, None, 1, now - dt.timedelta(minutes=5)))
        self.assertTrue(main.due(job, now, None, 1, now - dt.timedelta(minutes=20)))
        self.assertEqual(
            jobs.Job("w", None, hour=6, weekday=6).slot(now).date(), dt.date(2026, 11, 1)
        )


if __name__ == "__main__":
    unittest.main()
