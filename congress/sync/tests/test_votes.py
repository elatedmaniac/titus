"""Voteview rows into store rows, and per-chamber loads that never touch the other chamber."""

import os
import unittest

from congress_sync import db, votes
from tests.fixtures import voteview

URL = os.environ.get("CONGRESS_TEST_DB_URL")


class Build(unittest.TestCase):
    def test_codes_ids_and_bills(self):
        text = voteview(119, "H", [(1, ""), (2, "HRES5"), (3, "PN12")],
                        [(1, 10, 1), (1, 11, 6), (2, 10, 9), (2, 11, 0), (3, 12, 1), (3, 10, 7), (1, 99912, 1)],
                        [(10, "A000001"), (11, "B000002"), (12, "C000003"), (99912, None)])  # fmt: skip
        tables, unmatched = votes.build(119, "H", *text, known={"A000001", "B000002"})
        calls = {c["rollcall_id"]: c for c in tables["rollcall"]}
        self.assertEqual(sorted(calls), ["h119-1", "h119-2", "h119-3"])
        self.assertEqual(
            (calls["h119-2"]["bill_id"], calls["h119-3"]["bill_id"]), ("hres5-119", None)
        )
        self.assertEqual(calls["h119-2"]["clerk_number"], 3)
        got = {(v["rollcall_id"], v["bioguide"], v["position"]) for v in tables["vote"]}
        self.assertEqual(got, {("h119-1", "A000001", "Yea"), ("h119-1", "B000002", "Nay"),
                               ("h119-2", "A000001", "Not Voting"), ("h119-3", "A000001", "Present")})  # fmt: skip
        self.assertEqual(
            [u["reason"] for u in unmatched], ["no member for icpsr"]
        )  # C000003 not in scope

    def test_bill_ids(self):
        self.assertEqual(votes.bill_id("HR0001", 100), "hr1-100")
        self.assertEqual(votes.bill_id("SJRES12", 118), "sjres12-118")
        self.assertIsNone(votes.bill_id("", 118))


@unittest.skipUnless(URL, "CONGRESS_TEST_DB_URL not set")
class Load(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(URL)
        self.conn.execute("DROP SCHEMA IF EXISTS congress CASCADE")
        self.conn.commit()
        db.ensure_schema(self.conn)
        self.conn.execute(
            "CREATE TABLE congress.vote_119 PARTITION OF congress.vote FOR VALUES IN (119)"
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def load(self, letter, calls, casts, digest):
        members = [(10, "A000001"), (11, "B000002")]
        tables, unmatched = votes.build(119, letter, *voteview(119, letter, calls, casts, members),
                                        known={"A000001", "B000002"})  # fmt: skip
        chamber = votes.CHAMBERS[letter]
        return db.load(self.conn, job=f"votes:{letter}119", source_id=votes.SOURCE, digest=digest,
                       specs=[db.Spec("rollcall", scope=(("congress", 119), ("chamber", chamber))),
                              db.Spec("vote", scope=(("congress", 119), ("rollcall_id", f"{chamber[0]}119-%")))],
                       tables=tables, unmatched=unmatched)  # fmt: skip

    def count(self, q):
        n = self.conn.execute(q).fetchone()[0]
        self.conn.commit()
        return n

    def test_chambers_do_not_touch_each_other(self):
        house = self.load("H", [(1, "HR1"), (2, "")], [(1, 10, 1), (1, 11, 4), (2, 10, 1)], "h1")
        senate = self.load("S", [(1, "S5")], [(1, 10, 1), (1, 11, 1)], "s1")
        self.assertEqual((house.status, senate.status), ("ok", "ok"), (house.reason, senate.reason))
        self.assertEqual(self.count("SELECT count(*) FROM congress.vote"), 5)
        again = self.load("H", [(1, "HR1"), (2, ""), (3, "HR9")],
                          [(1, 10, 1), (1, 11, 4), (2, 10, 1), (3, 10, 6)], "h2")  # fmt: skip
        self.assertEqual(
            (again.status, again.rows_changed), ("ok", 2)
        )  # one new call, one new vote
        self.assertEqual(
            self.count("SELECT count(*) FROM congress.vote WHERE rollcall_id LIKE 's119-%'"), 2
        )
        self.assertEqual(
            self.count("SELECT count(*) FROM congress.rollcall WHERE chamber = 'senate'"), 1
        )

    def test_a_shrunken_file_is_refused(self):
        casts = [(n, i, 1) for n in range(1, 51) for i in (10, 11)]
        self.load("H", [(n, "") for n in range(1, 51)], casts, "a")
        short = self.load(
            "H", [(n, "") for n in range(1, 41)], [c for c in casts if c[0] <= 40], "b"
        )
        self.assertEqual(short.status, "refused")
        self.assertEqual(self.count("SELECT count(*) FROM congress.vote"), 100)


if __name__ == "__main__":
    unittest.main()
