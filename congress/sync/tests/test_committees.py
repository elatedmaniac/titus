"""Past committee membership: the Nelson fixed-width parser, the code crosswalk, the
academic build, and the git-history snapshots."""

import datetime as dt
import unittest

from congress_sync import academic, history

# Real lines from hrc98102.mit (98th Congress), with the congress field set to 100 for one.
REAL = "MC3491501 100110716 de la Garza, E. (Kika)   11 981021 11110210 143 1 61983 1 31985 1 1 1  884 1"
LINES = [
    REAL[:47] + "100" + REAL[50:],  # columns 48-50 hold the Congress
    "MC373 501 100110726 Foley, Thomas S.         11 981021 2 010210 147 1 61983 1 31985 1 1 1 1194 1",
]


class Nelson(unittest.TestCase):
    def test_columns(self):
        rows = academic.nelson("\n".join(LINES))
        self.assertEqual(len(rows), 1)  # the 98th-Congress line is out of range
        r = rows[0]
        self.assertEqual(
            (r["congress"], r["chamber"], r["code"], r["icpsr"]), (100, "house", 102, 10716)
        )
        self.assertEqual((r["title"], r["party_side"], r["rank"]), ("Chairman", "majority", 1))
        self.assertEqual((r["start"], r["end"]), (dt.date(1983, 1, 6), dt.date(1985, 1, 3)))

    def test_codes(self):
        self.assertEqual(
            [academic.title(c) for c in (0, 11, 16, 22)],
            [None, "Chairman", "Acting Chairman", "Ranking Member"],
        )
        self.assertEqual([academic.side(c) for c in (1, 5, 3)], ["majority", "minority", None])


def row(congress, chamber, code, icpsr, committee="", **kw):
    return {"congress": congress, "chamber": chamber, "code": code, "icpsr": icpsr, "name": "x",
            "committee": committee, "start": kw.get("start"), "end": kw.get("end"), "rank": 1,
            "title": None, "party_side": "majority"}  # fmt: skip


class Crosswalk(unittest.TestCase):
    def test_overlap_decides_then_names_then_own_row(self):
        to_b = {(113, "house", i): f"B{i}" for i in range(1, 6)} | {(101, "house", 9): "B9"}
        known = [(f"B{i}", "HSAG", 113) for i in range(1, 6)] + [("B1", "HSAG15", 113)]
        committees = {"HSAG": ("house", "House Committee on Agriculture"), "HSAG15": ("house", "Forestry"),
                      "HSMM": ("house", "Committee on Merchant Marine and Fisheries")}  # fmt: skip
        rows = [row(113, "house", 102, i, "Agriculture") for i in range(1, 6)]
        rows += [
            row(101, "house", 160, 9, "Merchant Marine and Fisheries"),
            row(101, "house", 231, 9, "Aging"),
        ]
        mapping = academic.crosswalk(rows, to_b, known, committees)
        self.assertEqual(mapping, {("house", 102): "HSAG", ("house", 160): "HSMM"})
        # Joint Taxation: its five members also sit on Ways and Means, and on the joint committee
        joint_known = [(f"B{i}", c, 113) for i in range(1, 6) for c in ("HSWM", "JSTX")]
        joint_known += [(f"B{i}", "HSWM", 113) for i in range(6, 30)]
        joint = {
            "HSWM": ("house", "Ways and Means"),
            "JSTX": ("joint", "Joint Committee on Taxation"),
        }
        tb = {(113, "house", i): f"B{i}" for i in range(1, 30)}
        jt = [row(113, "house", 503, i, "Taxation (Joint)") for i in range(1, 6)]
        self.assertEqual(academic.crosswalk(jt, tb, joint_known, joint)[("house", 503)], "JSTX")
        wm = [row(113, "house", 196, i, "Ways and Means") for i in range(1, 30)]
        got = academic.crosswalk(jt + wm, tb, joint_known, joint)
        self.assertEqual((got[("house", 196)], got[("house", 503)]), ("HSWM", "JSTX"))
        # A joint code is matched by name only: shared members never make it another committee.
        org = [row(113, "house", 522, i, "Organization of Congress (Joint)") for i in range(1, 6)]
        self.assertNotIn(("house", 522), academic.crosswalk(org, tb, joint_known, joint))
        assignments, extra, unmatched = academic.build(
            rows + [row(101, "house", 102, 777)],
            "nelson",
            to_b,
            mapping,
            {f"B{i}" for i in range(1, 10)},
        )
        self.assertEqual([e["committee_id"] for e in extra], ["HC231"])
        self.assertEqual({a["committee_id"] for a in assignments}, {"HSAG", "HSMM", "HC231"})
        self.assertEqual([u["reason"] for u in unmatched], ["no member for icpsr or name"])

    def test_fallbacks_icpsr_then_unique_name(self):
        r = row(103, "house", 102, 70303, "Agriculture") | {"name": "Norton, Eleanor Holmes"}
        serving = {(103, "house"): [("N000147", "norton", "e"), ("N999999", "norton", "j")]}
        self.assertEqual(
            academic.resolve(r, {}, {}, serving, {"N000147", "N999999"}),
            ("N000147", "matched_by_name"),
        )
        self.assertEqual(
            academic.resolve(r, {}, {70303: "N000147"}, {}, {"N000147"}), ("N000147", "exact")
        )
        both = {(103, "house"): [("A", "norton", "e"), ("B", "norton", "e")]}
        self.assertEqual(
            academic.resolve(r, {}, {}, both, {"A", "B"}), (None, "")
        )  # ambiguous: never guessed


class History(unittest.TestCase):
    def test_first_and_last_snapshot(self):
        snaps = [
            (
                dt.date(2013, 3, 1),
                {
                    "SSAS": [
                        {"bioguide": "A1", "rank": 3, "party": "majority"},
                        {"thomas": "42", "rank": 4},
                    ]
                },
            ),
            (
                dt.date(2013, 9, 1),
                {"SSAS": [{"bioguide": "A1", "rank": 2, "title": "Chairman", "party": "majority"}]},
            ),
            (
                dt.date(2015, 2, 1),
                {
                    "SSAS": [{"bioguide": "A1", "rank": 1}, {"bioguide": "ZZ"}],
                    "SSAS99": [{"bioguide": "A1"}],
                    "nope": [{"bioguide": "A1"}],
                },
            ),
            (dt.date(2012, 12, 1), {"SSAS": [{"bioguide": "A1"}]}),  # the 112th: out of range
        ]
        rows, extra, unmatched = history.build(snaps, {"00042": "T42"}, {"A1", "T42"}, {"SSAS"}, 118,
                                               {"SSAS": "Armed Services"})  # fmt: skip
        got = {(r["bioguide"], r["congress"]): r for r in rows}
        a = got[("A1", 113)]
        self.assertEqual((str(a["start_date"]), str(a["end_date"]), a["rank"], a["title"]),
                         ("2013-03-01", "2013-09-01", 2, "Chairman"))  # fmt: skip
        self.assertIn(("T42", 113), got)  # thomas id mapped
        self.assertIn(("A1", 114), got)
        self.assertEqual([(e["committee_id"], e["parent_id"], e["name"]) for e in extra],
                         [("SSAS99", "SSAS", "Armed Services: former subcommittee 99")])  # fmt: skip
        self.assertEqual(
            sorted(u["committee"] for u in unmatched), ["SSAS", "nope"]
        )  # unknown member ZZ; bad id


if __name__ == "__main__":
    unittest.main()
