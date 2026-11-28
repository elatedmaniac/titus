"""congress-legislators JSON into store rows."""

import unittest

from congress_sync import legislators as L, sessions
from tests.fixtures import TODAY, files


class Build(unittest.TestCase):
    def setUp(self):
        self.tables, self.unmatched = L.build(files(), TODAY)

    def by(self, table, **match):
        return [r for r in self.tables[table] if all(r[k] == v for k, v in match.items())]

    def test_only_service_since_1987(self):
        ids = {r["bioguide"] for r in self.tables["member"]}
        self.assertIn("OLD0002", ids)  # served into the 100th Congress
        self.assertNotIn("OLD0001", ids)  # left in 1985

    def test_party_switch_is_two_spans_and_contiguous_terms_merge(self):
        spans = [(r["party"], str(r["start_date"]), str(r["end_date"]))
                 for r in self.by("party_affiliation", bioguide="V000133")]  # fmt: skip
        self.assertEqual(spans, [("Democrat", "2019-01-03", "2019-12-18"),
                                 ("Republican", "2019-12-19", "2023-01-03")])  # fmt: skip

    def test_ids_and_names(self):
        m = self.by("member", bioguide="V000133")[0]
        self.assertEqual((m["icpsr"], m["fec_ids"], m["current"]), (21904, ["H8NJ02166"], True))
        self.assertIn(
            "jefferson van drew", {r["name"] for r in self.by("member_name", bioguide="V000133")}
        )

    def test_social_only_for_known_members(self):
        self.assertEqual([(r["bioguide"], r["platform"], r["handle"]) for r in self.tables["social_account"]],
                         [("V000133", "twitter", "CongressmanJVD")])  # fmt: skip

    def test_committees_subcommittees_and_names(self):
        c = {r["committee_id"]: r for r in self.tables["committee"]}
        self.assertEqual(c["SSAS13"]["parent_id"], "SSAS")
        self.assertIsNone(c["SSAS"]["last_congress"])  # current
        self.assertEqual((c["SSAS"]["first_congress"], c["HSVC"]["last_congress"]), (117, 118))
        self.assertIn(
            ("SSAS", 117),
            {(r["committee_id"], r["congress"]) for r in self.tables["committee_name"]},
        )

    def test_current_membership_and_unmatched(self):
        a = self.tables["committee_assignment"]
        self.assertEqual({(r["bioguide"], r["committee_id"], r["congress"]) for r in a},
                         {("S000001", "SSAS", 119), ("S000002", "SSAS13", 119)})  # fmt: skip
        self.assertEqual(self.unmatched, [])
        bad = files()
        bad["committee-membership-current.json"]["SSAS"].append({"bioguide": "NOPE"})
        self.assertEqual(len(L.build(bad, TODAY)[1]), 1)


class Sessions(unittest.TestCase):
    def test_dates(self):
        self.assertEqual(sessions.start(100).isoformat(), "1987-01-03")
        self.assertEqual(sessions.of(TODAY), 119)
        self.assertEqual(sessions.of(sessions.start(119).replace(day=2)), 118)
        self.assertEqual(
            list(sessions.spanned(sessions.start(117), sessions.start(119))), [117, 118]
        )
