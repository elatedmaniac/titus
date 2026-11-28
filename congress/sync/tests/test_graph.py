"""The graph projection's pure parts: voting agreement and the ontology check."""

import unittest

from congress_sync import graph


class Agreement(unittest.TestCase):
    def test_partners_and_shares(self):
        votes = []
        for n in range(20):
            rid = f"h119-{n}"
            votes += [(rid, "A", "Yea"), (rid, "B", "Yea"), (rid, "C", "Nay" if n < 15 else "Yea"),
                      (rid, "D", "Not Voting")]  # fmt: skip
        got = {(a, b): (ag, sh) for a, b, ag, sh in graph.agreement(votes, top=2)}
        self.assertEqual(got[("A", "B")], (1.0, 20))
        self.assertEqual(got[("A", "C")], (0.25, 20))
        self.assertNotIn(("A", "A"), got)
        self.assertFalse(any("D" in k for k in got))  # never cast yea or nay
        self.assertEqual(graph.agreement([("x", "A", "Yea")]), [])

    def test_a_late_arrival_does_not_top_the_list(self):
        votes = []
        for n in range(100):
            rid = f"s118-{n}"
            votes += [(rid, "S", "Yea"), (rid, "M", "Yea" if n % 10 else "Nay")]
            if n >= 88:
                votes.append((rid, "LATE", "Yea"))  # 12 votes, all with S
        got = [b for a, b, ag, sh in graph.agreement(votes) if a == "S"]
        self.assertEqual(got, ["M"])

    def test_too_few_shared_votes_are_dropped(self):
        votes = [(f"r{n}", m, "Yea") for n in range(5) for m in ("A", "B")]
        self.assertEqual(graph.agreement(votes), [])


class Ontology(unittest.TestCase):
    def test_declared_only(self):
        graph.check_ontology({"Member": [{"id": "bioguide:A", "name": "x"}]},
                             {"MEMBER_OF": [{"a": "x", "b": "y", "congress": 119}]})  # fmt: skip
        with self.assertRaises(graph.Refused):
            graph.check_ontology({"Lobbyist": [{"id": "x"}]}, {})
        with self.assertRaises(graph.Refused):
            graph.check_ontology({"Member": [{"id": "x", "salary": 1}]}, {})
        with self.assertRaises(graph.Refused):
            graph.check_ontology({}, {"FUNDED": [{"a": "x", "b": "y"}]})

    def test_every_relation_end_is_a_node(self):
        for rel, spec in graph.ONTOLOGY["relations"].items():
            self.assertIn(spec["from"], graph.ONTOLOGY["nodes"], rel)
            self.assertIn(spec["to"], graph.ONTOLOGY["nodes"], rel)


if __name__ == "__main__":
    unittest.main()
