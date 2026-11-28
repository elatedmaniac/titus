"""The shared roster parser (beepboop_security.principals), against a hand-written expectation."""

import unittest

from beepboop_security.principals import TIERS, BadPrincipals, at_least, parse_principals


class Principals(unittest.TestCase):
    def setUp(self):
        self.p = parse_principals(
            "# header\n"
            "Max@Example.com  admin\n"
            "alice@x.io operator\n"
            "\n"
            "bob@x.io\n"  # no tier -> reader
            "  carol@x.io   reader  # trailing comment\n"
        )

    def test_tier_order(self):
        self.assertEqual(TIERS, ("reader", "operator", "admin"))

    def test_parse_normalises_and_defaults_to_reader(self):
        self.assertEqual(
            self.p,
            {
                "max@example.com": "admin",
                "alice@x.io": "operator",
                "bob@x.io": "reader",
                "carol@x.io": "reader",
            },
        )

    def test_at_least(self):
        p = self.p
        self.assertTrue(at_least(p, "max@example.com", "operator"))
        self.assertFalse(at_least(p, "bob@x.io", "operator"))
        self.assertTrue(all(at_least(p, e, "reader") for e in p))
        self.assertFalse(at_least(p, "nobody@x.io", "reader"), "absent email is never authorized")
        self.assertTrue(at_least(p, "MAX@EXAMPLE.COM", "admin"), "lookup is case-insensitive")

    def test_fails_closed(self):
        for label, text in (
            ("unknown tier", "a@x.io wizard"),
            ("duplicate email, different tiers", "a@x.io reader\na@x.io admin"),
            ("bare name", "justaname admin"),
            ("three fields", "a@x.io admin extra"),
            ("empty roster", "# only a comment\n\n"),
        ):
            with self.subTest(label), self.assertRaises(BadPrincipals):
                parse_principals(text)

    def test_duplicate_same_tier_tolerated(self):
        self.assertEqual(parse_principals("a@x.io admin\na@x.io admin"), {"a@x.io": "admin"})

    def test_nginx_style_roster_agrees(self):
        self.assertEqual(
            parse_principals(
                "owner@example.com   admin\nAlice.Example@Example.com   operator\nbob@example.com\n"
            ),
            {
                "owner@example.com": "admin",
                "alice.example@example.com": "operator",
                "bob@example.com": "reader",
            },
        )


if __name__ == "__main__":
    unittest.main()
