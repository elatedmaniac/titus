"""The service's database URL must make the client verify the server (docs/encryption.md)."""

import unittest

from congress_sync import db

BASE = "postgresql://congress_sync:secret@congress-db/congress"


class Verified(unittest.TestCase):
    def test_verify_full_with_a_ca_is_accepted(self):
        url = BASE + "?sslmode=verify-full&sslrootcert=/certs/ca.crt"
        self.assertEqual(db.verified(url), url)

    def test_anything_weaker_is_refused(self):
        for query in (
            "",
            "?sslmode=disable",
            "?sslmode=prefer",
            "?sslmode=require",
            "?sslmode=verify-ca&sslrootcert=/certs/ca.crt",
            "?sslmode=verify-full",  # no CA named: libpq would look in the home directory
        ):
            with self.subTest(query=query), self.assertRaises(ValueError) as refused:
                db.verified(BASE + query)
            # The refusal never repeats the URL: it holds the password.
            self.assertNotIn("secret", str(refused.exception))


if __name__ == "__main__":
    unittest.main()
