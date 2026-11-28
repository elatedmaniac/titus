import json
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from beepboop_security.delegation import TYPE, verify_grant


class DelegationTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        public = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(self.key.public_key()))
        public.update(kid="current", use="sig", alg="EdDSA")
        self.jwks = {"keys": [public]}
        now = time.time_ns()
        self.claims = {
            "iss": "discord-link",
            "sub": "principal-1",
            "aud": "ds-kernel",
            "actor": "discord-bot",
            "task_id": "task-1",
            "resource": "session:123",
            "operations": ["execute"],
            "iat": now // 1_000_000_000,
            "issued_ns": now,
            "exp": now // 1_000_000_000 + 60,
            "task_deadline": now // 1_000_000_000 + 300,
            "jti": "grant-1",
        }
        self.seen = []

    def verify(self, **changes):
        claims = {**self.claims, **changes}
        token = jwt.encode(
            claims, self.key, algorithm="EdDSA", headers={"kid": "current", "typ": TYPE}
        )
        return verify_grant(
            token,
            jwks=self.jwks,
            issuer="discord-link",
            audience="ds-kernel",
            authenticated_actor="discord-bot",
            operation="execute",
            resource="session:123",
            require_current=lambda sub, issued: self.seen.append((sub, issued)),
        )

    def test_exact_request_is_accepted_and_revocation_checked(self):
        context = self.verify()
        self.assertEqual(context.principal_id, "principal-1")
        self.assertEqual(self.seen, [("principal-1", self.claims["issued_ns"])])

    def test_other_boundaries_are_denied(self):
        for field, value in (
            ("aud", "docling-ingest"),
            ("aud", ["ds-kernel", "docling-ingest"]),
            ("actor", "rag-mcp"),
            ("resource", "session:other"),
            ("operations", ["store"]),
            ("operations", ["*"]),
            ("operations", ["execute", "execute"]),
            ("task_id", ""),
            ("exp", self.claims["iat"] + 301),
            ("exp", self.claims["iat"] - 1),
            ("task_deadline", self.claims["iat"]),
            ("issued_ns", 1),
            ("iat", True),
            ("iss", "other"),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(jwt.InvalidTokenError):
                self.verify(**{field: value})

    def test_unknown_and_duplicate_keys_denied(self):
        key = self.jwks["keys"][0]
        for keys in ([], [key, key]):
            self.jwks = {"keys": keys}
            with self.assertRaises(jwt.InvalidTokenError):
                self.verify()

    def test_other_signing_key_denied(self):
        self.key = Ed25519PrivateKey.generate()
        with self.assertRaises(jwt.InvalidTokenError):
            self.verify()

    def test_revocation_failure_denies_valid_signature(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="EdDSA", headers={"kid": "current", "typ": TYPE}
        )

        def revoked(subject, issued):
            raise ValueError("revoked")

        with self.assertRaises(jwt.InvalidTokenError):
            verify_grant(
                token,
                jwks=self.jwks,
                issuer="discord-link",
                audience="ds-kernel",
                authenticated_actor="discord-bot",
                operation="execute",
                resource="session:123",
                require_current=revoked,
            )


if __name__ == "__main__":
    unittest.main()
