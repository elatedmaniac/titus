"""The shared identity-token verifier (beepboop_security.tokens): what it accepts and refuses."""

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from beepboop_security import tokens as at

AUD = "docling-ingest"


class FakeRequest:
    def __init__(self, headers):
        self.headers = headers


class Tokens(unittest.TestCase):
    def setUp(self):
        # verify() consults the revocation projection; give it an empty one so the suite does
        # not depend on the service environment it happens to run in.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "revocations.json"
        path.write_text(json.dumps({"version": 1, "cutoffs": {}}))
        env = patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": str(path)})
        env.start()
        self.addCleanup(env.stop)

    @classmethod
    def setUpClass(cls):
        cls.key = Ed25519PrivateKey.generate()
        cls.pub = (
            base64.urlsafe_b64encode(cls.key.public_key().public_bytes_raw()).decode().rstrip("=")
        )

    def mint(self, claims=None, drop=(), headers=None, key=None, alg="EdDSA"):
        now = int(time.time())
        body = {
            "iss": "discord-link",
            "sub": "Max@X.IO",
            "aud": AUD,
            "iat": now,
            "exp": now + 900,
            "jti": "j1",
        }
        body.update(claims or {})
        for k in drop:
            body.pop(k, None)
        hdr = {"kid": "k1", "typ": "strands+jwt"}
        hdr.update(headers or {})
        return jwt.encode(body, key or self.key, algorithm=alg, headers=hdr)

    def refuses(self, token, audience=AUD):
        with self.assertRaises((jwt.PyJWTError, ValueError)):
            at.verify(token, key=self.pub, audience=audience)

    def test_public_key_parser(self):
        self.assertIsNotNone(at.public_key(self.pub))
        for bad in ("", "not-a-key", self.pub[:20], self.pub + "AAAA"):
            with self.subTest(bad=bad[:12]), self.assertRaises(ValueError):
                at.public_key(bad)

    def test_good_token_verifies_and_subject_is_normalised(self):
        self.assertEqual(at.verify(self.mint(), key=self.pub, audience=AUD)["sub"], "max@x.io")

    def test_refusals(self):
        cases = {
            "another audience": {"audience": "ds-kernel"},
            "another key": {"key": Ed25519PrivateKey.generate()},
            "expired": {"claims": {"exp": int(time.time()) - 1}},
            "another issuer": {"claims": {"iss": "evil"}},
            "another family typ": {"headers": {"typ": "JWT"}},
            "no typ": {"headers": {"typ": None}},
            "empty subject": {"claims": {"sub": ""}},
        }
        cases.update({f"missing {c}": {"drop": [c]} for c in ("exp", "iat", "aud", "iss", "sub")})
        for label, kw in cases.items():
            aud = kw.pop("audience", AUD)
            with self.subTest(label):
                self.refuses(self.mint(**kw), audience=aud)

    def test_algorithm_confusion(self):
        body = {"iss": "discord-link", "sub": "max@x.io", "aud": AUD, "iat": 1, "exp": 9999999999}
        # algorithm="none" explicitly: algorithm=None means "default" (HS256) in PyJWT.
        self.refuses(jwt.encode(body, key=None, algorithm="none", headers={"typ": "strands+jwt"}))
        self.refuses(jwt.encode(body, self.pub, algorithm="HS256", headers={"typ": "strands+jwt"}))

    def test_token_from_header(self):
        tok = self.mint()
        self.assertEqual(at.token_from(FakeRequest({"authorization": f"Bearer {tok}"})), tok)
        self.assertEqual(at.token_from(FakeRequest({"authorization": f"bEaReR {tok}"})), tok)
        self.assertIsNone(at.token_from(FakeRequest({})))
        self.assertIsNone(at.token_from(FakeRequest({"authorization": "Basic abc"})))
        self.assertIsNone(at.token_from(FakeRequest({"authorization": "Bearer   "})))


if __name__ == "__main__":
    unittest.main()
