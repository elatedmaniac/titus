import base64
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from beepboop_security.tokens import verify


class RotationTests(unittest.TestCase):
    def test_overlap_then_retire_without_legacy_fallback(self):
        keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
        public = []
        tokens = []
        for index, key in enumerate(keys):
            item = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(key.public_key()))
            item["kid"] = str(index)
            public.append(item)
            now = int(time.time())
            tokens.append(
                jwt.encode(
                    {
                        "iss": "discord-link",
                        "sub": "user@example.com",
                        "aud": "ds-kernel",
                        "iat": now,
                        "exp": now + 60,
                    },
                    key,
                    algorithm="EdDSA",
                    headers={"kid": str(index), "typ": "strands+jwt"},
                )
            )
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as projection:
            projection.write(json.dumps({"version": 1, "cutoffs": {}}))
        self.addCleanup(os.unlink, projection.name)
        with patch.dict("os.environ", {"AUTH_REVOCATIONS_FILE": projection.name}):
            for token in tokens:
                self.assertEqual(
                    verify(token, key=json.dumps({"keys": public}), audience="ds-kernel")["sub"],
                    "user@example.com",
                )
            with self.assertRaises(jwt.InvalidTokenError):
                verify(tokens[0], key=json.dumps({"keys": public[1:]}), audience="ds-kernel")
            raw = base64.urlsafe_b64encode(keys[1].public_key().public_bytes_raw()).decode()
            self.assertEqual(
                verify(tokens[1], key=raw, audience="ds-kernel")["sub"], "user@example.com"
            )


if __name__ == "__main__":
    unittest.main()
