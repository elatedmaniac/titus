import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from beepboop_security import workload
from beepboop_security.keyring import public_key


def signer():
    key = Ed25519PrivateKey.generate()
    jwk = public_key(key)
    return key, jwk


def mint(key, kid, *, now=None, **overrides):
    now = int(time.time()) if now is None else now
    claims = {
        "iss": workload.WORKLOAD_ISSUER,
        "sub": "discord-bot",
        "aud": "ds-kernel",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": "a" * 32,
        "gen": 1,
    }
    headers = {"kid": kid, "typ": workload.WORKLOAD_TYPE}
    headers.update(overrides.pop("_headers", {}))
    claims.update(overrides)
    for name, value in list(claims.items()):
        if value is None:
            del claims[name]
    return jwt.encode(claims, key, algorithm="EdDSA", headers=headers)


class Verifier(unittest.TestCase):
    def setUp(self):
        self.key, self.jwk = signer()
        self.jwks = {"keys": [self.jwk]}

    def verify(self, token, **kwargs):
        options = {"jwks": self.jwks, "audience": "ds-kernel", "allowed_subs": {"discord-bot"}}
        options.update(kwargs)
        return workload.verify_workload(token, **options)

    def test_accepts_the_exact_profile(self):
        self.assertEqual(self.verify(mint(self.key, self.jwk["kid"])), "discord-bot")

    def test_selects_among_rotated_keys_by_kid(self):
        old_key, old = signer()
        self.jwks = {"keys": [old, self.jwk]}
        self.assertEqual(self.verify(mint(old_key, old["kid"])), "discord-bot")
        self.assertEqual(self.verify(mint(self.key, self.jwk["kid"])), "discord-bot")

    def test_refusals(self):
        other, other_jwk = signer()
        now = int(time.time())
        cases = {
            "wrong typ": mint(self.key, self.jwk["kid"], _headers={"typ": "beepboop-task+jwt"}),
            "extra header": mint(self.key, self.jwk["kid"], _headers={"jku": "http://x"}),
            "unknown kid": mint(other, other_jwk["kid"]),
            "forged under known kid": mint(other, self.jwk["kid"]),
            "wrong issuer": mint(self.key, self.jwk["kid"], iss="discord-link"),
            "wrong audience": mint(self.key, self.jwk["kid"], aud="docling-ingest"),
            "list audience": mint(self.key, self.jwk["kid"], aud=["ds-kernel", "other"]),
            "client not allowed": mint(self.key, self.jwk["kid"], sub="rag-mcp"),
            "expired": mint(self.key, self.jwk["kid"], now=now - 400),
            "not yet valid": mint(self.key, self.jwk["kid"], nbf=now + 60, iat=now + 60),
            "lifetime too long": mint(self.key, self.jwk["kid"], exp=now + 301),
            "missing jti": mint(self.key, self.jwk["kid"], jti=None),
            "short jti": mint(self.key, self.jwk["kid"], jti="x"),
            "missing nbf": mint(self.key, self.jwk["kid"], nbf=None),
            "missing gen": mint(self.key, self.jwk["kid"], gen=None),
            "zero gen": mint(self.key, self.jwk["kid"], gen=0),
            "string gen": mint(self.key, self.jwk["kid"], gen="1"),
            "bool gen": mint(self.key, self.jwk["kid"], gen=True),
        }
        for name, token in cases.items():
            with self.subTest(name), self.assertRaises(jwt.PyJWTError):
                self.verify(token)

    def test_deterministic_clock(self):
        token = mint(self.key, self.jwk["kid"], now=1000)
        self.assertEqual(self.verify(token, now=1100), "discord-bot")
        with self.assertRaises(jwt.PyJWTError):
            self.verify(token, now=1306)


class DualAccept(unittest.TestCase):
    def setUp(self):
        self.key, self.jwk = signer()
        self.jwks = {"keys": [self.jwk]}
        self.static = "s" * 40

    def check(self, presented, **kwargs):
        options = {
            "jwks": self.jwks,
            "audience": "ds-kernel",
            "allowed_subs": {"discord-bot"},
            "static_secret": self.static,
            "verifier": "ds-kernel",
        }
        options.update(kwargs)
        return workload.authenticate_service(presented, **options)

    def test_workload_token_first(self):
        self.assertEqual(self.check(mint(self.key, self.jwk["kid"])), "discord-bot")

    def test_static_only_while_configured(self):
        with self.assertLogs("security.workload", "WARNING") as logs:
            self.assertEqual(self.check(self.static), workload.STATIC)
        self.assertIn("static service credential accepted verifier=ds-kernel", logs.output[0])
        for configured in ("", "short"):
            with self.subTest(configured=configured), self.assertRaises(ValueError):
                self.check(configured or self.static, static_secret=configured)

    def test_bad_token_never_falls_back_to_static(self):
        with self.assertRaises(ValueError):
            self.check(mint(self.key, self.jwk["kid"], aud="other"))
        with self.assertRaises(ValueError):
            self.check("")

    def test_authenticate_service_enforces_workload_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "revocations.json"
            token = mint(self.key, self.jwk["kid"], gen=1)
            with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": str(path)}):
                path.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "cutoffs": {},
                            "workloads": {"discord-bot": {"enabled": True, "generation": 1}},
                        }
                    )
                )
                self.assertEqual(self.check(token), "discord-bot")
                path.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "cutoffs": {},
                            "workloads": {"discord-bot": {"enabled": True, "generation": 2}},
                        }
                    )
                )
                with self.assertRaises(ValueError):
                    self.check(token)
                path.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "cutoffs": {},
                            "workloads": {"discord-bot": {"enabled": False, "generation": 1}},
                        }
                    )
                )
                with self.assertRaises(ValueError):
                    self.check(token)


class Issuer:
    """A fake control-plane issuer that verifies assertions like the real one."""

    def __init__(self):
        self.registered = {}
        self.token_calls = 0
        self.key_calls = 0
        self.refuse = None
        self.lifetime = 300
        self.delay = 0.0

    def assertion_key(self, assertion):
        kid = jwt.get_unverified_header(assertion)["kid"]
        return jwt.PyJWK.from_dict(self.registered[kid], algorithm="EdDSA").key

    async def handler(self, request):
        assert request.url.host == "discord-link" and request.url.port == 8110
        if request.url.path == workload.KEYS_PATH:
            self.key_calls += 1
            body = json.loads(request.content)
            if not self.registered:
                for key in body["keys"]:
                    self.registered[key["kid"]] = key
            claims = jwt.decode(
                body["client_assertion"],
                self.assertion_key(body["client_assertion"]),
                algorithms=["EdDSA"],
                audience=workload.ISSUER_URL + workload.KEYS_PATH,
            )
            assert claims["keys_sha256"] == workload.keys_digest(body["keys"])
            for key in body["keys"]:
                self.registered[key["kid"]] = key
            return httpx.Response(200, json={"updated": True})
        if request.url.path == workload.TOKEN_PATH:
            self.token_calls += 1
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.refuse:
                return httpx.Response(self.refuse, json={"detail": "refused"})
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            jwt.decode(
                form["client_assertion"],
                self.assertion_key(form["client_assertion"]),
                algorithms=["EdDSA"],
                audience=workload.ISSUER_URL + workload.TOKEN_PATH,
                issuer=form["client_id"],
            )
            return httpx.Response(
                200,
                json={
                    "access_token": f"token-{form['audience']}-{self.token_calls}",
                    "token_type": "Bearer",
                    "expires_in": self.lifetime,
                    "audience": form["audience"],
                },
            )
        return httpx.Response(404)


class Client(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        path = Path(self.directory.name) / "identity" / "workload.sqlite3"
        self.ring = lambda: workload.ring(path)
        self.issuer = Issuer()
        self.now = [1_000_000.0]
        self.client = workload.WorkloadClient(
            "discord-bot",
            self.ring,
            transport=httpx.MockTransport(self.issuer.handler),
            clock=lambda: self.now[0],
        )

    def tearDown(self):
        self.directory.cleanup()

    async def test_caches_per_audience_and_refreshes_before_expiry(self):
        first = await self.client.token("ds-kernel")
        self.assertEqual(await self.client.token("ds-kernel"), first)
        other = await self.client.token("identity")
        self.assertNotEqual(other, first)
        self.assertEqual(self.issuer.token_calls, 2)
        self.now[0] += 241
        self.assertNotEqual(await self.client.token("ds-kernel"), first)
        self.assertEqual(self.issuer.token_calls, 3)

    async def test_registration_acknowledged_and_rate_limited(self):
        await self.client.token("ds-kernel")
        await self.client.token("identity")
        self.assertEqual(self.issuer.key_calls, 1)
        statuses = self.ring().status()
        self.assertTrue(statuses)

    async def test_single_flight(self):
        self.issuer.delay = 0.05
        tokens = await asyncio.gather(*(self.client.token("ds-kernel") for _ in range(8)))
        self.assertEqual(len(set(tokens)), 1)
        self.assertEqual(self.issuer.token_calls, 1)

    async def test_refusals_fail_closed_and_are_not_cached(self):
        for status in (401, 403, 500):
            self.issuer.refuse = status
            with self.subTest(status=status), self.assertRaises(workload.WorkloadUnavailable):
                await self.client.token("ds-kernel")
        self.issuer.refuse = None
        self.assertTrue(await self.client.token("ds-kernel"))

    async def test_invalid_responses_and_audiences(self):
        self.issuer.lifetime = 3600
        with self.assertRaises(workload.WorkloadUnavailable):
            await self.client.token("ds-kernel")
        with self.assertRaises(ValueError):
            await self.client.token("somewhere-else")
        with self.assertRaises(ValueError):
            workload.WorkloadClient("intruder", self.ring)


class SyncClient(unittest.TestCase):
    def test_threaded_client_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            issuer = Issuer()

            def handler(request):
                return asyncio.run(issuer.handler(request))

            client = workload.SyncWorkloadClient(
                "docling-ingest",
                lambda: workload.ring(Path(directory) / "w.sqlite3"),
                transport=httpx.MockTransport(handler),
            )
            first = client.token("rag-provisioner")
            self.assertEqual(client.token("rag-provisioner"), first)
            self.assertEqual(issuer.token_calls, 1)
            issuer.refuse = 403
            client.forget()
            with self.assertRaises(workload.WorkloadUnavailable):
                client.token("rag-provisioner")


if __name__ == "__main__":
    unittest.main()
