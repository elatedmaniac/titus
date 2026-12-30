"""Short-lived, audience-bound workload credentials (docs/workload-credentials.md).

A workload signs client assertions with its own Ed25519 `KeyRing`; the private
key never leaves the workload. The control plane exchanges an assertion for a
five-minute token bound to one receiving audience. Verifiers accept that token in
the header where a static shared secret used to travel, and during the transition
still accept the static secret only while it is configured.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterable

import httpx
import jwt

from . import project_tls, revocations
from .delegation import trusted_key
from .keyring import KeyRing

# The identity service. It answers over TLS only (docs/encryption.md); the address is also
# the audience prefix of a client assertion, so the issuer checks the same string.
ISSUER_URL = "https://discord-link:8110"
TOKEN_PATH = "/oauth/workload/token"
KEYS_PATH = "/oauth/workload/keys"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
WORKLOAD_ISSUER = "urn:vulkan:workload-issuer"
WORKLOAD_TYPE = "workload+jwt"
MAX_LIFETIME = 300
LEEWAY = 5
REFRESH_BEFORE = 60
REGISTRATION_INTERVAL = 60
CLIENTS = frozenset({"discord-bot", "docling-ingest", "rag-mcp"})
AUDIENCES = frozenset(
    {"identity", "ds-kernel", "docling-ingest", "control-plane", "rag-provisioner", "managed-graph"}
)

log = logging.getLogger("security.workload")


class WorkloadUnavailable(Exception):
    """No workload credential could be obtained. Callers must fail closed."""


def ring(path, **overrides) -> KeyRing:
    """The workload keyring profile: weekly rotation, acknowledged before use."""
    options = {"period": 7 * 86400, "propagation": 600, "overlap": 120}
    options.update(overrides)
    return KeyRing(path, require_registration=True, **options)


def keys_digest(keys) -> str:
    """sha256 of the key list as sorted-key compact JSON (the control plane's proof)."""
    return hashlib.sha256(
        json.dumps(keys, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def assertion(keyring: KeyRing, client: str, path: str, keys=None, *, now=None) -> str:
    """A single-use client assertion for one issuer endpoint."""
    now = int(time.time()) if now is None else now
    claims = {
        "iss": client,
        "sub": client,
        "aud": ISSUER_URL + path,
        "iat": now,
        "exp": now + 60,
        "jti": uuid.uuid4().hex,
    }
    if keys is not None:
        claims["keys_sha256"] = keys_digest(keys)
    return keyring.sign(claims, typ="JWT", now=now)


class KeyPublisher:
    """Publishes the workload's public keys; acknowledgements gate key activation.

    A new key becomes usable only after the control plane accepted it, including
    after a restart, so registration is re-confirmed at most every minute.
    """

    def __init__(self, keyring_factory, client: str, path: str = KEYS_PATH) -> None:
        self._ring = keyring_factory
        self.client = client
        self.path = path
        self._registered_at = 0.0
        self._lock = asyncio.Lock()

    def invalidate(self) -> None:
        self._registered_at = 0.0

    async def ensure(self, http: httpx.AsyncClient, *, monotonic=time.monotonic) -> None:
        async with self._lock:
            if self._registered_at and monotonic() - self._registered_at < REGISTRATION_INTERVAL:
                return
            keyring = self._ring()
            keys = keyring.jwks()["keys"]
            response = await http.post(
                self.path,
                json={
                    "client_assertion": assertion(keyring, self.client, self.path, keys),
                    "keys": keys,
                },
            )
            response.raise_for_status()
            keyring.published([k["kid"] for k in keys])
            self._registered_at = monotonic()


def issuer_client(timeout: float = 10.0, transport=None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=ISSUER_URL,
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=transport,
        verify=project_tls.verify(ISSUER_URL),
    )


def _token_form(keyring: KeyRing, client: str, audience: str) -> dict:
    return {
        "grant_type": "client_credentials",
        "client_id": client,
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": assertion(keyring, client, TOKEN_PATH),
        "audience": audience,
    }


def _token_response(response: httpx.Response, audience: str, publisher, clock) -> tuple[str, float]:
    if response.status_code == 401:
        # The registry may have dropped our keys; re-publish on the next attempt.
        publisher.invalidate()
    if response.status_code in (401, 403):
        raise WorkloadUnavailable(f"issuer refused ({response.status_code})")
    response.raise_for_status()
    body = response.json()
    token = body.get("access_token")
    lifetime = body.get("expires_in")
    if (
        body.get("token_type") != "Bearer"
        or body.get("audience") != audience
        or not isinstance(token, str)
        or not token
        or type(lifetime) is not int
        or not 0 < lifetime <= MAX_LIFETIME
    ):
        raise WorkloadUnavailable("invalid token response")
    return token, clock() + lifetime


class _Cache:
    def __init__(self, client, keyring_factory, timeout, transport, clock, monotonic):
        if client not in CLIENTS:
            raise ValueError("Unknown workload client")
        self.client = client
        self._ring = keyring_factory
        self._timeout = timeout
        self._transport = transport
        self._clock = clock
        self._monotonic = monotonic
        self._cache: dict[str, tuple[str, float]] = {}

    def _cached(self, audience: str) -> str | None:
        if audience not in AUDIENCES:
            raise ValueError("Unknown workload audience")
        entry = self._cache.get(audience)
        if entry and entry[1] - self._clock() > REFRESH_BEFORE:
            return entry[0]
        return None

    def forget(self, audience: str | None = None) -> None:
        if audience is None:
            self._cache.clear()
        else:
            self._cache.pop(audience, None)


class WorkloadClient(_Cache):
    """Per-audience token cache with single-flight refresh. No static fallback here."""

    def __init__(
        self,
        client: str,
        keyring_factory,
        *,
        publisher: KeyPublisher | None = None,
        timeout: float = 10.0,
        transport=None,
        clock=time.time,
        monotonic=time.monotonic,
    ) -> None:
        super().__init__(client, keyring_factory, timeout, transport, clock, monotonic)
        self.publisher = publisher or KeyPublisher(keyring_factory, client)
        self._locks: dict[str, asyncio.Lock] = {}

    async def token(self, audience: str) -> str:
        cached = self._cached(audience)
        if cached:
            return cached
        async with self._locks.setdefault(audience, asyncio.Lock()):
            cached = self._cached(audience)
            if cached:
                return cached
            try:
                async with issuer_client(self._timeout, self._transport) as http:
                    await self.publisher.ensure(http, monotonic=self._monotonic)
                    response = await http.post(
                        TOKEN_PATH, data=_token_form(self._ring(), self.client, audience)
                    )
                    entry = _token_response(response, audience, self.publisher, self._clock)
            except WorkloadUnavailable:
                raise
            except Exception as exc:  # noqa: BLE001 -- every failure is fail-closed.
                raise WorkloadUnavailable(type(exc).__name__) from None
            self._cache[audience] = entry
            return entry[0]


class SyncKeyPublisher:
    """`KeyPublisher` for threaded callers (for example Qdrant token providers)."""

    def __init__(self, keyring_factory, client: str, path: str = KEYS_PATH) -> None:
        self._ring = keyring_factory
        self.client = client
        self.path = path
        self._registered_at = 0.0
        self._lock = threading.Lock()

    def invalidate(self) -> None:
        self._registered_at = 0.0

    def ensure(self, http: httpx.Client, *, monotonic=time.monotonic) -> None:
        with self._lock:
            if self._registered_at and monotonic() - self._registered_at < REGISTRATION_INTERVAL:
                return
            keyring = self._ring()
            keys = keyring.jwks()["keys"]
            response = http.post(
                self.path,
                json={
                    "client_assertion": assertion(keyring, self.client, self.path, keys),
                    "keys": keys,
                },
            )
            response.raise_for_status()
            keyring.published([k["kid"] for k in keys])
            self._registered_at = monotonic()


class SyncWorkloadClient(_Cache):
    """`WorkloadClient` for threaded callers; same cache and refusal semantics."""

    def __init__(
        self,
        client: str,
        keyring_factory,
        *,
        publisher: SyncKeyPublisher | None = None,
        timeout: float = 10.0,
        transport=None,
        clock=time.time,
        monotonic=time.monotonic,
    ) -> None:
        super().__init__(client, keyring_factory, timeout, transport, clock, monotonic)
        self.publisher = publisher or SyncKeyPublisher(keyring_factory, client)
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def token(self, audience: str) -> str:
        cached = self._cached(audience)
        if cached:
            return cached
        with self._guard:
            lock = self._locks.setdefault(audience, threading.Lock())
        with lock:
            cached = self._cached(audience)
            if cached:
                return cached
            try:
                with httpx.Client(
                    base_url=ISSUER_URL,
                    timeout=self._timeout,
                    trust_env=False,
                    follow_redirects=False,
                    transport=self._transport,
                    verify=project_tls.verify(ISSUER_URL),
                ) as http:
                    self.publisher.ensure(http, monotonic=self._monotonic)
                    response = http.post(
                        TOKEN_PATH, data=_token_form(self._ring(), self.client, audience)
                    )
                    entry = _token_response(response, audience, self.publisher, self._clock)
            except WorkloadUnavailable:
                raise
            except Exception as exc:  # noqa: BLE001 -- every failure is fail-closed.
                raise WorkloadUnavailable(type(exc).__name__) from None
            self._cache[audience] = entry
            return entry[0]


def jwks_from_configuration(configured: str) -> dict:
    """The trusted signer key set from a raw legacy key or an operator JWK set."""
    from . import tokens

    if configured.lstrip().startswith("{"):
        tokens.validate_key_configuration(configured)
        return json.loads(configured)
    public = tokens.public_key(configured)
    jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(public))
    jwk["kid"] = hashlib.sha256(public.public_bytes_raw()).hexdigest()[:16]
    return {"keys": [jwk]}


def verify_workload(
    token: str,
    *,
    jwks: dict,
    audience: str,
    allowed_subs: Iterable[str],
    now: float | None = None,
    check_revocations: Callable[[str, int], None] | None = None,
) -> str:
    """The verified client name, or raise. Strict profile; the sender chooses nothing."""
    if not isinstance(token, str) or len(token) > 4096 or token.count(".") != 2:
        raise jwt.InvalidTokenError("Not a workload token")
    header = jwt.get_unverified_header(token)
    if set(header) != {"alg", "typ", "kid"}:
        raise jwt.InvalidTokenError("Unexpected token header")
    key = trusted_key(token, jwks, token_type=WORKLOAD_TYPE)
    options = {"require": ["iss", "sub", "aud", "iat", "nbf", "exp", "jti", "gen"]}
    if now is not None:
        # Deterministic verification for tests: PyJWT reads the wall clock itself.
        options.update(verify_exp=False, verify_nbf=False, verify_iat=False)
    claims = jwt.decode(
        token,
        key,
        algorithms=["EdDSA"],
        audience=audience,
        issuer=WORKLOAD_ISSUER,
        leeway=LEEWAY,
        options=options,
    )
    moment = time.time() if now is None else now
    iat, nbf, exp = claims["iat"], claims["nbf"], claims["exp"]
    if not all(type(v) is int for v in (iat, nbf, exp)):
        raise jwt.InvalidTokenError("Non-integer time claims")
    if exp <= iat or exp - iat > MAX_LIFETIME:
        raise jwt.InvalidTokenError("Workload token lifetime exceeds the profile")
    if now is not None and (moment >= exp + LEEWAY or moment + LEEWAY < nbf):
        raise jwt.InvalidTokenError("Workload token outside its validity window")
    if claims["aud"] != audience:
        raise jwt.InvalidTokenError("Audience must be exactly this service")
    jti = claims["jti"]
    if not isinstance(jti, str) or not 16 <= len(jti) <= 64:
        raise jwt.InvalidTokenError("Invalid token identifier")
    generation = claims["gen"]
    if type(generation) is not int or generation < 1:
        raise jwt.InvalidTokenError("Invalid workload generation")
    sub = claims["sub"]
    if sub not in set(allowed_subs):
        raise jwt.InvalidTokenError("Client not allowed at this verifier")
    if check_revocations is not None:
        try:
            check_revocations(sub, generation)
        except ValueError as exc:
            raise jwt.InvalidTokenError("Workload revoked") from exc
    return sub


STATIC = "static"


def authenticate_service(
    presented: str,
    *,
    jwks: dict | None,
    audience: str,
    allowed_subs: Iterable[str],
    static_secret: str = "",
    verifier: str,
    minimum_static: int = 32,
) -> str:
    """Workload token first; the static secret only while it is still configured.

    Returns the verified client name, or `STATIC` when the legacy secret matched.
    """
    presented = (presented or "").strip()
    if not presented:
        raise ValueError("Service authentication failed")
    if presented.count(".") == 2 and jwks:
        checker = (
            revocations.require_workload_current
            if os.environ.get("AUTH_REVOCATIONS_FILE", "").strip()
            else None
        )
        try:
            return verify_workload(
                presented,
                jwks=jwks,
                audience=audience,
                allowed_subs=allowed_subs,
                check_revocations=checker,
            )
        except jwt.PyJWTError:
            raise ValueError("Service authentication failed") from None
    if len(static_secret) >= minimum_static and hmac.compare_digest(
        presented.encode(), static_secret.encode()
    ):
        log.warning("static service credential accepted verifier=%s", verifier)
        return STATIC
    raise ValueError("Service authentication failed")


if __name__ == "__main__":
    import sys

    # Public enrollment material only: python -m beepboop_security.workload <keyring path>
    print(json.dumps(ring(sys.argv[1]).jwks()))
