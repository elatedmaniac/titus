"""Google-profile runtime checks: controlled issuer keys, real Rust and identity authority."""

import hashlib
import json
import secrets
import time

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def evaluate_google(e, api, root, config, oauth, service_key, principal, grant, restart):
    from evaluate import atomic_json, canonical

    store = api.state.store
    client_id = "fixture.apps.googleusercontent.com"
    agent_key = Ed25519PrivateKey.generate()
    jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(agent_key.public_key()))
    jwk.update(kid="agent-fixture", alg="EdDSA", use="sig")
    atomic_json(root / "agent-jwks.json", {"keys": [jwk]})
    google_config = {**config, "agent_jwks_file": str(root / "agent-jwks.json")}
    google_oauth = {
        **oauth,
        "profile": "google_user",
        "issuer": "https://accounts.google.com",
        "audience": client_id,
        "required_scope": "",
        "max_token_lifetime": 3900,
        "clients": {client_id: {"subject": "", "actor": "discord-bot"}},
    }
    stamp = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": client_id,
        "sub": "google-fixture-subject",
        "iat": stamp,
        "exp": stamp + 3600,
    }

    def identity(**changes):
        return jwt.encode(
            {**claims, **changes},
            service_key,
            algorithm="RS256",
            headers={"kid": "production-fixture"},
        )

    body = canonical(
        {
            "operation": "graph.fincen",
            "resource": "graph:fincen",
            "arguments": e.workloads[0]["arguments"],
        }
    )

    def proof(access, payload=body, **changes):
        now = int(time.time())
        values = {
            "iss": "discord-bot",
            "sub": "discord-bot",
            "aud": "capability-broker",
            "iat": now,
            "exp": now + 30,
            "jti": secrets.token_hex(16),
            "method": "POST",
            "path": "/invoke",
            "body_sha256": hashlib.sha256(payload.encode()).hexdigest(),
            "identity_sha256": hashlib.sha256(access.encode()).hexdigest(),
            "grant_sha256": hashlib.sha256(grant.encode()).hexdigest(),
        }
        return jwt.encode(
            {**values, **changes},
            agent_key,
            algorithm="EdDSA",
            headers={"kid": "agent-fixture", "typ": "broker-agent-proof+jwt"},
        )

    def case(name, status, access=None, agent=None, **kwargs):
        access = access or identity()
        headers = {"Authorization": "Bearer " + access}
        if agent != "missing":
            headers["X-Agent-Proof"] = agent or proof(access)
        return e.case("Google " + name, [status], body=body, token=grant, headers=headers, **kwargs)

    try:
        with store._lock, store._conn:
            store._conn.execute(
                "INSERT INTO broker_google_session VALUES (?,?,?,?,?)",
                (principal, claims["sub"], time.time_ns(), "fixture", "not-a-refresh-token"),
            )
        atomic_json(e.oauth_config, google_oauth)
        restart(google_config)
        case(
            "valid identity plus agent proof reaches FinCEN oracle",
            200,
            check=lambda r: r["rows"] == e.workloads[0]["expected"],
        )
        case("identity alone is insufficient", 401, agent="missing")
        for name, changes in (
            ("wrong user", {"sub": "another-user"}),
            ("wrong audience", {"aud": "other"}),
            ("wrong authorized party", {"azp": "other"}),
            ("expired identity", {"exp": stamp - 1}),
            ("wrong issuer", {"iss": "https://evil.example"}),
        ):
            case(name, 401, access=identity(**changes))
        access = identity()
        signed = proof(access)
        case("first proof accepted", 200, access, signed)
        case("proof replay rejected", 401, access, signed)
        for name, changes in (
            ("body substitution", {"body_sha256": "0" * 64}),
            ("grant substitution", {"grant_sha256": "0" * 64}),
            ("identity substitution", {"identity_sha256": "0" * 64}),
            ("expired proof", {"iat": stamp - 60, "exp": stamp - 30}),
            ("wrong proof destination", {"path": "/elsewhere"}),
        ):
            case(name, 401, access, proof(access, **changes))
        with store._lock, store._conn:
            store._conn.execute("DELETE FROM broker_google_session WHERE principal=?", (principal,))
        case("disconnected Google account rejected immediately", 401)
    finally:
        with store._lock, store._conn:
            store._conn.execute("DELETE FROM broker_google_session WHERE principal=?", (principal,))
        atomic_json(e.oauth_config, oauth)
        restart(config)
