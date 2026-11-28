"""Exercise the real consent and refresh routes with a controlled Google transport."""

import base64
import hashlib
import json
import re
import secrets
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import jwt


def evaluate_browser(e, api, browser, root, principal, service_key):
    from app import google_oauth as google
    from app.config import settings

    api.include_router(google.router)
    client_id = "fixture.apps.googleusercontent.com"
    client = root / "google-client.json"
    vault = root / "google-vault-key"
    client.write_text(json.dumps({"client_id": client_id, "client_secret": "synthetic-secret"}))
    vault.write_bytes(secrets.token_bytes(32))
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(service_key.public_key()))
    jwk.update(kid="production-fixture", alg="RS256", use="sig")
    active = {}
    exchanges = []
    wrong_subject = False

    async def provider(url, data=None):
        if url == google.JWKS:
            return {"keys": [jwk]}
        assert url == google.TOKEN and data["client_secret"] == "synthetic-secret"
        exchanges.append(data["grant_type"])
        if data["grant_type"] == "authorization_code":
            assert data["code"] == "synthetic-code"
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest())
                .decode()
                .rstrip("=")
            )
            assert challenge == active["code_challenge"][0]
            assert (
                data["redirect_uri"] == settings.public_url.rstrip("/") + "/broker-google/callback"
            )
        else:
            assert data["refresh_token"] == "synthetic-refresh"
        now = int(time.time())
        claims = {
            "iss": google.ISSUER,
            "aud": client_id,
            "sub": "wrong-subject" if wrong_subject else "google-fixture-subject",
            "iat": now,
            "exp": now + 3600,
            "nonce": active["nonce"][0],
        }
        return {
            "id_token": jwt.encode(
                claims, service_key, algorithm="RS256", headers={"kid": "production-fixture"}
            ),
            "refresh_token": "synthetic-refresh",
        }

    def record(name, passed):
        e.cases.append({"case": "Google browser " + name, "passed": bool(passed)})
        if not passed:
            raise AssertionError("Google browser " + name)

    try:
        with (
            patch.object(settings, "broker_google_client_file", client),
            patch.object(settings, "broker_google_token_key_file", vault),
            patch.object(
                google, "bound_user", return_value=(principal, "1", int(time.time()) + 600)
            ),
            patch.object(google, "google_json", side_effect=provider),
            patch.object(google, "_keys", None),
            patch.object(google, "_keys_until", 0),
            patch.object(google, "_keys_next", 0),
        ):
            page = browser.get("/broker-google")
            record("connection page", page.status_code == 200)
            form = dict(re.findall(r'name="(nonce|csrf)" value="([^"]+)"', page.text))
            record(
                "cross-origin consent rejected",
                browser.post(
                    "/broker-google/start", data=form, headers={"Origin": "https://evil.example"}
                ).status_code
                == 403,
            )
            record(
                "invalid CSRF rejected",
                browser.post(
                    "/broker-google/start",
                    data={**form, "csrf": "0" * 64},
                    headers={"Origin": settings.public_url},
                ).status_code
                == 403,
            )
            started = browser.post(
                "/broker-google/start",
                data=form,
                headers={"Origin": settings.public_url},
                follow_redirects=False,
            )
            record("consent redirect", started.status_code == 303)
            active.update(parse_qs(urlsplit(started.headers["location"]).query))
            record(
                "PKCE and offline consent",
                active["code_challenge_method"] == ["S256"]
                and active["access_type"] == ["offline"],
            )
            args = {"state": active["state"][0], "code": "synthetic-code"}
            record(
                "wrong state rejected",
                browser.get(
                    "/broker-google/callback", params={**args, "state": "x" * 43}
                ).status_code
                == 403,
            )
            record(
                "consent exchange",
                browser.get("/broker-google/callback", params=args).status_code == 200,
            )
            record(
                "callback replay rejected",
                browser.get("/broker-google/callback", params=args).status_code == 403
                and len(exchanges) == 1,
            )
            store = api.state.store
            with store._lock:
                row = store._conn.execute(
                    "SELECT * FROM broker_google_session WHERE principal=?", (principal,)
                ).fetchone()
            record(
                "refresh token encrypted",
                "synthetic-refresh" not in row["payload"]
                and google.unseal(principal, row["payload"])["refresh_token"]
                == "synthetic-refresh",
            )
            headers = {"Authorization": "Bearer " + settings.internal_token}
            record(
                "session needs internal authentication",
                browser.post("/internal/broker-session", json={"discord_id": "1"}).status_code
                == 401,
            )
            response = browser.post(
                "/internal/broker-session", json={"discord_id": "1"}, headers=headers
            )
            record(
                "agent session issuance",
                response.status_code == 200 and "data-broker" in response.json().get("grants", {}),
            )
            record(
                "refresh secret not delivered to agent",
                "synthetic-refresh" not in response.text
                and "synthetic-secret" not in response.text,
            )
            with store._lock, store._conn:
                payload = google.unseal(principal, row["payload"])
                payload["id_token"] = "expired"
                store._conn.execute(
                    "UPDATE broker_google_session SET payload=? WHERE principal=?",
                    (google.seal(principal, payload), principal),
                )
            response = browser.post(
                "/internal/broker-session", json={"discord_id": "1"}, headers=headers
            )
            record(
                "expired identity refreshed",
                response.status_code == 200 and exchanges[-1] == "refresh_token",
            )
            with store._lock, store._conn:
                store._conn.execute(
                    "UPDATE broker_google_session SET payload=? WHERE principal=?",
                    (google.seal(principal, payload), principal),
                )
            wrong_subject = True
            record(
                "refresh cannot change Google account",
                browser.post(
                    "/internal/broker-session", json={"discord_id": "1"}, headers=headers
                ).status_code
                == 401,
            )
            with store._lock, store._conn:
                store._conn.execute(
                    "UPDATE auth_principals SET tier='reader' WHERE email='owner@example.com'"
                )
            record(
                "demoted user can disconnect own Google account",
                browser.post(
                    "/broker-google/disconnect", data=form, headers={"Origin": settings.public_url}
                ).status_code
                == 200,
            )
            with store._lock, store._conn:
                store._conn.execute(
                    "UPDATE auth_principals SET tier='admin' WHERE email='owner@example.com'"
                )
            record(
                "disconnected session denied",
                browser.post(
                    "/internal/broker-session", json={"discord_id": "1"}, headers=headers
                ).status_code
                == 401,
            )
    finally:
        client.unlink(missing_ok=True)
        vault.unlink(missing_ok=True)
        with api.state.store._lock, api.state.store._conn:
            api.state.store._conn.execute(
                "DELETE FROM broker_google_session WHERE principal=?", (principal,)
            )
