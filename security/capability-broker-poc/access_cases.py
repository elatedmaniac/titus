"""Real Access-profile JWT verification, identity-service issuance and Rust enforcement."""

import base64
import copy
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient


def evaluate_access(e):
    from evaluate import ROOT, atomic_json

    root = e.fixture / "access-identity"
    root.mkdir()
    projection = root / "revocations.json"
    atomic_json(projection, {"version": 1, "cutoffs": {}, "job_cutoffs": {}})
    overlay = {
        "LINK_INTERNAL_TOKEN": "isolated-internal-credential-only",
        "LINK_READONLY_TOKEN": "isolated-readonly-credential-only",
        "LINK_PRINCIPALS": "owner@example.com admin\nreader@example.com reader",
        "LINK_DATA_DIR": str(root),
        "LINK_ROSTER_PATH": str(root / "roster"),
        "LINK_ALLOW_TEST_IDENTITY_HEADERS": "true",
        "LINK_CF_ACCESS_TEAM_DOMAIN": "fixture.cloudflareaccess.com",
        "LINK_CF_ACCESS_AUD": "fixture-link-audience",
        "LINK_PUBLIC_URL": "https://link.example.com",
        "LINK_BROKER_GRAPH_RESOURCE": "graph:fincen",
        "LINK_TOKEN_SIGNING_KEY": base64.urlsafe_b64encode(
            e.grant_key.private_bytes_raw()
        ).decode(),
        "AUTH_REVOCATIONS_FILE": str(projection),
    }
    sys.path.insert(0, str(ROOT / "identity-service"))
    with patch.dict(os.environ, overlay):
        from app import broker_grants, cf_access, deauth, principal_registry, tokens
        from app.auth_store import AuthorizationStore
        from app.config import settings
        from app.store import Store
        from app.task_bundles import BundleRequest, issue

        store = Store()
        auth = AuthorizationStore(root / "bindings.sqlite")
        auth.seed(overlay["LINK_PRINCIPALS"])
        issuer = "https://fixture.cloudflareaccess.com"
        users = (("1", "owner@example.com"), ("2", "reader@example.com"))
        for discord, email in users:
            nonce, _ = store.create_nonce(discord, "Fixture")
            store.redeem(nonce, email)
        principal_registry.activate(
            store._conn, principal_registry.inventory(store._conn)["sha256"]
        )
        deauth.publish(store._conn)
        for discord, email in users:
            nonce, _ = store.create_nonce(discord, "Fixture")
            store.redeem(
                nonce, email, verified_identity={"iss": issuer, "sub": discord, "email": email}
            )
        principal = store.get_binding("1")["principal_id"]
        time.sleep(1.1)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        public.update(kid="access-fixture", use="sig", alg="RS256")

        class Keys(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                body = json.dumps({"keys": [public]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Keys)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        jwks = jwt.PyJWKClient(f"http://127.0.0.1:{server.server_port}/keys")

        def access(**changes):
            claims = {
                "iss": issuer,
                "sub": "1",
                "email": "owner@example.com",
                "aud": settings.cf_access_aud,
                "iat": int(time.time()),
                "exp": int(time.time()) + 300,
            }
            claims.update(changes)
            return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "access-fixture"})

        def record(name, passed, **details):
            e.cases.append(
                {
                    "case": "Access integration " + name,
                    "passed": passed,
                    "phase": "identity-service ASGI; real JWT/JWKS/SQLite",
                    **details,
                }
            )

        api = FastAPI()
        api.state.store = store
        api.include_router(broker_grants.router)
        original_config = json.loads(e.config_path.read_text())
        original_authority = copy.deepcopy(e.authority)
        original_oauth = copy.deepcopy(e.oauth["config"])

        def restart(config):
            e.process.terminate()
            e.process.wait(timeout=10)
            e.log.close()
            atomic_json(e.config_path, config)
            e.start()

        try:
            with patch.object(cf_access, "_client", return_value=jwks), TestClient(api) as browser:
                valid = access()
                headers = {"Cf-Access-Jwt-Assertion": valid, "Origin": settings.public_url}
                for name, token, expected in (
                    ("missing Access", None, 401),
                    ("wrong audience", access(aud="another-app"), 401),
                    ("wrong issuer", access(iss="https://other.cloudflareaccess.com"), 401),
                    ("forged signature", valid + "x", 401),
                    ("expired Access", access(exp=int(time.time()) - 1), 401),
                    ("unbound subject with same email", access(sub="unbound"), 403),
                ):
                    h = (
                        {"Cf-Access-Jwt-Assertion": token}
                        if token
                        else {"X-Auth-Email": "owner@example.com"}
                    )
                    r = browser.get("/broker-grants/context", headers=h)
                    record(name, r.status_code == expected, expected=expected, status=r.status_code)
                r = browser.get("/broker-grants/context", headers=headers)
                record(
                    "verified context",
                    r.status_code == 200 and r.headers.get("cache-control") == "no-store",
                    status=r.status_code,
                )
                context = r.json()
                for name, body, h, expected in (
                    ("missing Origin", context, {"Cf-Access-Jwt-Assertion": valid}, 403),
                    (
                        "foreign Origin",
                        context,
                        {**headers, "Origin": "https://foreign.example.com"},
                        403,
                    ),
                    ("bad CSRF", {**context, "csrf": "0" * 64}, headers, 403),
                    ("identity injection", {**context, "principal_id": "another"}, headers, 422),
                    (
                        "scope escalation",
                        {**context, "capability": "broker.graph.write"},
                        headers,
                        422,
                    ),
                    (
                        "cross-user CSRF",
                        context,
                        {
                            **headers,
                            "Cf-Access-Jwt-Assertion": access(sub="2", email="reader@example.com"),
                        },
                        403,
                    ),
                ):
                    r = browser.post("/broker-grants", json=body, headers=h)
                    record(name, r.status_code == expected, expected=expected, status=r.status_code)
                reader_headers = {
                    **headers,
                    "Cf-Access-Jwt-Assertion": access(sub="2", email="reader@example.com"),
                }
                reader_context = browser.get(
                    "/broker-grants/context", headers=reader_headers
                ).json()
                r = browser.post("/broker-grants", json=reader_context, headers=reader_headers)
                record("reader denied by live tier", r.status_code == 403, status=r.status_code)
                r = browser.post("/broker-grants", json=context, headers=headers)
                record(
                    "browser grant issued",
                    r.status_code == 200 and r.headers.get("cache-control") == "no-store",
                    status=r.status_code,
                )
                bundle = r.json()
                grant = bundle["grants"]["data-broker"]
                near_expiry = int(time.time()) + 30
                short = browser.post(
                    "/broker-grants",
                    json=context,
                    headers={**headers, "Cf-Access-Jwt-Assertion": access(exp=near_expiry)},
                )
                record(
                    "grant cannot outlive Access token",
                    short.status_code == 200 and short.json()["expires_at"] <= near_expiry,
                    status=short.status_code,
                )
                r = browser.post(
                    "/broker-grants",
                    json={**context, "task_id": bundle["task_id"]},
                    headers=headers,
                )
                record(
                    "fixed task renewal",
                    r.status_code == 200 and r.json()["task_deadline"] == bundle["task_deadline"],
                    status=r.status_code,
                )
                with patch.object(settings, "broker_graph_resource", "graph:changed"):
                    r = browser.post(
                        "/broker-grants",
                        json={**context, "task_id": bundle["task_id"]},
                        headers=headers,
                    )
                record(
                    "renewal cannot change configured resource",
                    r.status_code == 403,
                    status=r.status_code,
                )
                with patch.object(settings, "broker_graph_resource", ""):
                    r = browser.get("/broker-grants/context", headers=headers)
                record(
                    "unconfigured endpoint fails closed", r.status_code == 503, status=r.status_code
                )
                config = copy.deepcopy(original_config)
                signing = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(e.grant_key.public_key()))
                signing.update(kid=tokens.key_id(), use="sig", alg="EdDSA")
                config.update(grant_issuer="discord-link", grant_jwks={"keys": [signing]})
                config["resources"]["graph:fincen"]["owner"] = principal
                e.authority["principals"][principal] = {
                    "enabled": True,
                    "tier": "admin",
                    "revoked_before_ns": 0,
                }
                atomic_json(e.authority_path, e.authority)
                service_config = copy.deepcopy(original_oauth)
                service_config["clients"]["poc-agent"]["actor"] = "discord-bot"
                atomic_json(e.oauth_config, service_config)
                restart(config)
                workload = e.workloads[0]

                def broker_case(name, expected, **kwargs):
                    return e.case(
                        "Access-issued grant " + name,
                        expected,
                        operation=kwargs.pop("operation", "graph.fincen"),
                        resource=kwargs.pop("resource", "graph:fincen"),
                        arguments=kwargs.pop("arguments", workload["arguments"]),
                        token=kwargs.pop("token", grant),
                        **kwargs,
                    )

                broker_case(
                    "FinCEN oracle", [200], check=lambda r: r["rows"] == workload["expected"]
                )
                broker_case(
                    "browser Access token is not runtime credential",
                    [401],
                    headers={"Authorization": "Bearer " + valid},
                )
                broker_case(
                    "wrong actor",
                    [401],
                    headers={"Authorization": "Bearer " + e.oauth["tokens"]["other-agent"]},
                )
                broker_case("foreign resource", [401], resource="graph:bob")
                broker_case(
                    "write denied",
                    [401],
                    operation="graph.prepare_write",
                    arguments={"id": "1", "name": "forbidden"},
                )
                legacy = issue(store, BundleRequest(discord_id="1", capabilities=["graph.read"]))
                broker_case("legacy audience denied", [401], token=legacy.grants["graph"])
                from production_cases import evaluate_production

                evaluate_production(e, api, browser, principal, grant, restart)
                e.authority["principals"][principal]["enabled"] = False
                atomic_json(e.authority_path, e.authority)
                broker_case("current principal disable", [401])
                with store._lock, store._conn:
                    store._conn.execute(
                        "UPDATE auth_principals SET tier='reader' WHERE email='owner@example.com'"
                    )
                r = browser.post(
                    "/broker-grants",
                    json={**context, "task_id": bundle["task_id"]},
                    headers=headers,
                )
                record("demotion blocks renewal", r.status_code == 403, status=r.status_code)
        finally:
            e.authority = original_authority
            atomic_json(e.authority_path, original_authority)
            atomic_json(e.oauth_config, original_oauth)
            restart(original_config)
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
