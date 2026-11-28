"""Production binary against the real identity routes over local TLS and scratch Neo4j."""

import copy
import datetime
import ipaddress
import http.client
import os
import subprocess
import json
import socket
import threading
import time
from unittest.mock import patch

import jwt
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID


def evaluate_production(e, api, browser, principal, grant, restart):
    from app import broker_authority, tokens
    from app.config import settings
    from app.task_bundles import BundleRequest, issue
    from evaluate import atomic_json

    root = e.fixture / "production"
    root.mkdir()
    original_config = json.loads(e.config_path.read_text())
    original_oauth = json.loads(e.oauth_config.read_text())
    secret = "isolated-authority-credential-" + "a" * 32
    (root / "authority-token").write_text(secret)
    (root / "database-password").write_text(original_config["neo4j_password"])
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (root / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "broker-fixture")]))
        .issuer_name(name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (root / "server.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (root / "tls-key.pem").write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    service_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(service_key.public_key()))
    jwk.update(kid="production-fixture", use="sig", alg="RS256")
    api.include_router(broker_authority.router)

    @api.get("/fixture/jwks")
    def keys():
        return {"keys": [jwk]}

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    server = uvicorn.Server(
        uvicorn.Config(
            api,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
            ssl_certfile=str(root / "server.pem"),
            ssl_keyfile=str(root / "tls-key.pem"),
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    oauth = copy.deepcopy(original_oauth)
    oauth.update(
        issuer=url,
        audience="capability-broker",
        required_scope="broker.invoke",
        max_token_lifetime=300,
        valid_until=int(time.time()) + 600,
        clients={"production-agent": {"subject": "service-account", "actor": "discord-bot"}},
        jwks={"keys": []},
        refresh={
            "url": url + "/fixture/jwks",
            "ttl_seconds": 60,
            "cooldown_seconds": 1,
            "allow_loopback_http": False,
        },
    )
    config = {
        "production": True,
        "policy_file": "/poc/policy.cedar",
        "schema_file": "/poc/policy.cedarschema",
        "query_registry": original_config["query_registry"],
        "neo4j_http_url": original_config["neo4j_http_url"],
        "neo4j_password_file": str(root / "database-password"),
        "oauth_config": str(e.oauth_config),
        "authority_url": url + "/internal/broker-authority",
        "authority_token_file": str(root / "authority-token"),
        "grant_issuer": "discord-link",
        "ca_file": str(root / "ca.pem"),
    }
    stamp = int(time.time())
    access = jwt.encode(
        {
            "iss": url,
            "sub": "service-account",
            "azp": "production-agent",
            "typ": "Bearer",
            "scope": "broker.invoke",
            "aud": "capability-broker",
            "iat": stamp,
            "exp": stamp + 300,
        },
        service_key,
        algorithm="RS256",
        headers={"kid": "production-fixture", "typ": "JWT"},
    )

    def case(name, expected, **kwargs):
        return e.case(
            "Production " + name,
            expected,
            operation=kwargs.pop("operation", "graph.fincen"),
            resource="graph:fincen",
            arguments=kwargs.pop("arguments", e.workloads[0]["arguments"]),
            token=kwargs.pop("token", grant),
            headers={"Authorization": "Bearer " + access},
            **kwargs,
        )

    def record(name, passed):
        e.cases.append({"case": "Production authority " + name, "passed": bool(passed)})

    atomic_json(e.oauth_config, oauth)
    for name, changes in (
        ("POC mode rejected", {"production": False}),
        ("unknown configuration rejected", {"unsafe": True}),
        ("fixture issuer rejected", {"grant_issuer": "poc-identity"}),
        (
            "untrusted HTTP authority rejected",
            {"authority_url": "http://127.0.0.1:1/internal/broker-authority"},
        ),
        ("inline database secret rejected", {"neo4j_password": "forbidden-inline-secret"}),
    ):
        invalid = root / "invalid.json"
        atomic_json(invalid, {**config, **changes})
        result = subprocess.run(
            ["/usr/local/bin/data-broker"],
            check=False,
            env={**os.environ, "BROKER_MODE": "oauth-fixture", "BROKER_CONFIG": str(invalid)},
            capture_output=True,
            timeout=5,
        )
        record(name, result.returncode != 0)
    atomic_json(e.oauth_config, original_oauth)

    def readiness(expected):
        connection = http.client.HTTPConnection("127.0.0.1", e.port, timeout=6)
        try:
            connection.request("GET", "/readyz")
            response = connection.getresponse()
            response.read()
            record("readiness " + str(expected), response.status == expected)
        finally:
            connection.close()

    try:
        with (
            patch.object(settings, "broker_graph_owner", principal),
            patch.object(settings, "broker_authority_token_file", root / "authority-token"),
        ):
            record(
                "unauthenticated denied",
                browser.get("/internal/broker-authority").status_code == 401,
            )
            record(
                "foreign secret denied",
                browser.get(
                    "/internal/broker-authority", headers={"Authorization": "Bearer bad"}
                ).status_code
                == 401,
            )
            thread.start()
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("local TLS identity service did not start")
            atomic_json(e.oauth_config, oauth)
            restart(config)
            readiness(200)
            case(
                "TLS identity to FinCEN oracle",
                [200],
                check=lambda r: r["rows"] == e.workloads[0]["expected"],
            )
            case(
                "writes disabled",
                [403],
                operation="graph.prepare_write",
                arguments={"id": "1", "name": "denied"},
            )
            case("artifacts disabled", [403], operation="artifact.read", arguments={})
            (root / "authority-token").write_text("too-short")
            case("authority credential unavailable", [503])
            (root / "authority-token").write_text(secret)
            store = api.state.store
            with store._lock, store._conn:
                store._conn.execute(
                    "UPDATE auth_principals SET tier='reader' WHERE email='owner@example.com'"
                )
            case("current demotion denies existing grant", [403])
            with store._lock, store._conn:
                store._conn.execute(
                    "UPDATE auth_principals SET tier='admin' WHERE email='owner@example.com'"
                )
                store._conn.execute(
                    "INSERT OR REPLACE INTO job_revocation VALUES (?,?)",
                    (broker_authority.revocations.subject_key(principal), time.time_ns()),
                )
            case("current job cutoff denies existing grant", [401])
            with store._lock, store._conn:
                store._conn.execute(
                    "DELETE FROM job_revocation WHERE subject=?",
                    (broker_authority.revocations.subject_key(principal),),
                )
            with patch.object(tokens, "_key", ed25519.Ed25519PrivateKey.generate()):
                case("rotated grant signing key rejects old grant", [401])
                new_grant = issue(
                    store, BundleRequest(discord_id="1", capabilities=["broker.graph.read"])
                ).grants["data-broker"]
                case("rotated grant signing key accepted without restart", [200], token=new_grant)
            case("authority recovery", [200])
            from google_cases import evaluate_google
            from google_browser_cases import evaluate_browser

            evaluate_browser(e, api, browser, root, principal, service_key)
            evaluate_google(e, api, root, config, oauth, service_key, principal, grant, restart)
            server.should_exit = True
            thread.join(timeout=5)
            case("authority outage fails closed", [503])
            readiness(503)
    finally:
        server.should_exit = True
        if thread.is_alive():
            thread.join(timeout=5)
        atomic_json(e.oauth_config, original_oauth)
        restart(original_config)
        (root / "tls-key.pem").unlink(missing_ok=True)
