"""Issue real Keycloak tokens with private_key_jwt, then exercise the isolated broker."""

import argparse
import base64
import datetime
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from run import ROOT, SOURCE, docker


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def assertion(private, client, endpoint):
    now = int(time.time())
    parts = [
        b64(json.dumps(part).encode())
        for part in (
            {"alg": "RS256", "typ": "JWT"},
            {
                "iss": client,
                "sub": client,
                "aud": endpoint,
                "iat": now,
                "exp": now + 30,
                "jti": uuid.uuid4().hex,
            },
        )
    ]
    payload = ".".join(parts)
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private)],
        input=payload.encode(),
        capture_output=True,
        check=True,
    ).stdout
    return payload + "." + b64(signature)


def request(url, fields=None):
    body = urllib.parse.urlencode(fields).encode() if fields is not None else None
    # Every caller builds the URL from the http://127.0.0.1:<port> Keycloak fixture issuer.
    req = urllib.request.Request(url, data=body)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=5) as response:  # noqa: S310  -- as above
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keycloak-image", default="quay.io/keycloak/keycloak:26.4.7")
    parser.add_argument("--broker-image", default="cap-poc-oauth:local")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--dataset", choices=["synthetic", "fincen"], default="fincen")
    parser.add_argument("--transport", choices=["python", "rust"], default="rust")
    parser.add_argument(
        "--access-integration",
        action="store_true",
        help="Exercise Access verification and discord-link issuance against Rust",
    )
    parser.add_argument(
        "--google-session",
        action="store_true",
        help="Bind the active isolated Google login to a test-only local principal",
    )
    args = parser.parse_args()
    if args.google_session and (args.transport != "rust" or args.dataset != "fincen"):
        parser.error("--google-session requires Rust transport and FinCEN")
    stamp = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    )
    output = ROOT / ".agents/benchmarks/runs/capability-broker" / ("oauth-" + stamp)
    output.mkdir(parents=True)
    print(f"OAuth evidence: {output}", flush=True)
    metadata = json.loads(
        subprocess.run(
            [
                "cargo",
                "metadata",
                "--manifest-path",
                str(ROOT / "broker-authn/Cargo.toml"),
                "--locked",
                "--format-version",
                "1",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    (output / "rust-dependencies.json").write_text(
        json.dumps(
            [
                {key: package[key] for key in ("name", "version", "license", "source")}
                for package in metadata["packages"]
            ],
            indent=2,
        )
        + "\n"
    )
    guard = Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"
    gate = subprocess.run(
        [sys.executable, str(guard), "http://127.0.0.1"], capture_output=True, text=True, check=True
    )
    (output / "sandbox-guard.log").write_text(gate.stdout + gate.stderr)
    if not args.skip_build:
        base = docker("inspect", "discord-bot", "--format", "{{.Image}}")
        docker("tag", base, "cap-poc-oauth-base:local")
        with (output / "build.log").open("w") as log:
            subprocess.run(
                [
                    "docker",
                    "build",
                    "--build-context",
                    "identity-service=" + str(ROOT / "discord-link"),
                    "--build-context",
                    "broker-authn=" + str(ROOT / "broker-authn"),
                    "--build-arg",
                    "RUNTIME_IMAGE=cap-poc-oauth-base:local",
                    "-f",
                    str(SOURCE / "oauth.Dockerfile"),
                    "-t",
                    args.broker_image,
                    str(SOURCE),
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=600,
                check=True,
            )
    image = docker("image", "inspect", args.keycloak_image, "--format", "{{.Id}}")
    runtime = docker("image", "inspect", args.broker_image, "--format", "{{.Id}}")
    name = "cap-poc-oauth-" + stamp.lower()
    record = {
        "status": "incomplete",
        "keycloak_image": image,
        "runtime_image": runtime,
        "client_authentication": "private_key_jwt",
        "cases": [],
        "broker_evidence": None,
    }
    created = False
    try:
        with tempfile.TemporaryDirectory(prefix="cap-poc-oauth-") as directory:
            fixture = Path(directory)
            fixture.chmod(0o700)
            private, certificate = fixture / "client.pem", fixture / "client.crt"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(private),
                    "-out",
                    str(certificate),
                    "-subj",
                    "/CN=poc-agent",
                    "-days",
                    "1",
                ],
                capture_output=True,
                check=True,
            )
            cert = "".join(
                line for line in certificate.read_text().splitlines() if not line.startswith("---")
            )
            clients = []
            for client in ("poc-agent", "other-agent", "other-audience", "expired-agent"):
                clients.append(
                    {
                        "clientId": client,
                        "enabled": True,
                        "protocol": "openid-connect",
                        "publicClient": False,
                        "clientAuthenticatorType": "client-jwt",
                        "serviceAccountsEnabled": True,
                        "standardFlowEnabled": False,
                        "directAccessGrantsEnabled": False,
                        "fullScopeAllowed": False,
                        "defaultClientScopes": [],
                        "optionalClientScopes": ["broker.invoke"],
                        "attributes": {
                            "jwt.credential.certificate": cert,
                            "use.jwks.url": "false",
                            "access.token.lifespan": "2" if client == "expired-agent" else "300",
                        },
                        "protocolMappers": [
                            {
                                "name": "broker audience",
                                "protocol": "openid-connect",
                                "protocolMapper": "oidc-audience-mapper",
                                "config": {
                                    "included.custom.audience": "other-api"
                                    if client == "other-audience"
                                    else "capability-broker",
                                    "access.token.claim": "true",
                                    "id.token.claim": "false",
                                },
                            }
                        ],
                    }
                )
            realm = {
                "realm": "broker-poc",
                "enabled": True,
                "sslRequired": "none",
                "accessTokenLifespan": 300,
                "clients": clients,
                "defaultDefaultClientScopes": [],
                "defaultOptionalClientScopes": [],
                "clientScopes": [
                    {
                        "name": "broker.invoke",
                        "protocol": "openid-connect",
                        "attributes": {"include.in.token.scope": "true"},
                    }
                ],
            }
            imported = fixture / "import"
            imported.mkdir()
            (imported / "broker-poc-realm.json").write_text(json.dumps(realm))
            shutil.copyfile(imported / "broker-poc-realm.json", output / "realm-public.json")
            docker(
                "create",
                "--name",
                name,
                "--publish",
                "127.0.0.1::8080",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "2g",
                "--env",
                "JAVA_OPTS_KC_HEAP=-Xms128m -Xmx512m",
                "--cpus",
                "2",
                "--pids-limit",
                "256",
                "--tmpfs",
                "/opt/keycloak/data:uid=1000,gid=0,size=256m",
                "--mount",
                f"type=bind,src={imported},dst=/opt/keycloak/data/import,readonly",
                image,
                "start-dev",
                "--import-realm",
                "--http-host=0.0.0.0",
                "--hostname-strict=false",
            )
            created = True
            docker("start", name)
            port = json.loads(
                docker("inspect", name, "--format", "{{json .NetworkSettings.Ports}}")
            )["8080/tcp"][0]["HostPort"]
            issuer = f"http://127.0.0.1:{port}/realms/broker-poc"
            endpoint = issuer + "/protocol/openid-connect/token"
            for _ in range(90):
                try:
                    status, discovery = request(issuer + "/.well-known/openid-configuration")
                    if status == 200:
                        break
                except (OSError, ValueError):
                    pass
                if docker("inspect", name, "--format", "{{.State.Running}}") != "true":
                    raise RuntimeError("Keycloak exited; see keycloak.log")
                time.sleep(1)
            else:
                raise RuntimeError("Keycloak startup timed out")
            record["issuer"] = issuer
            fields = {
                "grant_type": "client_credentials",
                "client_id": "poc-agent",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion(private, "poc-agent", endpoint),
                "scope": "broker.invoke",
            }
            status, response = request(endpoint, fields)
            if status != 200:
                raise RuntimeError(f"Keycloak issuance failed: {status} {response}")
            tokens = {"poc-agent": response["access_token"]}
            record["cases"].append(
                {"case": "private_key_jwt issuance", "status": status, "passed": status == 200}
            )
            for label, changes in (
                ("client assertion replay", {}),
                ("forged client assertion", {"client_assertion": fields["client_assertion"] + "x"}),
                ("missing client assertion", {"client_assertion": ""}),
                (
                    "unregistered scope",
                    {
                        "client_assertion": assertion(private, "poc-agent", endpoint),
                        "scope": "broker.admin",
                    },
                ),
            ):
                status, response = request(endpoint, {**fields, **changes})
                record["cases"].append(
                    {
                        "case": label,
                        "status": status,
                        "error": response.get("error"),
                        "passed": status in (400, 401),
                    }
                )
            for client in ("other-agent", "other-audience", "expired-agent", "no-scope", "renewed"):
                actual = "poc-agent" if client in ("no-scope", "renewed") else client
                token_fields = {
                    **fields,
                    "client_id": actual,
                    "client_assertion": assertion(private, actual, endpoint),
                }
                if client == "no-scope":
                    del token_fields["scope"]
                status, response = request(endpoint, token_fields)
                if status != 200:
                    raise RuntimeError(f"Keycloak fixture issuance failed: {client} {status}")
                tokens[client] = response["access_token"]
            _, keys = request(issuer + "/protocol/openid-connect/certs")
            config = {
                "issuer": issuer,
                "audience": "capability-broker",
                "required_scope": "broker.invoke",
                "max_token_lifetime": 300,
                "valid_until": int(time.time()) + 600,
                "jwks": keys,
                "clients": {},
            }
            for client in ("poc-agent", "other-agent", "other-audience", "expired-agent"):
                claims = json.loads(base64.urlsafe_b64decode(tokens[client].split(".")[1] + "=="))
                config["clients"][client] = {
                    "subject": claims["sub"],
                    "actor": "other-agent" if client == "other-agent" else "poc-agent",
                }
            (output / "verifier-public.json").write_text(json.dumps(config, indent=2) + "\n")
            token_file = fixture / "tokens.json"
            payload = {"config": config, "tokens": tokens}
            if args.access_integration:
                payload["access_integration"] = True
            if args.google_session:
                from google_login import observe_identity

                payload["human_identity"] = observe_identity()
                record["human_identity"] = {
                    "source": "local-keycloak-admin-session-observation",
                    "live_access_tested": False,
                    "production_identity_modified": False,
                }
            token_file.write_text(json.dumps(payload))
            # The private parent blocks host traversal; the remapped container reads only this bind mount.
            token_file.chmod(0o644)
            command = [
                sys.executable,
                str(SOURCE / "run.py"),
                "--runtime-image",
                runtime,
                "--oauth-fixture",
                str(token_file),
                "--security-only",
                "--dataset",
                args.dataset,
                "--transport",
                args.transport,
            ]
            completed = subprocess.run(
                command, capture_output=True, text=True, timeout=660, check=False
            )
            (output / "broker-run.log").write_text(completed.stdout + completed.stderr)
            for line in completed.stdout.splitlines():
                if line.startswith("Evidence: "):
                    record["broker_evidence"] = line.removeprefix("Evidence: ")
            record["broker_exit_code"] = completed.returncode
            record["status"] = (
                "passed"
                if completed.returncode == 0 and all(c["passed"] for c in record["cases"])
                else "failed"
            )
    finally:
        if created:
            record["keycloak_state"] = json.loads(
                docker("inspect", name, "--format", "{{json .State}}")
            )
            (output / "keycloak.log").write_text(docker("logs", name))
            docker("rm", "-f", "-v", name)
        (output / "results.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2), flush=True)
    return 0 if record["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
