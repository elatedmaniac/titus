"""Start, inspect or remove an isolated interactive Google/Keycloak login fixture."""

import argparse
import contextlib
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = "cap-poc-google-login"
NETWORK = "cap-poc-google-login-net"
LABEL = "titus.poc.google-login"
IMAGE = "sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007"
BASE = "http://127.0.0.1:8080"
LOCAL = "http://127.0.0.1:8080"
REALM = "broker-poc"
LOGIN = BASE + "/realms/" + REALM + "/account/"
CALLBACK = BASE + "/realms/" + REALM + "/broker/google/endpoint"


def docker(*args):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=60
    ).stdout.strip()


def instance():
    result = subprocess.run(
        ["docker", "inspect", NAME], check=False, capture_output=True, text=True, timeout=10
    )
    if result.returncode:
        return None
    info = json.loads(result.stdout)[0]
    if info["Config"]["Labels"].get(LABEL) != "true":
        raise RuntimeError("Container name is occupied by an unmanaged instance")
    return info


def request(path, *, token=None, form=None, body=None):
    headers = {}
    data = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    # LOCAL is the literal http://127.0.0.1:8080; only the path varies.
    req = urllib.request.Request(LOCAL + path, data=data, headers=headers)  # noqa: S310
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5) as response:
        raw = response.read(1_048_577)
        if len(raw) > 1_048_576:
            raise RuntimeError("Unexpectedly large local response")
        return json.loads(raw) if raw else None


def admin_token():
    info = instance()
    if not info or not info["State"]["Running"]:
        raise RuntimeError("Login fixture is not running")
    env = dict(entry.split("=", 1) for entry in info["Config"]["Env"])
    return request(
        "/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": "poc-admin",
            "password": env["KC_BOOTSTRAP_ADMIN_PASSWORD"],
        },
    )["access_token"]


def status():
    token = admin_token()
    prefix = "/admin/realms/" + REALM
    users = request(prefix + "/users?max=100", token=token)
    linked = sessions = 0
    for user in users:
        user_path = prefix + "/users/" + urllib.parse.quote(user["id"], safe="")
        identities = request(user_path + "/federated-identity", token=token)
        if any(i["identityProvider"] == "google" for i in identities):
            linked += 1
            sessions += len(request(user_path + "/sessions", token=token))
    print(
        json.dumps(
            {
                "login_url": LOGIN,
                "callback": CALLBACK,
                "google_linked_users": linked,
                "active_google_user_sessions": sessions,
                "broker_delegation_tested": False,
            },
            indent=2,
        )
    )


def observe_identity():
    """Trusted host fixture observation; not a browser token exchange endpoint."""
    token = admin_token()
    prefix = "/admin/realms/" + REALM
    candidates = []
    for user in request(prefix + "/users?max=100", token=token):
        path = prefix + "/users/" + urllib.parse.quote(user["id"], safe="")
        identities = request(path + "/federated-identity", token=token)
        if (
            user.get("enabled")
            and any(i["identityProvider"] == "google" for i in identities)
            and request(path + "/sessions", token=token)
        ):
            candidates.append(user["id"])
    if len(candidates) != 1:
        raise RuntimeError(
            "Exactly one enabled Google-linked user with an active session is required"
        )
    issuer, subject = BASE + "/realms/" + REALM, candidates[0]
    binding_key = hashlib.sha256((issuer + "\0" + subject).encode()).hexdigest()
    directory = ROOT / ".agents/benchmarks/google-login-private"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    path = directory / "bindings.json"
    bindings = json.loads(path.read_text()) if path.exists() else {}
    if binding_key not in bindings:
        bindings[binding_key] = str(uuid.uuid4())
        temporary = directory / "bindings.tmp"
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(bindings, f)
        temporary.replace(path)
    now = int(time.time())
    return {
        "issuer": issuer,
        "subject": subject,
        "observed_at": now,
        "expires_at": now + 600,
        "binding": {"issuer": issuer, "subject": subject, "principal": bindings[binding_key]},
        "source": "local-keycloak-admin-session-observation",
    }


def stop():
    if instance():
        docker("rm", "-f", NAME)
        docker("network", "rm", NETWORK)
    print("Isolated Google login fixture stopped.")


def start():
    if instance():
        status()
        return
    # Parse data without sourcing .env or sending secret values to stdout.
    config = json.loads(
        subprocess.run(
            ["direnv", "dotenv", "json", str(ROOT / ".env")],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    client = config.get("GOOGLE_CLIENT_ID", "").strip()
    secret = config.get("GOOGLE_CLIENT_SECRET", "").strip()
    if not client or not secret:
        raise RuntimeError("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required in .env")
    network_created = container_created = False
    try:
        docker("network", "create", "--label", LABEL + "=true", NETWORK)
        network_created = True
        with tempfile.TemporaryDirectory(prefix="google-login-") as directory:
            env = Path(directory) / "bootstrap.env"
            env.write_text(
                "KC_BOOTSTRAP_ADMIN_USERNAME=poc-admin\n"
                "KC_BOOTSTRAP_ADMIN_PASSWORD=" + secrets.token_urlsafe(32) + "\n"
            )
            env.chmod(0o600)
            docker(
                "create",
                "--name",
                NAME,
                "--label",
                LABEL + "=true",
                "--network",
                NETWORK,
                "--publish",
                "127.0.0.1:8080:8080",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "2g",
                "--cpus",
                "2",
                "--pids-limit",
                "256",
                "--env-file",
                str(env),
                "--env",
                "JAVA_OPTS_KC_HEAP=-Xms128m -Xmx512m",
                "--tmpfs",
                "/opt/keycloak/data:uid=1000,gid=0,size=256m",
                IMAGE,
                "start-dev",
                "--hostname=" + BASE,
                "--http-host=0.0.0.0",
            )
        container_created = True
        docker("start", NAME)
        for _ in range(90):
            try:
                request("/realms/master/.well-known/openid-configuration")
                break
            except (OSError, ValueError):
                time.sleep(1)
        else:
            raise RuntimeError("Keycloak startup timed out")
        request(
            "/admin/realms",
            token=admin_token(),
            body={
                "realm": REALM,
                "enabled": True,
                "sslRequired": "none",
                "registrationAllowed": False,
                "resetPasswordAllowed": False,
                "eventsEnabled": True,
                "eventsExpiration": 3600,
                "identityProviders": [
                    {
                        "alias": "google",
                        "providerId": "google",
                        "enabled": True,
                        "storeToken": False,
                        "trustEmail": False,
                        "firstBrokerLoginFlowAlias": "first broker login",
                        "config": {
                            "clientId": client,
                            "clientSecret": secret,
                            "defaultScope": "openid email profile",
                            "useJwksUrl": "true",
                        },
                    }
                ],
            },
        )
        discovery = request("/realms/" + REALM + "/.well-known/openid-configuration")
        if discovery["issuer"] != BASE + "/realms/" + REALM:
            raise RuntimeError("Unexpected issuer; callback configuration must match")
        status()
    except Exception:
        if container_created:
            with contextlib.suppress(subprocess.SubprocessError):
                docker("rm", "-f", NAME)
        if network_created:
            with contextlib.suppress(subprocess.SubprocessError):
                docker("network", "rm", NETWORK)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "status", "stop"])
    args = parser.parse_args()
    try:
        {"start": start, "status": status, "stop": stop}[args.action]()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        # Exception details may contain local tokens or credential-bearing payloads.
        raise SystemExit("Google login fixture failed: " + type(exc).__name__) from None


if __name__ == "__main__":
    main()
