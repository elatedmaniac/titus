"""Shared access to the interpreter-free control plane for the live harnesses.

The consolidated image carries only the Rust binaries, so every step that used to
`docker exec <container> python` now runs in a disposable helper container built
from the bot image (which has Python, sqlite3 and httpx). Secrets travel only over
stdin or private env files and are never printed.
"""

import base64
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

HELPER_IMAGE = "strands-agents-discord-bot"
CONTAINER = "strands-agents-data-broker-1"
# Volume-relative locations of the authoritative stores.
IDENTITY_DB = ("/data/link", "bindings.sqlite")
REGISTRY_DB = ("/data/docling", "graphs/registry.sqlite3")
TENANTS_DB = ("/data/docling", "tenants.sqlite3")
SESSIONS_DB = ("/state", "sessions.sqlite3")


class CommandFailed(RuntimeError):
    def __init__(self, message, stdout, stderr):
        super().__init__(message)
        self.stdout = stdout
        self.stderr = stderr


def sh(command, data=None, message="Command failed"):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        raise CommandFailed(message, result.stdout, result.stderr)
    return result.stdout


def inspect(container=CONTAINER):
    return json.loads(sh(["docker", "inspect", container]))[0]


def env(container=CONTAINER, metadata=None):
    metadata = metadata or inspect(container)
    return dict(item.split("=", 1) for item in metadata["Config"]["Env"] if "=" in item)


def mounts(container=CONTAINER, metadata=None):
    """Destination path -> named volume for the container's volume mounts."""
    metadata = metadata or inspect(container)
    return {m["Destination"]: m["Name"] for m in metadata["Mounts"] if m.get("Name")}


def image_id(image):
    return sh(["docker", "image", "inspect", "--format", "{{.Id}}", image]).strip()


# The control plane's own UID/GID: its SQLite files are 0600, and worker output is group 1000.
OWNER = "10001:968"


def helper(code, data=None, *, volumes=(), network="none", user=OWNER, extra=(), image=None):
    """Run Python in a disposable helper container.

    ``volumes`` is a sequence of (volume_name, destination, readonly) tuples. The
    helper runs as the control plane's own UID so it can read and write its 0600
    files; writes are limited to volumes mounted read-write.
    """
    command = ["docker", "run", "--rm", "-i", "--network", network, "--user", user]
    command += [
        "--group-add",
        "1000",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
    ]
    for name, destination, readonly in volumes:
        spec = f"type=volume,source={name},target={destination}"
        command += ["--mount", spec + (",readonly" if readonly else "")]
    command += [*extra, "--entrypoint", "python", image or HELPER_IMAGE, "-c", code]
    return sh(command, data, "Helper container failed")


# Workload credentials (docs/workload-credentials.md). A harness acts as a real
# enrolled workload by asking that workload's own client, inside its own container,
# for a token: the private key never leaves the workload's volume, and a harness
# never presents a static shared secret. Tokens are captured from the exec's stdout
# and never printed.
BOT = "discord-bot"
WORKLOADS = {
    "discord-bot": (
        "discord-bot",
        "import asyncio,sys\nfrom app import workload_identity\n"
        "sys.stdout.write(asyncio.run(workload_identity.client().token(sys.argv[1])))",
    ),
    "docling-ingest": (
        "docling-ingest",
        "import sys\nfrom app import workload_identity\n"
        "sys.stdout.write(workload_identity.client().token(sys.argv[1]))",
    ),
}
# Control-plane addresses as seen from inside the bot container (as in production). Every
# listener answers over TLS only (docs/encryption.md), under a certificate that names
# data-broker, discord-link, rag-provisioner and loopback.
CATALOG = "https://data-broker:8113"
SUPERVISOR = "https://data-broker:8100"
IDENTITY = "https://discord-link:8110"
# Prepended to code a helper container runs: `project_ca()` is what its HTTP client passes
# as `verify` (or `context`) to reach a listener. The helper needs `ca_volume` mounted.
PROJECT_CA = """
import ssl
def project_ca():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations("/certs/ca.crt")
    return context
"""


def ca_volume(container=CONTAINER):
    """The published CA the control plane itself mounts, as a read-only helper volume."""
    return (mounts(container)["/certs"], "/certs", True)


def tls_name(container=CONTAINER):
    """The name to dial ``container`` by so that its certificate verifies.

    The deployed control plane is ``data-broker`` on its networks, whatever the container is
    called. A candidate under another name must hold a certificate for that name.
    """
    networks = inspect(container)["NetworkSettings"]["Networks"].values()
    aliases = {alias for network in networks for alias in network.get("Aliases") or []}
    return "data-broker" if "data-broker" in aliases else container


def running(container):
    try:
        return sh(["docker", "inspect", "-f", "{{.State.Running}}", container]).strip() == "true"
    except CommandFailed:
        return False


def workload_token(audience, client=BOT):
    """A short-lived token for one audience, issued to ``client`` (never printed)."""
    container, code = WORKLOADS[client]
    if not running(container):
        raise RuntimeError(f"The {container} container must be running to act as {client}")
    token = sh(
        ["docker", "exec", container, "python", "-c", code, audience],
        message=f"Workload token for {audience} as {client} refused",
    ).strip()
    if token.count(".") != 2:
        raise RuntimeError(f"Workload issuance for {audience} returned no token")
    return token


def bot_exec(code, data=None, message="Bot-side harness step failed"):
    """Run harness code inside the running bot container, as the bot workload.

    Agent-side steps need the bot's own keyring to obtain workload tokens. A separate
    container only sees it read-only, cannot issue, and the bot code would then fall
    back to static secrets. Inside the bot the control plane is ``data-broker`` and
    identity is ``discord-link``, exactly as in production.
    """
    if not running(BOT):
        raise RuntimeError("The discord-bot container must be running for agent-side steps")
    return sh(["docker", "exec", "-i", BOT, "python", "-c", code], data, message)


def helper_json(code, payload=None, **kwargs):
    data = json.dumps(payload) if payload is not None else None
    return json.loads(helper(code, data, **kwargs))


SNAPSHOT = r"""
import base64,json,pathlib,sqlite3,sys,tempfile
p=json.load(sys.stdin)
source=sqlite3.connect("file:"+p["path"]+"?mode=ro",uri=True)
with tempfile.TemporaryDirectory(prefix="snapshot-") as root:
    copy=pathlib.Path(root)/"copy.sqlite"
    target=sqlite3.connect(copy); source.backup(target)
    assert target.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
    assert not target.execute("PRAGMA foreign_key_check").fetchall()
    target.close()
    print(json.dumps({"backup":base64.b64encode(copy.read_bytes()).decode()}))
"""


def snapshot(volume, relpath, mount="/d"):
    """Consistent online backup of a SQLite file on a named volume (bytes)."""
    result = helper_json(SNAPSHOT, {"path": f"{mount}/{relpath}"}, volumes=[(volume, mount, True)])
    return base64.b64decode(result["backup"])


QUERY = r"""
import json,sqlite3,sys
p=json.load(sys.stdin)
db=sqlite3.connect("file:"+p["path"]+("?mode=ro" if p["readonly"] else ""),uri=True)
db.row_factory=sqlite3.Row
out=[]
for sql,params in p["queries"]:
    cursor=db.execute(sql,params)
    out.append([dict(r) for r in cursor.fetchall()] if cursor.description else cursor.rowcount)
if not p["readonly"]: db.commit()
print(json.dumps(out))
"""


def sql(volume, relpath, queries, *, readonly=True, mount="/d"):
    """Run SQL against a SQLite file on a named volume; returns one result per query."""
    return helper_json(
        QUERY,
        {"path": f"{mount}/{relpath}", "queries": queries, "readonly": readonly},
        volumes=[(volume, mount, readonly)],
    )


def snapshot_sql(backup, queries):
    """Query a snapshot (bytes) without touching any volume."""
    code = r"""
import base64,json,pathlib,sqlite3,sys,tempfile
p=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as root:
    path=pathlib.Path(root)/"copy.sqlite"; path.write_bytes(base64.b64decode(p["backup"]))
    db=sqlite3.connect(path); db.row_factory=sqlite3.Row
    out=[]
    for sql,params in p["queries"]:
        c=db.execute(sql,params); out.append([dict(r) for r in c.fetchall()] if c.description else c.rowcount)
    print(json.dumps(out))
"""
    return helper_json(code, {"backup": base64.b64encode(backup).decode(), "queries": queries})


HTTP = r"""
import json,sys,httpx
p=json.load(sys.stdin)
# A listener under the project CA (docs/encryption.md): that CA alone, TLS 1.3.
v=project_ca() if p["base"].startswith("https://") else True
with httpx.Client(base_url=p["base"],trust_env=False,timeout=p.get("timeout",30),follow_redirects=False,verify=v) as c:
    r=c.request(p["method"],p["path"],headers=p.get("headers") or {},json=p.get("json"),data=p.get("data"),content=(p["content"].encode() if p.get("content") is not None else None))
    body=r.text
    try: body=r.json()
    except ValueError: pass
    print(json.dumps({"status":r.status_code,"headers":dict(r.headers),"body":body}))
"""


def http(container, method, path, *, base="https://127.0.0.1:8110", **request):
    """One HTTP request from inside the container's network namespace."""
    # An https base is verified against the CA the container itself mounts.
    volumes = [ca_volume(container)] if base.startswith("https://") else []
    return helper_json(
        PROJECT_CA + HTTP,
        {"base": base, "method": method, "path": path, **request},
        network="container:" + container,
        volumes=volumes,
    )


def mint(container, email, audience, ttl=900):
    """Sign a service token with the control plane's own signer (native CLI)."""
    return sh(
        ["docker", "exec", container, "control-plane", "mint-token", email, audience, str(ttl)],
        message="Token minting failed",
    ).strip()


def admin_identity(container=CONTAINER):
    """An existing, live administrator binding: {discord_id, google_email, principal_id, ...}.

    The lookup reads a private snapshot of the identity tables; the binding document
    itself comes from the native `/bindings/{id}` route with the bot's workload token.
    """
    volumes = mounts(container)
    backup = snapshot(volumes[IDENTITY_DB[0]], IDENTITY_DB[1])
    rows = snapshot_sql(
        backup,
        [
            [
                "SELECT b.discord_id FROM binding b JOIN auth_principals a ON a.email=b.google_email "
                "WHERE a.tier='admin' AND b.reattest_by>strftime('%s','now') ORDER BY b.linked_at DESC LIMIT 1",
                [],
            ]
        ],
    )[0]
    assert rows, "An existing linked administrator is required"
    discord = rows[0]["discord_id"]
    token = workload_token("identity")
    reply = http(
        container, "GET", "/bindings/" + discord, headers={"Authorization": "Bearer " + token}
    )
    assert reply["status"] == 200, "Live binding lookup refused"
    return reply["body"]


def task_bundle(
    container, discord_id, capabilities, *, session=None, resource_id=None, operations=None
):
    """Issue a real task bundle through the native identity API, as the bot workload."""
    body = {"discord_id": discord_id, "capabilities": capabilities}
    if session:
        body["session"] = session
    if resource_id:
        body["resource_id"] = resource_id
    if operations:
        body["operations"] = operations
    token = workload_token("identity")
    reply = http(
        container, "POST", "/task-bundles", headers={"Authorization": "Bearer " + token}, json=body
    )
    assert reply["status"] == 200, ("Task bundle refused", reply["status"])
    return reply["body"]


_SAFE = re.compile(r"[^A-Za-z0-9 _-]+")


def _slug(title, fallback):
    raw = (title or fallback).strip()
    cleaned = _SAFE.sub("", raw).strip().replace(" ", "-")
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-.")
    return (cleaned or fallback)[:80]


def owner_slug(email):
    local = email.split("@", 1)[0]
    return f"{_slug(local, 'user')[:40]}-{hashlib.sha256(email.encode()).hexdigest()[:8]}"


def session_relpath(email, session):
    """`discord/u/<owner>/<session>` under the workspace volume, as both supervisors lay it out."""
    return f"discord/u/{owner_slug(email)}/{_slug(session, 'session')}"


def private_env_file(values):
    """A 0600 env file for `--env-file`; caller closes it to delete."""
    assert all("\n" not in v for v in values.values())
    private = tempfile.NamedTemporaryFile(mode="w", prefix="live-env-")  # noqa: SIM115
    Path(private.name).chmod(0o600)
    private.write("".join(f"{k}={v}\n" for k, v in values.items()))
    private.flush()
    return private
