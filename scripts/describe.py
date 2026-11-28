#!/usr/bin/env python3
"""Generate docs/SYSTEM.md from the code and configuration that run the stack.

Sources, all read from this checkout (no running services needed):
  docker-compose.yml        services, images, profiles, networks, volumes, gate defaults
  control-plane/src/describe.rs   route table, datastores, environment names
                                  (cargo test keeps it equal to the routers)
  discord-bot (source tree, run in the built image)   python -m app.describe --json
  docling (source tree, run in the built image)       FastAPI routes + authz dependencies
  */policies                Cedar policy files and entity types

usage:
  scripts/describe.py            write docs/SYSTEM.md
  scripts/describe.py --check    exit 1 if docs/SYSTEM.md is out of date
  scripts/describe.py --live     print current gate values and container health (not written)

The bot and docling parts need their images to exist locally (strands-agents-discord-bot,
strands-agents-docling-ingest:cpu) for their Python dependencies; the source is mounted
over the image, so a commit does not need a rebuild.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "SYSTEM.md"
BOT_IMAGE = "strands-agents-discord-bot:latest"
DOCLING_IMAGE = "strands-agents-docling-ingest:cpu"
SECRET = re.compile(r"(TOKEN|KEY|SECRET|PASSWORD)(_FILE)?$")
GATE = re.compile(
    r"^(CONTROL_[A-Z_]+|DISCORD_[A-Z_]*(ENABLED|SURFACE|CATALOG|APPROVALS|BACKEND|CACHE)[A-Z_]*|INGEST_[A-Z_]*(ENABLED|RETIRED|SCANNING)[A-Z_]*)$"
)


@contextmanager
def staged_app(service: str):
    """A copy of `<service>/app` with the shared selftest module in place, as the image has
    it (shared/selftest.py is copied in at build; a file cannot be mounted into a read-only
    directory mount, so the tree is staged instead)."""
    with tempfile.TemporaryDirectory() as d:
        app = Path(d) / "app"
        shutil.copytree(ROOT / service / "app", app, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ROOT / "shared" / "selftest.py", app / "selftest.py")
        yield app


def run(cmd: list[str], **kw) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout


# ── sources ──────────────────────────────────────────────────────────────────


def compose() -> dict:
    return json.loads(run(["docker", "compose", "config", "--no-interpolate", "--format", "json"]))


def control_plane() -> dict:
    src = (ROOT / "control-plane/src/describe.rs").read_text()
    routes = [
        dict(zip(("service", "method", "path", "auth"), m, strict=True))
        for m in re.findall(
            r'Route::new\(\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)"\s*,?\s*\)', src
        )
    ]
    block = src[src.index("pub const DATASTORES") : src.index("pub const ENVIRONMENT")]
    stores = [
        {"name": n, "path": p} for n, p in re.findall(r'\(\s*"([^"]+)",\s*"([^"]+)"\s*\)', block)
    ]
    block = src[src.index("pub const ENVIRONMENT") : src.index("pub fn describe")]
    env = re.findall(r'"([A-Z0-9_]+)"', block)
    return {"routes": routes, "datastores": stores, "environment": env}


BOT_SNIPPET = """
import json, logging, os, sys
logging.disable(logging.CRITICAL)
from tests.boot._env import OVERLAY
os.environ.update(OVERLAY)
os.environ.update(json.loads(sys.argv[1]))
from app import describe
print(json.dumps(describe.describe(), sort_keys=True))
"""


def bot(gates: dict[str, str]) -> dict:
    env = {k: v for k, v in gates.items() if k.startswith("DISCORD_TOOL_SURFACE")}
    with staged_app("discord-bot") as app:
        return _bot(app, env)


def _bot(app: Path, env: dict[str, str]) -> dict:
    out = run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "python",
            "-v",
            f"{app}:/app/app:ro",
            "-v",
            f"{ROOT}/discord-bot/tests:/app/tests:ro",
            "-v",
            f"{ROOT}/discord-bot/policies:/app/policies:ro",
            "-w",
            "/app",
            BOT_IMAGE,
            "-c",
            BOT_SNIPPET,
            json.dumps(env),
        ]
    )
    return json.loads(out.strip().splitlines()[-1])


DOCLING_SNIPPET = """
import json, logging, os
logging.disable(logging.CRITICAL)
from tests.boot._env import OVERLAY
os.environ.update(OVERLAY)
from fastapi.routing import APIRoute
from app.main import app

def label(call):
    name = getattr(call, "__qualname__", getattr(call, "__name__", ""))
    if "reject_unbound_approval" in name:
        return None
    mod = getattr(call, "__module__", "")
    if "authz" not in mod and "_work_writable" not in name:
        return None
    base = name.split(".")[0]
    cells = dict(zip(getattr(call, "__code__", None).co_freevars if hasattr(call, "__code__") else (),
                     [c.cell_contents for c in (call.__closure__ or ())] if hasattr(call, "__closure__") else ()))
    arg = cells.get("action") or cells.get("name")
    return f"{base}({arg})" if isinstance(arg, str) else base

def deps(dependant, out):
    for sub in dependant.dependencies:
        tag = label(sub.call)
        if tag:
            out.add(tag)
        deps(sub, out)

rows = []
for route in app.routes:
    if isinstance(route, APIRoute):
        found = set()
        deps(route.dependant, found)
        for method in sorted(route.methods):
            rows.append({"method": method, "path": route.path, "auth": sorted(found) or ["public"]})
print(json.dumps(rows, sort_keys=True))
"""


def docling() -> list[dict]:
    with staged_app("docling") as app:
        return _docling(app)


def _docling(app: Path) -> list[dict]:
    out = run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "python",
            "-v",
            f"{app}:/app/app:ro",
            "-v",
            f"{ROOT}/docling/tests:/app/tests:ro",
            "-w",
            "/app",
            DOCLING_IMAGE,
            "-c",
            DOCLING_SNIPPET,
        ]
    )
    return json.loads(out.strip().splitlines()[-1])


def policies() -> list[dict]:
    rows = []
    for path in sorted(ROOT.glob("*/policies/*")):
        if path.suffix not in (".cedar", ".cedarschema", ".json"):
            continue
        text = path.read_text()
        kinds = sorted(set(re.findall(r"\bentity\s+(\w+)", text)))
        if path.suffix == ".json":
            kinds = sorted(
                {e["uid"]["type"] for e in json.loads(text) if isinstance(e, dict) and "uid" in e}
            )
        rows.append({"file": str(path.relative_to(ROOT)), "entities": kinds})
    return rows


# ── rendering ────────────────────────────────────────────────────────────────


def table(headers: list[str], rows: list[list[str]]) -> list[str]:
    def cell(v) -> str:
        return str(v).replace("|", "\\|").replace("\n", " ")

    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return out + [""]


def gate_defaults(svc: dict) -> dict[str, str]:
    """Feature gates and their compose defaults, from `${NAME:-default}` env values."""
    gates = {}
    for spec in svc.values():
        env = spec.get("environment") or {}
        items = env.items() if isinstance(env, dict) else (e.split("=", 1) for e in env if "=" in e)
        for key, value in items:
            if not GATE.match(key):
                continue
            m = re.fullmatch(r"\$\{([A-Z_]+):?-([^}]*)\}", str(value or ""))
            gates[key] = (
                m.group(2) if m else ("(set)" if str(value).startswith("${") else str(value))
            )
    # The bot's non-secret settings live in its config file, not in compose.
    for line in (ROOT / "discord-bot/config.yaml").read_text().splitlines():
        m = re.fullmatch(r"([a-z_]+):\s*(.*?)\s*(#.*)?", line)
        if m and GATE.match(key := "DISCORD_" + m.group(1).upper()):
            gates.setdefault(key, m.group(2).strip('"'))
    return dict(sorted(gates.items()))


def render(cfg: dict, cp: dict, b: dict, dl: list[dict], pol: list[dict]) -> str:
    svc = cfg["services"]
    L = [
        "# System reference",
        "",
        "<!-- generated by scripts/describe.py — do not edit; run `python3 scripts/describe.py` -->",
        "",
        "Facts only: what the code and compose file mount. Rationale lives in the other docs.",
        "",
        "## Services and networks",
        "",
    ]
    rows = []
    for name, spec in sorted(svc.items()):
        nets = sorted((spec.get("networks") or {}).keys())
        vols = sorted(
            f"{v['source']}:{v['target']}" + (":ro" if v.get("read_only") else "")
            for v in spec.get("volumes") or []
            if v.get("type") == "volume"
        )
        ports = sorted(f"{p.get('published', '')}->{p['target']}" for p in spec.get("ports") or [])
        rows.append(
            [
                name,
                spec.get("image") or "(build)",
                ", ".join(spec.get("profiles") or ["default"]),
                ", ".join(nets),
                ", ".join(vols) or "-",
                ", ".join(ports) or "-",
                ", ".join(sorted((spec.get("depends_on") or {}).keys())) or "-",
            ]
        )
    L += table(
        ["service", "image", "profiles", "networks", "volumes", "published", "depends on"], rows
    )
    L += table(
        ["network", "internal"],
        [
            [n, str(bool(v.get("internal"))).lower()]
            for n, v in sorted(cfg.get("networks", {}).items())
        ],
    )

    L += ["## Isolation and limits", ""]
    L += [
        "From compose. `-` means unset in compose (no limit, or the image's default; a health",
        "check may still come from the image's Dockerfile).",
        "",
    ]
    rows = []
    for name, spec in sorted(svc.items()):
        devices = (spec.get("deploy") or {}).get("resources", {}).get("reservations", {})
        gpu = any("gpu" in (d.get("capabilities") or []) for d in devices.get("devices") or [])
        rows.append(
            [
                name,
                spec.get("runtime") or "runc",
                str(spec.get("mem_limit") or "-"),
                str(spec.get("cpus") or "-"),
                str(spec.get("pids_limit") or "-"),
                "yes" if spec.get("read_only") else "no",
                spec.get("user") or "image",
                "ALL" if "ALL" in (spec.get("cap_drop") or []) else "-",
                "yes" if gpu else "-",
                "compose" if spec.get("healthcheck") else "-",
            ]
        )
    L += table(
        [
            "service",
            "runtime",
            "memory",
            "cpus",
            "pids",
            "read-only",
            "user",
            "caps dropped",
            "gpu",
            "health check",
        ],
        rows,
    )

    L += ["## Datastores", ""]
    rows = [["control plane", s["name"], s["path"]] for s in cp["datastores"]]
    rows += [["discord-bot", s["name"], s["path"]] for s in b["datastores"]]
    rows += [["compose volume", name, "-"] for name in sorted(cfg.get("volumes", {}))]
    L += table(["owner", "store", "path"], rows)

    L += ["## APIs", "", "### Control plane", ""]
    L += table(
        ["service", "method", "path", "auth"],
        [
            [r["service"], r["method"], r["path"], r["auth"]]
            for r in sorted(cp["routes"], key=lambda r: (r["service"], r["path"], r["method"]))
        ],
    )
    L += ["### docling-ingest", ""]
    L += table(
        ["method", "path", "auth"],
        [
            [r["method"], r["path"], ", ".join(r["auth"])]
            for r in sorted(dl, key=lambda r: (r["path"], r["method"]))
        ],
    )
    L += ["### discord-bot listeners", ""]
    L += table(
        ["listener", "port", "path", "auth", "tools"],
        [
            [x["name"], x["port"], x["path"], x["auth"], ", ".join(x.get("tools", [])) or "-"]
            for x in b["listeners"]
        ],
    )

    L += ["## Discord commands", ""]
    rows = []
    for cmd in b["commands"]:
        if not cmd["leaves"]:
            rows.append([f"/{cmd['name']}", cmd["tier"] or "everyone", cmd["description"]])
        for leaf in cmd["leaves"]:
            rows.append(
                [f"/{cmd['name']} {leaf['name']}", leaf["tier"] or "everyone", leaf["description"]]
            )
    L += table(["command", "tier", "description"], rows)

    ts = b["tool_surface"]
    L += [
        "## Bot tool surface",
        "",
        f"Default surface: **{gate_defaults(svc).get('DISCORD_TOOL_SURFACE', ts['surface'])}**. "
        f"Core tools are always offered; `load_tools(domain)` adds a domain, at most "
        f"{ts['max_loads_per_message']} per message.",
        "",
        "Which tools record facts, and how answers are checked against them: "
        "[claim-checking.md](claim-checking.md).",
        "",
    ]
    L += table(
        ["domain", "summary", "tools"],
        [["core", "always offered", ", ".join(ts["core"])]]
        + [[d, v["summary"], ", ".join(v["tools"])] for d, v in ts["domains"].items()],
    )
    L += table(
        ["tool", "domain", "tier", "approval", "catalog"],
        [
            [
                t["name"],
                t["domain"],
                t["tier"] or "-",
                "yes" if t["approval"] else "-",
                "yes" if t["catalog"] else "-",
            ]
            for t in ts["tools"]
        ],
    )
    L += table(
        ["cache policy", "ttl s", "stale-while-revalidate s", "stale-if-error s", "negative s"],
        [
            [
                n,
                int(p["ttl_s"]),
                int(p["stale_while_revalidate_s"]),
                int(p["stale_if_error_s"]),
                int(p["negative_ttl_s"]),
            ]
            for n, p in b["upstream_cache"].items()
        ],
    )

    L += [
        "## Auth",
        "",
        "Tiers: reader < operator < admin; owner = the public corpus owner holding admin.",
        "",
    ]
    L += table(
        ["policy file", "entity types"], [[p["file"], ", ".join(p["entities"]) or "-"] for p in pol]
    )
    secrets = sorted(
        {k for spec in svc.values() for k in (spec.get("environment") or {}) if SECRET.search(k)}
        | {k for k in cp["environment"] if SECRET.search(k)}
    )
    L += table(["credential (name only)"], [[s] for s in secrets])

    L += [
        "## Feature gates",
        "",
        "Compose defaults; current values: `scripts/describe.py --live`.",
        "",
    ]
    L += table(["gate", "default"], [[k, v or '""'] for k, v in gate_defaults(svc).items()])
    return "\n".join(L).rstrip() + "\n"


def live() -> str:
    env = {}
    path = ROOT / ".env"
    if path.exists():
        for line in path.read_text().splitlines():
            m = re.match(r"([A-Z_]+)=(\S*)", line)
            if (
                m
                and GATE.match(m.group(1))
                and re.fullmatch(
                    r"true|false|on|off|shadow|monitor|enforce|flat|tiered|tickets|vault|[0-9]+",
                    m.group(2),
                    re.I,
                )
            ):
                env[m.group(1)] = m.group(2)
    health = run(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"])
    return (
        "## Gates in .env\n\n"
        + "\n".join(f"- {k}={v}" for k, v in sorted(env.items()))
        + "\n\n## Containers\n\n"
        + health
    )


def main(argv: list[str]) -> int:
    if "--live" in argv:
        print(live())
        return 0
    cfg = compose()
    text = render(cfg, control_plane(), bot(gate_defaults(cfg["services"])), docling(), policies())
    if "--check" in argv:
        current = OUT.read_text() if OUT.exists() else ""
        if current != text:
            print("docs/SYSTEM.md is out of date: run python3 scripts/describe.py", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
