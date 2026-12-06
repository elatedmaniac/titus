"""Check source contracts shared by multiple services using the standard library."""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MARKER = "# ── service glue"

passed, failed = 0, 0


def check(label, got, want):
    global passed, failed
    if got == want:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        print(f"  [FAIL] {label} — got {got!r}, want {want!r}")


def pure_part(path: Path) -> str:
    text = path.read_text()
    i = text.find(MARKER)
    assert i != -1, f"{path} has no service-glue marker"
    return text[:i]


def whole(path: Path) -> str:
    return path.read_text()


def identical(label: str, paths: list[str], read=whole) -> None:
    """Compare every listed copy and report each difference against the first."""
    files = [ROOT / p for p in paths]
    missing = [str(f.relative_to(ROOT)) for f in files if not f.exists()]
    check(f"{label}: every copy exists", missing, [])
    if missing:
        return
    contents = {str(f.relative_to(ROOT)): read(f) for f in files}
    distinct = len(set(contents.values()))
    check(f"{label}: {len(files)} copies are byte-identical", distinct, 1)
    if distinct != 1:
        import difflib

        first, ref = next(iter(contents.items()))
        for name, text in list(contents.items())[1:]:
            if text != ref:
                diff = difflib.unified_diff(
                    ref.splitlines(True), text.splitlines(True), first, name
                )
                print("".join(diff)[:1500])


def const(path: str, pattern: str) -> str:
    m = re.search(pattern, (ROOT / path).read_text())
    assert m, f"{path}: no match for {pattern}"
    return m.group(1)


def assigned_tuple(path: str, name: str) -> tuple | None:
    """Read a module-level literal assignment without importing the module."""
    for node in ast.walk(ast.parse((ROOT / path).read_text())):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == name for t in node.targets):
            return tuple(ast.literal_eval(node.value))
    return None


def main() -> int:
    print("cross-service contracts\n")

    # Shared implementations are built into images; adapters retain local settings.
    for service in ("discord-bot", "ds-kernel", "docling"):
        check(
            f"{service}: shared security package built into image",
            "COPY --from=shared-security beepboop_security "
            in (ROOT / service / "Dockerfile").read_text(),
            True,
        )
        if service == "ds-kernel":
            # The worker image: it runs code, and reads no roster or revocation list.
            continue
        check(
            f"{service}: revocation uses shared implementation",
            "from beepboop_security.revocations import"
            in (ROOT / service / "app/revocations.py").read_text(),
            True,
        )
    identical(
        "revocation readers",
        [f"{service}/app/revocations.py" for service in ("discord-bot", "docling")],
    )
    # The identity service is native Rust; only the Python adapters share these modules.
    services = ("docling", "discord-bot", "ds-kernel")
    identical(
        "principals.py (the roster parser)",
        [f"{s}/app/principals.py" for s in ("docling", "discord-bot")],
        read=pure_part,
    )
    # Enforce identical authorization policies across services; tool entities remain bot-specific.
    identical(
        "authz.cedar (the stack's authorization policy)",
        [f"{s}/policies/authz.cedar" for s in ("discord-bot", "docling", "ds-kernel")],
    )
    identical(
        "authz.cedarschema (its types)",
        [f"{s}/policies/authz.cedarschema" for s in ("discord-bot", "docling", "ds-kernel")],
    )
    # The runner and its check helper live once in shared/ and are copied into each image.
    runners = (*services, "rag-mcp")
    check(
        "no service keeps its own app/selftest.py (shared/selftest.py is the one)",
        [s for s in runners if (ROOT / s / "app/selftest.py").exists()],
        [],
    )
    for s in runners:
        df = (ROOT / s / "Dockerfile").read_text()
        check(
            f"{s}: image copies shared selftest.py and _check.py",
            (
                "COPY --from=shared-http selftest.py /app/app/selftest.py" in df,
                "COPY --from=shared-http _check.py " in df,
            ),
            (True, True),
        )
    identical(
        "tests/*/__main__.py (the suite entry point)",
        [f"{s}/tests/boot/__main__.py" for s in runners]
        + [f"{s}/tests/{t}/__main__.py" for s in ("docling", "discord-bot") for t in ("live",)],
    )
    check(
        "principal/token verifier tests live once in shared/security/tests, not per service",
        sorted(
            str(p.relative_to(ROOT))
            for n in ("principals_test.py", "token_verify_test.py")
            for p in ROOT.glob(f"*/tests/boot/{n}")
        ),
        [],
    )

    # ── suites report a real tally: no hard-coded "N passed, 0 failed" summary line
    literal = re.compile(r"""print\(\s*f?["'][^"']*passed, 0 failed""")
    offenders = sorted(
        str(p.relative_to(ROOT))
        for p in ROOT.glob("*/tests/*/*_test.py")
        if literal.search(p.read_text())
    )
    check("no suite prints a literal '… passed, 0 failed'", offenders, [])

    # ── 2: each service's suite policy names the same prefix its selfcheck does. The worker
    # image (ds-kernel) has suites but no service start, so no selfcheck to agree with.
    for s in ("docling", "discord-bot"):
        check(
            f"{s}: tests/boot/_env.py PREFIX matches app/selfcheck.py",
            const(f"{s}/tests/boot/_env.py", r'PREFIX = "([^"]+)"'),
            const(f"{s}/app/selfcheck.py", r'PREFIX = "([^"]+)"'),
        )

    # ── 3: the audience contract, across four services ──────────────────────
    minted_for = {
        const("discord-bot/app/tools.py", r'DOCLING_AUDIENCE = "([^"]+)"'),
        const("discord-bot/app/tools.py", r'DS_KERNEL_AUDIENCE = "([^"]+)"'),
    }
    verified_as = {
        const("docling/app/config.py", r'agent_token_audience: str = "([^"]+)"'),
        const("ds-kernel/app/config.py", r'agent_token_audience: str = "([^"]+)"'),
    }
    check(
        "the audiences the bot mints for are the ones the verifiers expect",
        sorted(minted_for),
        sorted(verified_as),
    )

    # Authorization storage must remain inaccessible to model-written Cypher.
    import subprocess

    proc = subprocess.run(  # noqa: S603 — argv is ours, no shell
        [
            "docker",
            "compose",
            "--profile",
            "discord",
            "--profile",
            "test",
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        check(
            "compose config could be read (needs direnv for the secrets)",
            proc.stderr.strip().splitlines()[-1:] or ["(no stderr)"],
            [],
        )
    else:
        import json as _json

        svcs = _json.loads(proc.stdout)["services"]
        holders = {
            name
            for name, svc in svcs.items()
            if any(v.get("source") == "link-data" for v in svc.get("volumes", []))
        }
        check(
            "only the unified control plane mounts identity and authorization SQLite",
            sorted(holders),
            ["data-broker"],
        )
        check(
            "no authorization Neo4j services remain",
            sorted(set(svcs) & {"neo4j", "neo4j-test"}),
            [],
        )
        members = {
            name for name, svc in svcs.items() if "managed-graph-net" in (svc.get("networks") or {})
        }
        check(
            "managed graph network admits only the unified control plane",
            sorted(members),
            ["data-broker"],
        )
        check(
            "legacy Neo4j services absent from production",
            sorted(
                set(svcs) & {"neo4j-graph", "neo4j-mcp-read", "neo4j-mcp-write", "neo4j-fincen"}
            ),
            [],
        )
        check(
            "production broker has no fixture dependency",
            set(svcs["data-broker"].get("depends_on", {})),
            # tls-issuer writes the certificate its listeners serve (docs/encryption.md).
            {"qdrant", "tls-issuer"},
        )
        check(
            "production broker is managed-only",
            svcs["data-broker"]["environment"]["BROKER_MODE"],
            "managed-graphs",
        )

        # The CPUs a gVisor sandbox is given to see, from its quota (scripts/runsc-bounded.py).
        wrapper = importlib.util.spec_from_file_location(
            "runsc_bounded", ROOT / "scripts/runsc-bounded.py"
        )
        bounded = importlib.util.module_from_spec(wrapper)
        wrapper.loader.exec_module(bounded)
        check(
            "a sandbox sees its quota in CPUs, rounded up, and at least two",
            [bounded.sandbox_cpus(q, 100000) for q in (50000, 100000, 150000, 250000, 400000)],
            [2, 2, 2, 3, 4],
        )
        # The boundary harness (scripts/test.sh boundaries) is run by hand and names the broker
        # by image tag, so nothing else notices if what it builds from is removed.
        check(
            "the boundary harness's broker image can still be built",
            [(ROOT / "sandbox-broker" / name).is_file() for name in ("Dockerfile", "src/main.rs")]
            + ["pub async fn run_tcp()" in (ROOT / "sandbox-broker/src/lib.rs").read_text()],
            [True, True, True],
        )
        check(
            "consolidated authorities have no duplicate production services",
            sorted(set(svcs) & {"discord-link", "rag-provisioner", "sandbox-broker"}),
            [],
        )
        socket_mounts = {
            name: bool(volume.get("read_only", False))
            for name, svc in svcs.items()
            for volume in svc.get("volumes", [])
            if volume.get("source") == "control-sockets"
        }
        check(
            "no production service mounts the retired sandbox socket volume",
            socket_mounts,
            {},
        )

    # ── 5: the outcome vocabulary, discord-bot and rag-mcp ──────────────────
    bot = assigned_tuple("discord-bot/app/tools.py", "OUTCOMES")
    mcp = assigned_tuple("rag-mcp/app/guard.py", "OUTCOMES")
    check(
        "both OUTCOMES tuples were found to compare",
        (bot is not None, mcp is not None),
        (True, True),
    )
    check(
        "discord-bot and rag-mcp agree on the outcome vocabulary",
        sorted(bot or ()),
        sorted(mcp or ()),
    )

    # ── 6: the settings page's assets carry a real MIME type ────────────────
    # nginx.conf includes no mime.types, and the dashboards add
    # X-Content-Type-Options: nosniff, so a script or stylesheet served as
    # text/plain is silently dropped by the browser (the page then sits at
    # "Signing in…"). The /settings/ location must name its own types.
    conf = whole(ROOT / "nginx/nginx.conf")
    block = re.search(r"location /settings/ \{(.*?)\n        \}", conf, re.S)
    types = re.search(r"types \{([^}]*)\}", block.group(1)) if block else None
    served = set(re.findall(r"(\S+)\s+(?:html|js|css);", types.group(1))) if types else set()
    check(
        "the /settings/ location serves html, js and css with their own MIME types",
        served,
        {"text/html", "application/javascript", "text/css"},
    )
    assets = {p.suffix for p in (ROOT / "nginx/settings").iterdir()}
    check("the settings page ships only typed assets", assets, {".html", ".js", ".css"})

    # The tickets page (docs/ticket-workspace.md) is served the same way, under the same
    # policy: a page that could load a script from elsewhere could read every ticket.
    tickets = re.search(r"location /tickets/ \{(.*?)\n        \}", conf, re.S)
    types = re.search(r"types \{([^}]*)\}", tickets.group(1)) if tickets else None
    served = set(re.findall(r"(\S+)\s+(?:html|js|css);", types.group(1))) if types else set()
    check(
        "the /tickets/ location serves html, js and css with their own MIME types",
        served,
        {"text/html", "application/javascript", "text/css"},
    )
    policy = lambda text: re.search(r"Content-Security-Policy \"([^\"]*)\"", text or "")  # noqa: E731
    check(
        "the tickets page carries the settings page's content security policy",
        (policy(tickets.group(1)) or [None, ""])[1] if tickets else "",
        (policy(block.group(1)) or [None, "missing"])[1] if block else "missing",
    )
    check(
        "the tickets page ships only typed assets",
        {p.suffix for p in (ROOT / "nginx/tickets").iterdir()},
        {".html", ".js", ".css"},
    )
    check(
        "the slashless /tickets redirects to the page",
        "location = /tickets { return 301 /tickets/; }" in conf,
        True,
    )
    check(
        "the image carries the tickets page",
        "COPY tickets /srv/tickets" in whole(ROOT / "nginx/Dockerfile"),
        True,
    )

    # The onboarding page (docs/access-and-onboarding.md) is the one public host: every
    # request for the page is admitted by the invitation gate, the page's calls reach only
    # the identity service's invite-page routes, and the link's secret is not logged.
    onboarding = conf[conf.index("server_name @ONBOARDING_HOST@") :]
    onboarding = onboarding[: onboarding.index("# Drop requests for unknown hostnames.")]
    page = re.search(r"\n        location / \{(.*?)\n        \}", onboarding, re.S)
    page = page.group(1) if page else ""
    check("the onboarding page is served only past the invitation gate",
          "auth_request /_invited;" in page and "root /srv/onboarding;" in page, True)  # fmt: skip
    gate = re.search(r"location = /_invited \{(.*?)\n        \}", onboarding, re.S)
    check("the gate is internal and asks the identity service's session route",
          bool(gate) and "internal;" in gate.group(1)
          and "proxy_pass $link_upstream/invite-page/session;" in gate.group(1), True)  # fmt: skip
    check("the onboarding host proxies only the invite-page routes",
          sorted(set(re.findall(r"proxy_pass \$link_upstream(/[a-z/-]+)", onboarding))),
          ["/invite-page/enter", "/invite-page/link", "/invite-page/session"])  # fmt: skip
    types = re.search(r"types \{([^}]*)\}", page)
    check("the onboarding page serves html, js and css with their own MIME types",
          set(re.findall(r"(\S+)\s+(?:html|js|css);", types.group(1))) if types else set(),
          {"text/html", "application/javascript", "text/css"})  # fmt: skip
    check("the onboarding page allows scripts and styles from itself only",
          "script-src 'self'; style-src 'self'; connect-src 'self'" in ((policy(page) or [None, ""])[1]),
          True)  # fmt: skip
    check("the onboarding page ships only typed assets",
          {p.suffix for p in (ROOT / "nginx/onboarding").iterdir()}, {".html", ".js", ".css"})  # fmt: skip
    check("the image carries the onboarding page",
          "COPY onboarding /srv/onboarding" in whole(ROOT / "nginx/Dockerfile"), True)  # fmt: skip
    check("the access log names an onboarding link's route, not its secret",
          '~^/i/   "/i/-";' in conf and "$request_method $log_uri $server_protocol" in conf
          and "$request_method $uri " not in conf, True)  # fmt: skip
    check("the onboarding host is not behind the Access credential check",
          "cf_access_denied" in onboarding, False)  # fmt: skip

    # The settings page answers at /settings as well, and a browser landing anywhere else
    # on the agent host is sent there unless it came from Discord.
    agent_block = conf[conf.index("server_name @AGENT_HOST@") :]
    agent_block = agent_block[: agent_block.index("# Load protected database console routes.")]
    check(
        "the slashless /settings redirects to the page",
        "location = /settings { return 301 /settings/; }" in agent_block,
        True,
    )
    catch_all = agent_block[agent_block.rindex("location / {") :]
    check(
        "a browser on an unknown path is sent to settings",
        "return 302 /settings/" in catch_all,
        True,
    )
    check(
        "  ...unless it came from Discord",
        "discord" in catch_all and "return 404" in catch_all,
        True,
    )
    check(
        "  ...and non-browser clients still get 404",
        catch_all.strip().count("return 404") == 2,
        True,
    )
    check("  ...with a path-only Location", "absolute_redirect off;" in agent_block, True)

    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
