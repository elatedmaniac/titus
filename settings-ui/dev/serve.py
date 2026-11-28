"""Run the settings page against the REAL admission layer and routes, locally.

What is simulated: Cloudflare Access (an identity header for one dev email), nginx (host and
proxy address), the control plane (an in-memory credential store) and the provider probes
(a value starting with `bad` is refused, `down` is unreachable, anything else verifies).
Everything else is the bot's own code: mcp_api.Admission with its CSRF rules, keys_api,
prefs_api, account_api, user_credentials with its probe budget, preferences on a scratch
SQLite file.

    docker run --rm -p 127.0.0.1:8765:8765 \
      -v "$PWD/discord-bot/app:/app/app:ro" -v "$PWD/discord-bot/sources:/app/sources:ro" \
      -v "$PWD/settings-ui:/app/settings-ui:ro" -v "$PWD/nginx/settings:/srv/settings:ro" \
      -v "$PWD/nginx/tickets:/srv/tickets:ro" -v "$PWD/discord-bot/tests:/app/tests:ro" \
      --entrypoint python strands-agents-discord-bot /app/settings-ui/dev/serve.py

Then open http://127.0.0.1:8765/settings/ or /tickets/ (sample tickets from
dev/sample_tickets.py). Never run this on a public interface.

Probes are faked by default (a value starting with "bad" is refused, "down" is unreachable,
anything else verifies). Pass --real-probes to send the real one-request check to each
provider; the key then has to be genuine to show as verified.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from pathlib import Path

# The bot's package (`app`) lives two directories up when this runs inside its image.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

# The same synthetic environment the boot suites run under (tests/boot/_env.py), on a
# scratch directory; the bot's Settings then validates without any real credential.
scratch = Path(tempfile.mkdtemp(prefix="settings-dev-"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "boot"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _env  # noqa: E402

for key, value in _env.OVERLAY.items():
    os.environ.setdefault(key, value.replace("{suite}", "settings-dev"))
os.environ["DISCORD_FEED_DB_PATH"] = str(scratch / "feeds.db")

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.responses import RedirectResponse  # noqa: E402
from starlette.routing import Mount, Route  # noqa: E402
from starlette.staticfiles import StaticFiles  # noqa: E402

import sample_tickets  # noqa: E402

from app import mcp_api  # noqa: E402
from app import ticket_client  # noqa: E402
from app import user_credentials as uc  # noqa: E402
from app.config import settings  # noqa: E402

SITE = settings.site_origin
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class FakeLink:
    """The control plane's credential routes, in memory, with the status column."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str], dict] = {}

    async def credentials_list(self, email):
        return [dict(r) for (e, _n), r in sorted(self.rows.items()) if e == email]

    async def credential_set(self, email, name, value):
        self.rows[(email, name)] = {
            "name": name,
            "created_ns": time.time_ns(),
            "verified_ns": None,
            "status": "stored",
            "_value": value,
        }
        return {"name": name}

    async def credential_status(self, email, name, status):
        row = self.rows.get((email, name))
        if row is None:
            raise httpx.HTTPStatusError(
                "404", request=httpx.Request("PATCH", "http://x"), response=httpx.Response(404)
            )
        row["status"] = status
        if status == "verified":
            row["verified_ns"] = time.time_ns()
        return {"name": name, "status": status}

    async def credential_clear(self, email, name="*"):
        gone = [k for k in self.rows if k[0] == email and (name == "*" or k[1] == name)]
        for k in gone:
            del self.rows[k]
        return {"removed": len(gone)}

    async def credential_open(self, email, name):
        row = self.rows.get((email, name))
        if row is None:
            raise httpx.HTTPStatusError(
                "404", request=httpx.Request("POST", "http://x"), response=httpx.Response(404)
            )
        return row["_value"]


async def fake_probe(name: str, value: str):
    if value.startswith("bad"):
        return False
    if value.startswith("down"):
        return None
    return True


class AccessAndNginx:
    """What Cloudflare Access and nginx would do: identity headers, host, proxy address."""

    def __init__(self, app, email: str) -> None:
        self.app = app
        self.email = email

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = [
                (k, v)
                for k, v in scope["headers"]
                if k not in (b"host", b"x-auth-email", b"x-access-expires", b"origin")
            ]
            origin = dict(scope["headers"]).get(b"origin")
            if origin is not None:
                # The browser says http://127.0.0.1:8765; behind Access it would say the site.
                headers.append((b"origin", SITE.encode()))
            headers += [
                (b"host", SITE.removeprefix("https://").encode()),
                (b"x-auth-email", self.email.encode()),
                (b"x-access-expires", str(int(time.time()) + 3600).encode()),
            ]
            scope = {**scope, "headers": headers, "client": ("127.0.0.1", 40000)}
        await self.app(scope, receive, send)


class Secured:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = [
                    *message.get("headers", []),
                    (b"content-security-policy", CSP.encode()),
                    (b"x-frame-options", b"DENY"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ]
            await send(message)

        await self.app(scope, receive, send_with_headers)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--email", default="dev@example.com")
    ap.add_argument("--static", default="/srv/settings")
    ap.add_argument("--tickets-static", default="/srv/tickets")
    ap.add_argument(
        "--real-probes",
        action="store_true",
        help="send the one-request validity probe to the real provider instead of the fake",
    )
    args = ap.parse_args()

    patches = [
        patch.object(settings, "agent_api_enabled", True),
        patch.object(settings, "agent_api_proxy", "127.0.0.1"),
        patch.object(settings, "feed_owner_id", "100000000000001"),
        patch.object(settings, "public_corpus_owner", args.email),
        patch("app.local_api._identity", AsyncMock(return_value="100000000000001")),
        patch("app.revocations.require_current"),
        # The dev person is an admin, so the tickets page draws its answer and feedback forms.
        patch("app.principals.tier_of", lambda _email: "admin"),
        patch.object(uc, "_link", FakeLink()),
        # The tickets page reads sample tickets (dev/sample_tickets.py), not a control plane.
        patch.object(ticket_client, "request", sample_tickets.request),
        patch.object(ticket_client, "backend", lambda: "control-plane"),
    ]
    if not args.real_probes:
        patches.append(patch.object(uc, "probe", fake_probe))
    for p in patches:
        p.start()
    bot = SimpleNamespace(
        link=SimpleNamespace(
            tokens=AsyncMock(return_value={}),
            person=AsyncMock(return_value={"discord_id": "100000000000001", "tier": "admin"}),
            resolve_profile=AsyncMock(return_value={"google_email": args.email, "name": "dev"}),
            approval_list=AsyncMock(return_value=sample_tickets.APPROVALS),
        )
    )
    api = AccessAndNginx(mcp_api.create_app(bot), args.email)
    app = Starlette(
        routes=[
            Route("/", lambda r: RedirectResponse("/settings/")),
            Mount("/settings", app=Secured(StaticFiles(directory=args.static, html=True))),
            Mount("/tickets", app=Secured(StaticFiles(directory=args.tickets_static, html=True))),
            Mount("/", app=api),
        ]
    )
    print(f"settings page: http://127.0.0.1:{args.port}/settings/  (as {args.email})")
    print(f"tickets page:  http://127.0.0.1:{args.port}/tickets/")
    # All interfaces inside the container; the documented docker command maps it to 127.0.0.1.
    uvicorn.run(app, host="0.0.0.0", port=args.port, log_level="warning")  # noqa: S104


if __name__ == "__main__":
    main()
