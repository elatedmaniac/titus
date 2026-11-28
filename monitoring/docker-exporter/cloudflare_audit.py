"""Ingest bounded Cloudflare audit fields through a SQLite outbox."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

STREAMS = ("access", "admin")
PAGE_SIZE = 100
MAX_PAGES = 100
MAX_PENDING = 50_000
OVERLAP = 900
RETENTION = 30 * 86400
API = "https://api.cloudflare.com/client/v4"
LOKI = "http://loki:3100/loki/api/v1/push"


def _stamp(value: float) -> str:
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def _safe(value: object, limit: int = 128) -> str:
    return re.sub(r"[^a-zA-Z0-9_.:@/ -]", "_", str(value or ""))[:limit]


class AuditCollector:
    def __init__(
        self,
        account: str,
        token_file: str,
        state: Path,
        expected: set[str],
        identity_only: set[str] = frozenset(),
        roster_file: Path | None = None,
    ):
        if not re.fullmatch(r"[0-9a-f]{32}", account):
            raise ValueError("Invalid audit account ID")
        self.account, self.token_file = account, token_file
        self.expected = {email.strip().lower() for email in expected if email.strip()}
        # Apps whose Access policy admits any Google + MFA login and leaves
        # authorization to the roster (link-dev after /onboard). An allow there
        # is expected; one for someone never rostered is probing, not a breach.
        self.identity_only = {d.strip().lower() for d in identity_only if d.strip()}
        self.roster_file = roster_file
        self._roster: tuple[float, frozenset[str]] = (-1.0, frozenset())
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.database = state / "audit.sqlite"
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, stream TEXT NOT NULL, event_at REAL NOT NULL,
                    received_at INTEGER NOT NULL, body TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS delivery ON events(delivered, received_at);
                CREATE TABLE IF NOT EXISTS counts (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
            """)
            db.execute(
                "INSERT OR IGNORE INTO state VALUES ('fingerprint_key', ?)",
                (secrets.token_hex(32),),
            )
            self.key = bytes.fromhex(
                db.execute("SELECT value FROM state WHERE name='fingerprint_key'").fetchone()[0]
            )
        self.lock = threading.Lock()
        self.credential_ready = False
        self.errors = dict.fromkeys((*STREAMS, "delivery"), 0)
        self.success = dict.fromkeys((*STREAMS, "delivery"), 0.0)

    @contextlib.contextmanager
    def connect(self):
        db = sqlite3.connect(self.database, timeout=10)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                yield db
        finally:
            db.close()

    def fingerprint(self, value: str) -> str:
        return hmac.new(self.key, value.strip().lower().encode(), hashlib.sha256).hexdigest()[:24]

    def rostered(self) -> frozenset[str]:
        """Emails on the discord-link roster projection, re-read when it changes."""
        if self.roster_file is None:
            return frozenset()
        try:
            mtime = self.roster_file.stat().st_mtime
        except OSError:
            return frozenset()
        if mtime != self._roster[0]:
            emails = frozenset(
                line.split()[0].lower()
                for line in self.roster_file.read_text().splitlines()
                if line.strip() and not line.startswith("#")
            )
            self._roster = (mtime, emails)
        return self._roster[1]

    def sanitize(self, stream: str, row: dict) -> tuple[str, float, dict]:
        if stream == "access":
            at = row["created_at"]
            outcome = "allow" if row.get("allowed") is True else "deny"
            email = str(row.get("user_email") or "")
            identity_only = str(row.get("app_domain") or "").lower() in self.identity_only
            body = {
                "action": _safe(row.get("action")),
                "outcome": outcome,
                "application": _safe(row.get("app_uid")),
                "idp": _safe(row.get("connection")),
                "actor": self.fingerprint(email),
                "unexpected_allow": outcome == "allow"
                and not identity_only
                and bool(self.expected)
                and email.lower() not in self.expected,
                "unrostered_allow": outcome == "allow"
                and identity_only
                and email.lower() not in self.rostered(),
                "ray_id": _safe(row.get("ray_id")),
            }
            # Include timestamp and decision in event deduplication keys.
            identity = json.dumps(
                [
                    at,
                    row.get("ray_id"),
                    row.get("app_uid"),
                    email,
                    row.get("action"),
                    row.get("allowed"),
                ],
                separators=(",", ":"),
            )
        else:
            action, actor, resource = (
                row.get("action") or {},
                row.get("actor") or {},
                row.get("resource") or {},
            )
            at = action["time"]
            body = {
                "source_id": _safe(row["id"]),
                "action": _safe(action.get("type")),
                "outcome": _safe(action.get("result")),
                "actor": self.fingerprint(str(actor.get("id") or actor.get("email") or "unknown")),
                "actor_context": _safe(actor.get("context")),
                "actor_type": _safe(actor.get("type")),
                "product": _safe(resource.get("product")),
                "resource_type": _safe(resource.get("type")),
                "resource_id": _safe(resource.get("id")),
                "zone_id": _safe((row.get("zone") or {}).get("id")),
            }
            identity = str(row["id"])
        timestamp = datetime.fromisoformat(at.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("Audit timestamp lacks timezone")
        event_id = hashlib.sha256((stream + identity).encode()).hexdigest()
        return (
            event_id,
            timestamp.timestamp(),
            {
                "event": "cloudflare_audit",
                "stream": stream,
                "event_id": event_id,
                "event_at": at,
                **body,
            },
        )

    def fetch(self, client, stream: str, since: float, until: float):
        suffix = "access/logs/access_requests" if stream == "access" else "logs/audit"
        params = {
            "since": _stamp(since),
            "until" if stream == "access" else "before": _stamp(until),
            "direction": "asc",
            "limit": PAGE_SIZE,
        }
        if stream == "access":
            params["per_page"] = PAGE_SIZE
        else:
            # Exclude audit-log view events.
            params["action_type.not"] = "view"
        cursors = set()
        for page in range(1, MAX_PAGES + 1):
            if stream == "access":
                params["page"] = page
            response = client.get(f"/accounts/{self.account}/{suffix}", params=params)
            response.raise_for_status()
            result = response.json()
            if result.get("success") is not True or not isinstance(result.get("result"), list):
                raise ValueError("Invalid audit API envelope")
            rows = result["result"]
            if len(rows) > PAGE_SIZE:
                raise ValueError("Audit page exceeded bound")
            yield from rows
            if stream == "admin":
                cursor = (result.get("result_info") or {}).get("cursor")
                if not cursor:
                    return
                if cursor in cursors:
                    raise ValueError("Audit cursor repeated")
                cursors.add(cursor)
                params["cursor"] = cursor
            elif len(rows) < PAGE_SIZE:
                return
        raise ValueError("Audit pagination exceeded bound")

    def poll(self, client, stream: str, now: float):
        with self.connect() as db:
            value = db.execute("SELECT value FROM state WHERE name=?", (stream,)).fetchone()
            cursor = float(value[0]) if value else now - 86400
            until = min(now - 60, cursor + 3600)
            if until <= cursor:
                return
            if (
                db.execute("SELECT count(*) FROM events WHERE delivered=0").fetchone()[0]
                >= MAX_PENDING
            ):
                raise ValueError("Audit outbox full")
        # Advance checkpoints only after validating the complete window.
        events = [
            self.sanitize(stream, row)
            for row in self.fetch(client, stream, cursor - OVERLAP, until)
        ]
        with self.connect() as db:
            pending = db.execute("SELECT count(*) FROM events WHERE delivered=0").fetchone()[0]
            if pending + len(events) > MAX_PENDING:
                raise ValueError("Audit outbox capacity exceeded")
            for event_id, event_at, body in events:
                inserted = db.execute(
                    "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, 0)",
                    (
                        event_id,
                        stream,
                        event_at,
                        time.time_ns(),
                        json.dumps(body, separators=(",", ":")),
                    ),
                )
                if inserted.rowcount:
                    name = (
                        "unexpected_allow"
                        if body.get("unexpected_allow")
                        else "unrostered_allow"
                        if body.get("unrostered_allow")
                        else stream
                    )
                    db.execute(
                        "INSERT INTO counts VALUES (?, 1) ON CONFLICT(name) DO UPDATE SET value=value+1",
                        (name,),
                    )
                    if name in ("unexpected_allow", "unrostered_allow"):
                        db.execute(
                            "INSERT INTO counts VALUES ('access', 1) ON CONFLICT(name) DO UPDATE SET value=value+1"
                        )
                    # Cloudflare's own automation (certificate renewal, DNS validation) is
                    # not a change anyone made; unknown actor types still count.
                    if stream == "admin" and body.get("actor_type") != "system":
                        db.execute(
                            "INSERT INTO counts VALUES ('admin_change', 1) ON CONFLICT(name) DO UPDATE SET value=value+1"
                        )
            db.execute(
                "INSERT INTO state VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (stream, str(until)),
            )
            db.execute(
                "DELETE FROM events WHERE delivered=1 AND event_at < ?",
                (min(until - OVERLAP, now - RETENTION),),
            )
        with self.lock:
            self.success[stream] = now

    def deliver(self, client, now: float):
        with self.connect() as db:
            rows = db.execute(
                "SELECT id, stream, received_at, body FROM events WHERE delivered=0 ORDER BY received_at LIMIT 200"
            ).fetchall()
        if rows:
            streams = []
            # Index receipt time and retain event time and stable IDs in the payload.
            delivery_at = time.time_ns()
            for stream in STREAMS:
                values = [
                    [str(delivery_at + index), row[3]]
                    for index, row in enumerate(rows)
                    if row[1] == stream
                ]
                if values:
                    streams.append(
                        {"stream": {"job": "cloudflare-audit", "stream": stream}, "values": values}
                    )
            response = client.post(LOKI, json={"streams": streams})
            response.raise_for_status()
            with self.connect() as db:
                db.executemany(
                    "UPDATE events SET delivered=1 WHERE id=?", ((row[0],) for row in rows)
                )
        with self.lock:
            self.success["delivery"] = now

    def failure(self, stream: str, exc: Exception):
        with self.lock:
            self.errors[stream] += 1
        # Log only exception types and numeric status codes.
        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else 0
        print(
            f"cloudflare_audit_failed stream={stream} error={type(exc).__name__} status={status}",
            flush=True,
        )

    def run(self):
        while True:
            now = time.time()
            try:
                token = Path(self.token_file).read_text().strip()
                if not token or any(char.isspace() for char in token):
                    raise ValueError("Invalid audit token file")
                with self.lock:
                    self.credential_ready = True
                with httpx.Client(
                    base_url=API,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=20,
                    trust_env=False,
                    follow_redirects=False,
                ) as client:
                    for stream in STREAMS:
                        try:
                            self.poll(client, stream, now)
                        except Exception as exc:  # noqa: BLE001
                            self.failure(stream, exc)
            except Exception as exc:  # noqa: BLE001
                with self.lock:
                    self.credential_ready = False
                for stream in STREAMS:
                    self.failure(stream, exc)
            try:
                with httpx.Client(timeout=20, trust_env=False, follow_redirects=False) as client:
                    self.deliver(client, now)
            except Exception as exc:  # noqa: BLE001
                self.failure("delivery", exc)
            time.sleep(60)

    def metrics(self) -> str:
        with self.lock:
            success, errors = self.success.copy(), self.errors.copy()
        out = [
            "cloudflare_audit_enabled 1",
            f"cloudflare_audit_credential_ready {int(self.credential_ready)}",
            f"cloudflare_audit_expected_users_configured {int(bool(self.expected))}",
        ]
        for stream in success:
            out.append(
                f'cloudflare_audit_last_success_timestamp_seconds{{stream="{stream}"}} {success[stream]}'
            )
            out.append(f'cloudflare_audit_errors_total{{stream="{stream}"}} {errors[stream]}')
        with self.connect() as db:
            # Not SQL: a metrics line whose f-string embeds a call running a literal query.
            out.append(
                f"cloudflare_audit_pending_events {db.execute('SELECT count(*) FROM events WHERE delivered=0').fetchone()[0]}"  # noqa: S608
            )
            counts = dict(db.execute("SELECT name, value FROM counts"))
            state = dict(
                db.execute("SELECT name, value FROM state WHERE name IN ('access', 'admin')")
            )
        for stream in STREAMS:
            out.append(
                f'cloudflare_audit_window_end_timestamp_seconds{{stream="{stream}"}} {state.get(stream, 0)}'
            )
            out.append(
                f'cloudflare_audit_events_total{{stream="{stream}"}} {counts.get(stream, 0)}'
            )
        out.append(f"cloudflare_audit_unexpected_allows_total {counts.get('unexpected_allow', 0)}")
        out.append(
            "cloudflare_audit_identity_only_unrostered_allows_total "
            f"{counts.get('unrostered_allow', 0)}"
        )
        out.append(f"cloudflare_audit_admin_changes_total {counts.get('admin_change', 0)}")
        return "\n".join(out) + "\n"


collector: AuditCollector | None = None


def start():
    global collector
    if os.environ.get("CLOUDFLARE_AUDIT_ENABLED", "0") != "1":
        return
    collector = AuditCollector(
        os.environ["CLOUDFLARE_AUDIT_ACCOUNT_ID"],
        os.environ["CLOUDFLARE_AUDIT_TOKEN_FILE"],
        Path(os.environ.get("CLOUDFLARE_AUDIT_STATE", "/state/cloudflare-audit")),
        set(os.environ.get("CLOUDFLARE_AUDIT_EXPECTED_EMAILS", "").split(",")),
        set(os.environ.get("CLOUDFLARE_AUDIT_IDENTITY_ONLY_DOMAINS", "").split(",")),
        Path(os.environ["CLOUDFLARE_AUDIT_ROSTER_FILE"])
        if os.environ.get("CLOUDFLARE_AUDIT_ROSTER_FILE")
        else None,
    )
    threading.Thread(target=collector.run, daemon=True, name="cloudflare-audit").start()


def metrics() -> str:
    return collector.metrics() if collector else "cloudflare_audit_enabled 0\n"
