"""Malware hash gate: VirusTotal v3 lookups decide what may be parsed.

Only `GET /api/v3/files/{sha256}` is ever called. File bytes are never uploaded, so a
lookup discloses only that someone holds a file with this hash.

One `ScanService` serves every workspace (public and private): the verdict cache, the
quota ledger and curator decisions are global, keyed by content hash, and live in
`<data_dir>/scan.db`. Each ingest pipeline registers itself and receives admit/park
callbacks for its own jobs.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import random
import re
import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

import httpx

from .config import settings

log = logging.getLogger("docling.scan")

BASE_URL = "https://www.virustotal.com"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[\x21-\x7e]{16,256}")

INTERACTIVE, FEED, BACKFILL = 0, 1, 2
PARKED = frozenset({"held", "quarantined"})
ADMITTED = frozenset({"clean", "suspicious", "unknown", "released"})
VERDICTS = ("clean", "suspicious", "malicious", "unknown")
RESULTS = (*VERDICTS, "error", "quota", "cache_hit")

# Set by a route before submit(): where the bytes came from and how urgent the lookup is.
# Immutable default (a read-only mapping) so no caller can mutate the shared value.
origin: ContextVar[Mapping[str, Any]] = ContextVar(
    "scan_origin", default=MappingProxyType({"kind": "upload", "priority": INTERACTIVE})
)


class CredentialError(RuntimeError):
    """Missing or rejected API key. Never consumes a job's retries."""


class QuotaError(RuntimeError):
    """VirusTotal answered 429."""


class TransientError(RuntimeError):
    """5xx, transport failure or an unreadable body. Never maps to clean."""


@dataclass(frozen=True)
class Verdict:
    verdict: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    last_analysis_date: str | None = None
    checked_at: float | None = None

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    def snapshot(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "harmless": self.harmless,
            "undetected": self.undetected,
            "vt_last_analysis_date": self.last_analysis_date,
        }


def parse_verdict(status_code: int, body: Any) -> Verdict:
    """Pure mapping from a VirusTotal response to a verdict. No error is ever clean."""
    if status_code == 404:
        return Verdict("unknown")
    if status_code in (401, 403):
        raise CredentialError(f"VirusTotal refused the API key (HTTP {status_code})")
    if status_code == 429:
        raise QuotaError("VirusTotal quota exceeded")
    if status_code != 200:
        raise TransientError(f"VirusTotal answered HTTP {status_code}")
    try:
        attributes = body["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
        counts = {
            name: int(stats.get(name, 0))
            for name in ("malicious", "suspicious", "harmless", "undetected")
        }
        if any(value < 0 for value in counts.values()):
            raise ValueError("negative engine count")
        raw_date = attributes.get("last_analysis_date")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise TransientError("unreadable VirusTotal report") from exc
    date = None
    if isinstance(raw_date, int | float) and not isinstance(raw_date, bool):
        date = datetime.fromtimestamp(raw_date, UTC).isoformat()
    engines = sum(counts.values())
    if counts["malicious"] >= settings.vt_malicious_threshold:
        verdict = "malicious"
    elif counts["suspicious"] >= 1:
        verdict = "suspicious"
    elif engines < settings.vt_min_engines:
        verdict = "unknown"
    else:
        verdict = "clean"
    return Verdict(verdict, **counts, last_analysis_date=date)


def read_key() -> str:
    """The API key, read per call from its secret file. Never logged."""
    try:
        key = settings.vt_api_key_file.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise CredentialError("VirusTotal API key file unavailable") from exc
    if not _KEY.fullmatch(key):
        raise CredentialError("VirusTotal API key file is empty or malformed")
    return key


def key_present() -> bool:
    try:
        read_key()
    except CredentialError:
        return False
    return True


class VTClient:
    """Hash lookups only. There is deliberately no other VirusTotal call in this module."""

    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self.transport = transport

    def lookup(self, sha256: str) -> Verdict:
        if not _SHA256.fullmatch(sha256):
            raise ValueError("lookup requires a lowercase hex SHA-256")
        key = read_key()
        try:
            with httpx.Client(
                base_url=BASE_URL,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(settings.vt_timeout_seconds, connect=5.0),
                transport=self.transport,
            ) as client:
                response = client.get(
                    f"/api/v3/files/{sha256}",
                    headers={"x-apikey": key, "accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise TransientError(f"VirusTotal unreachable: {type(exc).__name__}") from exc
        body = None
        if response.status_code == 200:
            try:
                body = response.json()
            except ValueError as exc:
                raise TransientError("VirusTotal returned an unreadable body") from exc
        return parse_verdict(response.status_code, body)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_verdicts (
    sha256 TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    malicious INTEGER NOT NULL, suspicious INTEGER NOT NULL,
    harmless INTEGER NOT NULL, undetected INTEGER NOT NULL,
    vt_last_analysis_date TEXT,
    checked_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_jobs (
    workspace TEXT NOT NULL,
    job_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    doc_id TEXT,
    filename TEXT,
    kind TEXT NOT NULL,
    actor TEXT,
    source_kind TEXT NOT NULL,
    priority INTEGER NOT NULL,
    monitor INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL,
    enqueued_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    reason TEXT,
    flags TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (workspace, job_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_pending ON scan_jobs(status, priority, enqueued_at);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_sha ON scan_jobs(sha256);
CREATE TABLE IF NOT EXISTS scan_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL,
    decision TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    override_malicious INTEGER NOT NULL,
    verdict_snapshot TEXT NOT NULL,
    jobs TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_decisions_sha ON scan_decisions(sha256, id);
CREATE TABLE IF NOT EXISTS vt_requests (ts REAL NOT NULL, status INTEGER NOT NULL, priority INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vt_requests_ts ON vt_requests(ts);
CREATE TABLE IF NOT EXISTS scan_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).isoformat() if ts is not None else None


def _day_start(now: float) -> float:
    d = datetime.fromtimestamp(now, UTC)
    return datetime(d.year, d.month, d.day, tzinfo=UTC).timestamp()


def _month_start(now: float) -> float:
    d = datetime.fromtimestamp(now, UTC)
    return datetime(d.year, d.month, 1, tzinfo=UTC).timestamp()


def _ttl_seconds(verdict: str) -> float:
    return {
        "malicious": settings.vt_ttl_malicious_days * 86400,
        "suspicious": settings.vt_ttl_suspicious_days * 86400,
        "clean": settings.vt_ttl_clean_days * 86400,
        "unknown": settings.vt_ttl_unknown_hours * 3600,
    }[verdict]


class ScanStore:
    """Global, persistent scan state. Restarts never reset the quota ledger."""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._lock = threading.RLock()

    def close(self) -> None:
        self._conn.close()

    # ── meta ──────────────────────────────────────────────────────────────────
    def meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM scan_meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str, *, only_if_absent: bool = False) -> None:
        verb = "INSERT OR IGNORE" if only_if_absent else "INSERT OR REPLACE"
        with self._lock, self._conn:
            self._conn.execute(f"{verb} INTO scan_meta(key,value) VALUES (?,?)", (key, value))

    # ── per-job gate ──────────────────────────────────────────────────────────
    def enqueue(
        self,
        workspace: str,
        job_id: str,
        sha256: str,
        *,
        doc_id: str | None,
        filename: str | None,
        kind: str,
        actor: str | None,
        source_kind: str,
        priority: int,
        monitor: bool,
    ) -> None:
        if not _SHA256.fullmatch(sha256):
            raise ValueError("invalid content hash")
        now = self.clock()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO scan_jobs(workspace,job_id,sha256,doc_id,filename,kind,"
                "actor,source_kind,priority,monitor,status,attempts,next_attempt_at,enqueued_at,"
                "updated_at,reason,flags) VALUES (?,?,?,?,?,?,?,?,?,?,'pending',0,NULL,?,?,NULL,'[]')",
                (
                    workspace,
                    job_id,
                    sha256,
                    doc_id,
                    filename,
                    kind,
                    actor,
                    source_kind,
                    priority,
                    int(monitor),
                    now,
                    now,
                ),
            )

    def row(self, workspace: str, job_id: str) -> dict[str, Any] | None:
        found = self._conn.execute(
            "SELECT * FROM scan_jobs WHERE workspace=? AND job_id=?", (workspace, job_id)
        ).fetchone()
        return _row(found)

    def rows_for(self, sha256: str, statuses: set[str] | None = None) -> list[dict[str, Any]]:
        rows = [
            _row(r)
            for r in self._conn.execute(
                "SELECT * FROM scan_jobs WHERE sha256=? ORDER BY enqueued_at", (sha256,)
            )
        ]
        return [r for r in rows if statuses is None or r["status"] in statuses]

    def pending(self, now: float, limit: int = 200) -> list[dict[str, Any]]:
        return [
            _row(r)
            for r in self._conn.execute(
                "SELECT * FROM scan_jobs WHERE status='pending' AND "
                "(next_attempt_at IS NULL OR next_attempt_at<=?) "
                "ORDER BY priority, enqueued_at LIMIT ?",
                (now, limit),
            )
        ]

    def pending_count(self) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM scan_jobs WHERE status='pending'"
        ).fetchone()[0]

    def overdue(self, cutoff: float) -> list[dict[str, Any]]:
        return [
            _row(r)
            for r in self._conn.execute(
                "SELECT * FROM scan_jobs WHERE status='pending' AND enqueued_at<?", (cutoff,)
            )
        ]

    def set_status(
        self,
        workspace: str,
        job_id: str,
        status: str,
        *,
        reason: str | None = None,
        flags: list[str] | None = None,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scan_jobs SET status=?,reason=COALESCE(?,reason),"
                "flags=COALESCE(?,flags),updated_at=? WHERE workspace=? AND job_id=?",
                (
                    status,
                    reason,
                    json.dumps(sorted(set(flags))) if flags is not None else None,
                    self.clock(),
                    workspace,
                    job_id,
                ),
            )

    def retry(self, workspace: str, job_id: str, delay: float, reason: str) -> int:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scan_jobs SET attempts=attempts+1,next_attempt_at=?,reason=?,updated_at=? "
                "WHERE workspace=? AND job_id=?",
                (self.clock() + delay, reason, self.clock(), workspace, job_id),
            )
            return self._conn.execute(
                "SELECT attempts FROM scan_jobs WHERE workspace=? AND job_id=?",
                (workspace, job_id),
            ).fetchone()[0]

    def queue_position(self, row: dict[str, Any]) -> int:
        """Distinct pending hashes that will be looked up no later than this one."""
        return self._conn.execute(
            "SELECT COUNT(DISTINCT sha256) FROM scan_jobs WHERE status='pending' AND "
            "(priority<? OR (priority=? AND enqueued_at<=?))",
            (row["priority"], row["priority"], row["enqueued_at"]),
        ).fetchone()[0]

    def parked(self, status: str | None = None) -> list[dict[str, Any]]:
        statuses = [status] if status else sorted(PARKED)
        marks = ",".join("?" * len(statuses))
        # Only `marks` is interpolated: a run of ? placeholders, one per bound status.
        return [
            _row(r)
            for r in self._conn.execute(
                f"SELECT * FROM scan_jobs WHERE monitor=0 AND status IN ({marks}) "  # noqa: S608
                "ORDER BY updated_at",
                statuses,
            )
        ]

    def counts_by(self, column: str) -> dict[tuple[str, str], int]:
        if column not in {"status", "priority"}:
            raise ValueError("unsupported column")
        # column passed the two-name allowlist above.
        sql = f"SELECT status,{column},COUNT(*) FROM scan_jobs GROUP BY status,{column}"  # noqa: S608
        # `column` passed the two-name allowlist above.
        # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query
        return {(str(r[0]), str(r[1])): r[2] for r in self._conn.execute(sql)}

    def oldest_pending(self) -> float | None:
        return self._conn.execute(
            "SELECT MIN(enqueued_at) FROM scan_jobs WHERE status='pending'"
        ).fetchone()[0]

    # ── verdict cache ─────────────────────────────────────────────────────────
    def store_verdict(self, sha256: str, verdict: Verdict) -> Verdict:
        now = self.clock()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO scan_verdicts VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    sha256,
                    verdict.verdict,
                    verdict.malicious,
                    verdict.suspicious,
                    verdict.harmless,
                    verdict.undetected,
                    verdict.last_analysis_date,
                    now,
                    now + _ttl_seconds(verdict.verdict),
                ),
            )
        return Verdict(**{**verdict.__dict__, "checked_at": now})

    def verdict(self, sha256: str, *, fresh_only: bool = True) -> Verdict | None:
        row = self._conn.execute("SELECT * FROM scan_verdicts WHERE sha256=?", (sha256,)).fetchone()
        if not row or (fresh_only and row["expires_at"] <= self.clock()):
            return None
        return Verdict(
            row["verdict"],
            row["malicious"],
            row["suspicious"],
            row["harmless"],
            row["undetected"],
            row["vt_last_analysis_date"],
            row["checked_at"],
        )

    # ── curator decisions ─────────────────────────────────────────────────────
    def record_decision(
        self,
        sha256: str,
        decision: str,
        actor: str,
        reason: str,
        override_malicious: bool,
        snapshot: dict[str, Any],
        jobs: list[str],
    ) -> int:
        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT INTO scan_decisions(sha256,decision,actor,reason,override_malicious,"
                "verdict_snapshot,jobs,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    sha256,
                    decision,
                    actor,
                    reason,
                    int(override_malicious),
                    json.dumps(snapshot, sort_keys=True),
                    json.dumps(jobs),
                    self.clock(),
                ),
            )
            return int(cursor.lastrowid)

    def decisions(self, sha256: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._conn.execute(
                "SELECT * FROM scan_decisions WHERE sha256=? ORDER BY id", (sha256,)
            )
        ]

    def latest_release(self, sha256: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM scan_decisions WHERE sha256=? ORDER BY id DESC LIMIT 1", (sha256,)
        ).fetchone()
        return dict(row) if row and row["decision"] == "released" else None

    def decision_counts(self) -> dict[tuple[str, int], int]:
        return {
            (r[0], r[1]): r[2]
            for r in self._conn.execute(
                "SELECT decision,override_malicious,COUNT(*) FROM scan_decisions "
                "GROUP BY decision,override_malicious"
            )
        }

    # ── quota ledger ──────────────────────────────────────────────────────────
    def usage(self, now: float | None = None) -> dict[str, int]:
        now = self.clock() if now is None else now
        q = self._conn.execute
        return {
            "minute": q("SELECT COUNT(*) FROM vt_requests WHERE ts>?", (now - 60,)).fetchone()[0],
            "day": q("SELECT COUNT(*) FROM vt_requests WHERE ts>=?", (_day_start(now),)).fetchone()[
                0
            ],
            "month": q(
                "SELECT COUNT(*) FROM vt_requests WHERE ts>=?", (_month_start(now),)
            ).fetchone()[0],
            "backfill_day": q(
                "SELECT COUNT(*) FROM vt_requests WHERE ts>=? AND priority=?",
                (_day_start(now), BACKFILL),
            ).fetchone()[0],
        }

    def quota_acquire(self, priority: int) -> bool:
        """Reserve one lookup in one transaction, or refuse. 429s stay in the ledger."""
        with self._lock, self._conn:
            now = self.clock()
            cooldown = self.meta("cooldown_until")
            if cooldown and float(cooldown) > now:
                return False
            used = self.usage(now)
            if (
                used["minute"] >= settings.vt_per_minute
                or used["day"] >= settings.vt_per_day
                or used["month"] >= settings.vt_per_month
            ):
                return False
            if priority != INTERACTIVE and used["day"] >= max(
                0, settings.vt_per_day - settings.vt_interactive_reserve
            ):
                return False
            if priority == BACKFILL and used["backfill_day"] >= settings.vt_backfill_daily_budget:
                return False
            self._conn.execute("INSERT INTO vt_requests VALUES (?,?,?)", (now, 0, priority))
            self._conn.execute("DELETE FROM vt_requests WHERE ts<?", (now - 32 * 86400,))
            return True

    def record_status(self, status: int) -> None:
        """Annotate the newest reservation with VirusTotal's answer (429s still count)."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE vt_requests SET status=? WHERE rowid=(SELECT MAX(rowid) FROM vt_requests)",
                (status,),
            )

    def cooldown(self, seconds: float) -> None:
        self.set_meta("cooldown_until", str(self.clock() + seconds))

    def next_window(self) -> float:
        """Seconds until a lookup slot could open (bounded; the scheduler re-checks)."""
        now = self.clock()
        used = self.usage(now)
        cooldown = float(self.meta("cooldown_until") or 0)
        if cooldown > now:
            return max(1.0, cooldown - now)
        if used["day"] >= settings.vt_per_day or used["month"] >= settings.vt_per_month:
            return min(3600.0, max(1.0, _day_start(now) + 86400 - now))
        oldest = self._conn.execute(
            "SELECT MIN(ts) FROM vt_requests WHERE ts>?", (now - 60,)
        ).fetchone()[0]
        return max(1.0, (oldest + 60 - now) if oldest else 1.0)


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["flags"] = json.loads(data.get("flags") or "[]")
    return data


def workspace_key(registry: Any) -> str:
    """'public' for the shared corpus, otherwise the private tenant folder name."""
    root = Path(registry.root)
    try:
        if root.resolve() == Path(settings.data_dir).resolve():
            return "public"
    except OSError:
        pass
    return root.name


class ScanService:
    """The single scheduler. Pipelines register for admit/park callbacks."""

    def __init__(
        self,
        store: ScanStore,
        client: VTClient | None = None,
    ) -> None:
        self.store = store
        self.client = client or VTClient()
        self.pipelines: dict[str, Any] = {}
        self.counters: Counter[str] = Counter()
        self.credential_ready = False
        self._wake: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None
        self.backfill_handler: Callable[[dict[str, Any], str, Verdict], None] | None = None
        self._stamp_enforcement()

    @property
    def mode(self) -> str:
        return settings.vt_scanning

    def _stamp_enforcement(self) -> None:
        """Remember when enforcement began: older indexed documents are not rescanned."""
        if self.mode == "enforce":
            self.store.set_meta("enforce_since", str(self.store.clock()), only_if_absent=True)

    # ── lifecycle ─────────────────────────────────────────────────────────────
    def register(self, key: str, pipeline: Any) -> None:
        self._stamp_enforcement()
        self.pipelines[key] = pipeline

    def start(self) -> None:
        if self.mode == "off" or self._task is not None:
            return
        self._wake = asyncio.Event()
        self._task = asyncio.create_task(self._run(), name="vt-scan-scheduler")
        log.info(
            "event=scan_mode mode=%s per_minute=%d per_day=%d credential_ready=%s",
            self.mode,
            settings.vt_per_minute,
            settings.vt_per_day,
            key_present(),
        )

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def wake(self) -> None:
        if self._wake is not None:
            self._wake.set()

    async def _run(self) -> None:
        assert self._wake is not None
        while True:
            try:
                delay = await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 -- the gate fails closed, the loop must not die
                log.exception("scan scheduler tick failed")
                delay = 30.0
            self._wake.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout=delay)

    # ── submission side ───────────────────────────────────────────────────────
    def enqueue(self, key: str, job_id: str, sha256: str, **fields: Any) -> None:
        # Backlog bounds are checked by the caller before the job is published.
        self.store.enqueue(key, job_id, sha256, monitor=self.mode == "monitor", **fields)
        self.wake()

    def require_admitted(self, key: str, job_id: str) -> None:
        """Defence in depth: in enforce mode nothing unadmitted reaches a parser."""
        if self.mode != "enforce":
            return
        row = self.store.row(key, job_id)
        if row is None or row["monitor"] or row["status"] not in ADMITTED:
            from .job_authority import JobCancelled

            raise JobCancelled("scan gate: not admitted")

    def dedupe_admits(self, sha256: str, kind: str, created_at: str | None) -> tuple[bool, Any]:
        """May already-indexed bytes short-circuit as COMPLETED? (enforce mode only)."""
        verdict = self.store.verdict(sha256)
        release = self.store.latest_release(sha256)
        if verdict and verdict.verdict == "malicious":
            if release and release["override_malicious"]:
                return True, None
            return False, verdict
        if release:
            return True, None
        if verdict and (
            verdict.verdict in {"clean", "suspicious"}
            or (verdict.verdict == "unknown" and kind in settings.vt_allowed_unknown)
        ):
            return True, None
        since = self.store.meta("enforce_since")
        if created_at and since:
            try:
                if datetime.fromisoformat(created_at).timestamp() < float(since):
                    return True, None
            except ValueError:
                pass
        return False, None

    # ── the scheduler ─────────────────────────────────────────────────────────
    async def tick(self) -> float:
        """One pass. Returns seconds until another pass is worthwhile."""
        now = self.store.clock()
        self.credential_ready = key_present()
        for row in self.store.overdue(now - settings.vt_max_wait_hours * 3600):
            self._fail(row, "scan_timeout: no verdict within the maximum wait")
        for pipeline in list(self.pipelines.values()):
            drain = getattr(pipeline, "drain_admitted", None)
            if drain is not None:
                drain()
        rows = self.store.pending(now)
        if not rows:
            return 30.0
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            groups.setdefault(row["sha256"], []).append(row)
        for sha256, members in groups.items():
            cached = self.store.verdict(sha256)
            if cached is not None:
                self.counters["cache_hit"] += 1
                self._resolve(sha256, members, cached)
                continue
            if not self.credential_ready:
                return 30.0
            if not self.store.quota_acquire(min(r["priority"] for r in members)):
                return self.store.next_window()
            try:
                verdict = await asyncio.to_thread(self.client.lookup, sha256)
            except CredentialError:
                self.store.record_status(401)
                self.credential_ready = False
                self.counters["error"] += 1
                log.error("event=vt_credential_refused")
                return 30.0
            except QuotaError:
                self.store.record_status(429)
                self.store.cooldown(60)
                self.counters["quota"] += 1
                log.warning("event=vt_quota_refused cooldown_seconds=60")
                return 60.0
            except TransientError as exc:
                self.store.record_status(503)
                self.counters["error"] += 1
                for row in members:
                    attempts = row["attempts"] + 1
                    if attempts >= settings.vt_max_retries:
                        self._fail(row, f"lookup_failed: {exc}")
                        continue
                    # Retry-backoff jitter, not a secret.
                    jitter = random.uniform(0.8, 1.2)  # noqa: S311
                    delay = min(1800.0, 30.0 * 2 ** row["attempts"]) * jitter
                    self.store.retry(row["workspace"], row["job_id"], delay, str(exc)[:200])
                continue
            self.store.record_status(200)
            verdict = self.store.store_verdict(sha256, verdict)
            self.counters[verdict.verdict] += 1
            log.info(
                "event=vt_lookup sha256_prefix=%s verdict=%s malicious=%d suspicious=%d engines=%d",
                sha256[:12],
                verdict.verdict,
                verdict.malicious,
                verdict.suspicious,
                verdict.engines,
            )
            self._resolve(sha256, members, verdict)
        return 1.0

    def _decide(self, row: dict[str, Any], verdict: Verdict) -> tuple[str, list[str], str | None]:
        """(status, flags, reason): status is an ADMITTED or PARKED value."""
        release = self.store.latest_release(row["sha256"])
        if verdict.verdict == "malicious":
            if release and release["override_malicious"]:
                return "released", ["override_malicious"], "curator override"
            return (
                "quarantined",
                [],
                f"virustotal: {verdict.malicious}/{verdict.engines} engines flag malicious",
            )
        if release:
            return "released", [], "curator release"
        if verdict.verdict == "clean":
            return "clean", [], None
        if verdict.verdict == "suspicious":
            return (
                "suspicious",
                ["suspicious"],
                (f"virustotal: {verdict.suspicious} engine(s) flag suspicious"),
            )
        if row["kind"] in settings.vt_allowed_unknown:
            return "unknown", ["unknown"], "unknown to VirusTotal; admitted text-like content"
        return "held", [], "unknown to VirusTotal; held for curator review"

    def _resolve(self, sha256: str, rows: list[dict[str, Any]], verdict: Verdict) -> None:
        for row in rows:
            status, flags, reason = self._decide(row, verdict)
            if row["job_id"].startswith("backfill:"):
                self._backfill(row, status, flags, reason, verdict)
                continue
            if row["monitor"]:
                would = {"quarantined": "would_block", "held": "would_hold"}.get(status)
                self.store.set_status(
                    row["workspace"],
                    row["job_id"],
                    status,
                    reason=reason,
                    flags=[*flags, "monitor", *([would] if would else [])],
                )
                if would:
                    log.warning(
                        "event=scan_%s sha256_prefix=%s workspace=%s job=%s reason=%s",
                        would,
                        sha256[:12],
                        row["workspace"],
                        row["job_id"],
                        reason,
                    )
                continue
            self.store.set_status(
                row["workspace"], row["job_id"], status, reason=reason, flags=flags
            )
            self._apply(row, status, reason)

    def _fail(self, row: dict[str, Any], reason: str) -> None:
        """Fail closed: a lookup that never succeeds holds the file."""
        if row["job_id"].startswith("backfill:") or row["monitor"]:
            self.store.set_status(
                row["workspace"], row["job_id"], "error", reason=reason[:200], flags=row["flags"]
            )
            return
        self.store.set_status(row["workspace"], row["job_id"], "held", reason=reason[:200])
        self._apply(row, "held", reason[:200])

    def _apply(self, row: dict[str, Any], status: str, reason: str | None) -> None:
        pipeline = self.pipelines.get(row["workspace"])
        if pipeline is None:
            # A private workspace not loaded yet applies the recorded outcome at start().
            return
        if status in PARKED:
            pipeline.scan_park(row["job_id"], status, reason or status, row["sha256"])
            log.warning(
                "event=scan_park state=%s sha256_prefix=%s workspace=%s job=%s reason=%s",
                status,
                row["sha256"][:12],
                row["workspace"],
                row["job_id"],
                reason,
            )
        else:
            pipeline.scan_admit(row["job_id"])

    def _backfill(
        self,
        row: dict[str, Any],
        status: str,
        flags: list[str],
        reason: str | None,
        verdict: Verdict,
    ) -> None:
        # Prefixed so legacy documents never enter the curator queue or the admitted set.
        self.store.set_status(
            row["workspace"], row["job_id"], f"backfill_{status}", reason=reason, flags=flags
        )
        if self.backfill_handler is not None:
            self.backfill_handler(row, status, verdict)

    # ── reporting ─────────────────────────────────────────────────────────────
    def info(self, key: str, job_id: str) -> dict[str, Any] | None:
        if self.mode == "off":
            return None
        row = self.store.row(key, job_id)
        if row is None:
            return None
        verdict = self.store.verdict(row["sha256"], fresh_only=False)
        position = eta = None
        if row["status"] == "pending":
            position = self.store.queue_position(row)
            eta = self.eta_seconds(position, row["priority"])
        return {
            "status": row["status"],
            "sha256": row["sha256"],
            "malicious": verdict.malicious if verdict else None,
            "suspicious": verdict.suspicious if verdict else None,
            "harmless": verdict.harmless if verdict else None,
            "undetected": verdict.undetected if verdict else None,
            "vt_last_analysis_date": verdict.last_analysis_date if verdict else None,
            "checked_at": _iso(verdict.checked_at) if verdict else None,
            "queue_position": position,
            "eta_seconds": eta,
            "reason": row["reason"],
            "flags": [*row["flags"], *(["monitor"] if row["monitor"] else [])],
        }

    def eta_seconds(self, position: int, priority: int) -> int:
        """Position over the per-minute rate, plus waiting for UTC midnight if the day is spent."""
        now = self.store.clock()
        used = self.store.usage(now)
        daily = settings.vt_per_day
        if priority != INTERACTIVE:
            daily = max(0, daily - settings.vt_interactive_reserve)
        remaining = max(0, daily - used["day"])
        seconds = math.ceil(position / max(1, settings.vt_per_minute)) * 60
        if remaining < position:
            seconds += int(_day_start(now) + 86400 - now)
        return int(seconds)

    def status(self) -> dict[str, Any]:
        now = self.store.clock()
        oldest = self.store.oldest_pending()
        used = self.store.usage(now)
        return {
            "mode": self.mode,
            "credential_ready": key_present(),
            "pending": self.store.pending_count(),
            "oldest_pending_seconds": int(now - oldest) if oldest else 0,
            "used": {k: used[k] for k in ("minute", "day", "month")},
            "limits": {
                "minute": settings.vt_per_minute,
                "day": settings.vt_per_day,
                "month": settings.vt_per_month,
                "interactive_reserve": settings.vt_interactive_reserve,
                "backfill_daily_budget": settings.vt_backfill_daily_budget,
            },
        }

    def metrics_lines(self) -> list[str]:
        now = self.store.clock()
        used = self.store.usage(now)
        oldest = self.store.oldest_pending()
        out = [
            "# HELP docling_vt_mode Malware hash gate mode (1 for the active mode).",
            "# TYPE docling_vt_mode gauge",
            *(
                f'docling_vt_mode{{mode="{m}"}} {int(self.mode == m)}'
                for m in ("off", "monitor", "enforce")
            ),
            "# HELP docling_vt_credential_ready 1 when the VirusTotal key file is readable.",
            "# TYPE docling_vt_credential_ready gauge",
            f"docling_vt_credential_ready {int(key_present())}",
            "# HELP docling_vt_lookups_total VirusTotal lookups by result since start.",
            "# TYPE docling_vt_lookups_total counter",
            *(f'docling_vt_lookups_total{{result="{r}"}} {self.counters[r]}' for r in RESULTS),
            "# HELP docling_vt_quota_used Lookups spent in the current window.",
            "# TYPE docling_vt_quota_used gauge",
            *(
                f'docling_vt_quota_used{{window="{w}"}} {used[w]}'
                for w in ("minute", "day", "month")
            ),
            "# HELP docling_vt_quota_limit Configured lookup limit per window.",
            "# TYPE docling_vt_quota_limit gauge",
            f'docling_vt_quota_limit{{window="minute"}} {settings.vt_per_minute}',
            f'docling_vt_quota_limit{{window="day"}} {settings.vt_per_day}',
            f'docling_vt_quota_limit{{window="month"}} {settings.vt_per_month}',
            "# HELP docling_vt_pending_jobs Jobs waiting for a lookup, by priority.",
            "# TYPE docling_vt_pending_jobs gauge",
        ]
        counts = self.store.counts_by("priority")
        for priority, name in (
            (INTERACTIVE, "interactive"),
            (FEED, "feed"),
            (BACKFILL, "backfill"),
        ):
            out.append(
                f'docling_vt_pending_jobs{{priority="{name}"}} '
                f"{counts.get(('pending', str(priority)), 0)}"
            )
        out += [
            "# HELP docling_vt_oldest_pending_seconds Age of the oldest job waiting for a lookup.",
            "# TYPE docling_vt_oldest_pending_seconds gauge",
            f"docling_vt_oldest_pending_seconds {int(now - oldest) if oldest else 0}",
            "# HELP docling_scan_parked_jobs Jobs parked for curator review, by state.",
            "# TYPE docling_scan_parked_jobs gauge",
        ]
        parked = Counter(row["status"] for row in self.store.parked())
        for state in ("held", "quarantined"):
            out.append(f'docling_scan_parked_jobs{{state="{state}"}} {parked[state]}')
        out += [
            "# HELP docling_scan_decisions_total Curator release/deny decisions, cumulative.",
            "# TYPE docling_scan_decisions_total counter",
        ]
        decisions = self.store.decision_counts()
        for decision in ("released", "denied"):
            for override in (0, 1):
                out.append(
                    f'docling_scan_decisions_total{{decision="{decision}",'
                    f'override="{"true" if override else "false"}"}} '
                    f"{decisions.get((decision, override), 0)}"
                )
        return out


# The process-wide service, created in the lifespan. Tests may install their own.
SERVICE: ScanService | None = None


def service() -> ScanService | None:
    return SERVICE
