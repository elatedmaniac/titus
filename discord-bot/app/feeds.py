"""Security feed polling for curator-owned background RAG ingestion."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from defusedxml import ElementTree as DefusedET

from .config import settings

log = logging.getLogger("discord-bot.feeds")


@dataclass(frozen=True)
class Source:
    key: str
    name: str
    url: str
    kind: str = "rss"  # rss | atom | msrc
    auto_ingest: bool = False  # into the RAG corpus
    enabled: bool = True
    scope: str = "public"
    owner: str = ""
    revisit_hours: int = 24
    version: int = 1


_SOURCE_KEY = re.compile(r"[a-z][a-z0-9_-]{1,31}\Z")
_SOURCE_KINDS = frozenset({"rss", "atom", "msrc"})


def validate_source(source: Source) -> Source:
    """Validate one control-plane row before it can become pollable policy."""
    target = urlsplit(source.url)
    if not _SOURCE_KEY.fullmatch(source.key):
        raise ValueError(f"invalid feed source key: {source.key!r}")
    if not source.name.strip() or len(source.name) > 100:
        raise ValueError(f"feed source {source.key!r} has an invalid name")
    if target.scheme != "https" or not target.hostname or target.username or target.password:
        raise ValueError(f"feed source {source.key!r} must use a direct HTTPS URL")
    if source.kind not in _SOURCE_KINDS:
        raise ValueError(f"feed source {source.key!r} has unsupported kind {source.kind!r}")
    if source.scope != "public":
        raise ValueError("only the public feed collection is implemented")
    if not 1 <= source.revisit_hours <= 720:
        raise ValueError("revisit_hours must be between 1 and 720")
    return source


_INITIAL_SOURCES = (
    Source(
        "msrc", "MSRC Patch Tuesday", "https://api.msrc.microsoft.com/cvrf/v3.0/updates", "msrc"
    ),
    Source(
        "mssecurity",
        "Microsoft Security",
        "https://www.microsoft.com/en-us/security/blog/feed/",
        auto_ingest=True,
    ),
    Source(
        "crowdstrike", "CrowdStrike", "https://www.crowdstrike.com/blog/feed/", auto_ingest=True
    ),
    Source(
        "projectzero",
        "Google Project Zero",
        "https://googleprojectzero.blogspot.com/feeds/posts/summary?max-results=25&alt=rss",
        auto_ingest=True,
    ),
    Source("volexity", "Volexity", "https://www.volexity.com/feed/", auto_ingest=True),
    Source("watchtowr", "watchTowr Labs", "https://labs.watchtowr.com/rss/", auto_ingest=True),
    Source("talos", "Cisco Talos", "https://blog.talosintelligence.com/rss/", auto_ingest=True),
    Source("unit42", "Unit 42", "https://unit42.paloaltonetworks.com/feed/", auto_ingest=True),
    Source("rapid7", "Rapid7", "https://www.rapid7.com/rss.xml", auto_ingest=True),
    Source("osssec", "oss-security", "https://seclists.org/rss/oss-sec.rss", auto_ingest=True),
    Source(
        "bleepingcomputer",
        "BleepingComputer",
        "https://www.bleepingcomputer.com/feed/",
        auto_ingest=True,
    ),
    Source(
        "trailofbits", "Trail of Bits", "https://blog.trailofbits.com/index.xml", auto_ingest=True
    ),
    Source(
        "portswigger",
        "PortSwigger Research",
        "https://portswigger.net/research/rss",
        auto_ingest=True,
    ),
    Source("sei", "SEI Blog", "https://www.sei.cmu.edu/blog/feeds/latest/rss/", auto_ingest=True),
)

# Feeds a publisher moved (old URL -> new), applied once to registries seeded with the old
# one. The new URL is the end of the old one's redirect chain, so items keep their links.
_MOVED_SOURCES = (("rapid7", "https://blog.rapid7.com/rss/", "https://www.rapid7.com/rss.xml"),)

# Control characters XML 1.0 forbids anywhere, even escaped. Feeds that carry whole posts
# paste code samples into the XML, and one stray vertical tab rejects every item. In UTF-8
# and single-byte encodings these bytes are only ever these characters, never part of one.
_XML_ILLEGAL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_UTF16_BOM = (b"\xff\xfe", b"\xfe\xff")

# A failed item waits before its next attempt, doubling from one poll interval to a week;
# it leaves the retry window with the feed's 30-day horizon. A refused or broken article
# then costs a handful of attempts, not one per poll.
_RETRY_CAP_SECONDS = 7 * 86400

_CVE = re.compile(r"CVE-\d{4}-\d{4,19}", re.IGNORECASE)
_TAG = re.compile(r"<[^>]+>")
_TRACKING_QUERY = re.compile(r"^(?:utm_[a-z0-9_]+|fbclid|gclid|mc_cid|mc_eid)$", re.I)


def _base_host(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def same_origin(source_url: str, link: str) -> bool:
    """An item may only be ingested from the feed's own site: its host, a subdomain of
    it, or a parent of it (blog.x.com -> x.com). Anything else is attributed to a source
    that did not publish it, and is refused."""
    feed, item = _base_host(source_url), _base_host(link)
    if not feed or not item:
        return False
    return item == feed or item.endswith("." + feed) or feed.endswith("." + item)


def canonical_link(url: str) -> str:
    """Stable feed identity: remove fragments and known campaign parameters."""
    target = urlsplit(url.strip())
    query = urlencode(
        [
            (key, value)
            for key, value in parse_qsl(target.query, keep_blank_values=True)
            if not _TRACKING_QUERY.fullmatch(key)
        ]
    )
    return urlunsplit((target.scheme.lower(), target.netloc.lower(), target.path, query, ""))


def _text(html: str, limit: int | None = None) -> str:
    value = _TAG.sub(" ", html or "").replace("&nbsp;", " ").split("\x00")[0].strip()
    return value if limit is None else value[:limit]


def _date(raw: str) -> str | None:
    """Normalize only dates with an explicit timezone; never invent one."""
    value = raw.strip()
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(UTC).isoformat()
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(UTC).isoformat()
    except ValueError:
        return None


def _connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS feed_meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sources (
            key         TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            url         TEXT NOT NULL UNIQUE,
            kind        TEXT NOT NULL CHECK(kind IN ('rss','atom','msrc')),
            auto_ingest INTEGER NOT NULL CHECK(auto_ingest IN (0,1)),
            enabled     INTEGER NOT NULL CHECK(enabled IN (0,1)),
            scope       TEXT NOT NULL CHECK(scope = 'public'),
            owner       TEXT NOT NULL,
            origin      TEXT NOT NULL CHECK(origin IN ('migration','discord')),
            created_by  TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            version     INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS source_audit (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source_key  TEXT NOT NULL,
            action      TEXT NOT NULL,
            actor       TEXT NOT NULL,
            at          TEXT NOT NULL,
            detail      TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS items (
            id          TEXT PRIMARY KEY,   -- sha256(link)[:16], so a repost is one row
            source      TEXT NOT NULL,
            title       TEXT NOT NULL,
            link        TEXT NOT NULL,
            published   TEXT,
            summary     TEXT,
            cves        TEXT,               -- comma separated, extracted from title+summary
            first_seen  TEXT NOT NULL,
            alerted     INTEGER NOT NULL DEFAULT 0,
            ingested    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS items_seen ON items(first_seen DESC);
        CREATE INDEX IF NOT EXISTS items_source ON items(source, first_seen DESC);
        CREATE TABLE IF NOT EXISTS polls (
            source TEXT PRIMARY KEY, at TEXT NOT NULL, ok INTEGER NOT NULL, detail TEXT
        );
        CREATE TABLE IF NOT EXISTS source_runtime (
            source TEXT PRIMARY KEY,
            etag TEXT,
            last_modified TEXT,
            consecutive_failures INTEGER NOT NULL DEFAULT 0,
            next_poll_at TEXT,
            last_success_at TEXT
        );
        CREATE TABLE IF NOT EXISTS fetches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            requested_at TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            final_url TEXT NOT NULL,
            etag TEXT,
            last_modified TEXT,
            body_sha256 TEXT NOT NULL,
            body BLOB,
            detail TEXT
        );
        CREATE INDEX IF NOT EXISTS fetches_source ON fetches(source,id DESC);
        CREATE TABLE IF NOT EXISTS item_revisions (
            article_id TEXT NOT NULL,
            doc_id TEXT NOT NULL,
            job_id TEXT,
            state TEXT NOT NULL CHECK(state IN ('queued','accepted','failed','quarantined','superseded')),
            first_seen_at TEXT NOT NULL,
            finished_at TEXT,
            error TEXT,
            PRIMARY KEY(article_id,doc_id)
        );
    """)
    # Forward-only local migration. A submission is persisted as soon as
    # Docling accepts it; completion is reconciled on later poll passes.
    columns = {row[1] for row in conn.execute("PRAGMA table_info(items)")}
    for name in ("ingest_job_id", "ingest_doc_id", "ingest_error"):
        if name not in columns:
            # A column name from the literal tuple on the line above; SQLite cannot bind an
            # identifier.
            # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query
            conn.execute(f"ALTER TABLE items ADD COLUMN {name} TEXT")
    item_columns = {row[1] for row in conn.execute("PRAGMA table_info(items)")}
    for name, sql_type in (
        ("updated", "TEXT"),
        ("published_at", "TEXT"),
        ("updated_at", "TEXT"),
        ("last_seen", "TEXT"),
        ("entry_hash", "TEXT"),
        ("last_checked_at", "TEXT"),
        ("next_check_at", "TEXT"),
        ("record_state", "TEXT NOT NULL DEFAULT 'discovered'"),
        ("attempt_key", "TEXT"),
        ("ingest_failures", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if name not in item_columns:
            # Column names and types from the literal tuple above; SQLite cannot bind an
            # identifier.
            # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query
            conn.execute(f"ALTER TABLE items ADD COLUMN {name} {sql_type}")
    source_columns = {row[1] for row in conn.execute("PRAGMA table_info(sources)")}
    if "revisit_hours" not in source_columns:
        conn.execute("ALTER TABLE sources ADD COLUMN revisit_hours INTEGER NOT NULL DEFAULT 24")
    revision_columns = {row[1] for row in conn.execute("PRAGMA table_info(item_revisions)")}
    if "purged_at" not in revision_columns:
        # A superseded revision is removed from the corpus; only the newest copy is kept.
        conn.execute("ALTER TABLE item_revisions ADD COLUMN purged_at TEXT")
    if conn.execute("SELECT 1 FROM feed_meta WHERE key='sources_v1'").fetchone() is None:
        now = datetime.now(UTC).isoformat()
        owner = settings.public_corpus_owner.strip().lower()
        for source in _INITIAL_SOURCES:
            validate_source(source)
            conn.execute(
                "INSERT OR IGNORE INTO sources "
                "(key,name,url,kind,auto_ingest,enabled,scope,owner,origin,created_by,created_at,version) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",
                (
                    source.key,
                    source.name,
                    source.url,
                    source.kind,
                    int(source.auto_ingest),
                    1,
                    "public",
                    owner,
                    "migration",
                    "migration:v1",
                    now,
                ),
            )
        conn.execute("INSERT INTO feed_meta VALUES ('sources_v1', ?)", (now,))
        conn.commit()
    if conn.execute("SELECT 1 FROM feed_meta WHERE key='sources_v2'").fetchone() is None:
        now = datetime.now(UTC).isoformat()
        for key, old, new in _MOVED_SOURCES:
            moved = conn.execute(
                "UPDATE sources SET url=?,version=version+1 WHERE key=? AND url=?", (new, key, old)
            ).rowcount
            if moved:
                # The old URL's validators say nothing about the new one; poll it promptly.
                conn.execute(
                    "UPDATE source_runtime SET etag=NULL,last_modified=NULL,next_poll_at=NULL "
                    "WHERE source=?",
                    (key,),
                )
                conn.execute(
                    "INSERT INTO source_audit(source_key,action,actor,at,detail) VALUES (?,?,?,?,?)",
                    (key, "move", "migration:v2", now, json.dumps({"from": old, "to": new})),
                )
        conn.execute("INSERT INTO feed_meta VALUES ('sources_v2', ?)", (now,))
        conn.commit()
    return conn


def sources(*, enabled_only: bool = True) -> tuple[Source, ...]:
    """Return the current SQLite registry; invalid state refuses the whole read."""
    with _connect() as conn:
        query = "SELECT key,name,url,kind,auto_ingest,enabled,scope,owner,revisit_hours,version FROM sources"
        if enabled_only:
            query += " WHERE enabled=1"
        rows = conn.execute(query + " ORDER BY key").fetchall()
    return tuple(
        validate_source(
            Source(
                row["key"],
                row["name"],
                row["url"],
                row["kind"],
                bool(row["auto_ingest"]),
                bool(row["enabled"]),
                row["scope"],
                row["owner"],
                row["revisit_hours"],
                row["version"],
            )
        )
        for row in rows
    )


def source_by_key(key: str) -> Source | None:
    return next((source for source in sources(enabled_only=False) if source.key == key), None)


def pollable(source: Source, *, ingest: bool = False) -> bool:
    """Re-read policy after awaits; an old Source object grants no permission."""
    current = source_by_key(source.key)
    return bool(current and current.enabled and (not ingest or current.auto_ingest))


def set_source_enabled(key: str, enabled: bool, *, actor: str, version: int) -> bool:
    """Audit an optimistic enable/remove transition; retain items and documents."""
    actor = actor.strip().lower()
    owner = settings.public_corpus_owner.strip().lower()
    if not owner or actor != owner:
        raise PermissionError("public corpus curator required")
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM sources WHERE key=?", (key,)).fetchone()
        if row is None:
            raise ValueError("unknown feed source")
        if row["scope"] != "public" or row["owner"] != owner:
            raise PermissionError("source ownership does not match the public curator")
        if row["version"] != version:
            raise ValueError("source changed; list the sources and try again")
        if bool(row["enabled"]) == enabled:
            return False
        conn.execute(
            "UPDATE sources SET enabled=?,version=version+1 WHERE key=? AND version=?",
            (int(enabled), key, version),
        )
        if enabled:
            # Restore promptly even if the last failure imposed a long backoff.
            conn.execute("UPDATE source_runtime SET next_poll_at=NULL WHERE source=?", (key,))
        conn.execute(
            "INSERT INTO source_audit(source_key,action,actor,at,detail) VALUES (?,?,?,?,?)",
            (
                key,
                "enable" if enabled else "remove",
                actor,
                datetime.now(UTC).isoformat(),
                json.dumps(
                    {
                        "from_enabled": bool(row["enabled"]),
                        "to_enabled": enabled,
                        "from_version": version,
                        "to_version": version + 1,
                        "url": row["url"],
                        "auto_ingest": bool(row["auto_ingest"]),
                    }
                ),
            ),
        )
    return True


def add_source(source: Source, *, actor: str) -> None:
    """Admit a validated public source as the verified corpus curator."""
    source = validate_source(source)
    actor = actor.strip().lower()
    owner = settings.public_corpus_owner.strip().lower()
    if not owner or actor != owner:
        raise PermissionError("public corpus curator required")
    now = datetime.now(UTC).isoformat()
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO sources "
                "(key,name,url,kind,auto_ingest,enabled,scope,owner,origin,created_by,created_at,version,revisit_hours) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)",
                (
                    source.key,
                    source.name.strip(),
                    canonical_link(source.url),
                    source.kind,
                    int(source.auto_ingest),
                    1,
                    "public",
                    owner,
                    "discord",
                    actor,
                    now,
                    source.revisit_hours,
                ),
            )
            conn.execute(
                "INSERT INTO source_audit(source_key,action,actor,at,detail) VALUES (?,?,?,?,?)",
                (
                    source.key,
                    "add",
                    actor,
                    now,
                    f"kind={source.kind} auto_ingest={str(source.auto_ingest).lower()} "
                    f"revisit_hours={source.revisit_hours}",
                ),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("that feed key or URL is already registered") from exc


def _parse_feed(body: bytes, source: Source) -> list[dict[str, Any]]:
    """RSS or Atom into a common shape. Never raises on a malformed entry."""
    if not body.startswith(_UTF16_BOM):
        body, dropped = _XML_ILLEGAL.subn(b"", body)
        if dropped:
            log.info(
                "feed source=%s: dropped %d control character(s) XML forbids", source.key, dropped
            )
    root = DefusedET.fromstring(body)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    out: list[dict[str, Any]] = []

    def pick(node: Any, *names: str) -> str:
        for n in names:
            el = node.find(n) if not n.startswith("a:") else node.find(n, ns)
            if el is None and ":" not in n:
                el = next(
                    (child for child in node if child.tag.rsplit("}", 1)[-1] == n),
                    None,
                )
            if el is not None:
                text = "".join(el.itertext()).strip()
                if text:
                    return text
                # Atom <link href="..."/> carries no text.
                if el.get("href"):
                    return el.get("href", "")
        return ""

    nodes = root.findall(".//item") or root.findall(".//a:entry", ns)
    for node in nodes:
        link = pick(node, "link", "a:link").strip()
        title = _text(pick(node, "title", "a:title"), 300)
        if not link or not title:
            continue
        summary = _text(
            pick(node, "encoded", "description", "summary", "a:summary", "content", "a:content"),
        )
        published = pick(node, "pubDate", "published", "a:published").strip()
        updated = pick(node, "updated", "a:updated").strip()
        out.append(
            {
                "title": title,
                "link": link,
                "published": published,
                "updated": updated,
                "published_at": _date(published),
                "updated_at": _date(updated),
                "summary": summary,
            }
        )
    return out


def _parse_msrc(payload: dict) -> list[dict[str, Any]]:
    """MSRC's release index. Each entry is a monthly Patch Tuesday document."""
    out = []
    for v in (payload.get("value") or [])[:12]:
        doc_id = v.get("ID", "")
        out.append(
            {
                "title": f"MSRC security update {doc_id}",
                "link": v.get("CvrfUrl")
                or v.get("DocumentUrl")
                or f"https://msrc.microsoft.com/{doc_id}",
                "published": v.get("InitialReleaseDate", ""),
                "updated": v.get("CurrentReleaseDate", ""),
                "published_at": _date(v.get("InitialReleaseDate", "")),
                "updated_at": _date(v.get("CurrentReleaseDate", "")),
                "summary": f"Microsoft security update release {doc_id}. "
                f"Current release date {v.get('CurrentReleaseDate', '?')}.",
            }
        )
    return out


def is_high_signal(item: dict[str, Any]) -> str | None:
    """The alert bar. Returns a reason, or None to stay silent."""
    haystack = f"{item.get('title', '')} {item.get('summary', '')}".lower()
    watch = [w.strip().lower() for w in settings.feed_alert_keywords.split(",") if w.strip()]
    for word in watch:
        if word in haystack:
            return f"matches watch term {word!r}"
    if item.get("cves"):
        n = len(item["cves"].split(","))
        # A post naming several CVEs is usually a coordinated disclosure or a
        # patch release, not commentary.
        if n >= 3:
            return f"names {n} CVEs"
    for phrase in (
        "actively exploited",
        "exploited in the wild",
        "zero-day",
        "0-day",
        "emergency patch",
        "out-of-band",
    ):
        if phrase in haystack:
            return f"says {phrase!r}"
    return None


async def poll_once(
    source: Source,
    fetcher: Callable[[Source, str | None, str | None], Awaitable[dict[str, Any]]],
) -> tuple[int, list[dict]]:
    """Fetch one source. Returns (new_count, items_worth_alerting_on).

    `fetcher` does the request (the bot's goes through docling's guarded fetch, which refuses
    private addresses and checks each redirect). There is no direct fetch here: a feed URL
    is a remote party's, and so is wherever it redirects."""
    if not pollable(source):
        return 0, []
    runtime = None
    try:
        with _connect() as conn:
            runtime = conn.execute(
                "SELECT * FROM source_runtime WHERE source=?", (source.key,)
            ).fetchone()
        if (
            runtime
            and runtime["next_poll_at"]
            and runtime["next_poll_at"] > datetime.now(UTC).isoformat()
        ):
            return 0, []
        etag = runtime["etag"] if runtime else None
        modified = runtime["last_modified"] if runtime else None
        requested_at = datetime.now(UTC).isoformat()
        fetched = await fetcher(source, etag, modified)
        status_code = int(fetched["status_code"])
        body = fetched.get("body", b"")
        final_url = fetched["final_url"]
        fetched_at = fetched["fetched_at"]
        response_etag = fetched.get("etag") or etag
        response_modified = fetched.get("last_modified") or modified
        body_sha256 = fetched["body_sha256"]
        if not pollable(source):
            return 0, []
        if status_code == 304:
            with _connect() as conn:
                _record_fetch(
                    conn,
                    source.key,
                    requested_at,
                    fetched_at,
                    status_code,
                    final_url,
                    response_etag,
                    response_modified,
                    body_sha256,
                    None,
                    "not modified",
                )
                _poll_success(conn, source.key, fetched_at, response_etag, response_modified)
                conn.execute(
                    "INSERT OR REPLACE INTO polls VALUES (?,?,?,?)",
                    (source.key, fetched_at, 1, "304 not modified"),
                )
            return 0, []
        raw = _parse_msrc(json.loads(body)) if source.kind == "msrc" else _parse_feed(body, source)
    except Exception as exc:  # noqa: BLE001
        log.warning("feed poll failed source=%s %s: %s", source.key, exc.__class__.__name__, exc)
        with _connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO polls VALUES (?,?,?,?)",
                (
                    source.key,
                    datetime.now(UTC).isoformat(),
                    0,
                    f"{exc.__class__.__name__}: {exc}"[:200],
                ),
            )
            failures = (runtime["consecutive_failures"] if runtime else 0) + 1
            delay = min(24 * 3600, settings.feed_poll_seconds * (2 ** min(failures, 5)))
            next_poll = datetime.fromtimestamp(time.time() + delay, UTC).isoformat()
            conn.execute(
                "INSERT INTO source_runtime(source,consecutive_failures,next_poll_at) VALUES (?,?,?) "
                "ON CONFLICT(source) DO UPDATE SET consecutive_failures=excluded.consecutive_failures,next_poll_at=excluded.next_poll_at",
                (source.key, failures, next_poll),
            )
        return 0, []

    now = datetime.now(UTC).isoformat()
    fresh: list[dict] = []
    with _connect() as conn:
        _record_fetch(
            conn,
            source.key,
            requested_at,
            fetched_at,
            status_code,
            final_url,
            response_etag,
            response_modified,
            body_sha256,
            body,
            f"{len(raw)} parsed entries",
        )
        _poll_success(conn, source.key, fetched_at, response_etag, response_modified)
        for item in raw:
            item["link"] = canonical_link(item["link"])
            item["cves"] = ",".join(
                sorted({m.upper() for m in _CVE.findall(f"{item['title']} {item['summary']}")})
            )
            iid = hashlib.sha256(item["link"].encode()).hexdigest()[:16]
            entry_hash = hashlib.sha256(
                json.dumps(item, sort_keys=True, ensure_ascii=False).encode()
            ).hexdigest()
            existing = conn.execute("SELECT entry_hash FROM items WHERE id=?", (iid,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE items SET title=?,published=?,updated=?,published_at=?,updated_at=?,summary=?,cves=?,last_seen=?,entry_hash=? WHERE id=?",
                    (
                        item["title"],
                        item["published"],
                        item["updated"],
                        item["published_at"],
                        item["updated_at"],
                        item["summary"],
                        item["cves"],
                        now,
                        entry_hash,
                        iid,
                    ),
                )
                continue
            conn.execute(
                "INSERT INTO items (id,source,title,link,published,updated,published_at,updated_at,summary,cves,first_seen,last_seen,entry_hash,attempt_key)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    iid,
                    source.key,
                    item["title"],
                    item["link"],
                    item["published"],
                    item["updated"],
                    item["published_at"],
                    item["updated_at"],
                    item["summary"],
                    item["cves"],
                    now,
                    now,
                    entry_hash,
                    entry_hash,
                ),
            )
            item["id"], item["source"] = iid, source.key
            fresh.append(item)
        conn.execute(
            "INSERT OR REPLACE INTO polls VALUES (?,?,?,?)",
            (source.key, now, 1, f"{len(raw)} items, {len(fresh)} new"),
        )
    return len(fresh), [i for i in fresh if is_high_signal(i)]


def _record_fetch(
    conn: sqlite3.Connection,
    source: str,
    requested_at: str,
    fetched_at: str,
    status_code: int,
    final_url: str,
    etag: str | None,
    last_modified: str | None,
    body_sha256: str,
    body: bytes | None,
    detail: str,
) -> None:
    conn.execute(
        "INSERT INTO fetches(source,requested_at,fetched_at,status_code,final_url,etag,last_modified,body_sha256,body,detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            source,
            requested_at,
            fetched_at,
            status_code,
            final_url,
            etag,
            last_modified,
            body_sha256,
            body,
            detail,
        ),
    )
    conn.execute(
        "DELETE FROM fetches WHERE source=? AND id NOT IN (SELECT id FROM fetches WHERE source=? ORDER BY id DESC LIMIT 20)",
        (source, source),
    )


def _poll_success(
    conn: sqlite3.Connection,
    source: str,
    at: str,
    etag: str | None,
    last_modified: str | None,
) -> None:
    next_poll = datetime.fromtimestamp(time.time() + settings.feed_poll_seconds, UTC).isoformat()
    conn.execute(
        "INSERT INTO source_runtime(source,etag,last_modified,consecutive_failures,next_poll_at,last_success_at) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(source) DO UPDATE SET etag=excluded.etag,last_modified=excluded.last_modified,consecutive_failures=0,next_poll_at=excluded.next_poll_at,last_success_at=excluded.last_success_at",
        (source, etag, last_modified, 0, next_poll, at),
    )


def preview(body: bytes, source: Source) -> list[dict[str, Any]]:
    """Parse the bounded candidate body Docling fetched through its SSRF guard."""
    validate_source(source)
    parsed = _parse_feed(body, source)
    if not parsed:
        raise ValueError("feed contains no usable titled links")
    return parsed


def recent(
    source: str = "", since_hours: int = 168, query: str = "", limit: int = 25
) -> list[sqlite3.Row]:
    sql = ["SELECT * FROM items WHERE first_seen >= ?"]
    cutoff = datetime.fromtimestamp(time.time() - since_hours * 3600, UTC).isoformat()
    args: list[Any] = [cutoff]
    if source:
        sql.append("AND source = ?")
        args.append(source)
    if query:
        sql.append("AND (title LIKE ? OR summary LIKE ? OR cves LIKE ?)")
        args += [f"%{query}%"] * 3
    sql.append("ORDER BY first_seen DESC LIMIT ?")
    args.append(max(1, min(int(limit), 100)))
    with _connect() as conn:
        now = datetime.now(UTC).isoformat()
        conn.execute(
            "UPDATE items SET ingested=0,ingest_job_id=NULL,attempt_key=lower(hex(randomblob(16))) "
            "WHERE source=? AND ingested=1 "
            "AND next_check_at IS NOT NULL AND next_check_at<=?",
            (source, now),
        )
        return conn.execute(" ".join(sql), args).fetchall()


def poll_status() -> list[sqlite3.Row]:
    with _connect() as conn:
        return conn.execute("SELECT * FROM polls ORDER BY source").fetchall()


def status(source: str = "", recent_limit: int = 0) -> dict[str, Any]:
    """Current control-plane state for the read-only model tool."""
    known = sources(enabled_only=False)
    if source and source not in {item.key for item in known}:
        raise ValueError(f"unknown feed source {source!r}")
    with _connect() as conn:
        source_rows = conn.execute(
            """
            SELECT s.key,s.name,s.url,s.kind,s.auto_ingest,s.enabled,s.scope,s.revisit_hours,
                   p.at AS poll_at,p.ok AS poll_ok,p.detail AS poll_detail,
                   SUM(CASE WHEN i.ingested=1 THEN 1 ELSE 0 END) AS completed,
                   SUM(CASE WHEN i.ingested=0 AND i.ingest_job_id IS NOT NULL THEN 1 ELSE 0 END) AS submitted,
                   SUM(CASE WHEN i.ingested=0 AND i.ingest_job_id IS NULL AND i.ingest_error IS NOT NULL THEN 1 ELSE 0 END) AS failed,
                   SUM(CASE WHEN i.ingested=0 AND i.ingest_job_id IS NULL AND i.ingest_error IS NULL THEN 1 ELSE 0 END) AS discovered
              FROM sources s
              LEFT JOIN polls p ON p.source=s.key
              LEFT JOIN items i ON i.source=s.key
             WHERE (?='' OR s.key=?)
             GROUP BY s.key
             ORDER BY s.key
            """,
            (source, source),
        ).fetchall()
        recent_rows = []
        if recent_limit:
            recent_rows = conn.execute(
                "SELECT source,title,link,published,first_seen FROM items "
                "WHERE (?='' OR source=?) ORDER BY first_seen DESC LIMIT ?",
                (source, source, max(1, min(int(recent_limit), 10))),
            ).fetchall()
    return {
        "sources": [dict(row) for row in source_rows],
        "recent": [dict(row) for row in recent_rows],
    }


def mark(ids: list[str], column: str) -> None:
    if column not in ("alerted", "ingested"):  # never interpolate a caller's column
        raise ValueError(column)
    with _connect() as conn:
        if column == "ingested":
            now = datetime.now(UTC)
            for item_id in ids:
                row = conn.execute(
                    "SELECT COALESCE(s.revisit_hours,24) FROM items i "
                    "LEFT JOIN sources s ON s.key=i.source WHERE i.id=?",
                    (item_id,),
                ).fetchone()
                revisit_hours = row[0] if row else 24
                next_check = datetime.fromtimestamp(
                    now.timestamp() + revisit_hours * 3600, UTC
                ).isoformat()
                conn.execute(
                    "UPDATE items SET ingested=1,record_state='accepted',ingest_failures=0,"
                    "last_checked_at=?,next_check_at=? WHERE id=?",
                    (now.isoformat(), next_check, item_id),
                )
            conn.executemany(
                "UPDATE item_revisions SET state='superseded',finished_at=? "
                "WHERE article_id=(SELECT source || ':' || id FROM items WHERE id=?) AND state='accepted' "
                "AND doc_id<>(SELECT ingest_doc_id FROM items WHERE id=?)",
                [(now.isoformat(), i, i) for i in ids],
            )
            conn.executemany(
                "UPDATE item_revisions SET state='accepted',finished_at=? "
                "WHERE article_id=(SELECT source || ':' || id FROM items WHERE id=?) "
                "AND doc_id=(SELECT ingest_doc_id FROM items WHERE id=?)",
                [(now.isoformat(), i, i) for i in ids],
            )
        else:
            # column passed the two-name allowlist at the top of this function; ids are bound.
            sql = f"UPDATE items SET {column}=1 WHERE id=?"  # noqa: S608
            conn.executemany(sql, [(i,) for i in ids])


def mark_submitted(item_id: str, job_id: str, doc_id: str) -> None:
    """Persist acceptance before waiting; slow parsing must not resubmit a URL."""
    with _connect() as conn:
        conn.execute(
            "UPDATE items SET ingest_job_id=?, ingest_doc_id=?, ingest_error=NULL,last_checked_at=? WHERE id=?",
            (job_id, doc_id, datetime.now(UTC).isoformat(), item_id),
        )
        row = conn.execute("SELECT source FROM items WHERE id=?", (item_id,)).fetchone()
        if row:
            conn.execute(
                "INSERT INTO item_revisions(article_id,doc_id,job_id,state,first_seen_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(article_id,doc_id) DO UPDATE SET job_id=excluded.job_id,state='queued',error=NULL",
                (
                    f"{row['source']}:{item_id}",
                    doc_id,
                    job_id,
                    "queued",
                    datetime.now(UTC).isoformat(),
                ),
            )


def version_of(source_key: str, item_id: str) -> int:
    """The document version a new submission of this article gets: 0 first, then +1 per revision."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT count(*) FROM item_revisions WHERE article_id=? "
            "AND state IN ('queued','accepted','superseded')",
            (f"{source_key}:{item_id}",),
        ).fetchone()
    return int(row[0]) if row else 0


def superseded_unpurged(item_ids: list[str]) -> list[tuple[str, str]]:
    """(article_id, doc_id) of older revisions still in the corpus for these items."""
    if not item_ids:
        return []
    marks = ",".join("?" * len(item_ids))
    with _connect() as conn:
        # Only `marks` is interpolated: a run of ? placeholders, one per bound id.
        rows = conn.execute(
            "SELECT r.article_id, r.doc_id FROM item_revisions r JOIN items i "  # noqa: S608
            "ON r.article_id = i.source || ':' || i.id "
            f"WHERE r.state='superseded' AND r.purged_at IS NULL AND i.id IN ({marks})",
            item_ids,
        ).fetchall()
    return [(r["article_id"], r["doc_id"]) for r in rows]


def mark_purged(article_id: str, doc_id: str) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE item_revisions SET purged_at=? WHERE article_id=? AND doc_id=?",
            (datetime.now(UTC).isoformat(), article_id, doc_id),
        )


def retry_due(row: Any, now: str | None = None) -> bool:
    """Whether an item without a live submission may be submitted now: never tried, or its
    last failure's backoff has run out."""
    keys = row.keys()
    error = row["ingest_error"] if "ingest_error" in keys else None
    after = row["next_check_at"] if "next_check_at" in keys else None
    return not error or not after or after <= (now or datetime.now(UTC).isoformat())


def mark_failed(item_id: str, detail: str) -> None:
    """Release a failed submission so a later bounded pass may retry it, after a backoff
    that doubles with each consecutive failure (`retry_due`)."""
    with _connect() as conn:
        state = "quarantined" if "quarantined:" in detail.lower() else "failed"
        row = conn.execute(
            "SELECT source,ingest_doc_id,ingest_job_id,ingest_failures FROM items WHERE id=?",
            (item_id,),
        ).fetchone()
        failures = (row["ingest_failures"] if row else 0) + 1
        delay = min(_RETRY_CAP_SECONDS, settings.feed_poll_seconds * 2 ** min(failures - 1, 20))
        retry_at = datetime.fromtimestamp(time.time() + delay, UTC).isoformat()
        if row and row["ingest_doc_id"] and row["ingest_job_id"]:
            conn.execute(
                "UPDATE item_revisions SET state=?,finished_at=?,error=? WHERE article_id=? AND doc_id=?",
                (
                    state,
                    datetime.now(UTC).isoformat(),
                    detail[:500],
                    f"{row['source']}:{item_id}",
                    row["ingest_doc_id"],
                ),
            )
        conn.execute(
            "UPDATE items SET ingest_job_id=NULL, ingest_error=?,record_state=?,"
            "ingest_failures=?,next_check_at=?,"
            "attempt_key=lower(hex(randomblob(16))) WHERE id=?",
            (detail[:500], state, failures, retry_at, item_id),
        )
