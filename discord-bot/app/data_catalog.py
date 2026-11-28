"""SQLite source policy and thread asset receipts; no file bytes or secrets."""

from contextlib import contextmanager
from datetime import UTC, datetime
import json
from pathlib import Path
import re
import sqlite3
import uuid

from .config import settings
from . import principals, source_specs

PROVIDERS = {
    "nasa": "NASA GISTEMP global temperature observations",
    "huggingface": "Hugging Face datasets",
    "kaggle": "Kaggle datasets",
    "naturalearth": "Natural Earth regional geography",
    "geofabrik": "Geofabrik OpenStreetMap regions",
}
PROVIDERS.update({spec.id: spec.title for spec in source_specs.load().values()})


def now():
    return datetime.now(UTC).isoformat()


def owner(actor):
    return actor == settings.public_corpus_owner.strip().lower() and principals.is_at_least(
        actor, "admin"
    )


@contextmanager
def connect():
    path = Path(settings.feed_db_path).with_name("data-catalog.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS providers(key TEXT PRIMARY KEY, enabled INTEGER NOT NULL, version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS proposals(id TEXT PRIMARY KEY, actor TEXT NOT NULL, name TEXT NOT NULL, website TEXT NOT NULL, reason TEXT NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY, session TEXT NOT NULL, actor TEXT NOT NULL,
          provider TEXT NOT NULL, reference TEXT NOT NULL, filename TEXT NOT NULL, state TEXT NOT NULL,
          created TEXT NOT NULL, receipt TEXT NOT NULL DEFAULT '{}');
        CREATE INDEX IF NOT EXISTS assets_session ON assets(session,created);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL,
          action TEXT NOT NULL, subject TEXT NOT NULL);
        """)
        with db:
            db.executemany(
                "INSERT OR IGNORE INTO providers VALUES (?,1,1)", [(key,) for key in PROVIDERS]
            )
        yield db
    finally:
        db.close()


def audit(db, actor, action, subject):
    db.execute(
        "INSERT INTO audit(at,actor,action,subject) VALUES (?,?,?,?)",
        (now(), actor, action, subject),
    )


def policy(provider):
    if provider not in PROVIDERS:
        raise ValueError(
            "Unknown provider; use /data sources. New sources need a reviewed spec (sources/*.yaml) or adapter code."
        )
    with connect() as db:
        row = db.execute("SELECT * FROM providers WHERE key=?", (provider,)).fetchone()
    if not row["enabled"]:
        raise ValueError("This provider is disabled by the owner.")
    return row["version"]


def providers():
    with connect() as db:
        return [dict(r) for r in db.execute("SELECT * FROM providers ORDER BY key")]


def enable(provider, enabled, actor, version):
    if not owner(actor):
        raise PermissionError(
            "Only the configured owner with current admin tier may change source policy."
        )
    if provider not in PROVIDERS:
        raise ValueError("No reviewed adapter is installed for that provider.")
    with connect() as db, db:
        changed = db.execute(
            "UPDATE providers SET enabled=?,version=version+1 WHERE key=? AND version=?",
            (int(enabled), provider, version),
        ).rowcount
        if not changed:
            raise ValueError("Source policy changed; refresh /source list and retry.")
        audit(db, actor, "source_enable" if enabled else "source_disable", provider)


def propose(name, website, reason, actor):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,39}", name):
        raise ValueError("Use a short lowercase provider name (letters, numbers, hyphens).")
    if not website.startswith("https://") or len(website) > 500 or len(reason) > 1000:
        raise ValueError("Provide an HTTPS website and a reason up to 1000 characters.")
    ident = uuid.uuid4().hex[:12]
    with connect() as db, db:
        if db.execute("SELECT count(*) FROM proposals WHERE actor=?", (actor,)).fetchone()[0] >= 50:
            raise ValueError("Proposal limit reached; ask the owner to review existing requests.")
        db.execute(
            "INSERT INTO proposals VALUES (?,?,?,?,?,?)",
            (ident, actor, name, website, reason, now()),
        )
        audit(db, actor, "source_propose", ident)
    return ident


def proposals(actor):
    if not owner(actor):
        raise PermissionError("Only the source owner can review proposals.")
    with connect() as db:
        return [
            dict(r) for r in db.execute("SELECT * FROM proposals ORDER BY created DESC LIMIT 20")
        ]


def create_asset(session, actor, provider, reference, filename, ident=None):
    ident = ident or uuid.uuid4().hex[:16]
    with connect() as db, db:
        if (
            db.execute(
                "SELECT count(*) FROM assets WHERE session=? AND state!='removed'", (session,)
            ).fetchone()[0]
            >= 100
        ):
            raise ValueError("Session asset limit reached; remove unused assets first.")
        db.execute(
            "INSERT INTO assets(id,session,actor,provider,reference,filename,state,created) VALUES (?,?,?,?,?,?,?,?)",
            (ident, session, actor, provider, reference, filename, "downloading", now()),
        )
        audit(db, actor, "asset_add", ident)
    return ident


def finish(ident, session, state, receipt, *, actor="system"):
    if state not in {"ready", "failed", "removed"}:
        raise ValueError("Invalid asset state")
    with connect() as db, db:
        db.execute(
            "UPDATE assets SET state=?,receipt=? WHERE id=? AND session=?",
            (state, json.dumps(receipt), ident, session),
        )
        audit(db, actor, "asset_" + state, ident)


def assets(session):
    with connect() as db:
        return [
            dict(r)
            for r in db.execute(
                "SELECT * FROM assets WHERE session=? AND state!='removed' ORDER BY created DESC LIMIT 100",
                (session,),
            )
        ]


def asset(session, ident, *, ready_only=True):
    with connect() as db:
        row = db.execute(
            "SELECT * FROM assets WHERE session=? AND id=? AND state!='removed' AND (?=0 OR state='ready')",
            (session, ident, int(ready_only)),
        ).fetchone()
    if not row:
        raise ValueError("No ready asset with that ID in this thread; use /data list.")
    return dict(row)
