"""SQLite registry for documents and jobs, plus on-disk artifacts."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import threading
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from .config import settings

_SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id          TEXT PRIMARY KEY,
    filename        TEXT NOT NULL,
    title           TEXT,
    source          TEXT,
    content_type    TEXT,
    num_pages       INTEGER,
    num_chunks      INTEGER NOT NULL DEFAULT 0,
    byte_size       INTEGER NOT NULL DEFAULT 0,
    ingest_run      TEXT,
    embedding_model TEXT,
    metadata        TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id         TEXT PRIMARY KEY,
    doc_id         TEXT NOT NULL,
    state          TEXT NOT NULL,
    filename       TEXT,
    detail         TEXT,
    error          TEXT,
    chunks_indexed INTEGER,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    finished_at    TEXT
);

CREATE TABLE IF NOT EXISTS job_authorizations (
    job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
    manifest TEXT NOT NULL,
    cancelled_by TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS quarantines (
    raw_sha256 TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_path TEXT NOT NULL,
    metadata TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency (
    request_key TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_doc     ON jobs(doc_id);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_docs_created ON documents(created_at DESC);
"""


# States no ingest worker holds: the malware gate's wait and its two parked outcomes.
_NOT_WORKER_OWNED = frozenset({"scanning", "held", "quarantined"})


def _now() -> str:
    return datetime.now(UTC).isoformat()


# SQL parameters bind values, never identifiers. Keep writable columns explicit
# at the registry boundary, including when a caller expands a dictionary here.
_DOCUMENT_FIELDS = frozenset(
    {
        "filename",
        "title",
        "source",
        "content_type",
        "num_pages",
        "num_chunks",
        "byte_size",
        "ingest_run",
        "embedding_model",
        "metadata",
    }
)
_JOB_FIELDS = frozenset(
    {
        "state",
        "filename",
        "detail",
        "error",
        "chunks_indexed",
        "finished_at",
    }
)


def _validate_fields(fields: dict[str, Any], allowed: frozenset[str]) -> None:
    if fields.keys() - allowed:
        raise ValueError("unsupported registry field")


# One path segment and nothing else: no separators, never "." or "..". Ids are
# content hashes in practice, but every artifact path is built from this value.
DOC_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def segment(doc_id: str) -> str:
    """`doc_id` if it can only name a child of an artifact directory, else ValueError."""
    if not isinstance(doc_id, str) or not DOC_ID.fullmatch(doc_id):
        raise ValueError(f"invalid document id {doc_id!r}")
    return doc_id


class Registry:
    def __init__(self, root=None) -> None:
        self.root = root if root is not None else settings.data_dir
        self.originals = self.root / "originals"
        self.parsed = self.root / "parsed"
        self.evidence = self.root / "evidence"
        for directory in (self.root, self.originals, self.parsed, self.evidence):
            directory.mkdir(parents=True, exist_ok=True)

        # check_same_thread=False because ingest workers run in a thread pool.
        self._conn = sqlite3.connect(self.root / "registry.db", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._lock = threading.RLock()

    # ── documents ────────────────────────────────────────────────────────────

    def upsert_document(self, doc_id: str, **fields: Any) -> None:
        _validate_fields(fields, _DOCUMENT_FIELDS)
        payload = dict(fields)
        if "metadata" in payload:
            payload["metadata"] = json.dumps(payload["metadata"])

        now = _now()
        columns = ["doc_id", *payload.keys(), "created_at", "updated_at"]
        values = [doc_id, *payload.values(), now, now]
        # created_at is preserved on conflict; only updated_at moves forward.
        updates = ", ".join(f"{k}=excluded.{k}" for k in [*payload.keys(), "updated_at"])

        with self._lock:
            # Column names are fixed here or passed _validate_fields(_DOCUMENT_FIELDS) above;
            # every value is a ? placeholder.
            self._conn.execute(
                f"INSERT INTO documents ({', '.join(columns)}) "  # noqa: S608
                f"VALUES ({', '.join('?' * len(values))}) "
                f"ON CONFLICT(doc_id) DO UPDATE SET {updates}",
                values,
            )
            self._conn.commit()

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM documents WHERE doc_id=?", (doc_id,)).fetchone()
        return _row_to_document(row) if row else None

    def list_documents(self, limit: int, offset: int) -> tuple[int, list[dict[str, Any]]]:
        total = self._conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        rows = self._conn.execute(
            "SELECT * FROM documents ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return total, [_row_to_document(r) for r in rows]

    def delete_document(self, doc_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM documents WHERE doc_id=?", (doc_id,))
            self._conn.commit()

    # ── jobs ─────────────────────────────────────────────────────────────────

    def create_job(self, job_id: str, doc_id: str, state: str, filename: str | None) -> None:
        now = _now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO jobs (job_id, doc_id, state, filename, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (job_id, doc_id, state, filename, now, now),
            )
            self._conn.commit()

    def update_job(self, job_id: str, **fields: Any) -> None:
        _validate_fields(fields, _JOB_FIELDS)
        fields["updated_at"] = _now()
        assignments = ", ".join(f"{k}=?" for k in fields)
        with self._lock:
            # Column names passed _validate_fields(_JOB_FIELDS) above; values are bound.
            self._conn.execute(
                f"UPDATE jobs SET {assignments} WHERE job_id=?",  # noqa: S608
                [*fields.values(), job_id],
            )
            self._conn.commit()

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def accept_job(self, job_id, doc_id, filename, manifest):
        """Atomic queue admission; the manifest is never updated by workers."""
        now = _now()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO jobs(job_id,doc_id,state,filename,created_at,updated_at) VALUES (?,?,'queued',?,?,?)",
                (job_id, doc_id, filename, now, now),
            )
            self._conn.execute(
                "INSERT INTO job_authorizations(job_id,manifest) VALUES (?,?)",
                (job_id, json.dumps(manifest, sort_keys=True)),
            )

    def job_authorization(self, job_id):
        with self._lock:
            row = self._conn.execute(
                "SELECT manifest,cancelled_by,attempts FROM job_authorizations WHERE job_id=?",
                (job_id,),
            ).fetchone()
        return {**dict(row), "manifest": json.loads(row["manifest"])} if row else None

    def cancel_job(self, job_id, actor):
        with self._lock, self._conn:
            job = self.get_job(job_id)
            if not job or job["state"] in {"completed", "failed", "cancelled"}:
                return False
            self._conn.execute(
                "UPDATE job_authorizations SET cancelled_by=? WHERE job_id=?", (actor, job_id)
            )
            # No worker owns a job waiting on (or parked by) the malware gate, so nothing
            # would ever finish the cancellation: end it here.
            if job["state"] in _NOT_WORKER_OWNED:
                self._conn.execute(
                    "UPDATE jobs SET state='cancelled',error=?,updated_at=?,finished_at=? "
                    "WHERE job_id=?",
                    (f"cancelled by {actor}", _now(), _now(), job_id),
                )
            else:
                self._conn.execute(
                    "UPDATE jobs SET state='cancel_requested',updated_at=? WHERE job_id=?",
                    (_now(), job_id),
                )
            return True

    def recoverable_jobs(self):
        return [
            dict(row)
            for row in self._conn.execute(
                "SELECT j.* FROM jobs j JOIN job_authorizations a USING(job_id) "
                # Parked jobs wait for a curator decision, never for a restart.
                "WHERE j.state NOT IN ('completed','failed','cancelled','held','quarantined') "
                "ORDER BY j.created_at"
            ).fetchall()
        ]

    def job_attempt(self, job_id):
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE job_authorizations SET attempts=attempts+1 WHERE job_id=?", (job_id,)
            )

    def remember_request(self, request_key: str, job_id: str, doc_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO idempotency VALUES (?,?,?,?)",
                (request_key, job_id, doc_id, _now()),
            )
            self._conn.commit()

    def request_result(self, request_key: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT job_id,doc_id FROM idempotency WHERE request_key=?", (request_key,)
        ).fetchone()
        return dict(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def fail_interrupted_jobs(self) -> int:
        """Fail only legacy jobs lacking durable authority at startup."""
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE jobs SET state='failed', error='interrupted by service restart', "
                "updated_at=?, finished_at=? "
                "WHERE state NOT IN ('completed', 'failed', 'cancelled', 'held', 'quarantined') "
                "AND NOT EXISTS (SELECT 1 FROM job_authorizations a WHERE a.job_id=jobs.job_id)",
                (_now(), _now()),
            )
            self._conn.commit()
            return cursor.rowcount

    # ── artifacts ────────────────────────────────────────────────────────────

    def original_path(self, doc_id: str, filename: str) -> Path:
        """Artifacts are named by doc_id, never by the caller's filename -- a filename is attacker-controlled and `../../etc/passwd` is a classic."""
        suffix = Path(filename).suffix.lower()
        if suffix not in {".pdf", ".docx", ".html", ".htm", ".md", ".xml", ".tex"}:
            suffix = ".bin"
        return self.originals / f"{segment(doc_id)}{suffix}"

    def find_original(self, doc_id: str) -> Path | None:
        matches = sorted(self.originals.glob(f"{doc_id}.*"))
        return matches[0] if matches else None

    def save_original(self, doc_id: str, filename: str, data: bytes) -> Path:
        path = self.original_path(doc_id, filename)
        path.write_bytes(data)
        return path

    def save_evidence(
        self, doc_id: str, filename: str, data: bytes, metadata: dict[str, Any]
    ) -> Path:
        """Keep exact downloaded bytes by raw hash, even when clean text dedupes."""
        return self._write_evidence(self.evidence / segment(doc_id), filename, data, metadata)

    @staticmethod
    def _write_evidence(directory, filename, data, metadata):
        digest = hashlib.sha256(data).hexdigest()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        suffix = Path(filename).suffix.lower()
        if suffix not in {".html", ".htm", ".xml", ".json", ".txt"}:
            suffix = ".bin"
        # The digest is the sha256 hex of the data; the suffix is from the fixed set above.
        # nosemgrep: project.python.path-segment-unchecked
        path = directory / f"{digest}{suffix}"
        path.write_bytes(data)
        # nosemgrep: project.python.path-segment-unchecked
        manifest = directory / f"{digest}.json"
        manifest.write_text(
            json.dumps({**metadata, "raw_sha256": digest}, sort_keys=True, indent=2),
            encoding="utf-8",
        )
        return path

    def stage_ingestion(self, directory, data, evidence):
        """Write only request-owned temporary files, never an existing original."""
        (directory / "original").write_bytes(data)
        if evidence is not None:
            self._write_evidence(directory / "evidence", *evidence)

    def discard_interrupted_staging(self):
        """Pipeline startup only, before requests or workers can stage uploads."""
        for directory in self.root.glob(".ingest-*"):
            if directory.is_symlink():
                directory.unlink()
            elif directory.is_dir():
                shutil.rmtree(directory)

    def publish_ingestion(self, directory, doc_id, filename):
        """Caller holds the registry lock and has just checked queue admission."""
        destination = self.original_path(doc_id, filename)
        (directory / "original").replace(destination)
        staged_evidence = directory / "evidence"
        if staged_evidence.exists():
            target = self.evidence / segment(doc_id)
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            for path in staged_evidence.iterdir():
                # A name iterdir() just read from the staging directory.
                # nosemgrep: project.python.path-segment-unchecked
                path.replace(target / path.name)
        return destination

    def active_article_revisions(self, article_id: str, excluding: str) -> list[str]:
        """Find searchable predecessors without depending on SQLite JSON1."""
        rows = self._conn.execute("SELECT doc_id,metadata FROM documents").fetchall()
        found = []
        for row in rows:
            try:
                metadata = json.loads(row["metadata"] or "{}")
            except json.JSONDecodeError:
                continue
            if (
                row["doc_id"] != excluding
                and metadata.get("article_id") == article_id
                and metadata.get("record_state", "accepted") == "accepted"
            ):
                found.append(row["doc_id"])
        return found

    def mark_superseded(self, doc_id: str, replacement: str) -> None:
        row = self._conn.execute(
            "SELECT metadata FROM documents WHERE doc_id=?", (doc_id,)
        ).fetchone()
        if not row:
            return
        try:
            metadata = json.loads(row[0] or "{}")
        except json.JSONDecodeError:
            metadata = {}
        metadata.update({"record_state": "superseded", "superseded_by": replacement})
        with self._lock:
            self._conn.execute(
                "UPDATE documents SET metadata=?,updated_at=? WHERE doc_id=?",
                (json.dumps(metadata), _now(), doc_id),
            )
            self._conn.commit()

    def quarantine(
        self,
        *,
        source: str,
        reason: str,
        filename: str,
        data: bytes,
        metadata: dict[str, Any],
    ) -> str:
        """Persist rejected bytes and an explicit review state without indexing."""
        digest = hashlib.sha256(data).hexdigest()
        path = self.save_evidence(f"quarantine-{digest}", filename, data, metadata)
        now = _now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO quarantines(raw_sha256,source,reason,evidence_path,metadata,created_at,last_seen_at) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(raw_sha256) DO UPDATE SET "
                "reason=excluded.reason,metadata=excluded.metadata,last_seen_at=excluded.last_seen_at",
                (digest, source, reason, str(path), json.dumps(metadata), now, now),
            )
            self._conn.commit()
        return digest

    # ── malware-gate isolation ───────────────────────────────────────────────

    def _quarantine_dir(self, sha256: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("invalid content hash")
        return self.root / "quarantine" / sha256

    def isolate_original(self, doc_id: str, filename: str, sha256: str) -> bool:
        """Move a parked original out of originals/, so no read or reingest finds it."""
        source = self.original_path(doc_id, filename)
        with self._lock:
            if not source.exists():
                return False
            target = self._quarantine_dir(sha256)
            (self.root / "quarantine").mkdir(mode=0o700, exist_ok=True)
            target.mkdir(mode=0o700, exist_ok=True)
            target.chmod(0o700)
            # The name of the path original_path() built above.
            # nosemgrep: project.python.path-segment-unchecked
            destination = target / source.name
            source.replace(destination)
            destination.chmod(0o600)
            return True

    def restore_original(self, doc_id: str, filename: str, sha256: str) -> bool:
        """Return released bytes to originals/ for parsing; an existing original wins."""
        destination = self.original_path(doc_id, filename)
        with self._lock:
            if destination.exists():
                return True
            # The name of the path original_path() built above.
            # nosemgrep: project.python.path-segment-unchecked
            source = self._quarantine_dir(sha256) / destination.name
            if not source.exists():
                return False
            source.replace(destination)
            destination.chmod(0o644)
            return True

    def purge_quarantined(self, sha256: str) -> bool:
        directory = self._quarantine_dir(sha256)
        with self._lock:
            if directory.is_symlink():
                directory.unlink()
                return True
            if not directory.exists():
                return False
            shutil.rmtree(directory)
            return True

    def parsed_path(self, doc_id: str) -> Path:
        return self.parsed / f"{segment(doc_id)}.md"

    def save_parsed(self, doc_id: str, markdown: str) -> Path:
        path = self.parsed_path(doc_id)
        path.write_text(markdown, encoding="utf-8")
        return path

    def delete_artifacts(self, doc_id: str, *, preserve_evidence: bool = False) -> bool:
        doc_id = segment(doc_id)
        removed = False
        for path in [*self.originals.glob(f"{doc_id}.*"), self.parsed_path(doc_id)]:
            if path.exists():
                path.unlink()
                removed = True
        evidence = self.evidence / doc_id
        if evidence.exists() and not preserve_evidence:
            for path in evidence.iterdir():
                path.unlink()
            evidence.rmdir()
            removed = True
        return removed

    def metrics_snapshot(self) -> dict[str, Any]:
        """Counts for /metrics."""
        docs = self._conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        pages = self._conn.execute("SELECT COALESCE(SUM(num_pages), 0) FROM documents").fetchone()[
            0
        ]
        jobs = {
            row[0]: row[1]
            for row in self._conn.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")
        }
        # A document that ingested "successfully" and produced no passages is not searchable and
        # is not counted as a failure anywhere.
        empty = self._conn.execute(
            "SELECT COUNT(*) FROM documents WHERE COALESCE(num_chunks, 0) = 0"
        ).fetchone()[0]
        return {"documents": docs, "pages": pages, "jobs": jobs, "empty_documents": empty}

    def disk_usage(self) -> int:
        return sum(f.stat().st_size for f in self.root.rglob("*") if f.is_file())


def _row_to_document(row: sqlite3.Row) -> dict[str, Any]:
    document = dict(row)
    try:
        document["metadata"] = json.loads(document.get("metadata") or "{}")
    except json.JSONDecodeError:
        document["metadata"] = {}
    return document
