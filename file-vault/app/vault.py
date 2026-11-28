"""The file vault: resumable uploads into a content-addressed store on disk.

Layout under VAULT_ROOT:

    incoming/<upload id>.part     an upload in progress
    store/<ab>/<sha256>           a finished file, named by its sha256, mode 0444
    meta/vault.sqlite3            uploads, files, and who holds each file

A file is stored once however many times it is uploaded. Each upload that is registered on a
ticket is a *holding* with its own expiry (one year by default); the bytes are deleted when
the last holding has expired. Nothing here ever executes or parses what it stores.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import sqlite3
import time
from pathlib import Path

ROOT = Path(os.environ.get("VAULT_ROOT", "/vault"))
MAX_FILE = int(os.environ.get("VAULT_MAX_FILE_BYTES", str(15 * 1024**3)))
MAX_OWNER = int(os.environ.get("VAULT_MAX_OWNER_BYTES", str(100 * 1024**3)))
MAX_TOTAL = int(os.environ.get("VAULT_MAX_TOTAL_BYTES", str(400 * 1024**3)))
# Never fill the disk: an upload is refused unless this much would remain free after it.
FREE_MARGIN = int(os.environ.get("VAULT_FREE_MARGIN_BYTES", str(20 * 1024**3)))
MAX_CHUNK = int(os.environ.get("VAULT_MAX_CHUNK_BYTES", str(64 * 1024**2)))
CHUNK = int(os.environ.get("VAULT_CHUNK_BYTES", str(48 * 1024**2)))  # what clients are told to send
MAX_OPEN = int(os.environ.get("VAULT_MAX_OPEN_UPLOADS", "4"))  # per person
RETAIN = int(os.environ.get("VAULT_RETAIN_SECONDS", str(365 * 86400)))
PARTIAL_IDLE = int(os.environ.get("VAULT_PARTIAL_IDLE_SECONDS", str(7 * 86400)))
UNREGISTERED = int(os.environ.get("VAULT_UNREGISTERED_SECONDS", str(86400)))

_ID = re.compile(r"^[a-f0-9]{32}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")
_UNSAFE = re.compile(r"[^A-Za-z0-9._ ()+,@=-]+")


class Refused(Exception):
    """A request the vault will not carry out, with the HTTP status that says why."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


def safe_name(name: str | None) -> str:
    """A display name: the last path component, harmless characters only, never empty."""
    base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    clean = _UNSAFE.sub("_", base).strip(" .")[:200]
    return clean or "upload.bin"


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(ts))


class Vault:
    def __init__(self, root: Path | None = None, clock=time.time) -> None:
        self.root = Path(root or ROOT)
        self.clock = clock
        # Only the store is for other readers (the analysis sandbox mounts the volume
        # read-only): parts in progress and the records of who holds what stay private.
        for sub, mode in (("incoming", 0o700), ("meta", 0o700), ("store", 0o755)):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
            (self.root / sub).chmod(mode)
        self.db = sqlite3.connect(self.root / "meta" / "vault.sqlite3", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS uploads(
              id TEXT PRIMARY KEY, owner TEXT NOT NULL, ticket TEXT NOT NULL, name TEXT NOT NULL,
              declared TEXT NOT NULL, size INTEGER NOT NULL, offset INTEGER NOT NULL,
              state TEXT NOT NULL, sha256 TEXT NOT NULL DEFAULT '',
              created REAL NOT NULL, updated REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS uploads_owner ON uploads(owner, state);
            CREATE TABLE IF NOT EXISTS files(
              sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, created REAL NOT NULL,
              deleted REAL);
            CREATE TABLE IF NOT EXISTS holdings(
              sha256 TEXT NOT NULL, owner TEXT NOT NULL, ticket TEXT NOT NULL, name TEXT NOT NULL,
              created REAL NOT NULL, expires REAL NOT NULL,
              PRIMARY KEY(sha256, owner, ticket));
            CREATE INDEX IF NOT EXISTS holdings_owner ON holdings(owner);
            """
        )
        # A running hash per upload in progress; rebuilt from the part file when missing.
        self._hashes: dict[str, hashlib._Hash] = {}

    # ── paths ─────────────────────────────────────────────────────────────────

    def part(self, upload: str) -> Path:
        if not _ID.match(upload or ""):
            raise ValueError("not an upload id")
        return self.root / "incoming" / f"{upload}.part"

    def stored(self, sha256: str) -> Path:
        if not _SHA.match(sha256 or ""):
            raise ValueError("not a sha256")
        return self.root / "store" / sha256[:2] / sha256

    # ── accounting ────────────────────────────────────────────────────────────

    def owner_bytes(self, owner: str) -> int:
        """What one person holds: their unexpired holdings plus what they are uploading."""
        now = self.clock()
        held = self.db.execute(
            "SELECT COALESCE(SUM(f.size),0) FROM files f WHERE f.deleted IS NULL AND EXISTS "
            "(SELECT 1 FROM holdings h WHERE h.sha256=f.sha256 AND h.owner=? AND h.expires>?)",
            (owner, now),
        ).fetchone()[0]
        coming = self.db.execute(
            "SELECT COALESCE(SUM(size),0) FROM uploads WHERE owner=? AND state!='registered'",
            (owner,),
        ).fetchone()[0]
        return int(held) + int(coming)

    def total_bytes(self) -> int:
        held = self.db.execute(
            "SELECT COALESCE(SUM(size),0) FROM files WHERE deleted IS NULL"
        ).fetchone()[0]
        coming = self.db.execute(
            "SELECT COALESCE(SUM(size),0) FROM uploads WHERE state='uploading'"
        ).fetchone()[0]
        return int(held) + int(coming)

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.root).free

    def usage(self, owner: str) -> dict:
        return {
            "owner": owner,
            "owner_bytes": self.owner_bytes(owner),
            "owner_limit": MAX_OWNER,
            "total_bytes": self.total_bytes(),
            "total_limit": MAX_TOTAL,
            "file_limit": MAX_FILE,
        }

    # ── uploads ───────────────────────────────────────────────────────────────

    def create(self, owner: str, ticket: str, name: str, size: int, declared: str = "") -> dict:
        owner = owner.strip().lower()
        if not owner or len(owner) > 200 or not ticket or len(ticket) > 40:
            raise Refused(400, "owner and ticket are required")
        if type(size) is not int or size < 1:
            raise Refused(400, "size: the file's size in bytes")
        if size > MAX_FILE:
            raise Refused(413, f"a file is limited to {MAX_FILE // 1024**3} GiB")
        open_now = self.db.execute(
            "SELECT COUNT(*) FROM uploads WHERE owner=? AND state='uploading'", (owner,)
        ).fetchone()[0]
        if open_now >= MAX_OPEN:
            raise Refused(429, f"{MAX_OPEN} uploads are already in progress; finish or cancel one")
        if self.owner_bytes(owner) + size > MAX_OWNER:
            raise Refused(413, f"this would pass your {MAX_OWNER // 1024**3} GiB of stored files")
        if self.total_bytes() + size > MAX_TOTAL:
            raise Refused(507, "the file store is full")
        if self.free_bytes() - size < FREE_MARGIN:
            raise Refused(507, "not enough free disk for this file")
        upload = secrets.token_hex(16)
        now = self.clock()
        self.part(upload).touch(mode=0o600)
        self.db.execute(
            "INSERT INTO uploads(id,owner,ticket,name,declared,size,offset,state,created,updated)"
            " VALUES (?,?,?,?,?,?,0,'uploading',?,?)",
            (upload, owner, ticket.upper(), safe_name(name), str(declared)[:40], size, now, now),
        )
        self.db.commit()
        return self.upload(upload)

    def upload(self, upload: str) -> dict:
        if not _ID.match(upload or ""):
            raise Refused(404, "no such upload")
        row = self.db.execute("SELECT * FROM uploads WHERE id=?", (upload,)).fetchone()
        if row is None:
            raise Refused(404, "no such upload")
        return {**dict(row), "chunk": CHUNK}

    def _hash(self, upload: str, offset: int) -> hashlib._Hash:
        """The running sha256 of the first `offset` bytes; re-read from disk after a restart."""
        found = self._hashes.get(upload)
        if found is None:
            found = hashlib.sha256()
            remaining = offset
            with self.part(upload).open("rb") as f:
                while remaining > 0:
                    block = f.read(min(1 << 20, remaining))
                    if not block:
                        raise Refused(409, "the stored part is shorter than its offset")
                    found.update(block)
                    remaining -= len(block)
            self._hashes[upload] = found
        return found

    def begin(self, upload: str, owner: str, offset: int) -> Append:
        """Start appending one chunk at `offset`. The caller writes, then commits or aborts."""
        row = self.upload(upload)
        if row["owner"] != owner.strip().lower():
            raise Refused(403, "this upload belongs to someone else")
        if row["state"] != "uploading":
            raise Refused(409, "this upload is already complete")
        if offset != row["offset"]:
            raise Refused(409, f"offset is {row['offset']}")
        return Append(self, row)

    def cancel(self, upload: str, owner: str) -> None:
        row = self.upload(upload)
        if row["owner"] != owner.strip().lower():
            raise Refused(403, "this upload belongs to someone else")
        if row["state"] == "registered":
            raise Refused(409, "this upload is already on its ticket")
        self._drop(upload)

    def _drop(self, upload: str) -> None:
        self._hashes.pop(upload, None)
        self.part(upload).unlink(missing_ok=True)
        self.db.execute("DELETE FROM uploads WHERE id=?", (upload,))
        self.db.commit()

    def _finish(self, row: dict, digest: str) -> None:
        """Move a complete part into the store under its sha256 (or drop it as a duplicate)."""
        part = self.part(row["id"])
        target = self.stored(digest)
        now = self.clock()
        known = self.db.execute("SELECT deleted FROM files WHERE sha256=?", (digest,)).fetchone()
        if target.exists() and known is not None and known["deleted"] is None:
            part.unlink(missing_ok=True)  # the same bytes are already stored
        else:
            target.parent.mkdir(mode=0o755, exist_ok=True)
            part.chmod(0o444)
            part.replace(target)
            self.db.execute(
                "INSERT INTO files(sha256,size,created,deleted) VALUES (?,?,?,NULL) "
                "ON CONFLICT(sha256) DO UPDATE SET deleted=NULL, created=excluded.created",
                (digest, row["size"], now),
            )
        self.db.execute(
            "UPDATE uploads SET state='complete', sha256=?, updated=? WHERE id=?",
            (digest, now, row["id"]),
        )
        self.db.commit()
        self._hashes.pop(row["id"], None)

    def register(self, upload: str) -> dict:
        """The upload is on its ticket: it becomes a holding, kept for RETAIN."""
        row = self.upload(upload)
        if row["state"] == "uploading":
            raise Refused(409, "this upload is not complete")
        now = self.clock()
        self.db.execute(
            "INSERT INTO holdings(sha256,owner,ticket,name,created,expires) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(sha256,owner,ticket) DO UPDATE SET name=excluded.name",
            (row["sha256"], row["owner"], row["ticket"], row["name"], now, now + RETAIN),
        )
        self.db.execute(
            "UPDATE uploads SET state='registered', updated=? WHERE id=?", (now, upload)
        )
        self.db.commit()
        return self.file(row["sha256"], row["owner"], row["ticket"])

    def file(self, sha256: str, owner: str = "", ticket: str = "") -> dict:
        if not _SHA.match(sha256 or ""):
            raise Refused(404, "no such file")
        row = self.db.execute("SELECT * FROM files WHERE sha256=?", (sha256,)).fetchone()
        if row is None:
            raise Refused(404, "no such file")
        holding = self.db.execute(
            "SELECT name, expires FROM holdings WHERE sha256=? AND (?='' OR owner=?) "
            "AND (?='' OR ticket=?) ORDER BY expires DESC LIMIT 1",
            (sha256, owner, owner, ticket, ticket),
        ).fetchone()
        return {
            "sha256": sha256,
            "size": row["size"],
            "present": row["deleted"] is None and self.stored(sha256).exists(),
            "name": holding["name"] if holding else "",
            "expires": iso(holding["expires"]) if holding else "",
        }

    # ── upkeep ────────────────────────────────────────────────────────────────

    def sweep(self) -> dict:
        """Drop stale uploads and the bytes of files nobody holds any longer."""
        now = self.clock()
        stale = self.db.execute(
            "SELECT id FROM uploads WHERE (state='uploading' AND updated<?) "
            "OR (state='complete' AND updated<?)",
            (now - PARTIAL_IDLE, now - UNREGISTERED),
        ).fetchall()
        for row in stale:
            self._drop(row["id"])
        # A file with no live holding and no upload still pointing at it goes.
        orphans = self.db.execute(
            "SELECT sha256 FROM files f WHERE deleted IS NULL "
            "AND NOT EXISTS (SELECT 1 FROM holdings h WHERE h.sha256=f.sha256 AND h.expires>?) "
            "AND NOT EXISTS (SELECT 1 FROM uploads u WHERE u.sha256=f.sha256 AND u.state='complete')",
            (now,),
        ).fetchall()
        for row in orphans:
            self.stored(row["sha256"]).unlink(missing_ok=True)
            self.db.execute("UPDATE files SET deleted=? WHERE sha256=?", (now, row["sha256"]))
        self.db.commit()
        return {"uploads_dropped": len(stale), "files_deleted": len(orphans)}


class Append:
    """One chunk being appended to an upload. Bytes reach the hash only once they are on
    disk, and the recorded offset moves only at commit, so a dropped connection leaves the
    upload exactly where it was."""

    def __init__(self, vault: Vault, row: dict) -> None:
        self.vault, self.row = vault, row
        self.start = row["offset"]
        self.written = 0
        self.hash = vault._hash(row["id"], self.start).copy()
        self.file = vault.part(row["id"]).open("r+b")
        self.file.truncate(self.start)  # discard the tail of a chunk that never committed
        self.file.seek(self.start)

    def write(self, data: bytes) -> None:
        if not data:
            return
        self.written += len(data)
        if self.written > MAX_CHUNK:
            raise Refused(413, f"a chunk is limited to {MAX_CHUNK // 1024**2} MiB")
        if self.start + self.written > self.row["size"]:
            raise Refused(413, "more bytes than the upload declared")
        self.file.write(data)
        self.hash.update(data)

    def abort(self) -> None:
        self.file.truncate(self.start)
        self.file.close()

    def commit(self) -> dict:
        """Record the chunk. Returns the upload, complete (with its sha256) when the last
        byte has arrived."""
        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()
        offset = self.start + self.written
        vault = self.vault
        vault._hashes[self.row["id"]] = self.hash
        vault.db.execute(
            "UPDATE uploads SET offset=?, updated=? WHERE id=?",
            (offset, vault.clock(), self.row["id"]),
        )
        vault.db.commit()
        if offset == self.row["size"]:
            vault._finish({**self.row, "offset": offset}, self.hash.hexdigest())
        return vault.upload(self.row["id"])
