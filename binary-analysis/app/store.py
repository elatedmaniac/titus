"""Submitted files, held in memory-backed scratch space for as long as the container runs.

A file is addressed by (owner, sha256). Nothing is kept across a restart, and the oldest
files leave when the space fills: a submitted binary is evidence to look at, not an asset.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
from pathlib import Path

ROOT = Path(os.environ.get("REA_WORK_DIR", "/state/work"))
MAX_FILE = int(os.environ.get("REA_MAX_FILE_BYTES", str(64 * 1024 * 1024)))
MAX_TOTAL = int(os.environ.get("REA_MAX_TOTAL_BYTES", str(768 * 1024 * 1024)))

OWNER = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")


class TooLarge(ValueError):
    pass


def safe_name(name: str | None) -> str:
    """A file name that is only a name: no directories, no leading dot, bounded."""
    base = _UNSAFE.sub("_", (name or "").replace("\\", "/").rsplit("/", 1)[-1]).lstrip(".")
    return base[-80:] or "target.bin"


def path_of(owner: str, sha256: str) -> Path | None:
    """The stored file, or None when it was never submitted, was evicted, or the container
    restarted since."""
    if not OWNER.match(owner) or not SHA256.match(sha256):
        return None
    folder = ROOT / owner / sha256
    try:
        files = [p for p in folder.iterdir() if p.is_file()]
    except OSError:
        return None
    return files[0] if len(files) == 1 else None


class Upload:
    """Bytes arriving for one owner: hashed as written, refused past MAX_FILE."""

    def __init__(self, owner: str, name: str | None):
        if not OWNER.match(owner):
            raise ValueError("owner must be 1-64 characters of A-Z a-z 0-9 _ -")
        self.owner, self.name = owner, safe_name(name)
        self.size, self._hash = 0, hashlib.sha256()
        (ROOT / owner).mkdir(parents=True, exist_ok=True)
        self._tmp = ROOT / owner / f".incoming-{os.getpid()}-{time.monotonic_ns()}"
        self._file = self._tmp.open("wb")

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > MAX_FILE:
            raise TooLarge(f"files are limited to {MAX_FILE // 1024**2} MiB")
        self._hash.update(chunk)
        self._file.write(chunk)

    def abort(self) -> None:
        self._file.close()
        self._tmp.unlink(missing_ok=True)

    def commit(self) -> tuple[str, Path]:
        self._file.close()
        if self.size == 0:
            self._tmp.unlink(missing_ok=True)
            raise ValueError("the file is empty")
        sha = self._hash.hexdigest()
        folder = ROOT / self.owner / sha
        if folder.exists():  # the same bytes again: keep the first copy, refresh its age
            self._tmp.unlink(missing_ok=True)
            os.utime(folder)
            kept = path_of(self.owner, sha)
            if kept is not None:
                return sha, kept
            shutil.rmtree(folder, ignore_errors=True)
            raise ValueError("the stored copy was damaged; submit the file again")
        folder.mkdir()
        final = folder / self.name
        self._tmp.rename(final)
        final.chmod(0o400)  # read-only: analysis never changes what was submitted
        evict(keep=folder)
        return sha, final


def evict(keep: Path | None = None) -> int:
    """Remove the least recently submitted files until the store fits MAX_TOTAL."""
    folders = []
    for owner in ROOT.iterdir() if ROOT.exists() else []:
        if not owner.is_dir():
            continue
        for folder in owner.iterdir():
            if folder.is_dir():
                size = sum(f.stat().st_size for f in folder.iterdir() if f.is_file())
                folders.append((folder.stat().st_mtime, size, folder))
    total, removed = sum(size for _, size, _ in folders), 0
    for _, size, folder in sorted(folders, key=lambda x: x[0]):
        if total <= MAX_TOTAL:
            break
        if folder == keep:
            continue
        shutil.rmtree(folder, ignore_errors=True)
        total -= size
        removed += 1
    return removed
