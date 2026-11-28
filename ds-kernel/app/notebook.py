"""Writing a session out as a real .ipynb."""

from __future__ import annotations

import uuid
import contextlib
import hashlib
import os
import re
import shutil
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import nbformat as nbf

from .config import settings

_SAFE = re.compile(r"[^A-Za-z0-9 _-]+")


class UnsafePath(ValueError):
    """The requested filename resolved outside the workspace."""


class UnsupportedType(ValueError):
    """The requested filename does not carry an allowed extension."""


class TooLarge(ValueError):
    """The upload exceeds settings.max_upload_bytes."""


class NoSpace(OSError):
    """Storing this would leave the workspace volume below settings.min_free_bytes."""


# Data in, not code.
ALLOWED_SUFFIXES = frozenset({".parquet", ".csv", ".tsv", ".json", ".txt", ".jsonl", ".zip", ".gz"})

# The hard ceiling lives in settings (DS_MAX_UPLOAD_BYTES, 1 GiB).


def _slug(title: str | None, fallback: str) -> str:
    raw = (title or fallback).strip()
    cleaned = _SAFE.sub("", raw).strip().replace(" ", "-")
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-.")
    # Everything can be stripped away -- ".." becomes "", "..." becomes "".
    return (cleaned or fallback)[:80]


def owner_slug(email: str) -> str:
    """A stable directory name for a principal."""
    local = email.split("@", 1)[0]
    digest = hashlib.sha256(email.encode("utf-8")).hexdigest()[:8]
    return f"{_slug(local, 'user')[:40]}-{digest}"


def session_dir(owner: str, session_id: str) -> Path:
    """`/workspace/discord/u/<owner>/<session>/`, checked structurally."""
    root = settings.workspace_dir.resolve()
    # Checked just below: no component may be a symlink and the resolved path stays under root.
    # nosemgrep: project.python.path-segment-unchecked
    raw = root / "discord" / "u" / owner / _slug(session_id, "session")
    if any(p.is_symlink() for p in (raw, *raw.parents) if p != root.parent):
        raise UnsafePath("session directories must not be symlinks")
    target = raw.resolve()
    if not target.is_relative_to(root):
        raise UnsafePath(f"refusing to write outside {root}")
    return target


def disk_owner(session_id: str) -> str | None:
    """The owner SLUG of a session that already has a directory, else None."""
    root = settings.workspace_dir.resolve()
    safe = _slug(session_id, "session")
    with contextlib.suppress(OSError):
        for existing in (root / "discord" / "u").glob(f"*/{safe}"):
            if existing.is_dir():
                return existing.parent.name
    return None


def _prepare(target: Path) -> None:
    """mkdir + group-write, the two lines every writer needs."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(PermissionError):
        target.parent.chmod(0o775)


def _outputs(result: Any) -> list[Any]:
    out: list[Any] = []
    if result.stdout:
        out.append(nbf.v4.new_output("stream", name="stdout", text=result.stdout))
    if result.stderr:
        out.append(nbf.v4.new_output("stream", name="stderr", text=result.stderr))
    for text in result.results:
        out.append(nbf.v4.new_output("execute_result", data={"text/plain": text}, metadata={}))
    for png in result.images:
        out.append(nbf.v4.new_output("display_data", data={"image/png": png}, metadata={}))
    if result.error:
        out.append(
            nbf.v4.new_output(
                "error",
                ename=result.error["ename"],
                evalue=result.error["evalue"],
                traceback=result.error.get("traceback", []),
            )
        )
    return out


def _target_for(owner: str, session_id: str, name: str) -> Path:
    """The path a stored file lands at, after the three checks store() promises."""
    raw = Path(name)
    suffix = raw.suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise UnsupportedType(
            f"{suffix or '(no extension)'} is not allowed; "
            f"use one of {', '.join(sorted(ALLOWED_SUFFIXES))}"
        )
    return session_dir(owner, session_id) / f"{_slug(raw.stem, 'data')}{suffix}"


def _assert_room(target: Path, need: int) -> None:
    """Refuse a write that would leave the volume below the reserve."""
    # Bound persistent data per session as well as reserving host free space.
    # User code cannot write this volume; only these checked supervisor paths.
    used = sum(
        p.stat().st_size for p in target.parent.rglob("*") if p.is_file() and not p.is_symlink()
    )
    if used + need > settings.max_workspace_bytes:
        raise NoSpace("session's persistent workspace quota exceeded")
    try:
        free = shutil.disk_usage(target.parent).free
    except OSError:
        return  # cannot measure; the ceiling still bounds the write
    if free - need < settings.min_free_bytes:
        raise NoSpace(
            f"storing {need} bytes would leave {free - need} bytes free on the "
            f"workspace volume, below the {settings.min_free_bytes} byte reserve"
        )


async def store_stream(
    owner: str,
    session_id: str,
    name: str,
    chunks: AsyncIterator[bytes],
    declared: int | None = None,
) -> tuple[Path, int]:
    """Stream a request body to /workspace/discord/u/<owner>/<session>/<name>."""
    cap = settings.max_upload_bytes
    if declared is not None and declared > cap:
        raise TooLarge(f"{declared} bytes exceeds the {cap} byte limit")
    target = _target_for(owner, session_id, name)
    _prepare(target)
    _assert_room(target, declared or 0)
    part = target.with_name(target.name + "." + uuid.uuid4().hex + ".part")
    total, since_check = 0, 0
    try:
        with os.fdopen(
            os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640), "wb"
        ) as fh:
            async for chunk in chunks:
                total += len(chunk)
                if total > cap:
                    raise TooLarge(f"upload exceeds the {cap} byte limit")
                fh.write(chunk)
                since_check += len(chunk)
                # Re-check free space every 64 MiB rather than every chunk: a
                # concurrent session can fill the volume while this one streams.
                if since_check >= 64 * 1024 * 1024:
                    _assert_room(target, 0)
                    since_check = 0
        if declared is not None and total != declared:
            raise UnsafePath("Incomplete upload: received length differs from Content-Length")
        part.replace(target)
    except BaseException:
        with contextlib.suppress(OSError):
            part.unlink()
        raise
    return target, total


def store(owner: str, session_id: str, name: str, data: bytes) -> Path:
    """Write bytes to /workspace/discord/u/<owner>/<session>/<name>, or raise."""
    if len(data) > settings.max_upload_bytes:
        raise TooLarge(f"{len(data)} bytes exceeds the {settings.max_upload_bytes} byte limit")

    target = _target_for(owner, session_id, name)
    _prepare(target)
    _assert_room(target, len(data))
    target.write_bytes(data)
    return target


def save(
    owner: str, session_id: str, cells: list[dict[str, Any]], title: str | None = None
) -> Path:
    """Write the session's cells to /workspace/discord/u/<owner>/<session>/<title>.ipynb."""
    target = session_dir(owner, session_id) / f"{_slug(title, session_id)}.ipynb"
    _prepare(target)

    nb = nbf.v4.new_notebook()
    nb.metadata["kernelspec"] = {
        "name": "python3",
        "display_name": "Python 3",
        "language": "python",
    }
    nb.cells.append(
        nbf.v4.new_markdown_cell(
            f"# {title or session_id}\n\n"
            f"Generated from a Discord conversation (session `{session_id}`)."
        )
    )
    for i, cell in enumerate(cells, start=1):
        code_cell = nbf.v4.new_code_cell(cell["code"])
        code_cell.execution_count = i
        code_cell.outputs = _outputs(cell["result"])
        nb.cells.append(code_cell)

    # nbformat validates on write, so a malformed output structure fails here
    # rather than when the user opens the file in VS Code.
    with os.fdopen(
        os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640),
        "w",
        encoding="utf-8",
    ) as fh:
        nbf.write(nb, fh)
    return target
