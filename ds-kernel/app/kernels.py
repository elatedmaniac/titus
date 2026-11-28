"""Trusted session supervisor."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import logging
import os
from pathlib import Path, PurePosixPath
import time
from typing import Any

import httpx
from fastapi import HTTPException
from beepboop_security.admission import Admission, Limited

from . import notebook, revocations
from .config import settings
import contextlib

log = logging.getLogger("ds-kernel.pool")


@dataclass
class ExecResult:
    stdout: str = ""
    stderr: str = ""
    results: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    error: dict[str, Any] | None = None
    timed_out: bool = False
    truncated: bool = False


@dataclass
class Session:
    session_id: str
    worker_id: str
    owner: str
    owner_slug: str
    participants: set[str] = field(default_factory=set)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_used: float = field(default_factory=time.monotonic)
    cells: list[dict[str, Any]] = field(default_factory=list)
    stopped: bool = False
    created_ns: int = field(default_factory=time.time_ns)


def publish_files(root: Path, payload: dict) -> int:
    """Validate hostile worker output and copy regular files using directory FDs."""
    files = payload.get("files", [])
    if not isinstance(files, list) or len(files) > 128:
        raise ValueError("invalid artifact list")
    decoded, total = [], 0
    for item in files:
        name = item["name"]
        path = PurePosixPath(name)
        if (
            not name
            or path.is_absolute()
            or any(p in (".", "..") for p in name.split("/"))
            or "\\" in name
            or "\x00" in name
            or len(name) > 512
        ):
            raise ValueError("invalid artifact path")
        data = base64.b64decode(item["data"], validate=True)
        total += len(data)
        if total > 32 * 1024**2:
            raise ValueError("artifact batch exceeds limit")
        decoded.append((path, data))
    # The destination is controller-owned, and checks precede all writes.
    notebook._assert_room(root / ".publish", total)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    try:
        for path, data in decoded:
            fd = os.dup(root_fd)
            try:
                for part in path.parts[:-1]:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o750, dir_fd=fd)
                    child = os.open(part, flags, dir_fd=fd)
                    os.close(fd)
                    fd = child
                temp = ".publish-" + os.urandom(12).hex()
                out = os.open(
                    temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=fd
                )
                try:
                    with os.fdopen(out, "wb") as f:
                        f.write(data)
                    os.rename(temp, path.name, src_dir_fd=fd, dst_dir_fd=fd)
                finally:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(temp, dir_fd=fd)
            finally:
                os.close(fd)
    finally:
        os.close(root_fd)
    return int(payload.get("skipped", 0))


class KernelPool:
    def __init__(self):
        self._sessions: dict[str, Session] = {}
        self._lock = asyncio.Lock()
        self._reaper = None
        self._admission = Admission(
            total=settings.max_sessions,
            per_user=settings.exec_per_user,
            starts=settings.exec_starts_per_minute,
        )
        transport = (
            httpx.AsyncHTTPTransport(uds=str(settings.broker_socket))
            if settings.broker_socket is not None
            else None
        )
        self._client = httpx.AsyncClient(
            base_url=settings.broker_url, transport=transport, timeout=155, trust_env=False
        )

    async def start(self):
        response = await self._client.get("/healthz")
        response.raise_for_status()
        self._reaper = asyncio.create_task(self._reap_loop())

    async def stop(self):
        if self._reaper:
            self._reaper.cancel()
            await asyncio.gather(self._reaper, return_exceptions=True)
        for sid in list(self._sessions):
            await self.shutdown(sid)
        await self._client.aclose()

    async def _reap_loop(self):
        while True:
            await asyncio.sleep(0.5)
            for sid, session in list(self._sessions.items()):
                try:
                    for email in session.participants | {session.owner}:
                        revocations.require_current(email, session.created_ns)
                except ValueError:
                    try:
                        await self.shutdown(sid)
                    except Exception as exc:  # noqa: BLE001 -- the reaper retries; exec re-checks revocation
                        log.error(
                            "revoked worker shutdown failed; will retry err=%s",
                            exc.__class__.__name__,
                        )
                    continue
                if (
                    not session.lock.locked()
                    and time.monotonic() - session.last_used > settings.idle_seconds
                ):
                    await self.shutdown(sid)

    @property
    def membership(self):
        from .membership import Membership

        if not hasattr(self, "_membership"):
            self._membership = Membership(settings.state_dir)
        return self._membership

    async def _create(self, session_id, who):
        created_ns = time.time_ns()
        # Session IDs are server-provided Discord IDs, not filesystem paths.
        import re

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session_id):
            raise ValueError("invalid session ID")
        owner_email, participants = self.membership.require(session_id, who, create=True)
        owner = notebook.owner_slug(owner_email)
        directory = notebook.session_dir(owner, session_id)
        directory.mkdir(parents=True, exist_ok=True)
        r = await self._client.post("/workers", json={"owner": owner, "session": session_id})
        r.raise_for_status()
        return Session(
            session_id,
            r.json()["id"],
            owner_email,
            owner,
            participants=participants,
            created_ns=created_ns,
        )

    async def get(self, session_id, who, *, admitted_ns=None):
        admitted_ns = time.time_ns() if admitted_ns is None else admitted_ns
        owner, _ = self.membership.require(session_id, who, create=True)
        async with self._lock:
            revocations.require_current(who, admitted_ns)
            session = self._sessions.get(session_id)
            if session is not None and not session.stopped:
                return session
            if session is not None:
                # A failed broker DELETE remains tracked. Never overwrite it
                # with a new worker and lose the ability to finish revocation.
                await self._shutdown_locked(session_id)
            owned = [s for s in self._sessions.values() if s.owner == owner]
            if len(owned) >= settings.max_sessions_per_owner:
                idle = [s for s in owned if not s.lock.locked()]
                if not idle:
                    raise HTTPException(
                        429, "Your sandbox slots are busy", headers={"Retry-After": "1"}
                    )
                await self._shutdown_locked(min(idle, key=lambda s: s.last_used).session_id)
            if len(self._sessions) >= settings.max_sessions:
                idle = [s for s in self._sessions.values() if not s.lock.locked()]
                if not idle:
                    raise HTTPException(
                        429, "All sandbox slots are busy", headers={"Retry-After": "1"}
                    )
                await self._shutdown_locked(min(idle, key=lambda s: s.last_used).session_id)
            session = await self._create(session_id, who)
            self._sessions[session_id] = session
            try:
                # Broker creation awaits I/O. Deauth may have landed meanwhile.
                revocations.require_current(who, admitted_ns)
            except ValueError:
                await self._shutdown_locked(session_id)
                raise
            return session

    async def _call(self, session, action, **kwargs):
        r = await self._client.post(
            f"/workers/{session.worker_id}/call", json={"action": action, **kwargs}
        )
        r.raise_for_status()
        return r.json()

    async def execute(self, session_id, code, who, *, admitted_ns=None, grant=None):
        try:
            with self._admission.admit(who):
                return await self._execute(
                    session_id, code, who, admitted_ns=admitted_ns, grant=grant
                )
        except Limited as exc:
            raise HTTPException(
                429, str(exc), headers={"Retry-After": str(exc.retry_after)}
            ) from exc

    @contextlib.asynccontextmanager
    async def _execution_lock(self, lock):
        try:
            await asyncio.wait_for(lock.acquire(), timeout=settings.queue_wait_seconds)
        except TimeoutError as exc:
            raise HTTPException(429, "Session busy", headers={"Retry-After": "1"}) from exc
        try:
            yield
        finally:
            lock.release()

    async def _execute(self, session_id, code, who, *, admitted_ns=None, grant=None):
        if grant is not None:
            grant.check()
        admitted_ns = time.time_ns() if admitted_ns is None else admitted_ns
        revocations.require_current(who, admitted_ns)
        session = await self.get(session_id, who, admitted_ns=admitted_ns)
        async with self._execution_lock(session.lock):
            if grant is not None:
                grant.check()
            if session.stopped:
                raise RuntimeError("session stopped while waiting")
            revocations.require_current(who, admitted_ns)
            _, session.participants = self.membership.require(session_id, who)
            session.last_used = time.monotonic()
            try:
                raw = await self._call(session, "exec", code=code)
                if grant is not None:
                    grant.check()
                for email in session.participants | {session.owner}:
                    revocations.require_current(email, session.created_ns)
                result = ExecResult(**raw)
                session.cells.append({"code": code, "result": result})
                if result.timed_out:
                    # Broker kills the entire container, including children.
                    session.stopped = True
                    result.stderr += "\nExecution timed out; sandbox and its background processes were terminated."
                else:
                    exported = await self._call(session, "export")
                    skipped = publish_files(
                        notebook.session_dir(session.owner_slug, session_id), exported
                    )
                    if skipped:
                        result.stderr += f"\n{skipped} file(s) exceeded the 32 MiB/128-file publication batch limit."
                return result
            except BaseException:
                # Caller cancellation must not leave code running unattended.
                await asyncio.shield(self._client.delete(f"/workers/{session.worker_id}"))
                session.stopped = True
                raise
            finally:
                session.last_used = time.monotonic()

    async def sync_inputs(self, session_id):
        session = self.peek(session_id)
        if session and not session.stopped:
            async with session.lock:
                await self._call(session, "sync")

    async def _shutdown_locked(self, session_id):
        session = self._sessions.get(session_id)
        if session is None:
            return False
        session.stopped = True
        # Deletion intentionally cancels active code; the broker kills its
        # container. Do not wait for the Python kernel's cooperation.
        response = await self._client.delete(f"/workers/{session.worker_id}")
        response.raise_for_status()
        self._sessions.pop(session_id, None)
        return True

    async def shutdown(self, session_id):
        async with self._lock:
            return await self._shutdown_locked(session_id)

    async def remove_input(self, session_id, who, name):
        # Block new worker creation until the old worker's publication finishes and its source
        # input is withdrawn.
        async with self._lock:
            owner, _ = self.membership.require(session_id, who)
            if owner != who:
                raise PermissionError("Only the owner can withdraw session inputs")
            session = self.peek(session_id)
            await self._shutdown_locked(session_id)
            if session:
                async with session.lock:
                    pass
            self.membership.require(session_id, who)
            notebook._target_for(notebook.owner_slug(owner), session_id, name).unlink(
                missing_ok=True
            )
            return session is not None

    def peek(self, session_id):
        return self._sessions.get(session_id)

    def list_sessions(self, who=None):
        return [
            {
                "session": s.session_id,
                "cells": len(s.cells),
                "idle_seconds": int(time.monotonic() - s.last_used),
                "owner": s.owner,
                "participants": sorted(s.participants),
            }
            for s in self._sessions.values()
            if who is None or who in s.participants
        ]


pool = KernelPool()
