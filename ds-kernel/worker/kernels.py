"""Local IPython machinery used ONLY inside one disposable worker."""

from __future__ import annotations

import asyncio
import logging
import time
import contextlib
import os
from dataclasses import dataclass, field
from typing import Any

from jupyter_client.manager import AsyncKernelManager

from app import notebook
from app.config import settings

log = logging.getLogger("ds-kernel.pool")

# Run once at kernel start.
BOOTSTRAP = (
    "%matplotlib inline\n"
    "import matplotlib\n"
    "matplotlib.use('module://matplotlib_inline.backend_inline')\n"
)


@dataclass
class ExecResult:
    stdout: str = ""
    stderr: str = ""
    results: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)  # base64 PNG
    error: dict[str, Any] | None = None
    timed_out: bool = False
    truncated: bool = False


@dataclass
class Session:
    session_id: str
    km: AsyncKernelManager
    kc: Any
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_used: float = field(default_factory=time.monotonic)
    # Every executed cell and its outputs, so the session can be written out as
    # a real notebook. This is the only reason the service keeps history at all.
    cells: list[dict[str, Any]] = field(default_factory=list)
    # OWNERSHIP.
    owner: str = ""
    owner_slug: str = ""
    participants: set[str] = field(default_factory=set)


class KernelPool:
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        # Guards the dict itself (create/evict), not execution.
        self._lock = asyncio.Lock()
        self._reaper: asyncio.Task | None = None

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> None:
        settings.runtime_dir.mkdir(parents=True, exist_ok=True)
        self._reaper = asyncio.create_task(self._reap_loop())

    async def stop(self) -> None:
        if self._reaper:
            self._reaper.cancel()
        for sid in list(self._sessions):
            await self.shutdown(sid)

    async def _reap_loop(self) -> None:
        while True:
            await asyncio.sleep(60)
            cutoff = time.monotonic() - settings.idle_seconds
            for sid, s in list(self._sessions.items()):
                if s.last_used < cutoff:
                    log.info("reaping idle session %s", sid)
                    await self.shutdown(sid)

    async def _create(self, session_id: str, who: str) -> Session:
        km = AsyncKernelManager(kernel_name="python3")
        # IPC rather than TCP: a kernel on TCP opens listening sockets inside a container that
        # runs untrusted code.
        km.transport = "ipc"
        km.ip = str(settings.runtime_dir / f"k-{session_id}")
        # Cells run with /workspace as cwd, so a relative path in user code lands where the
        # user's editor can see it.
        owner_slug = os.environ["WORKER_OWNER"]
        session_dir = notebook.session_dir(owner_slug, session_id)
        session_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(PermissionError):
            session_dir.chmod(0o775)
        # cwd is the SESSION directory, not the workspace root: a relative `df.to_csv("out.csv")`
        # from two threads used to land on one file.
        env = dict(os.environ)
        env["DS_AUDIT"] = "1"
        env["DS_AUDIT_SESSION"] = session_id
        env["DS_WORKSPACE_DIR"] = str(settings.workspace_dir)
        await km.start_kernel(cwd=str(session_dir), env=env)

        kc = km.client()
        kc.start_channels()
        try:
            await kc.wait_for_ready(timeout=settings.startup_timeout)
        except Exception:
            kc.stop_channels()
            await km.shutdown_kernel(now=True)
            raise

        session = Session(
            session_id=session_id,
            km=km,
            kc=kc,
            owner=who,
            owner_slug=owner_slug,
            participants={who},
        )
        await self._collect(session, kc.execute(BOOTSTRAP), settings.startup_timeout)
        log.info("started kernel for session %s", session_id)
        return session

    async def get(self, session_id: str, who: str) -> Session:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.last_used = time.monotonic()
                return session

            if len(self._sessions) >= settings.max_sessions:
                # Evict the least recently used. Each kernel is a real process;
                # growing without bound is how this container OOMs the host.
                oldest = min(self._sessions.values(), key=lambda s: s.last_used)
                log.info("session cap reached — evicting %s", oldest.session_id)
                await self._shutdown_locked(oldest.session_id)

            session = await self._create(session_id, who)
            self._sessions[session_id] = session
            return session

    async def shutdown(self, session_id: str) -> bool:
        async with self._lock:
            return await self._shutdown_locked(session_id)

    async def _shutdown_locked(self, session_id: str) -> bool:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        try:
            session.kc.stop_channels()
            await session.km.shutdown_kernel(now=True)
        except Exception:  # noqa: BLE001
            log.exception("error shutting down %s", session_id)
        return True

    def peek(self, session_id: str) -> Session | None:
        """A live session or None. Never creates -- the routes that decide
        ownership must not mint a session as a side effect of asking."""
        return self._sessions.get(session_id)

    def list_sessions(self, who: str | None = None) -> list[dict[str, Any]]:
        """Live sessions -- only the ones `who` participates in, when given."""
        now = time.monotonic()
        return [
            {
                "session": s.session_id,
                "cells": len(s.cells),
                "idle_seconds": int(now - s.last_used),
                "owner": s.owner,
                "participants": sorted(s.participants),
            }
            for s in self._sessions.values()
            if who is None or who == s.owner or who in s.participants
        ]

    # ── execution ────────────────────────────────────────────────────────────

    async def execute(self, session_id: str, code: str, who: str) -> ExecResult:
        session = await self.get(session_id, who)
        if who not in session.participants:
            session.participants.add(who)
            log.info("join session=%s email=%s owner=%s", session_id, who, session.owner)
        # Serialize per session. Two Discord messages arriving together in one
        # thread must not interleave cells in a shared namespace.
        async with session.lock:
            session.last_used = time.monotonic()
            result = await self._collect(session, session.kc.execute(code), settings.exec_timeout)
            session.cells.append({"code": code, "result": result})
            session.last_used = time.monotonic()
            return result

    async def _collect(self, session: Session, msg_id: str, timeout: float) -> ExecResult:
        """Drain iopub until this execution goes idle."""
        out = ExecResult()
        kc = session.kc
        deadline = asyncio.get_running_loop().time() + timeout

        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                out.timed_out = True
                # Interrupt rather than kill: a KeyboardInterrupt gives the user their traceback
                # and, crucially, KEEPS the namespace.
                await session.km.interrupt_kernel()
                await self._drain(kc, msg_id, out, grace=2.0)
                break

            try:
                msg = await asyncio.wait_for(kc.get_iopub_msg(), timeout=remaining)
            except TimeoutError:
                continue

            if msg["parent_header"].get("msg_id") != msg_id:
                continue
            if self._apply(msg, out):
                break
            self._truncate(out)

        self._truncate(out)
        return out

    async def _drain(self, kc: Any, msg_id: str, out: ExecResult, grace: float) -> None:
        """Collect whatever the kernel emits between the interrupt and idle."""
        end = asyncio.get_running_loop().time() + grace
        while asyncio.get_running_loop().time() < end:
            try:
                msg = await asyncio.wait_for(kc.get_iopub_msg(), timeout=1.0)
            except TimeoutError:
                continue
            if msg["parent_header"].get("msg_id") != msg_id:
                continue
            if self._apply(msg, out):
                return

    @staticmethod
    def _apply(msg: dict[str, Any], out: ExecResult) -> bool:
        """Fold one iopub message into the result. True means execution is done."""
        kind, content = msg["msg_type"], msg["content"]

        if kind == "stream":
            if content["name"] == "stdout":
                out.stdout += content["text"]
            else:
                out.stderr += content["text"]
        elif kind in ("display_data", "execute_result"):
            data = content.get("data", {})
            if (
                "image/png" in data
                and len(out.images) < settings.max_images
                and len(data["image/png"]) <= 2_000_000
            ):
                out.images.append(data["image/png"])
            elif "text/plain" in data:
                out.results.append(data["text/plain"])
        elif kind == "error":
            out.error = {
                "ename": content["ename"],
                "evalue": content["evalue"],
                # Last few frames only: a deep traceback is mostly library
                # internals, and every line costs the model context.
                "traceback": content.get("traceback", [])[-6:],
            }
        elif kind == "status" and content["execution_state"] == "idle":
            return True
        return False

    @staticmethod
    def _truncate(out: ExecResult) -> None:
        """Bound TOTAL text, not two named fields."""
        cap = settings.max_output_chars
        note = f"\n... [truncated at {cap} chars]"

        for attr in ("stdout", "stderr"):
            text = getattr(out, attr)
            if len(text) > cap:
                setattr(out, attr, text[:cap] + note)
                out.truncated = True

        budget = cap - min(len(out.stdout), cap) - min(len(out.stderr), cap)
        budget = max(budget, cap // 4)  # always leave room for a repr
        kept: list[str] = []
        for value in out.results:
            if budget <= 0:
                out.truncated = True
                break
            if len(value) > budget:
                kept.append(value[:budget] + note)
                out.truncated = True
                budget = 0
            else:
                kept.append(value)
                budget -= len(value)
        out.results = kept


pool = KernelPool()
