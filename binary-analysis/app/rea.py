"""One REA process (`rea mcp`, stdio) and the one binary it has open.

REA keeps a single active target per server, so the front keeps a single child and a lock:
a call for another file closes the current one and opens the next. A call that times out
or a child that dies is replaced by a fresh process; nothing about a submitted file
survives in the child beyond that.

Only `call()` reaches REA, and only with a tool name from `ALLOWED`: REA also ships tools
that run or instrument a target (process capture, debuggers, Frida, browsers, adb), and
none of them is reachable from here.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os

log = logging.getLogger("rea")

# Every REA tool this service may call. All are static: they read the file or Ghidra's
# analysis of it. Adding a name here is a security decision, not a convenience.
ALLOWED = frozenset(
    {
        "open_binary",
        "close_binary",
        "binary_overview",
        "list_strings",
        "search_strings",
        "search_procedures",
        "analyze_function",
        "procedure_assembly",
        "procedure_callers",
        "procedure_callees",
        "xrefs",
        "find_xrefs_to_name",
        "get_call_graph",
        "trace_feature",
        "list_segments",
        "read_bytes",
        "inspect_byte_entropy",
        "inspect_native_exports",
        "inspect_with_objdump",
        "inspect_pe_imports",
        "inspect_pe_resources",
        "inspect_pe_certificates",
        "inspect_pe_load_config",
        "inspect_elf_notes",
        "inspect_kernel_module",
        "inspect_go_binary",
        "inspect_rust_binary",
        "inspect_managed_artifact",
        "inspect_python_pyc",
        "inspect_erlang_beam",
        "inspect_android_package",
        "inspect_macho",
    }
)

OPEN_TIMEOUT = float(os.environ.get("REA_OPEN_TIMEOUT", "540"))
CALL_TIMEOUT = float(os.environ.get("REA_CALL_TIMEOUT", "240"))
# One MCP message: REA's own inline limit is 16 MiB; a line beyond this is a broken child.
MAX_LINE = 64 * 1024 * 1024
COMMAND = ("rea", "mcp")


class ReaError(Exception):
    """REA answered with an error, or could not answer."""

    def __init__(self, message: str, *, code: str = "error", retryable: bool = False):
        super().__init__(message)
        self.code, self.retryable = code, retryable


def error_text(result: dict) -> tuple[str, str]:
    """(code, message) of a REA tool error: its message plus the issues it names."""
    text = " ".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
    try:
        err = json.loads(text)["error"]
    except (ValueError, KeyError, TypeError):
        return "error", text[:600] or "REA reported an error without a message."
    issues = "; ".join(
        str(i.get("message", ""))[:200] for i in (err.get("details") or {}).get("issues", [])[:4]
    )
    message = str(err.get("message", ""))[:400]
    return str(err.get("code", "error")), f"{message} {issues}".strip()


class Rea:
    def __init__(self, command: tuple[str, ...] = COMMAND, env: dict[str, str] | None = None):
        self._command, self._env = command, env
        self._proc: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task | None = None
        self._waiting: dict[int, asyncio.Future] = {}
        self._next = 0
        self.lock = asyncio.Lock()
        self.target: str | None = None  # the path REA has open
        self.opened: dict = {}  # what REA said the open file is: format, kind, architecture
        self.identity: dict = {}

    # ── process ─────────────────────────────────────────────────────────────
    async def _start(self) -> None:
        # The argv is the module constant COMMAND (tests pass their own); the file to analyse goes
        # to REA as a request, never as an argument.
        # nosemgrep: python.lang.security.audit.dangerous-asyncio-create-exec-audit.dangerous-asyncio-create-exec-audit
        self._proc = await asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=self._env,
            limit=MAX_LINE,
            start_new_session=True,
        )
        self._reader = asyncio.create_task(self._read(self._proc))
        init = await self._rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "binary-analysis", "version": "1"},
            },
            30,
        )
        self.identity = init.get("serverInfo") or {}
        await self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    async def _read(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        try:
            while line := await proc.stdout.readline():
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                fut = self._waiting.pop(msg.get("id"), None) if isinstance(msg, dict) else None
                if fut is not None and not fut.done():
                    fut.set_result(msg)
        except (ValueError, asyncio.LimitOverrunError):
            log.error("REA wrote a line beyond %d bytes", MAX_LINE)
        finally:
            for fut in self._waiting.values():
                if not fut.done():
                    fut.set_exception(
                        ReaError("The analysis engine stopped.", code="engine_stopped")
                    )
            self._waiting.clear()

    async def _send(self, msg: dict) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(msg).encode() + b"\n")
        await self._proc.stdin.drain()

    async def _rpc(self, method: str, params: dict, timeout: float) -> dict:
        self._next += 1
        n = self._next
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._waiting[n] = fut
        await self._send({"jsonrpc": "2.0", "id": n, "method": method, "params": params})
        try:
            msg = await asyncio.wait_for(fut, timeout)
        except TimeoutError:
            self._waiting.pop(n, None)
            raise
        if "error" in msg:
            raise ReaError(
                str(msg["error"].get("message", "protocol error"))[:400], code="protocol"
            )
        return msg.get("result") or {}

    async def stop(self) -> None:
        """Kill the child and everything it started (Ghidra's JVM is in its session)."""
        proc, self._proc, self.target = self._proc, None, None
        if self._reader is not None:
            self._reader.cancel()
            self._reader = None
        if proc is None or proc.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, 9)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), 10)

    def alive(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    # ── calls (hold `lock`) ─────────────────────────────────────────────────
    async def call(self, tool: str, arguments: dict, timeout: float = CALL_TIMEOUT) -> dict:
        """One allowlisted REA tool. Returns the tool result; raises ReaError on a tool error.
        A timeout or a dead child retires the process, so the next call starts clean."""
        if tool not in ALLOWED:
            raise ReaError(f"{tool} is not offered by this service.", code="not_offered")
        if not self.alive():
            await self.stop()
            await self._start()
        try:
            result = await self._rpc("tools/call", {"name": tool, "arguments": arguments}, timeout)
        except TimeoutError:
            await self.stop()
            raise ReaError(
                f"{tool} did not finish within {int(timeout)} s; the engine was restarted.",
                code="timeout",
                retryable=True,
            ) from None
        except ReaError as exc:
            if exc.code == "engine_stopped":
                await self.stop()
            raise
        if result.get("isError"):
            code, message = error_text(result)
            raise ReaError(message, code=code)
        return result

    async def ensure_open(self, path: str) -> dict:
        if self.target == path and self.alive():
            return self.opened
        if self.target is not None and self.alive():
            with contextlib.suppress(ReaError):
                await self.call("close_binary", {}, 60)
        self.target = None
        result = await self.call("open_binary", {"path": path}, OPEN_TIMEOUT)
        self.opened = (result.get("structuredContent") or {}).get("result") or {}
        self.target = path
        return self.opened
