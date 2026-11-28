"""Audit hook for sandbox kernels and every interpreter they start, however it was launched."""

import os
import sys

# Events worth a line every time. All are rare in ordinary analysis and all
# are the first move of something that is not ordinary analysis.
_ALWAYS = frozenset(
    {
        # network: the attempt, not the packet -- the worker has no network
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        # process and host
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.fork",
        "os.putenv",
        "os.setuid",
        "os.setgid",
        # native code loading -- rare, and the way out of the interpreter
        "ctypes.dlopen",
        "ctypes.dlsym",
        # reaching into the interpreter's own objects, which is how a hook is tampered with
        "gc.get_objects",
        "gc.get_referrers",
        "gc.get_referents",
        # anything that reaches out
        "urllib.Request",
        "http.client.connect",
        "ftplib.connect",
        "smtplib.connect",
        "socket.sendto",
    }
)
# MEASURED, not guessed: `exec` and `compile` fire on every module import and
# `socket.__new__` on every socket object, including ones never connected.
_NEVER_PREFIX = ("import", "object.", "builtins.", "sys.", "code.", "marshal.")
_MAX_PER_KEY = 3  # then a single "suppressed" line, once


def _read(path: str) -> bytes:
    try:
        # Every interpreter in the image runs this; keep pathlib out of startup.
        with open(path, "rb") as stream:  # noqa: PTH123
            return stream.read(65536)
    except OSError:
        return b""


def _worker_container(cmdline: bytes) -> bool:
    """PID 1 of a sandbox worker is the worker server; the supervisor's is not."""
    return b"worker.server" in cmdline


def _session(environ: bytes) -> str:
    for entry in environ.split(b"\0"):
        if entry.startswith(b"WORKER_SESSION="):
            return entry.partition(b"=")[2].decode("ascii", "replace")[:80]
    return ""


def _active() -> bool:
    """Kernels, and anything they spawn even with a scrubbed environment.

    `docker exec` processes (the broker's RPC client) have parent PID 0 inside the
    container; everything a kernel starts descends from PID 1 instead.
    """
    if os.environ.get("DS_AUDIT") == "1":
        return True
    return os.getpid() != 1 and os.getppid() != 0 and _worker_container(_read("/proc/1/cmdline"))


def _install() -> None:
    session = os.environ.get("DS_AUDIT_SESSION") or _session(_read("/proc/1/environ")) or "?"
    workspace = os.environ.get("DS_WORKSPACE_DIR", "/workspace")
    # A private descriptor: replacing sys.stderr or closing fd 2 does not blind the hook.
    sink = os.dup(2)
    seen: dict[str, int] = {}
    busy = [False]  # writing the record itself raises audit events

    def write(line: str) -> None:
        data = line.encode("utf-8", "replace")
        try:
            os.write(sink, data)
        except OSError:
            os.write(2, b"audit event=sink-lost " + data)

    def emit(kind: str, detail: str) -> None:
        if busy[0]:
            return
        busy[0] = True
        try:
            key = f"{kind}|{detail}"
            n = seen.get(key, 0) + 1
            seen[key] = n
            if n > _MAX_PER_KEY:
                if n == _MAX_PER_KEY + 1:
                    write(
                        f"audit session={session} event={kind} detail={detail} "
                        f"suppressed=further-repeats\n"
                    )
                return
            write(f"audit session={session} event={kind} detail={detail}\n")
        except Exception:  # noqa: BLE001, S110
            # An audit hook that can raise can break the thing it audits.
            pass
        finally:
            busy[0] = False

    def hook(event: str, args: tuple) -> None:
        if event.startswith(_NEVER_PREFIX):
            return
        if event == "open":
            # Writes outside the session's own directory only; args[0] may be a descriptor.
            if not args or not isinstance(args[0], (str, bytes)):
                return
            path = str(args[0])[:200]
            mode = str(args[1]) if len(args) > 1 and args[1] else ""
            if not any(c in mode for c in "wxa+") or path.startswith(workspace):
                return
            emit("write", f"{path} mode={mode}".replace("\n", " "))
            return
        if event in _ALWAYS:
            # Truncate hard: a cell controls these values and the line is shipped.
            detail = ",".join(str(a)[:120] for a in args[:2]) if args else ""
            emit(event, detail.replace("\n", " ").replace("\r", " ")[:240])

    sys.addaudithook(hook)
    write(f"audit session={session} event=hook-installed detail=pid={os.getpid()}\n")


if _active():
    _install()
