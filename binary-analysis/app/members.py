"""Members: one file taken out of a container that is in the vault (or out of another
member), so it can be triaged and analysed on its own.

The vault is mounted read-only, so a member lives here, on the work volume, named by its
sha256 like a vault file. It is derived data: it can always be extracted again while its
parent exists, so the store is a cache with a size cap, oldest first out.

Extraction is 7-Zip writing one member to a pipe. Nothing is written under a name from the
archive, so a member called `../../x` is only a name; the bytes are counted as they arrive and
7-Zip is stopped at the size limit, so an archive that expands without end cannot fill the disk.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("binary-analysis.members")

VAULT = Path(os.environ.get("REA_VAULT_DIR", "/vault/store"))
ROOT = Path(os.environ.get("REA_MEMBERS_DIR", "/work/members"))
MAX_MEMBER = int(os.environ.get("REA_MAX_MEMBER_BYTES", str(2 * 1024**3)))
MAX_TOTAL = int(os.environ.get("REA_MAX_MEMBERS_BYTES", str(40 * 1024**3)))
EXTRACT_SECONDS = float(os.environ.get("REA_EXTRACT_SECONDS", "900"))
_SHA = re.compile(r"^[a-f0-9]{64}$")
_lock = threading.Lock()  # one extraction at a time
# The sha256s eviction must not drop: members with work in progress or a readable analysis.
# The server sets it (it owns the job tables); alone, nothing is pinned.
pinned: Callable[[], set[str]] = set


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


def resolve(sha256: str) -> Path | None:
    """The file with this sha256: in the vault, or a member extracted here. None if neither."""
    if not _SHA.match(sha256 or ""):
        return None
    for path in (VAULT / sha256[:2] / sha256, ROOT / sha256):
        if path.is_file():
            return path
    return None


def info(sha256: str) -> dict | None:
    """What is recorded about a member: its name in its parent, the parent, its size."""
    if not _SHA.match(sha256 or ""):
        return None
    try:
        return json.loads((ROOT / f"{sha256}.json").read_text())
    except (OSError, ValueError):
        return None


def _evict(keep: str) -> None:
    """Drop the oldest members until the store fits MAX_TOTAL, never `keep` or a pinned one.
    When only pinned members are left the store may stay over the cap until their work ends."""
    try:
        held = set(pinned()) | {keep}
    except Exception:  # noqa: BLE001 -- if the pins cannot be read, evict nothing this time
        log.warning("member pins unreadable; nothing evicted")
        return
    files = sorted(
        (p for p in ROOT.iterdir() if p.is_file() and _SHA.match(p.name)),
        key=lambda p: p.stat().st_mtime,
    )
    total = sum(p.stat().st_size for p in files)
    for path in files:
        if total <= MAX_TOTAL:
            break
        if path.name in held:
            continue
        total -= path.stat().st_size
        path.unlink(missing_ok=True)
        (ROOT / f"{path.name}.json").unlink(missing_ok=True)
        log.info("member evicted sha256=%s", path.name[:12])


def extract(parent: str, member: str) -> dict:
    """Take `member` out of the file `parent` (a sha256). Returns {sha256, size, name, parent}."""
    source = resolve(parent)
    if source is None:
        raise Refused(404, "no such file to extract from")
    name = str(member or "")
    if not name or len(name) > 1000 or "\x00" in name:
        raise Refused(400, "member: the path of one member, as the listing shows it")
    ROOT.mkdir(parents=True, exist_ok=True)
    with _lock:
        tmp = ROOT / f".extract-{os.getpid()}-{threading.get_ident()}.part"
        digest, size = hashlib.sha256(), 0
        deadline = time.monotonic() + EXTRACT_SECONDS
        # -spd: the member name is a name, not a pattern. -so: its bytes go to the pipe.
        proc = subprocess.Popen(  # noqa: S603 -- fixed argv; the member is one argument after --
            ["7z", "e", "-so", "-spd", "-p", "-bd", "-sccUTF-8", str(source), "--", name],  # noqa: S607
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )
        problem: Refused | None = None
        # A read blocks while 7-Zip writes nothing, so the deadline is also kept by a timer
        # that stops it; the loop then sees the pipe close.
        watchdog = threading.Timer(EXTRACT_SECONDS, proc.kill)
        watchdog.daemon = True
        watchdog.start()
        try:
            with tmp.open("wb") as out:
                assert proc.stdout is not None
                while True:
                    block = proc.stdout.read(1 << 20)
                    if not block:
                        break
                    size += len(block)
                    if size > MAX_MEMBER:
                        problem = Refused(
                            413, f"a member is limited to {MAX_MEMBER // 1024**2} MiB"
                        )
                        break
                    if time.monotonic() > deadline:
                        problem = Refused(504, "extraction did not finish in time")
                        break
                    out.write(block)
                    digest.update(block)
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()
            errors = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
            proc.wait()
        if problem is None and time.monotonic() > deadline:
            problem = Refused(504, "extraction did not finish in time")
        if problem is None and size == 0:
            # 7-Zip prints nothing for a name it does not find, and exits cleanly.
            why = [line for line in errors.splitlines() if line.strip()]
            problem = Refused(
                404,
                f"no such member, or it is empty or a directory ({(why or ['no bytes'])[-1][:160]})",
            )
        if problem is None and proc.returncode not in (0, 1):
            last = (errors.strip().splitlines() or [f"exit code {proc.returncode}"])[-1]
            problem = Refused(422, f"7-Zip could not extract it ({last[:160]})")
        if problem is not None:
            tmp.unlink(missing_ok=True)
            raise problem
        sha256 = digest.hexdigest()
        target = ROOT / sha256
        if resolve(sha256) is None:
            tmp.chmod(0o440)
            tmp.replace(target)
        else:
            tmp.unlink(missing_ok=True)  # already in the vault, or extracted before
        record = {"sha256": sha256, "size": size, "name": name[-300:], "parent": parent}
        (ROOT / f"{sha256}.json").write_text(json.dumps(record))
        _evict(sha256)
    log.info("member extracted parent=%s sha256=%s bytes=%d", parent[:12], sha256[:12], size)
    return record
