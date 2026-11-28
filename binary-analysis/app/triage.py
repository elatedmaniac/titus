"""Triage of a file in the vault: what it is, without analysing its code.

A vault file can be 15 GB (a disk image, firmware, a memory dump, an archive), far past what
Ghidra can load. Triage reads it where it is stored (the vault volume, mounted read-only)
and answers, for any size:

  type       what `file` says it is
  entropy    a map of sampled windows across the file: where it is compressed or encrypted
  strings    notable strings (URLs, paths, commands, ...) with file offsets, from as much
             of the file as the time and byte budgets allow, and how much that was
  contents   the members 7-Zip can list (archives, disk and firmware images, filesystems)

Nothing is extracted and nothing is run. Each part has its own budget and fails alone: a
file 7-Zip cannot read still gets its type, entropy and strings. Results are kept on the
results volume by sha256, so a file is triaged once.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from . import views

log = logging.getLogger("binary-analysis.triage")

VAULT = Path(os.environ.get("REA_VAULT_DIR", "/vault/store"))
RESULTS = Path(os.environ.get("REA_RESULTS_DIR", "/results"))
# Strings are scanned from the start of the file until either budget runs out.
SCAN_BYTES = int(os.environ.get("REA_TRIAGE_SCAN_BYTES", str(4 * 1024**3)))
SCAN_SECONDS = float(os.environ.get("REA_TRIAGE_SCAN_SECONDS", "600"))
LIST_SECONDS = float(os.environ.get("REA_TRIAGE_LIST_SECONDS", "180"))
WINDOW = 8 * 1024 * 1024  # bytes read per step of the string scan
CARRY_MAX = 64 * 1024  # the most of an unfinished run carried into the next step
ENTROPY_WINDOWS = 256
ENTROPY_SAMPLE = 64 * 1024
MEMBERS_SHOWN = 400
QUEUE_MAX = 4
_SHA = re.compile(r"^[a-f0-9]{64}$")
_RUN = re.compile(rb"[\x20-\x7e]{6,}")

_lock = threading.Lock()
_jobs: dict[str, dict] = {}  # sha256 -> {"state": queued|running, "started": ts}


def vault_path(sha256: str) -> Path | None:
    """Where this file is kept: the vault, or the members extracted from vault files. None
    when it is in neither."""
    from . import members

    return members.resolve(sha256)


def _result_path(sha256: str) -> Path:
    if not _SHA.match(sha256 or ""):
        raise ValueError("not a sha256")
    return RESULTS / f"{sha256}.json"


# ── the parts ─────────────────────────────────────────────────────────────────


def file_type(path: Path) -> str:
    out = subprocess.run(  # noqa: S603 -- fixed argv, the path is the vault's own
        ["file", "-b", str(path)],  # noqa: S607
        capture_output=True,
        timeout=30,
        check=False,
    )
    return out.stdout.decode("utf-8", "replace").strip()[:300]


def _entropy(block: bytes) -> float:
    if not block:
        return 0.0
    total = len(block)
    return -sum(
        (n / total) * math.log2(n / total)
        for n in (block.count(bytes([b])) for b in range(256))
        if n
    )


def entropy_map(path: Path, size: int) -> dict:
    """Entropy of up to ENTROPY_WINDOWS evenly spaced samples. A sample is a slice of its
    window, so a small high-entropy region inside a window can be missed; the map shows the
    file's shape, not every byte."""
    count = max(1, min(ENTROPY_WINDOWS, math.ceil(size / ENTROPY_SAMPLE)))
    step = size / count
    windows = []
    with path.open("rb") as f:
        for i in range(count):
            offset = int(i * step)
            f.seek(offset)
            windows.append(
                {"offset": offset, "entropy": round(_entropy(f.read(ENTROPY_SAMPLE)), 2)}
            )
    values = [w["entropy"] for w in windows]
    high = sum(v >= 7.2 for v in values)
    return {
        "mean": round(sum(values) / len(values), 2),
        "high_share": round(high / len(values), 2),
        "windows": windows,
        "sampled_bytes": min(size, count * ENTROPY_SAMPLE),
        "note": (
            "entropy at or above 7.2 suggests compressed or encrypted data; it proves neither. "
            "Each window is a 64 KiB sample."
        ),
    }


def strings(
    path: Path, size: int, *, max_bytes: int | None = None, max_seconds: float | None = None
) -> dict:
    """Notable strings from the start of the file, as far as the budgets reach."""
    limit_bytes = SCAN_BYTES if max_bytes is None else max_bytes
    limit_seconds = SCAN_SECONDS if max_seconds is None else max_seconds
    deadline = time.monotonic() + limit_seconds
    classes: dict[str, dict] = {}
    seen: set[tuple[str, str]] = set()
    total = 0
    position = 0
    carry = b""
    with path.open("rb") as f:
        while position < min(size, limit_bytes) and time.monotonic() < deadline:
            block = f.read(min(WINDOW, limit_bytes - position))
            if not block:
                break
            data = carry + block
            base = position - len(carry)
            last = position + len(block) >= size
            rows = []
            held = b""
            for m in _RUN.finditer(data):
                # A run touching the end may continue in the next block: carry it over
                # whole (bounded) and read it then, so it is seen once and complete.
                if not last and m.end() == len(data):
                    held = data[max(m.start(), len(data) - CARRY_MAX) :]
                    continue
                text = m.group().decode("ascii")
                for i in range(0, len(text), views.RAW_RUN):
                    rows.append(
                        {
                            "offset": f"file:{base + m.start() + i:#x}",
                            "value": text[i : i + views.RAW_RUN],
                        }
                    )
            total += len(rows)
            found = views.notable(rows)["classes"]
            for name, got in found.items():
                kept = classes.setdefault(name, {"count": 0, "shown": []})
                for row in got["shown"]:
                    if (name, row["value"]) in seen:
                        continue
                    seen.add((name, row["value"]))
                    kept["count"] += 1
                    if len(kept["shown"]) < views.PER_CLASS:
                        kept["shown"].append(row)
                # What notable() counted beyond its own shown rows.
                kept["count"] += max(0, got["count"] - len(got["shown"]))
            position += len(block)
            # Printable bytes at the very end that are too short to be a run yet may
            # still begin one: keep them too.
            if not held and not last:
                tail = re.search(rb"[\x20-\x7e]{1,5}\Z", data)
                held = tail.group() if tail else b""
            carry = held
    return {
        "classes": classes,
        "total_strings": total,
        "scanned_bytes": position,
        "complete": position >= size,
        "note": (
            "'at' is a file offset. Only ASCII runs of six or more characters are read, from "
            "the start of the file; when 'complete' is false the rest was not scanned."
        ),
    }


_FIELD = re.compile(r"^(\w[\w ]*?) = (.*)$")


def contents(path: Path) -> dict:
    """The members 7-Zip lists, without extracting any. A file it cannot read as a container
    says so; that is the usual answer for a plain executable or a memory dump."""
    try:
        out = subprocess.run(  # noqa: S603 -- fixed argv, the path is the vault's own
            ["7z", "l", "-slt", "-ba", "-p", "-sccUTF-8", str(path)],  # noqa: S607
            capture_output=True,
            timeout=LIST_SECONDS,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"readable": False, "why": f"listing did not finish in {LIST_SECONDS:.0f} s"}
    except FileNotFoundError:
        return {"readable": False, "why": "7-Zip is not installed"}
    text = out.stdout.decode("utf-8", "replace")
    members: list[dict] = []
    current: dict = {}
    for line in [*text.splitlines(), ""]:
        found = _FIELD.match(line)
        if found:
            current[found[1]] = found[2]
            continue
        if current.get("Path"):
            is_dir = current.get("Folder") == "+" or current.get("Attributes", "").startswith("D")
            try:
                length = int(current.get("Size") or 0)
            except ValueError:
                length = 0
            members.append({"path": current["Path"][:300], "size": length, "dir": is_dir})
        current = {}
    if not members:
        why = out.stderr.decode("utf-8", "replace").strip().splitlines()
        return {
            "readable": False,
            "why": (why[-1][:200] if why else "7-Zip does not read this as a container"),
        }
    files = [m for m in members if not m["dir"]]
    largest = sorted(files, key=lambda m: -m["size"])[:20]
    return {
        "readable": True,
        "members": len(members),
        "files": len(files),
        "bytes_inside": sum(m["size"] for m in files),
        "shown": members[:MEMBERS_SHOWN],
        "not_shown": max(0, len(members) - MEMBERS_SHOWN),
        "largest": largest,
        "note": "a listing only: nothing was extracted, and names come from the file itself",
    }


def triage(path: Path) -> dict:
    """Every part, each failing alone."""
    started = time.time()
    size = path.stat().st_size
    result: dict = {"size": size, "errors": {}}
    for name, part in (
        ("type", lambda: file_type(path)),
        ("entropy", lambda: entropy_map(path, size)),
        ("strings", lambda: strings(path, size)),
        ("contents", lambda: contents(path)),
    ):
        try:
            result[name] = part()
        except Exception as exc:  # noqa: BLE001 -- one part failing must not lose the rest
            result["errors"][name] = f"{type(exc).__name__}: {exc}"[:300]
            log.warning("triage part failed part=%s kind=%s", name, type(exc).__name__)
    result["seconds"] = round(time.time() - started, 1)
    return result


# ── jobs ──────────────────────────────────────────────────────────────────────


def status(sha256: str) -> dict:
    """{"state": absent | queued | running | done | failed, "result"?}."""
    path = _result_path(sha256)
    if path.is_file():
        try:
            stored = json.loads(path.read_text())
        except (OSError, ValueError):
            stored = None
        if isinstance(stored, dict):
            return {"state": stored.get("state", "done"), "result": stored}
    with _lock:
        job = _jobs.get(sha256)
    return {"state": job["state"]} if job else {"state": "absent"}


def _run(sha256: str, path: Path) -> None:
    with _lock:
        _jobs[sha256]["state"] = "running"
    try:
        result = {"sha256": sha256, "state": "done", **triage(path)}
    except Exception as exc:  # noqa: BLE001 -- recorded as the job's outcome
        result = {
            "sha256": sha256,
            "state": "failed",
            "error": f"{type(exc).__name__}: {exc}"[:300],
        }
    try:
        RESULTS.mkdir(parents=True, exist_ok=True)
        tmp = _result_path(sha256).with_suffix(".tmp")
        tmp.write_text(json.dumps(result, separators=(",", ":")))
        tmp.replace(_result_path(sha256))
    except OSError:
        log.exception("triage result not written sha256=%s", sha256[:12])
    finally:
        with _lock:
            _jobs.pop(sha256, None)
    log.info(
        "triage sha256=%s state=%s seconds=%s", sha256[:12], result["state"], result.get("seconds")
    )


def start(sha256: str) -> dict:
    """Begin triage unless it is done or under way. Returns `status`, or raises LookupError
    when the vault has no such file and OverflowError when too many are waiting."""
    current = status(sha256)
    if current["state"] != "absent":
        return current
    path = vault_path(sha256)
    if path is None:
        raise LookupError("no such file in the vault")
    with _lock:
        if sha256 in _jobs:
            return {"state": _jobs[sha256]["state"]}
        if len(_jobs) >= QUEUE_MAX:
            raise OverflowError("too many files are being triaged")
        _jobs[sha256] = {"state": "queued", "started": time.time()}
    threading.Thread(
        target=_serial, args=(sha256, path), name=f"triage-{sha256[:8]}", daemon=True
    ).start()
    return {"state": "queued"}


_serial_lock = threading.Lock()


def _serial(sha256: str, path: Path) -> None:
    """One triage at a time: each reads gigabytes."""
    with _serial_lock:
        _run(sha256, path)
