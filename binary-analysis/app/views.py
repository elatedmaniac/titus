"""The views this service offers over one stored file, and how each is answered.

A view is a fixed recipe of REA static tools (app/rea.py ALLOWED) whose evidence envelopes
are reduced to what a reader needs: the normalized result, without digests, provenance
and limitation boilerplate, cut to a stated size. Every cut is reported, so "the list
ended" and "the list was cut" never look alike.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from .rea import Rea, ReaError

MAX_ROWS = 400  # ceiling on any `limit`
TEXT_CAP = 14_000  # pseudocode / assembly characters returned
RESULT_CAP = 24_000  # characters of one compacted result, as JSON

# Keys of REA's evidence model that say how a result was produced, not what it is.
_NOISE = frozenset(
    {
        "evidence_id",
        "limitations",
        "unknowns",
        "residual_unknowns",
        "view",
        "view_digest",
        "parent_evidence_id",
        "parent_digest",
        "parent_operation",
        "source_provider",
        "source_analysis_profile_digest",
        "source_parameters",
        "artifact",
        "artifact_sha256_after",
        "artifact_changed",
        "name_bytes_base64",
        "go_version_bytes_base64",
        "module_bytes_base64",
        "name_utf8_decodable",
        "provenance",
        "permissions",
        "selectable_fields",
        "relationship_coverage",
    }
)


def body(result: dict):
    """What a REA tool observed: the normalized result of its evidence envelope, or, when REA
    withheld an over-budget result because `detail` was omitted, its retained summary."""
    sc = result.get("structuredContent") or {}
    for key in ("normalized_result", "result", "raw_result", "summary"):
        if sc.get(key) is not None:
            return sc[key]
    return None


class Cut:
    """Counts what compaction dropped."""

    def __init__(self) -> None:
        self.rows = 0
        self.chars = 0


def compact(value, limit: int, cut: Cut, text_cap: int = 2_000):
    """`value` without provenance keys, lists cut to `limit` rows, strings to `text_cap`."""
    if isinstance(value, dict):
        return {
            k: compact(v, limit, cut, text_cap)
            for k, v in value.items()
            if k not in _NOISE and v is not None and v != [] and v != {}
        }
    if isinstance(value, list):
        if len(value) > limit:
            cut.rows += len(value) - limit
        return [compact(v, limit, cut, text_cap) for v in value[:limit]]
    if isinstance(value, str) and len(value) > text_cap:
        cut.chars += len(value) - text_cap
        return value[:text_cap]
    return value


# ── notable strings ───────────────────────────────────────────────────────────
# What a reader of an unknown binary looks for first. Order is display order; a string is
# filed under the first class it matches.
_CLASSES: tuple[tuple[str, re.Pattern], ...] = (
    # No word boundary before the scheme: unterminated strings sit back to back.
    ("url", re.compile(r"(?:https?|ftp|wss?|tcp|udp)://[^\s\"'<>]{4,120}", re.I)),
    (
        "ip_address",
        re.compile(
            r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
        ),
    ),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    (
        "registry_key",
        re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE\\|SYSTEM\\CurrentControlSet)", re.I),
    ),
    (
        "command",
        re.compile(
            r"\b(?:cmd(?:\.exe)?\s+/c|powershell|/bin/(?:ba)?sh\b|sh\s+-c|wget\s|curl\s|chmod\s|"
            r"schtasks|reg\s+add|rundll32|regsvr32|net\s+user|vssadmin|bcdedit|crontab|systemctl|"
            r"nc\s+-|base64\s+-d)",
            re.I,
        ),
    ),
    (
        "file_path",
        re.compile(
            r"(?:^|[\s\"'=])(?:[A-Za-z]:\\[^\s\"']{3,}|%[A-Z]+%\\[^\s\"']+|/(?:etc|tmp|var|usr|home|root|proc|dev|opt|bin|sbin)/[^\s\"']{2,})"
        ),
    ),
    (
        "credential_or_secret",
        re.compile(
            r"(?:passw(?:or)?d|secret|api[_-]?key|token|authorization:|BEGIN [A-Z ]*PRIVATE KEY)",
            re.I,
        ),
    ),
    (
        "crypto",
        re.compile(
            r"\b(?:AES|RSA|RC4|ChaCha|Salsa20|SHA-?(?:1|256|512)|MD5|HMAC|Curve25519|ed25519|PBKDF2|bcrypt)\b"
        ),
    ),
    ("user_agent", re.compile(r"\b(?:Mozilla/\d|User-Agent:)", re.I)),
    (
        "domain",
        re.compile(
            r"\b(?:[a-z0-9-]{2,}\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|onion|dev|app|co|me|cc|tk)\b",
            re.I,
        ),
    ),
    ("encoded_blob", re.compile(r"^[A-Za-z0-9+/]{48,}={0,2}$")),
)
PER_CLASS = 20
SNIPPET = 200

# ── raw strings ───────────────────────────────────────────────────────────────
# The engine lists the strings its analysis defined. That misses text a compiler stores
# without terminators (Go, Rust) or that no code references, so the file's bytes are also
# read directly, the way strings(1) does: printable ASCII runs and UTF-16LE runs.
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
RAW_LIMIT = 64 * 1024 * 1024
RAW_RUN = 4096  # a longer run is split, so one giant blob cannot be one row


def raw_strings(path: str) -> list[dict]:
    """Printable runs in the file's bytes, with file offsets."""
    with Path(path).open("rb") as f:
        data = f.read(RAW_LIMIT)
    rows = []
    for pattern, encoding in ((_ASCII_RUN, "ascii"), (_UTF16_RUN, "utf-16-le")):
        for m in pattern.finditer(data):
            text = m.group().decode(encoding, "replace")
            for i in range(0, len(text), RAW_RUN):
                step = i if encoding == "ascii" else i * 2
                rows.append(
                    {"offset": f"file:{m.start() + step:#x}", "value": text[i : i + RAW_RUN]}
                )
    return rows


def notable(rows: list) -> dict:
    """Strings filed by what they look like, at most PER_CLASS per class, with the counts
    of everything seen so a short list is never mistaken for a short binary."""
    found: dict[str, list] = {}
    counts: dict[str, int] = {}
    seen: set[tuple[str, str]] = set()
    for row in rows:
        value = row.get("value") if isinstance(row, dict) else None
        if not isinstance(value, str) or len(value) < 4:
            continue
        for name, pattern in _CLASSES:
            hits = (
                [pattern.search(value)]
                if len(value) <= SNIPPET
                else list(pattern.finditer(value))[:PER_CLASS]
            )
            if not hits or hits[0] is None:
                continue
            for hit in hits:
                # A long run (Go keeps its strings unterminated, back to back) is shown as
                # the match and a little around it, not as the whole run.
                shown = (
                    value
                    if len(value) <= SNIPPET
                    else value[max(0, hit.start() - 24) : hit.end() + 48]
                )
                if (name, shown) in seen:
                    continue
                seen.add((name, shown))
                counts[name] = counts.get(name, 0) + 1
                kept = found.setdefault(name, [])
                if len(kept) < PER_CLASS:
                    kept.append({"at": row.get("address") or row.get("offset"), "value": shown})
            break
    return {
        "total_strings": len(rows),
        "classes": {k: {"count": counts[k], "shown": v} for k, v in found.items()},
    }


# ── ELF imports ───────────────────────────────────────────────────────────────
# One row of `readelf --dyn-syms`; the name must be on the row (the null symbol has none).
_DYNSYM = re.compile(
    r"^[ \t]*\d+:[ \t]+[0-9a-f]+[ \t]+\d+[ \t]+(\w+)[ \t]+(\w+)[ \t]+\w+[ \t]+UND[ \t]+(\S+)", re.M
)


async def elf_imports(path: str) -> dict:
    """Undefined dynamic symbols, read by readelf (a header parse; nothing is executed)."""
    proc = await asyncio.create_subprocess_exec(
        "readelf",
        "-W",
        "--dyn-syms",
        path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 30)
    except TimeoutError:
        proc.kill()
        raise ReaError("readelf did not finish.", code="timeout") from None
    names = sorted(
        {m.group(3).split("@")[0] for m in _DYNSYM.finditer(out.decode("utf-8", "replace"))}
    )
    return {"format": "elf", "imported_symbols": names, "count": len(names)}


# ── views ─────────────────────────────────────────────────────────────────────
FORMATS = {
    "go": "inspect_go_binary",
    "rust": "inspect_rust_binary",
    "dotnet": "inspect_managed_artifact",
    "pe_resources": "inspect_pe_resources",
    "pe_certificates": "inspect_pe_certificates",
    "pe_tls": "inspect_pe_load_config",
    "elf_notes": "inspect_elf_notes",
    "kernel_module": "inspect_kernel_module",
    "pyc": "inspect_python_pyc",
    "beam": "inspect_erlang_beam",
    "apk": "inspect_android_package",
    "macho": "inspect_macho",
}
# Views that need a `target` (a function name or an address) or a `pattern`.
NEEDS_TARGET = frozenset(
    {"function", "assembly", "xrefs", "callgraph", "called_by", "calls", "bytes"}
)
NEEDS_PATTERN = frozenset({"trace"})
VIEWS = frozenset(
    {"overview", "strings", "functions", "imports", "exports", "segments", "entropy", "format"}
    | NEEDS_TARGET
    | NEEDS_PATTERN
)
_ADDRESS = re.compile(r"^(?:0x)?[0-9a-fA-F]{4,16}$")


def problem(view: str, target: str | None, pattern: str | None, kind: str | None) -> str | None:
    """Why a request cannot be answered, before any engine work."""
    if view not in VIEWS:
        return f"view must be one of: {', '.join(sorted(VIEWS))}"
    if view in NEEDS_TARGET and not target:
        return f"view {view} needs target: a function name or an address such as 0x401000"
    if view in NEEDS_PATTERN and not pattern:
        return f"view {view} needs pattern: the exact text to follow"
    if view == "format" and kind not in FORMATS:
        return f"view format needs kind, one of: {', '.join(sorted(FORMATS))}"
    if view == "bytes" and not _ADDRESS.match(target or ""):
        return "view bytes needs target as an address such as 0x401000"
    return None


async def _part(parts: dict, name: str, coro) -> None:
    """One section of the overview; a section that fails says so and the rest still answer."""
    try:
        parts[name] = await coro
    except ReaError as exc:
        parts[name] = {"unavailable": str(exc)[:300]}


async def overview(rea: Rea, path: str, opened: dict, cut: Cut) -> dict:
    fmt = str(opened.get("format") or "")
    parts: dict = {
        "format": fmt,
        "kind": opened.get("kind"),
        "architecture": opened.get("architecture"),
    }

    async def summary():
        b = body(await rea.call("binary_overview", {})) or {}
        # name@start+length, one short string each: the section table is context, not the point
        segments = [
            f"{s.get('name')}@{s.get('start')}+{s.get('length')}" for s in b.get("segments") or []
        ]
        rest = {k: v for k, v in b.items() if k != "segments"}
        return {**compact(rest, 40, cut), "segments": compact(segments, 48, cut)}

    async def entropy():
        b = body(await rea.call("inspect_byte_entropy", {"path": path})) or {}
        runs = [r for r in b.get("runs") or [] if r.get("classification") == "high"]
        return {
            "file_entropy": b.get("file_entropy"),
            "high_entropy_runs": compact(runs, 6, cut),
            "note": "entropy at or above 7.2 suggests compressed or encrypted data; it proves neither",
        }

    async def strings():
        analysed = body(await rea.call("list_strings", {"detail": "complete"})) or []
        known = {r.get("value") for r in analysed if isinstance(r, dict)}
        raw = [r for r in await asyncio.to_thread(raw_strings, path) if r["value"] not in known]
        out = notable([*analysed, *raw])
        out["note"] = (
            "'at' is an analysis address (0x...) for a string the engine defined, or a file "
            "offset (file:0x...) for text found in the raw bytes"
        )
        return {**out, "engine_strings": len(analysed), "raw_only_strings": len(raw)}

    async def imports():
        return await _imports(rea, path, fmt, 200, cut)

    async def exports():
        b = body(await rea.call("inspect_native_exports", {"path": path})) or {}
        names = [e.get("name") for e in b.get("exports") or []]
        return {"count": len(names), "names": compact(names, 80, cut)}

    await _part(parts, "analysis", summary())
    await _part(parts, "entropy", entropy())
    await _part(parts, "imports", imports())
    if fmt in ("elf", "pe"):
        await _part(parts, "exports", exports())
    await _part(parts, "notable_strings", strings())
    # Toolchain markers are cheap and change how the rest is read; absent ones are omitted.
    for kind, flag in (("go", "build_info_available"), ("rust", "auditable_metadata_available")):
        try:
            probe = body(await rea.call(FORMATS[kind], {"path": path, "detail": "summary"})) or {}
            if not (probe.get("source_coverage") or {}).get(flag):
                continue
            parts[f"{kind}_build_info"] = compact(
                body(await rea.call(FORMATS[kind], {"path": path})), 40, cut
            )
        except ReaError:
            continue
    return parts


async def _imports(rea: Rea, path: str, fmt: str, limit: int, cut: Cut) -> dict:
    if fmt == "elf":
        got = await elf_imports(path)
        return {**got, "imported_symbols": compact(got["imported_symbols"], limit, cut)}
    if fmt == "pe":
        return compact(body(await rea.call("inspect_pe_imports", {"path": path})), limit, cut)
    if fmt in ("macho", "mach-o"):
        return compact(body(await rea.call("inspect_macho", {"detail": "summary"})), limit, cut)
    raise ReaError(f"imports are not read for format {fmt or 'unknown'}.", code="unsupported")


async def run(
    rea: Rea,
    path: str,
    opened: dict,
    view: str,
    *,
    target: str | None = None,
    pattern: str | None = None,
    kind: str | None = None,
    limit: int = 100,
) -> dict:
    """Answer one view of the file REA has open, within RESULT_CAP characters: a result
    that is too long is asked again with fewer rows (the engine has it cached), and the
    rows left out are counted like any other cut. Caller holds `rea.lock`."""
    limit = max(1, min(int(limit), MAX_ROWS))
    while True:
        out = await _run(
            rea, path, opened, view, target=target, pattern=pattern, kind=kind, limit=limit
        )
        if (
            view == "overview"
            or limit <= 5
            or len(json.dumps(out, separators=(",", ":"))) <= RESULT_CAP
        ):
            return out
        limit = max(5, limit // 2)


async def _run(
    rea: Rea,
    path: str,
    opened: dict,
    view: str,
    *,
    target: str | None,
    pattern: str | None,
    kind: str | None,
    limit: int,
) -> dict:
    cut = Cut()
    fmt = str(opened.get("format") or "")
    if view == "overview":
        result = await overview(rea, path, opened, cut)
    elif view == "strings":
        if pattern:
            rows = body(
                await rea.call(
                    "search_strings", {"pattern": pattern, "mode": "regex", "detail": "complete"}
                )
            )
        else:
            rows = body(await rea.call("list_strings", {"detail": "complete"}))
        rows = [
            {"at": r.get("address"), "value": r.get("value")}
            for r in rows or []
            if isinstance(r, dict)
        ]
        known = {r["value"] for r in rows}
        try:
            wanted = re.compile(pattern) if pattern else None
        except re.error as exc:
            raise ReaError(
                f"pattern is not a valid regular expression: {exc}", code="invalid_request"
            ) from None
        for r in await asyncio.to_thread(raw_strings, path):
            hit = wanted.search(r["value"]) if wanted else True
            if hit and r["value"] not in known:
                value = r["value"]
                if wanted and len(value) > 400:  # a long raw run: the match and its surroundings
                    value = value[max(0, hit.start() - 60) : hit.end() + 200]
                rows.append({"at": r["offset"], "value": value})
        result = {"matches": len(rows), "strings": compact(rows, limit, cut, 400)}
    elif view == "functions":
        rows = body(
            await rea.call(
                "search_procedures",
                {"pattern": pattern or ".", "mode": "regex", "detail": "complete"},
            )
        )
        rows = [
            {"address": r.get("address"), "name": r.get("value")}
            for r in rows or []
            if isinstance(r, dict)
        ]
        result = {"matches": len(rows), "functions": compact(rows, limit, cut)}
    elif view == "function":
        result = compact(
            body(await rea.call("analyze_function", {"procedure": target, "detail": "complete"})),
            limit,
            cut,
            TEXT_CAP,
        )
    elif view == "assembly":
        result = compact(
            body(await rea.call("procedure_assembly", {"procedure": target})), limit, cut, TEXT_CAP
        )
    elif view == "xrefs":
        if _ADDRESS.match(target or ""):
            got = body(await rea.call("xrefs", {"address": target}))
        else:
            got = body(await rea.call("find_xrefs_to_name", {"name": target}))
        result = {"references_to": target, "from": compact(got, limit, cut)}
    elif view in ("called_by", "calls"):
        tool = "procedure_callers" if view == "called_by" else "procedure_callees"
        result = {view: compact(body(await rea.call(tool, {"procedure": target})), limit, cut)}
    elif view == "callgraph":
        got = body(await rea.call("get_call_graph", {"address": target, "direction": "forward"}))
        result = compact(got, limit, cut)
    elif view == "trace":
        result = compact(body(await rea.call("trace_feature", {"query": pattern})), limit, cut, 400)
    elif view == "imports":
        result = await _imports(rea, path, fmt, limit, cut)
    elif view == "exports":
        result = compact(body(await rea.call("inspect_native_exports", {"path": path})), limit, cut)
    elif view == "segments":
        result = compact(body(await rea.call("list_segments", {})), limit, cut)
    elif view == "entropy":
        result = compact(
            body(await rea.call("inspect_byte_entropy", {"path": path, "detail": "summary"})),
            limit,
            cut,
        )
    elif view == "bytes":
        got = body(
            await rea.call("read_bytes", {"address": target, "length": min(limit * 16, 4096)})
        )
        result = compact(got, limit, cut, 8200)
    else:  # format
        args = {} if kind == "macho" else {"path": path}
        result = compact(body(await rea.call(FORMATS[kind], args)), limit, cut, 4000)
    out = {"view": view, "result": result}
    if cut.rows or cut.chars:
        out["cut"] = {
            "rows_not_shown": cut.rows,
            "characters_not_shown": cut.chars,
            "note": "narrow with pattern or raise limit to see more",
        }
    return out
