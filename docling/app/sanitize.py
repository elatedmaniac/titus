"""Pre-parse admission checks on bytes we are about to hand a parser."""

from __future__ import annotations

import io
import re
import zipfile
import zlib

# Ratio and totals are deliberately generous: a real .docx of scanned pages
# compresses well. These catch the pathological case, not the large one.
MAX_UNCOMPRESSED = 512 * 1024 * 1024  # 512 MB expanded, whatever the input
MAX_RATIO = 200  # expanded / compressed
MAX_MEMBERS = 5_000  # a .docx has tens, not thousands

# Match LaTeX shell-escape primitives before parsing.
_LATEX_EXEC = re.compile(rb"\\(write18|immediate\s*\\write18|openout|input\s*\{\s*\|)", re.I)


class UnsafeDocument(ValueError):
    """The bytes are refused before any parser sees them."""


# What zipfile raises for bytes that are not the archive their headers describe: its own
# error, the decompressor's, and the plain ones a forged offset, version or flag reaches
# (a negative seek is a ValueError, an unknown format version a NotImplementedError, an
# encrypted member a RuntimeError).
_DAMAGED = (
    zipfile.BadZipFile,
    zlib.error,
    RuntimeError,
    NotImplementedError,
    EOFError,
    ValueError,
    OSError,
)


def sniff(data: bytes, filename: str = "") -> str:
    """The format the BYTES are, not the one the name claims."""
    head = data[:8]
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"  # docx, and anything else zip-shaped
    low = data[:4096].lstrip().lower()
    if low.startswith(b"<?xml") or low.startswith(b"<!doctype article"):
        return "xml"
    if low.startswith(b"<!doctype html") or low.startswith(b"<html") or b"<head" in low:
        return "html"
    if data[:1] == b"\x1f" and data[1:2] == b"\x8b":
        return "gzip"
    return "text"


MAX_NESTING = 3  # a .docx may embed an .xlsx (itself a zip); deeper is not a document


def assert_safe_archive(data: bytes, *, _depth: int = 0, _budget: list[int] | None = None) -> None:
    """Refuse a zip that would expand out of proportion. The header sizes are a first, cheap
    screen; the decision is made on the bytes actually decompressed, because a member's
    declared size is whatever its author wrote. Nested archives share one budget."""
    budget = _budget if _budget is not None else [MAX_UNCOMPRESSED]
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except _DAMAGED as exc:
        raise UnsafeDocument(f"not a readable archive: {exc}") from exc

    if len(infos) > MAX_MEMBERS:
        raise UnsafeDocument(f"archive has {len(infos)} members, limit {MAX_MEMBERS}")

    total = sum(i.file_size for i in infos)
    if total > MAX_UNCOMPRESSED:
        raise UnsafeDocument(
            f"archive expands to {total // 1048576} MB, limit {MAX_UNCOMPRESSED // 1048576} MB"
        )
    _ratio(total, len(data))
    for i in infos:
        name = i.filename.replace("\\", "/")
        if name.startswith("/") or ".." in name.split("/"):
            raise UnsafeDocument(f"archive member escapes its root: {i.filename!r}")

    actual = 0
    for i in infos:
        head, body, size = b"", bytearray(), 0
        try:
            with zf.open(i) as member:
                while chunk := member.read(1 << 20):
                    size += len(chunk)
                    actual += len(chunk)
                    budget[0] -= len(chunk)
                    if budget[0] < 0:
                        raise UnsafeDocument(
                            f"archive expands past {MAX_UNCOMPRESSED // 1048576} MB "
                            "(measured, not declared)"
                        )
                    if not head:
                        head = chunk[:4]
                    if head == b"PK\x03\x04":
                        body += chunk
        except UnsafeDocument:
            raise
        except _DAMAGED as exc:
            # A size or CRC that does not match the bytes is a forged header.
            raise UnsafeDocument(
                f"archive member {i.filename!r} does not match its header: {exc}"
            ) from exc
        if size != i.file_size:
            raise UnsafeDocument(
                f"archive member {i.filename!r} holds {size} bytes but declares {i.file_size}"
            )
        if head == b"PK\x03\x04":
            if _depth + 1 >= MAX_NESTING:
                raise UnsafeDocument(f"archives nested more than {MAX_NESTING} deep")
            assert_safe_archive(bytes(body), _depth=_depth + 1, _budget=budget)
    _ratio(actual, len(data), measured=True)


def _ratio(expanded: int, packed: int, *, measured: bool = False) -> None:
    if packed and expanded / max(packed, 1) > MAX_RATIO:
        raise UnsafeDocument(
            f"archive expansion ratio {expanded / packed:.0f}x exceeds {MAX_RATIO}x"
            f"{' (measured)' if measured else ''} "
            f"-- this is the shape of a decompression bomb, not a document"
        )


def assert_safe_latex(data: bytes) -> None:
    """Refuse TeX shell-escape primitives."""
    m = _LATEX_EXEC.search(data)
    if m:
        raise UnsafeDocument(
            f"LaTeX shell-escape primitive {m.group(1).decode(errors='replace')!r} refused"
        )


def sanitize(data: bytes, filename: str = "") -> str:
    """Run every applicable check. Returns the sniffed format, raises on refusal."""
    kind = sniff(data, filename)
    if kind == "zip":
        assert_safe_archive(data)
    if kind in ("text", "gzip") or filename.lower().endswith((".tex", ".latex")):
        assert_safe_latex(data)
    return kind
