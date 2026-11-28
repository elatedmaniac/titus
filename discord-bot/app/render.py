"""Turning a model answer into Discord messages."""

from __future__ import annotations

import re

LIMIT = 2000

_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_TABLE_DIV = re.compile(r"^\s*\|(?:\s*:?-{2,}:?\s*\|)+\s*$")
# Four or more hashes. Discord stops at three and renders the rest literally.
_DEEP_HEADING = re.compile(r"^\s{0,3}(#{4,})\s+(.*?)\s*#*\s*$")
# A horizontal rule: three or more of one marker, alone on the line.
_HRULE = re.compile(r"^\s{0,3}(?:-{3,}|\*{3,}|_{3,})\s*$")
_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")

_TABLE_MAX_WIDTH = 70


def _split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _render_table(rows: list[list[str]]) -> list[str]:
    """A Markdown table as something Discord actually renders."""
    if not rows:
        return []
    header, body = rows[0], rows[1:]
    width = [max(len(r[i]) if i < len(r) else 0 for r in rows) for i in range(len(header))]
    total = sum(width) + 3 * (len(width) - 1)

    if total <= _TABLE_MAX_WIDTH:
        out = ["```"]
        out.append("   ".join(h.ljust(width[i]) for i, h in enumerate(header)).rstrip())
        out.append("   ".join("-" * width[i] for i in range(len(header))).rstrip())
        for r in body:
            cells = [(r[i] if i < len(r) else "").ljust(width[i]) for i in range(len(header))]
            out.append("   ".join(cells).rstrip())
        out.append("```")
        return out

    out = []
    for r in body:
        label = r[0] if r else ""
        out.append(f"- **{label}**" if label else "-")
        for i in range(1, len(header)):
            value = r[i] if i < len(r) else ""
            if value:
                out.append(f"  - {header[i]}: {value}" if header[i] else f"  - {value}")
    return out


def for_discord(text: str) -> str:
    """Rewrite Markdown Discord cannot render into Markdown it can."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    in_fence = False
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append(line)
            i += 1
            continue
        if in_fence:
            out.append(line)
            i += 1
            continue

        if _TABLE_ROW.match(line) and i + 1 < len(lines) and _TABLE_DIV.match(lines[i + 1]):
            rows = [_split_row(line)]
            j = i + 2
            while j < len(lines) and _TABLE_ROW.match(lines[j]):
                rows.append(_split_row(lines[j]))
                j += 1
            out.extend(_render_table(rows))
            i = j
            continue

        if m := _DEEP_HEADING.match(line):
            out.append(f"**{m.group(2)}**" if m.group(2) else "")
            i += 1
            continue

        if _HRULE.match(line):
            i += 1
            continue

        repaired = _IMAGE.sub(r"[\1](\2)", line)
        if not repaired.strip() and out and not out[-1].strip():
            i += 1
            continue
        out.append(repaired)
        i += 1
    return "\n".join(out)


# Leave room for a reopened fence line on the next chunk.
_MARGIN = 16


def chunks(text: str, limit: int = LIMIT) -> list[str]:
    """Repair, then split into Discord-sized pieces, preserving code fences."""
    text = for_discord(text)
    if len(text) <= limit:
        return [text] if text else []

    out: list[str] = []
    buf: list[str] = []
    size = 0
    fence: str | None = None  # the opening fence line, if we are inside one

    def flush() -> None:
        nonlocal buf, size
        if not buf:
            return
        body = "\n".join(buf)
        # Close an open fence so this chunk renders correctly on its own.
        if fence is not None:
            body += "\n```"
        out.append(body)
        buf = ["```" + fence] if fence is not None else []
        size = len(buf[0]) + 1 if buf else 0

    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fence = None if fence is not None else line.lstrip()[3:]

        if len(line) > limit - _MARGIN:
            flush()
            step = limit - _MARGIN
            for i in range(0, len(line), step):
                out.append(line[i : i + step])
            continue

        if size + len(line) + 1 > limit - _MARGIN:
            flush()
        buf.append(line)
        size += len(line) + 1

    flush()
    return [c for c in out if c.strip()]
