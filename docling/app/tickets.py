"""Work items, as append-only markdown with bounded checkpoint snapshots.

Every write is a read-modify-write of one file, so the whole vault is serialised by
an advisory lock and every file is replaced atomically (temp file, fsync, rename,
directory fsync). Without both, two concurrent writers lost entries and a crashed
write left a truncated body behind.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .config import settings

logger = logging.getLogger("docling.tickets")

CATEGORIES = ("bug", "feature", "operational-excellence")
STATUSES = ("open", "blocked", "done")
AGENT_LOG = "## Agent log"
CHECKPOINT = "### Checkpoint"
AUTO_TRACE = "### Auto trace"
NOTE = "### Note"
CLOSED = "### Closed"
REOPENED = "### Reopened"
CLOSE_PROPOSED = "### Close proposed"
EMPTY_CHECKPOINT = "_No checkpoint recorded._"
CHECKPOINT_LIMIT = 1400
DIGEST_LIMIT = 1800
NOTE_LIMIT = 2000

# Filenames are `WI-0041-a-short-slug.md`.
_ID = re.compile(r"^WI-(\d{4})-")
_SLUG_STRIP = re.compile(r"[^a-z0-9]+")
# The title runs from its first to its last non-blank character, so it cannot trade spaces
# with the whitespace on either side of it. The earlier form, `+(.+?)\s*$`, could: on a
# heading line holding long runs of spaces it retried every split, quadratic in the line.
_HEADING = re.compile(r"(?m)^(#{2,3}) +(\S(?:[^\n]*\S)?)\s*$")
_STAMP = re.compile(r"^_[^\n]+_\n?")
# Before `### Auto trace` existed, the automatic fallback wrote ordinary checkpoints.
# Its Completed field began "(auto)" in later builds and "Successful tools this turn:"
# in earlier ones (the live WI-0008, WI-0010, WI-0011). They are traces, never state.
_LEGACY_AUTO = re.compile(r"^- Completed: (?:\(auto|Successful tools this turn:)")
# Before `### Closed` existed, a close was an unheaded line under the last section.
_LEGACY_CLOSE = re.compile(r"(?m)^- \S+ \S+: closed \(.*\)\s*$")


class VaultError(ValueError):
    """The request was invalid for this item."""


class NotFound(VaultError):
    """No such item."""


class Conflict(VaultError):
    """The item's state does not allow this (closing a closed item, and so on)."""


class Forbidden(VaultError):
    """Only the item's owner or an admin may do this."""


class DuplicateOpen(Conflict):
    """The thread already has an open item."""

    def __init__(self, item: Item) -> None:
        super().__init__(f"{item.id} is already open for this thread")
        self.item = item


@dataclass(slots=True)
class Section:
    heading: str
    stamp: str
    text: str


@dataclass(slots=True)
class Item:
    id: str
    status: str
    opened: str
    requester: str
    category: str
    summary: str
    exit_criteria: str
    success_definition: str
    checkpoint: str = ""
    constraints: list[str] = field(default_factory=list)
    commits: list[str] = field(default_factory=list)
    hints: dict[str, Any] = field(default_factory=dict)
    thread: str = ""
    close_proposed_at: str = ""
    close_proposed_by: str = ""
    body: str = ""
    path: str = ""

    def frontmatter(self) -> dict[str, Any]:
        fm = {
            "id": self.id,
            "status": self.status,
            "opened": self.opened,
            "requester": self.requester,
            "category": self.category,
            "summary": self.summary,
            "exit_criteria": self.exit_criteria,
            "success_definition": self.success_definition,
            "constraints": self.constraints,
            "commits": self.commits,
            "thread": self.thread,
            "hints": self.hints,
        }
        # Only present while a proposal is pending, so untouched files keep their shape.
        if self.close_proposed_at:
            fm["close_proposed_at"] = self.close_proposed_at
            fm["close_proposed_by"] = self.close_proposed_by
        return fm

    def to_markdown(self) -> str:
        # sort_keys=False keeps the field order above, which is the order a human
        # reads them in; alphabetical would put `commits` before `exit_criteria`.
        fm = yaml.safe_dump(self.frontmatter(), sort_keys=False, allow_unicode=True)
        return f"---\n{fm}---\n\n{self.body.rstrip()}\n"

    # ── structured reads over the append-only body ──────────────────────────

    def sections(self) -> list[Section]:
        return _sections(self.body)

    def _model_checkpoint_index(self, sections: list[Section]) -> int:
        for i in range(len(sections) - 1, -1, -1):
            s = sections[i]
            if (
                s.heading == CHECKPOINT
                and s.text
                and s.text != EMPTY_CHECKPOINT
                and not _LEGACY_AUTO.match(s.text)
            ):
                return i
        return -1

    def notes(self) -> list[str]:
        """Every note, oldest first, as `<stamp> <by>: text`."""
        return [_note_text(s) for s in self.sections() if s.heading == NOTE and s.text]

    def close_proposal(self) -> str:
        """The pending proposal's text, or ''."""
        if not self.close_proposed_at:
            return ""
        for s in reversed(self.sections()):
            if s.heading == CLOSE_PROPOSED:
                return f"{s.stamp}\n{s.text}".strip()
        return ""

    def digest(self, limit: int = DIGEST_LIMIT) -> str:
        """The compact form injected into a turn, budgeted in priority order.

        The model's latest checkpoint comes first and is never truncated; then a
        newer automatic trace, then the notes since that checkpoint, then the
        header. Anything that does not fit is cut from the bottom.
        """
        sections = self.sections()
        at = self._model_checkpoint_index(sections)
        later = sections[at + 1 :] if at >= 0 else sections
        proposed = (
            " — close proposed, awaiting the owner or an admin" if self.close_proposed_at else ""
        )
        head = f"{self.id} [{self.status}]{proposed}"
        checkpoint = (
            f"current checkpoint:\n{self.checkpoint}" if self.checkpoint else "no checkpoint yet"
        )
        out = f"{head}\n{checkpoint}"

        traces = [s for s in later if s.heading == AUTO_TRACE or _LEGACY_AUTO.match(s.text)]
        pieces: list[str] = []
        if traces:
            pieces.append(
                _trim("since the last checkpoint, these tools ran: " + _trace_line(traces[-1]), 320)
            )
        notes = [_note_text(s) for s in later if s.heading == NOTE and s.text]
        shown = list(reversed(notes))[:3]
        if shown:
            pieces.append(
                "recent notes (newest first):\n" + "\n".join("- " + _trim(n, 300) for n in shown)
            )
        pieces.append(f"summary: {self.summary}")
        pieces.append(f"done when: {self.exit_criteria}")
        if self.constraints:
            pieces.append(f"constraints: {'; '.join(self.constraints)}")
        if self.success_definition:
            pieces.append(f"success: {self.success_definition}")

        older = len(self.notes()) > len(shown)
        pointer = "Older notes exist; ask the user or see the ticket."
        reserve = len(pointer) + 1
        for piece in pieces:
            room = limit - len(out) - 1 - reserve
            if room <= 0:
                older = True
                break
            if len(piece) <= room:
                out += "\n" + piece
                continue
            if room > 40:
                out += "\n" + _trim(piece, room)
            older = True
            break
        if older:
            out += "\n" + pointer
        return out


def _trim(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: max(1, limit - 1)].rstrip() + "…"


def _note_text(section: Section) -> str:
    return section.text.removeprefix("- ").strip()


def _trace_line(section: Section) -> str:
    fields = {}
    for line in section.text.splitlines():
        key, sep, value = line.removeprefix("- ").partition(": ")
        if sep:
            fields[key] = value
    ran = fields.get("Completed", section.text).removeprefix("(auto)").strip()
    state = fields.get("Current state", "")
    stamp = section.stamp.strip("_ ")
    return f"{ran} — {state} ({stamp})" if state else f"{ran} ({stamp})"


def _sections(body: str) -> list[Section]:
    """Every `##`/`###` section of the body, in order, with its stamp line split off."""
    found: list[Section] = []
    heads = list(_HEADING.finditer(body))
    for i, match in enumerate(heads):
        start = match.end()
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        content = body[start:end].strip("\n")
        stamp = ""
        if m := _STAMP.match(content):
            stamp = m.group(0).strip()
            content = content[m.end() :]
        content = _LEGACY_CLOSE.sub("", content).strip()
        found.append(Section(f"{match.group(1)} {match.group(2)}", stamp, content))
    return found


def _current_checkpoint(body: str) -> str:
    """The newest MODEL-written checkpoint; automatic traces never become current."""
    probe = Item("", "", "", "", "", "", "", "", body=body)
    sections = probe.sections()
    at = probe._model_checkpoint_index(sections)
    return sections[at].text if at >= 0 else ""


def _vault() -> Path:
    path = Path(settings.ticket_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


@contextlib.contextmanager
def _locked() -> Iterator[Path]:
    """Serialise every read-modify-write and id allocation across processes."""
    vault = _vault()
    fd = os.open(vault / ".vault.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield vault
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _write(path: Path, text: str) -> None:
    """Replace `path` atomically: a crash leaves either the old file or the new one."""
    tmp = path.with_name(f".tmp-{path.name}.{secrets.token_hex(4)}")
    try:
        with tmp.open("x", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _slug(text: str, limit: int = 40) -> str:
    out = _SLUG_STRIP.sub("-", text.lower()).strip("-")
    return (out[:limit].rstrip("-")) or "item"


def _next_id() -> str:
    """The next WI number. Callers hold the vault lock."""
    highest = 0
    for f in _vault().glob("WI-*.md"):
        if m := _ID.match(f.name):
            highest = max(highest, int(m.group(1)))
    return f"WI-{highest + 1:04d}"


def _parse(path: Path) -> Item | None:
    """Read one file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not text.startswith("---"):
        return None
    _, _, rest = text.partition("---\n")
    fm_text, sep, body = rest.partition("\n---")
    if not sep:
        return None
    try:
        fm = yaml.safe_load(fm_text) or {}
    except yaml.YAMLError:
        logger.warning("vault: unreadable frontmatter in %s, skipping", path.name)
        return None
    if not isinstance(fm, dict) or not fm.get("id"):
        return None
    body = body.lstrip("\n")
    return Item(
        id=str(fm.get("id", "")),
        status=str(fm.get("status", "open")),
        opened=str(fm.get("opened", "")),
        requester=str(fm.get("requester", "")),
        category=str(fm.get("category", "")),
        summary=str(fm.get("summary", "")),
        exit_criteria=str(fm.get("exit_criteria", "")),
        success_definition=str(fm.get("success_definition", "")),
        checkpoint=_current_checkpoint(body),
        constraints=list(fm.get("constraints") or []),
        commits=list(fm.get("commits") or []),
        hints=dict(fm.get("hints") or {}),
        thread=str(fm.get("thread", "")),
        close_proposed_at=str(fm.get("close_proposed_at") or ""),
        close_proposed_by=str(fm.get("close_proposed_by") or ""),
        body=body,
        path=str(path),
    )


def _find(item_id: str) -> Path | None:
    if not re.fullmatch(r"WI-\d{4}", item_id or ""):
        return None
    for f in _vault().glob(f"{item_id}-*.md"):
        return f
    return None


def _load(item_id: str) -> tuple[Path, Item]:
    path = _find(item_id)
    if path is None:
        raise NotFound(f"no such item {item_id!r}")
    item = _parse(path)
    if item is None:
        raise VaultError(f"{item_id} is not readable")
    return path, item


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _one_line(value: str) -> str:
    return " ".join(str(value).strip().split())


def _append(item: Item, block: str) -> None:
    body = item.body
    if AGENT_LOG not in body:
        body = f"{body.rstrip()}\n\n{AGENT_LOG}\n"
    item.body = body.rstrip() + "\n\n" + block.rstrip() + "\n"


def _require_owner_or_admin(item: Item, by: str, admin: bool, verb: str) -> None:
    if admin or (by and by.strip().lower() == item.requester.strip().lower()):
        return
    raise Forbidden(f"only {item.id}'s owner ({item.requester}) or an admin may {verb} it")


# ── write ────────────────────────────────────────────────────────────────────


def open_item(
    *,
    requester: str,
    summary: str,
    exit_criteria: str,
    success_definition: str = "",
    category: str = "feature",
    constraints: list[str] | None = None,
    hints: dict[str, Any] | None = None,
    thread: str = "",
) -> Item:
    """Create a new item; one open item per thread, checked under the vault lock."""
    if category not in CATEGORIES:
        raise VaultError(f"category must be one of {CATEGORIES}, got {category!r}")
    if not summary.strip():
        raise VaultError("an item needs a summary")
    if not exit_criteria.strip():
        # The one required judgement, and it is required on purpose.
        raise VaultError("an item needs exit_criteria — how will you know it is done?")
    with _locked() as vault:
        if thread and (existing := for_thread(thread)) is not None:
            raise DuplicateOpen(existing)
        item = Item(
            id=_next_id(),
            status="open",
            opened=_now(),
            requester=requester,
            category=category,
            summary=summary.strip(),
            exit_criteria=exit_criteria.strip(),
            success_definition=success_definition.strip(),
            constraints=list(constraints or []),
            hints=dict(hints or {}),
            thread=thread,
            body=f"{AGENT_LOG}\n\n{CHECKPOINT}\n{EMPTY_CHECKPOINT}\n",
        )
        # The id is allocated by _next_id() above; the summary goes through _slug().
        # nosemgrep: project.python.path-segment-unchecked
        path = vault / f"{item.id}-{_slug(summary)}.md"
        if path.exists():
            raise Conflict(f"{path.name} already exists")
        _write(path, item.to_markdown())
    item.path = str(path)
    logger.info("vault: opened %s by=%s thread=%s", item.id, requester, thread or "-")
    return item


def add_note(item_id: str, text: str, *, by: str) -> Item:
    """Append one note under `## Agent log`. Never rewrites the body above it."""
    # A line starting with `#` would read back as a heading (a forged checkpoint or
    # close); escape it so a note can only ever be a note.
    text = re.sub(r"(?m)^(\s*)#", r"\1\\#", text.strip())
    if not text:
        raise VaultError("a note needs text")
    if len(text) > NOTE_LIMIT:
        raise VaultError(f"a note is limited to {NOTE_LIMIT} characters")
    with _locked():
        path, item = _load(item_id)
        _append(item, f"{NOTE}\n- {_now()} {by}: {text}")
        _write(path, item.to_markdown())
    logger.info("vault: note on %s by=%s", item_id, by)
    return item


def render_checkpoint(
    completed: str, current_state: str, next_step: str, evidence: list[str] | None
) -> str:
    complete, state, next_one = (
        _one_line(completed),
        _one_line(current_state),
        _one_line(next_step),
    )
    proof = [_one_line(v) for v in (evidence or []) if _one_line(v)]
    if not complete or not state or not next_one:
        raise VaultError("a checkpoint needs completed, current_state, and next_step")
    lines = [f"- Completed: {complete}", f"- Current state: {state}", f"- Next step: {next_one}"]
    if proof:
        lines.append(f"- Evidence: {'; '.join(proof)}")
    return "\n".join(lines)


def set_checkpoint(
    item_id: str,
    *,
    completed: str,
    current_state: str,
    next_step: str,
    evidence: list[str] | None,
    by: str,
    auto: bool = False,
) -> Item:
    """Append a bounded snapshot. Only a model-written one becomes current state;
    an automatic trace (`auto`) is recorded but never supersedes it."""
    block = render_checkpoint(completed, current_state, next_step, evidence)
    if len(block) > CHECKPOINT_LIMIT:
        raise VaultError(
            f"checkpoint is {len(block)} characters; the limit is {CHECKPOINT_LIMIT}. "
            "Shorten the fields or drop evidence."
        )
    heading = AUTO_TRACE if auto else CHECKPOINT
    with _locked():
        path, item = _load(item_id)
        _append(item, f"{heading}\n_{_now()} {by}_\n{block}")
        _write(path, item.to_markdown())
    if not auto:
        item.checkpoint = block
    logger.info("vault: %s on %s by=%s", "auto trace" if auto else "checkpoint", item_id, by)
    return item


def propose_close(item_id: str, *, by: str, outcome: str, evidence: list[str] | None) -> Item:
    """Record that the work looks done; the owner or an admin confirms with close."""
    outcome = _one_line(outcome)
    if not outcome:
        raise VaultError("a close proposal needs an outcome")
    proof = [_one_line(v) for v in (evidence or []) if _one_line(v)]
    with _locked():
        path, item = _load(item_id)
        if item.status == "done":
            raise Conflict(f"{item.id} is already closed")
        stamp = _now()
        lines = [f"- Outcome: {outcome}"]
        if proof:
            lines.append(f"- Evidence: {'; '.join(proof)}")
        _append(item, f"{CLOSE_PROPOSED}\n_{stamp} {by}_\n" + "\n".join(lines))
        item.close_proposed_at, item.close_proposed_by = stamp, by
        _write(path, item.to_markdown())
    logger.info("vault: close proposed on %s by=%s", item_id, by)
    return item


def close_item(
    item_id: str,
    *,
    by: str,
    commits: list[str] | None = None,
    reason: str = "",
    admin: bool = False,
) -> Item:
    """Mark done and record the commits. Only the owner or an admin may close."""
    with _locked():
        path, item = _load(item_id)
        _require_owner_or_admin(item, by, admin, "close")
        if item.status == "done":
            raise Conflict(f"{item.id} is already closed")
        item.status = "done"
        item.commits = list(dict.fromkeys([*item.commits, *(commits or [])]))
        shas = ", ".join(item.commits) or "no commit recorded"
        why = f" — {_one_line(reason)}" if reason.strip() else ""
        _append(item, f"{CLOSED}\n- {_now()} {by}: closed ({shas}){why}")
        item.close_proposed_at = item.close_proposed_by = ""
        _write(path, item.to_markdown())
    logger.info("vault: closed %s by=%s commits=%s", item_id, by, len(item.commits))
    return item


def reopen_item(item_id: str, *, by: str, reason: str, admin: bool = False) -> Item:
    """Reopen a closed item. Its thread must not already have another open item."""
    reason = _one_line(reason)
    if not reason:
        raise VaultError("reopening needs a reason")
    with _locked():
        path, item = _load(item_id)
        _require_owner_or_admin(item, by, admin, "reopen")
        if item.status != "done":
            raise Conflict(f"{item.id} is not closed")
        if item.thread and (other := for_thread(item.thread)) is not None:
            raise Conflict(f"its thread already has {other.id} open; close that first")
        item.status = "open"
        _append(item, f"{REOPENED}\n- {_now()} {by}: {reason}")
        _write(path, item.to_markdown())
    logger.info("vault: reopened %s by=%s", item_id, by)
    return item


# ── read ─────────────────────────────────────────────────────────────────────


def read_item(item_id: str) -> Item | None:
    path = _find(item_id)
    return _parse(path) if path else None


def for_thread(thread: str) -> Item | None:
    """The newest OPEN item for a Discord thread, or None."""
    if not thread:
        return None
    best: Item | None = None
    for f in sorted(_vault().glob("WI-*.md"), reverse=True):
        item = _parse(f)
        if (
            item
            and item.thread == thread
            and item.status != "done"
            and (best is None or item.id > best.id)
        ):
            best = item
    return best


def all_items() -> list[Item]:
    return [i for i in (_parse(f) for f in sorted(_vault().glob("WI-*.md"))) if i]


def list_items(status: str = "open", *, limit: int = 50, offset: int = 0) -> tuple[int, list[Item]]:
    """Newest first. `open` is anything not done; `proposed` is open with a proposal."""
    items = all_items()
    if status == "open":
        items = [i for i in items if i.status != "done"]
    elif status == "proposed":
        items = [i for i in items if i.status != "done" and i.close_proposed_at]
    elif status != "all":
        raise VaultError("status must be open, proposed or all")
    items.sort(key=lambda i: i.id, reverse=True)
    return len(items), items[offset : offset + limit]
