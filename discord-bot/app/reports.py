"""Reports a goal releases: a markdown body the model wrote and the charts run_python drew in
the same turn, rendered to PDF and written as a hashed bundle under the artifacts volume
nginx serves (`/artifacts/reports/<ticket>/<stamp>-<slug>/`).

Staging is the run itself: run_python keeps each chart's bytes on the message (LoopState.
staged_files) and the model writes the body. Release is this module: the bundle on disk,
its manifest with a sha256 over every file, and a line on the ticket. Nothing is a report
until the harness has written it, which is what lets `goal_milestone` refuse to mark a
"produce a report" milestone done while `published()` is empty (TKT-0020's milestone 7 was
marked done on 2026-10-31 with no run_python call at all).

Rendering is fpdf2, pure Python, with `ResourceAccessPolicy.NONE`: it fetches no URL and
opens no file on the model's say-so. The body is HTML-escaped before markdown, so raw HTML
in it (an `<img src=http://…>`) is text, not markup; charts go in from bytes. WeasyPrint was
rejected for this: it needs Pango and its fetcher had three SSRF or file-read advisories
between 2024 and 2026 (CVE-2024-28184, CVE-2025-68616, CVE-2026-55073).
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import html
import io
import json
import logging
import re
from pathlib import Path

import markdown
from fpdf import FPDF, ResourceAccessPolicy
from pydantic import BaseModel, ConfigDict

from . import evidence
from .config import settings

log = logging.getLogger("discord-bot.reports")

MAX_BODY = 60_000
MAX_CHARTS = 12
MAX_CSV = 2_000_000
_SLUG = re.compile(r"[^a-z0-9]+")
_TICKET = re.compile(r"^[A-Z]{2,4}-\d{4,}$")
_FONTS = Path("/usr/share/fonts/truetype/dejavu")


@dataclasses.dataclass(frozen=True)
class Bundle:
    ticket: str
    title: str
    path: Path
    url: str
    sha256: str
    files: dict[str, str]  # name -> sha256
    published_at: str
    pdf: bytes = dataclasses.field(repr=False, compare=False)

    def manifest(self) -> dict:
        return {
            "ticket": self.ticket,
            "title": self.title,
            "published_at": self.published_at,
            "url": self.url,
            "sha256": self.sha256,
            "files": dict(sorted(self.files.items())),
        }


# The evidence a release leaves: an observation under this contract, whose projection
# `report_published(ticket, artifact)` the receipt carries to the control plane, where an
# Observation criterion of the same provider, predicate, subject, arguments and contract hash
# is settled by it (goal.rs candidates()). The planner writes that criterion for every
# milestone that asks for a report (goal_planning.report_criterion).
ARTIFACT = "pdf"


class ReportRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str


class ReportResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    artifact: str


CONTRACT = evidence.Contract(
    "harness.report",
    "1",
    "harness",
    ReportRequest,
    ReportResult,
    "subject",
    "subject",
    "complete",
    (evidence.Projection("report_published", ("subject", "artifact")),),
)
CONTRACT_SHA256 = evidence.contract_sha256(CONTRACT)


@evidence.observed(CONTRACT)
def observe_report(request: ReportRequest) -> ReportResult:
    return ReportResult(subject=request.subject, complete=True, artifact=ARTIFACT)


def slug(title: str, limit: int = 40) -> str:
    return _SLUG.sub("-", title.lower()).strip("-")[:limit] or "report"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def to_html(body_md: str) -> str:
    """Markdown to HTML with the model's raw HTML neutralised first: `<` and `&` become
    text, so only markdown syntax makes markup and no tag of the model's reaches fpdf2."""
    safe = html.escape(" ".join(body_md.split(" ")), quote=False)
    return markdown.markdown(safe, extensions=["tables", "fenced_code", "sane_lists"])


def _font(pdf: FPDF) -> str:
    """DejaVu Sans when the image has it (any Unicode the model writes), else Helvetica."""
    regular, bold = _FONTS / "DejaVuSans.ttf", _FONTS / "DejaVuSans-Bold.ttf"
    if regular.is_file():
        pdf.add_font("DejaVu", "", str(regular))
        pdf.add_font("DejaVu", "B", str(bold if bold.is_file() else regular))
        pdf.add_font("DejaVu", "I", str(regular))
        pdf.add_font("DejaVu", "BI", str(bold if bold.is_file() else regular))
        return "DejaVu"
    return "Helvetica"


def _latin(text: str, family: str) -> str:
    """Core fonts hold latin-1 only: outside it, a replacement character, never an error."""
    if family != "Helvetica":
        return text
    return text.encode("latin-1", "replace").decode("latin-1")


def render_pdf(
    title: str,
    body_md: str,
    charts: list[tuple[str, bytes]],
    *,
    ticket: str,
    published_at: str,
    content_sha256: str,
) -> bytes:
    pdf = FPDF()
    pdf.resource_access_policy = ResourceAccessPolicy.NONE
    pdf.set_title(title)
    pdf.set_author(f"{ticket} goal run")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    family = _font(pdf)
    # multi_cell leaves the cursor at the right margin by default (fpdf2 >= 2.5): say where
    # the next line starts, or the next cell has no width and the render fails.
    pdf.set_font(family, "B", 16)
    pdf.multi_cell(0, 9, _latin(title, family), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font(family, "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.multi_cell(
        0,
        5,
        _latin(
            f"{ticket} · published {published_at} · content sha256 {content_sha256[:16]}…",
            family,
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_text_color(0, 0, 0)
    pdf.ln(3)
    pdf.set_font(family, "", 10)
    pdf.write_html(_latin(to_html(body_md), family), font_family=family)
    for name, data in charts:
        pdf.add_page()
        pdf.set_font(family, "B", 11)
        pdf.cell(0, 8, _latin(name, family), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        pdf.image(io.BytesIO(data), w=pdf.epw)
    return bytes(pdf.output())


def publish(
    ticket: str,
    title: str,
    body_md: str,
    charts: list[tuple[str, bytes]],
    data_csv: str = "",
    *,
    root: str | Path | None = None,
    url_base: str | None = None,
    now: dt.datetime | None = None,
) -> Bundle:
    """Write the bundle and its manifest; return where it is and what it hashes to."""
    if not _TICKET.match(ticket):
        raise ValueError(f"not a ticket id: {ticket!r}")
    title = " ".join(title.split())[:120]
    body_md = body_md[:MAX_BODY]
    charts = [(n, b) for n, b in charts if b][:MAX_CHARTS]
    now = now or dt.datetime.now(dt.UTC)
    published_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    # The ticket matched _TICKET above; the folder name is a timestamp and slug(title).
    # nosemgrep: project.python.path-segment-unchecked
    folder = Path(root or settings.reports_dir) / ticket / f"{stamp}-{slug(title)}"
    folder.mkdir(parents=True, exist_ok=False)
    files: dict[str, bytes] = {"report.md": f"# {title}\n\n{body_md}\n".encode()}
    for i, (_name, data) in enumerate(charts, 1):
        files[f"chart-{i}.png"] = data
    if data_csv.strip():
        files["data.csv"] = data_csv[:MAX_CSV].encode()
    content_sha256 = _digest(json.dumps({k: _digest(v) for k, v in sorted(files.items())}).encode())
    pdf = render_pdf(
        title,
        body_md,
        [(f"chart-{i}.png", data) for i, (_, data) in enumerate(charts, 1)],
        ticket=ticket,
        published_at=published_at,
        content_sha256=content_sha256,
    )
    files["report.pdf"] = pdf
    hashes = {name: _digest(data) for name, data in files.items()}
    sha256 = _digest(json.dumps(sorted(hashes.items())).encode())
    base = (url_base or settings.artifacts_url).rstrip("/")
    bundle = Bundle(
        ticket=ticket,
        title=title,
        path=folder,
        url=f"{base}/reports/{ticket}/{folder.name}/",
        sha256=sha256,
        files=hashes,
        published_at=published_at,
        pdf=pdf,
    )
    for name, data in files.items():
        # The names are the fixed keys of `files`, set above (report.md, chart-N.png, ...).
        # nosemgrep: project.python.path-segment-unchecked
        (folder / name).write_bytes(data)
    (folder / "manifest.json").write_text(json.dumps(bundle.manifest(), indent=1) + "\n")
    log.info(
        "report_published ticket=%s path=%s sha256=%s charts=%d bytes=%d",
        ticket,
        folder,
        sha256[:16],
        len(charts),
        len(pdf),
    )
    return bundle


def published(ticket: str, root: str | Path | None = None) -> list[dict]:
    """The manifests of every bundle released for the ticket, oldest first; [] when none."""
    if not _TICKET.match(ticket):
        return []
    folder = Path(root or settings.reports_dir) / ticket
    out: list[dict] = []
    if not folder.is_dir():
        return out
    for manifest in sorted(folder.glob("*/manifest.json")):
        try:
            out.append(json.loads(manifest.read_text()))
        except (OSError, ValueError):
            log.warning("report manifest unreadable path=%s", manifest)
    return out
