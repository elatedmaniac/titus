"""`POST /extract` reads a PDF's text layer, a CSV and a JSON body as text (bounded by
max_chars, with the PDF's page count in a header), still refuses archives and binaries with
415, and still extracts an article from HTML."""

import json
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from _check import check, check_contains, summary

from app import authz, main, principals
from app.config import settings
from app.registry import Registry

CURATOR = "curator@example.com"


def tiny_pdf(lines: list[str]) -> bytes:
    """A one-page PDF with a Helvetica text layer and a correct xref table."""
    content = "BT /F1 14 Tf 20 120 Td " + " ".join(f"({t}) Tj 0 -20 Td" for t in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 160] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{body}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return out


with patch.object(settings, "authz_enabled", True):
    authz.load_policy()
    main.app.state.registry = Registry(Path(tempfile.mkdtemp(prefix="extract-")) / "public")
    client = TestClient(main.app)

    def extract(body: bytes, filename: str, content_type: str, max_chars: int = 12_000, pages=None):
        with (
            patch.object(authz, "principal_of", return_value=CURATOR),
            patch.object(principals, "tier_of", return_value="operator"),
            patch.object(
                main, "_fetch_for_route", AsyncMock(return_value=(body, filename, content_type))
            ),
        ):
            return client.post(
                "/extract",
                json={"url": "https://example.org/x", "max_chars": max_chars, "pages": pages},
            )

    print("── PDF ──────────────────────────────────────────────────")
    r = extract(
        tiny_pdf(["California 332,722 acres", "Alaska 314,276 acres"]), "r.pdf", "application/pdf"
    )
    check("a PDF is read", r.status_code, 200)
    body = r.json()
    check("  ...found", body["found"], True)
    check("  ...kind in sitename", body["sitename"], "pdf")
    check("  ...filename as title", body["title"], "r.pdf")
    check_contains("  ...header names the page count", body["text"], "PDF, 1 page;")
    check_contains("  ...text layer present", body["text"], "332,722")
    check_contains("  ...second line too", body["text"], "314,276")
    check_contains(
        "  ...points at the ingest path for the whole document", body["text"], "rag_ingest_url"
    )
    r = extract(tiny_pdf(["x" * 400] * 5), "big.pdf", "application/pdf", max_chars=500)
    check("max_chars bounds the PDF text", len(r.json()["text"]) <= 500, True)
    r = extract(tiny_pdf(["only page"]), "one.pdf", "application/pdf", pages="3-4")
    check("a page range past the end is clipped to the document", r.status_code, 200)
    check_contains(
        "  ...and the header says which page came back",
        r.json()["text"],
        "text layer of page 1 below",
    )
    check_contains("  ...and how to ask for others", r.json()["text"], 'pages="N"')
    with (
        patch.object(authz, "principal_of", return_value=CURATOR),
        patch.object(principals, "tier_of", return_value="operator"),
    ):
        bad = client.post("/extract", json={"url": "https://example.org/x", "pages": "forty"})
    check("a malformed pages value is refused by the schema", bad.status_code, 422)
    r = extract(b"%PDF-1.4\nnot really a pdf", "bad.pdf", "application/pdf")
    check("a corrupt PDF is 422 or read as empty, never 500", r.status_code in (200, 422), True)

    print("── CSV and JSON ─────────────────────────────────────────")
    csv = b"year,fires,acres\n2023,56580,2693910\n2022,68988,7577183\n"
    r = extract(csv, "fires.csv", "text/csv")
    check("CSV is read", (r.status_code, r.json()["sitename"]), (200, "csv"))
    check_contains("  ...verbatim", r.json()["text"], "2023,56580,2693910")
    r = extract(csv, "fires.csv", "application/octet-stream")
    check("CSV by filename when the server says octet-stream", r.json()["sitename"], "csv")
    data = {"station": "PHOG", "obs": [{"hour": 13, "gust_kt": 45}]}
    r = extract(json.dumps(data).encode(), "", "application/json")
    check("JSON is read", (r.status_code, r.json()["sitename"]), (200, "json"))
    check_contains("  ...pretty-printed", r.json()["text"], '"gust_kt": 45')
    r = extract(b"  [1, 2, 3]", "", "")
    check("JSON by shape when the server says nothing", r.json()["sitename"], "json")
    r = extract(b"plain words", "notes.txt", "text/plain")
    check("text/plain is read as text", r.json()["sitename"], "text")

    print("── still refused ────────────────────────────────────────")
    r = extract(b"PK\x03\x04zipzipzip", "a.zip", "application/zip")
    check("a zip is 415", r.status_code, 415)
    check_contains(
        "  ...and the detail names what is readable", r.json()["detail"], "PDF, CSV or JSON"
    )
    r = extract(b"\x89PNG\r\n\x1a\n\x00\x00binary", "p.png", "image/png")
    check("a PNG is 415", r.status_code, 415)
    r = extract(b"\x00\x01\x02binary", "blob", "application/octet-stream")
    check("an unnamed binary is 415", r.status_code, 415)

    print("── HTML unchanged ───────────────────────────────────────")
    html = (
        b"<!doctype html><html><head><title>Fire season</title></head><body><article><p>"
        + b"The 2023 season burned 2,693,910 acres nationally, well below the ten-year average. "
        * 8
        + b"</p></article></body></html>"
    )
    r = extract(html, "", "text/html")
    check("HTML is still an article", (r.status_code, r.json()["found"]), (200, True))
    check_contains("  ...with its text", r.json()["text"], "2,693,910")

raise SystemExit(summary())
