"""Pre-parse admission: the zip bomb, the format sniff, and the article gate."""

import io
import sys

from _check import check, summary  # noqa: E402
import zipfile

sys.path.insert(0, "/app")

from app import extract, sanitize  # noqa: E402


def refused(fn, *a):
    try:
        fn(*a)
        return False
    except sanitize.UnsafeDocument:
        return True


def zipped(members, comp=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", comp) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def forge_sizes(data, size):
    """Rewrite every declared uncompressed size (local and central headers) to `size`."""
    import struct

    out = bytearray(data)
    for sig, off in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        i = out.find(sig)
        while i != -1:
            out[i + off : i + off + 4] = struct.pack("<I", size)
            i = out.find(sig, i + 4)
    return bytes(out)


def main():
    print("pre-parse admission\n")

    # ── the live one: decompression ─────────────────────────────────────────
    bomb = zipped([("bomb.xml", b"\0" * (64 * 1024 * 1024))])
    check(
        f"1. a {len(bomb) // 1024} KB zip expanding to 64 MB is refused",
        refused(sanitize.assert_safe_archive, bomb),
    )
    ok = zipped([("word/document.xml", b"<w:document>hello</w:document>" * 200)])
    check(
        "1b. ...and an ordinary .docx-shaped archive is not",
        not refused(sanitize.assert_safe_archive, ok),
    )
    # A header that lies about the member's size: the decision is made on measured bytes.
    forged = forge_sizes(bomb, 10)
    check(
        "1d. a forged central-directory size does not admit a bomb",
        refused(sanitize.assert_safe_archive, forged),
    )
    honest_small = zipped([("a.txt", b"hello world" * 50)])
    check(
        "1e. a member shorter than its header is refused as forged",
        refused(sanitize.assert_safe_archive, forge_sizes(honest_small, 10_000)),
    )
    nested = zipped([("word/embeddings/sheet.xlsx", bomb)], comp=zipfile.ZIP_STORED)
    check(
        "1f. a bomb stored inside an innocent-ratio archive is refused",
        refused(sanitize.assert_safe_archive, nested),
    )
    embedded = zipped([("word/document.xml", b"<w:document/>"), ("word/embeddings/s.xlsx", ok)])
    check(
        "1g. ...while a .docx embedding a small .xlsx is admitted",
        not refused(sanitize.assert_safe_archive, embedded),
    )
    deep = ok
    for _ in range(sanitize.MAX_NESTING):
        deep = zipped([("inner.zip", deep)])
    check("1h. nesting past the limit is refused", refused(sanitize.assert_safe_archive, deep))
    many = zipped([(f"f{i}.txt", b"x") for i in range(6000)])
    check("1c. a 6,000-member archive is refused", refused(sanitize.assert_safe_archive, many))

    # ── zip slip ────────────────────────────────────────────────────────────
    for evil in ("../../etc/passwd", "/etc/passwd", "word/../../x"):
        check(
            f"2. member escaping its root refused: {evil!r}",
            refused(sanitize.assert_safe_archive, zipped([(evil, b"x")])),
        )

    # ── format sniff ────────────────────────────────────────────────────────
    check("3. a PDF sniffs as pdf", sanitize.sniff(b"%PDF-1.7\nstuff"), "pdf")
    check("3b. a zip sniffs as zip regardless of its name", sanitize.sniff(ok, "paper.pdf"), "zip")
    check("3c. html sniffs as html", sanitize.sniff(b"<!DOCTYPE html><html>"), "html")
    check("3d. xml sniffs as xml", sanitize.sniff(b'<?xml version="1.0"?><article/>'), "xml")

    # ── LaTeX shell escape: guarded although not currently reachable ────────
    check("4. \\write18 is refused", refused(sanitize.assert_safe_latex, rb"\write18{rm -rf /}"))
    check("4b. \\input{|cmd} is refused", refused(sanitize.assert_safe_latex, rb"\input{|ls}"))
    check(
        "4c. ordinary LaTeX is not",
        not refused(sanitize.assert_safe_latex, rb"\section{Results}\input{table}"),
    )

    # ── ASSERTED SAFE: XXE must stay closed in the installed parser ───────── Not a guard we
    # wrote -- a claim about a dependency, which is exactly the kind that rots on upgrade.
    from docling.backend.xml.jats_backend import JatsDocumentBackend
    import inspect

    src = inspect.getsource(JatsDocumentBackend)
    for flag in ("resolve_entities=False", "load_dtd=False", "no_network=True"):
        check(f"5. JATS parser still sets {flag}", flag in src.replace(" ", ""))

    # ── the article gate ────────────────────────────────────────────────────
    nav = b"""<html><head><title>download</title></head><body>
      <ul><li><a href="a">Home</a></li><li><a href="b">Data</a></li>
      <li><a href="c">Errata</a></li></ul></body></html>"""
    check(
        "6. a navigation page yields no article",
        extract.article(nav, url="https://x.test/download.html") is None,
    )

    body = (
        "<p>"
        + (
            "The estimator is consistent under the stated assumptions, and "
            "converges at the parametric rate. "
        )
        * 25
        + "</p>"
    )
    art = (
        "<html><head><title>On Consistency</title>"
        '<meta property="article:published_time" content="2025-03-04"/></head>'
        f"<body><article><h1>On Consistency</h1>{body}</article></body></html>"
    ).encode()
    got = extract.article(art, url="https://x.test/p.html")
    check("6b. a real article yields one", got is not None)
    if got:
        check("6c. ...with its title", got.title, "On Consistency")
        check(
            "6d. ...and a publication date, which docling never gave us",
            (got.date or "").startswith("2025-03"),
        )
        check("6e. ...and the body text", "parametric rate" in got.text)

    # ── titles: what app/webmeta.py used to assert, moved here ─────────────
    print()
    for html, want, why in [
        (
            b"<html><head><title>A Real Page Title</title></head></html>",
            "A Real Page Title",
            "a plain <title>",
        ),
        (
            b'<html><head><meta property="og:title" content="OG Wins">'
            b"<title>Fallback</title></head></html>",
            "OG Wins",
            "og:title beats <title>",
        ),
        (
            b"<html><body><h1>A Heading <em>with</em> markup</h1></body></html>",
            "A Heading with markup",
            "markup inside a heading is stripped",
        ),
        (
            b"<html><head><title>Caf&eacute; &amp; Bar</title></head></html>",
            "Café & Bar",
            "entities are decoded",
        ),
        (b"<html><head><title>  </title></head></html>", None, "an empty title is no title"),
        (
            b"<html><head><title>Keep Aware | Home</title></head></html>",
            "Keep Aware",
            "a pipe-separated brand tail is dropped",
        ),
        (
            b"<html><head><title>Docs | Home</title></head></html>",
            "Docs",
            "...even when what remains is short",
        ),
        # THE ONE trafilatura GETS DIFFERENTLY, and the reason it is overridden: it trims dash
        # tails, webmeta deliberately did not, and "- 2026" is the year rather than a brand.
        (
            b"<html><head><title>The State of Browser Security - 2026</title></head></html>",
            "The State of Browser Security - 2026",
            "a DASH tail is kept, not a brand",
        ),
    ]:
        check(f"7. {why}", extract.title_of(html), want)

    return summary()


if __name__ == "__main__":
    sys.exit(main())
