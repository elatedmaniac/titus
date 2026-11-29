"""Properties of pre-parse admission over generated uploads, where sanitize_test.py uses chosen
ones: any bytes are sniffed or refused, an unsafe member or a shell escape is refused wherever
it sits, and an ordinary archive is let through."""

import io
import struct
import zipfile

from hypothesis import example, given
from hypothesis import strategies as st

from _check import holds, summary

from app import sanitize

FORMATS = {"pdf", "zip", "xml", "html", "gzip", "text"}
# An end record naming a central directory 16 MiB into a 77-byte file: zipfile seeks to a
# negative offset and raises a plain ValueError, which once escaped as itself.
FORGED_OFFSET = (
    b"PK\x03\x04" + bytes(55) + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0, 0, 55, 1 << 24, 0)
)
_filename = st.sampled_from(["", "a.pdf", "a.docx", "a.tex", "A.LATEX", "a.html", "a.txt"])


def _zip(members, method=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", method) as archive:
        for name, content in members:
            # A fixed date: the bytes must depend on the drawn members alone.
            archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), content, method)
    return stream.getvalue()


@st.composite
def _damaged(draw, whole):
    """A well-formed file, or one cut short, or one with a single byte changed."""
    content = bytearray(draw(whole))
    how = draw(st.sampled_from(["whole", "cut", "changed"]))
    if how == "cut":
        del content[draw(st.integers(0, len(content))) :]
    elif how == "changed" and content:
        content[draw(st.integers(0, len(content) - 1))] = draw(st.integers(0, 255))
    return bytes(content)


# Member names an ordinary document archive carries, and contents that are not archives.
_safe_name = st.sampled_from(
    ["word/document.xml", "[Content_Types].xml", "a.txt", "dir/b.bin", "c..d", "e"]
)
_content = st.binary(max_size=300).filter(lambda content: content[:2] != b"PK")
_members = st.lists(st.tuples(_safe_name, _content), max_size=5, unique_by=lambda m: m[0])
_escaping = st.sampled_from(["../x", "/x", "a/../../x", "..\\x", "a\\..\\x", "\\x"])
_inner = st.recursive(
    _members.map(_zip), lambda inner: inner.map(lambda z: _zip([("inner.zip", z)])), max_leaves=4
)
_uploads = st.one_of(
    st.binary(max_size=400),
    st.builds(lambda body: b"PK\x03\x04" + body, st.binary(max_size=200)),
    st.builds(lambda body: b"\x1f\x8b" + body, st.binary(max_size=100)),
    _damaged(_inner),
)


@given(_uploads, _filename)
@example(FORGED_OFFSET, "")
def any_upload_is_sniffed_or_refused(content, filename):
    try:
        kind = sanitize.sanitize(content, filename)
    except sanitize.UnsafeDocument:
        return
    assert kind in FORMATS, kind


@given(_members, _escaping, st.binary(max_size=50), st.integers(0, 5))
def a_member_that_escapes_its_root_is_refused(members, name, content, at):
    members = [*members[:at], (name, content), *members[at:]]
    try:
        sanitize.sanitize(_zip(members), "a.docx")
    except sanitize.UnsafeDocument:
        return
    raise AssertionError(name)


@given(
    st.binary(max_size=200),
    st.sampled_from(
        [b"\\write18", b"\\WRITE18", b"\\immediate \\write18", b"\\openout", b"\\input{|"]
    ),
    st.binary(max_size=200),
)
def a_shell_escape_in_tex_is_refused_wherever_it_sits(before, primitive, after):
    try:
        sanitize.sanitize(before + primitive + after, "paper.tex")
    except sanitize.UnsafeDocument:
        return
    raise AssertionError(primitive)


@given(_members, st.sampled_from([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]))
def an_ordinary_archive_is_let_through(members, method):
    content = _zip(members, method)
    # An archive with no member is the end record alone, which is not sniffed as a zip.
    assert sanitize.sanitize(content, "a.docx") == ("zip" if members else "text")


@given(_members.filter(bool), st.integers(0, 4))
def an_archive_is_let_through_until_it_nests_too_deep(members, levels):
    content = _zip(members)
    for _ in range(levels):
        content = _zip([("inner.zip", content)], zipfile.ZIP_STORED)
    try:
        sanitize.sanitize(content, "a.docx")
    except sanitize.UnsafeDocument:
        assert levels + 1 > sanitize.MAX_NESTING, levels
        return
    assert levels + 1 <= sanitize.MAX_NESTING, levels


holds(any_upload_is_sniffed_or_refused, examples=300)
holds(a_member_that_escapes_its_root_is_refused)
holds(a_shell_escape_in_tex_is_refused_wherever_it_sits)
holds(an_ordinary_archive_is_let_through)
holds(an_archive_is_let_through_until_it_nests_too_deep)
raise SystemExit(summary())
