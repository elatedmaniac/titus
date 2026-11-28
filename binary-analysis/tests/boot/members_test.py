"""Members (app/members.py): one file out of a container, named by its sha256; a name from
the archive is never a path; an archive that expands past the limit is stopped; the store is
a capped cache."""

from _check import check, check_true, summary  # noqa: E402
import hashlib
import io
import os
import tarfile
import time
import zipfile

from app import members, triage

VAULT, ROOT = members.VAULT, members.ROOT


def put(data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    path = VAULT / sha[:2] / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha


def refused(parent, member):
    try:
        members.extract(parent, member)
    except members.Refused as r:
        return r.status
    return None


LOADER = b"\x7fELF" + os.urandom(5000)
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z:
    z.writestr("deep/secret.txt", b"password=hunter2\n")
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("bin/loader", LOADER)
    z.writestr("../../escape.txt", b"climbs out")
    z.writestr("etc/*.conf", b"a name with a wildcard")
    z.writestr("etc/a.conf", b"another conf")
    z.writestr("nested.zip", inner.getvalue())
    z.writestr("empty", b"")
    z.writestr("zeros.bin", b"\x00" * 3_000_000)  # compresses to almost nothing
parent = put(buf.getvalue())

# ── extracting ────────────────────────────────────────────────────────────────
got = members.extract(parent, "bin/loader")
sha = hashlib.sha256(LOADER).hexdigest()
check("a member is named by its own sha256", got["sha256"], sha)
check(
    "with its size, name and parent",
    (got["size"], got["name"], got["parent"]),
    (len(LOADER), "bin/loader", parent),
)
check("its bytes are the member's", (ROOT / sha).read_bytes(), LOADER)
check("read-only", oct((ROOT / sha).stat().st_mode & 0o777), "0o440")
check("it resolves like a vault file", members.resolve(sha), ROOT / sha)
check("and so does its parent", members.resolve(parent), VAULT / parent[:2] / parent)
check("what is recorded about it is kept", members.info(sha)["name"], "bin/loader")
check("extracting it again is the same file", members.extract(parent, "bin/loader")["sha256"], sha)

got = members.extract(parent, "../../escape.txt")
check("a name that climbs is only a name", (ROOT / got["sha256"]).read_bytes(), b"climbs out")
check_true("nothing was written outside the store",
           not (ROOT.parent / "escape.txt").exists() and not (ROOT.parent.parent / "escape.txt").exists())  # fmt: skip
check("only sha256-named files and their records are in the store",
      sorted({len(p.name.split(".")[0]) for p in ROOT.iterdir()}), [64])  # fmt: skip

got = members.extract(parent, "etc/*.conf")
check("a name with a wildcard is one member, not a pattern",
      (ROOT / got["sha256"]).read_bytes(), b"a name with a wildcard")  # fmt: skip

# ── refusals ──────────────────────────────────────────────────────────────────
check("an unknown parent is 404", refused("0" * 64, "x"), 404)
check("a member that is not there is 404", refused(parent, "bin/missing"), 404)
check("an empty member is 404", refused(parent, "empty"), 404)
check("an empty name is 400", refused(parent, ""), 400)
check("an option is not a member", refused(parent, "-so"), 404)
members.MAX_MEMBER = 1_000_000
check("a member past the limit is stopped", refused(parent, "zeros.bin"), 413)
check("and leaves nothing behind", [p.name for p in ROOT.iterdir() if p.name.startswith(".")], [])
members.MAX_MEMBER = 2 * 1024**3
plain = put(b"not an archive at all")
check_true("a file that is no container yields no member", refused(plain, "x") in (404, 422))

# ── a member can be triaged and opened again ──────────────────────────────────
nested = members.extract(parent, "nested.zip")
listed = triage.contents(members.resolve(nested["sha256"]))
check(
    "a member that is a container is listed",
    [m["path"] for m in listed["shown"] if not m["dir"]],
    ["deep/secret.txt"],
)
deep = members.extract(nested["sha256"], "deep/secret.txt")
check(
    "and a member can be taken out of a member",
    (ROOT / deep["sha256"]).read_bytes(),
    b"password=hunter2\n",
)
check(
    "triage finds a member by its sha256", triage.vault_path(deep["sha256"]), ROOT / deep["sha256"]
)

tbuf = io.BytesIO()
with tarfile.open(fileobj=tbuf, mode="w") as t:
    info = tarfile.TarInfo("rootfs/sbin/init")
    info.size = len(LOADER)
    t.addfile(info, io.BytesIO(LOADER))
tar = put(tbuf.getvalue())
check("a tar member comes out the same", members.extract(tar, "rootfs/sbin/init")["sha256"], sha)

# ── the store is a cache ──────────────────────────────────────────────────────
old = time.time() - 1000
for path in ROOT.iterdir():
    os.utime(path, (old, old))
members.MAX_TOTAL = 3_000_000  # exactly the next member: everything older must go
big = members.extract(parent, "zeros.bin")
kept = {p.name for p in ROOT.iterdir() if "." not in p.name}
check("past the cap the oldest go, the newest stays", kept, {big["sha256"]})
check("their records go with them", members.info(sha), None)
check("an evicted member no longer resolves", members.resolve(sha), None)
check("and can be extracted again", members.extract(parent, "bin/loader")["sha256"], sha)

# ── what eviction must keep ───────────────────────────────────────────────────
for path in ROOT.iterdir():
    os.utime(path, (old, old))
members.pinned = lambda: {sha}  # the loader has work in progress
big = members.extract(parent, "zeros.bin")
kept = {p.name for p in ROOT.iterdir() if "." not in p.name}
check("a pinned member is not evicted, even past the cap", kept, {big["sha256"], sha})


def broken():
    raise RuntimeError("job table unreadable")


members.pinned = broken
members.extract(parent, "etc/a.conf")
check_true(
    "when the pins cannot be read nothing is evicted",
    (ROOT / sha).exists() and (ROOT / big["sha256"]).exists(),
)
members.pinned = set
members.MAX_TOTAL = 10**12

# ── a 7-Zip that misbehaves ───────────────────────────────────────────────────
import subprocess  # noqa: E402
import sys  # noqa: E402

real_popen = subprocess.Popen


def stand_in(code):
    """Run `code` in place of 7-Zip, with the pipes extract() asked for."""
    return lambda _argv, **kw: real_popen([sys.executable, "-c", code], **kw)


members.subprocess.Popen = stand_in("import time; time.sleep(30)")
members.EXTRACT_SECONDS = 0.5
started = time.monotonic()
check(
    "a 7-Zip that stalls without output is stopped at the deadline",
    refused(parent, "bin/loader"),
    504,
)
check_true("promptly, not when it would have finished", time.monotonic() - started < 10)
members.EXTRACT_SECONDS = 900
members.subprocess.Popen = stand_in("import sys; sys.stdout.write('x'); sys.exit(2)")
try:
    members.extract(parent, "bin/loader")
    said = None
except members.Refused as r:
    said = (r.status, r.message)
check(
    "a failure with nothing on stderr names its exit code",
    said,
    (422, "7-Zip could not extract it (exit code 2)"),
)
members.subprocess.Popen = real_popen

raise SystemExit(summary())
