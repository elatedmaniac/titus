"""Triage of a vault file (app/triage.py): type, a sampled entropy map, notable strings with
file offsets (none lost at a read boundary, and an honest account of how far the scan got),
and the members of a container, listed and never extracted; one part failing leaves the rest."""

from _check import check, check_true, summary  # noqa: E402
import hashlib
import io
import json
import os
import tarfile
import time
import zipfile
from pathlib import Path

from app import triage, views

VAULT, RESULTS = triage.VAULT, triage.RESULTS


def put(data: bytes) -> tuple[str, Path]:
    sha = hashlib.sha256(data).hexdigest()
    path = VAULT / sha[:2] / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha, path


# ── finding a file ────────────────────────────────────────────────────────────
sha, path = put(b"hello vault")
check("a stored file is found by sha256", triage.vault_path(sha), path)
check("an unknown sha256 is not", triage.vault_path("0" * 64), None)
check("nor anything that is not a sha256", triage.vault_path("../../etc/passwd"), None)

# ── entropy ───────────────────────────────────────────────────────────────────
low = b"\x00" * 300_000
high = os.urandom(300_000)
_, mixed = put(low + high)
got = triage.entropy_map(mixed, mixed.stat().st_size)
values = [w["entropy"] for w in got["windows"]]
check_true("zeros read as no entropy", values[0] == 0.0)
check_true("random bytes read as high entropy", values[-1] > 7.9)
check("offsets start at the beginning", got["windows"][0]["offset"], 0)
check_true("about half the windows are high", 0.3 <= got["high_share"] <= 0.7)
_, tiny = put(b"abc")
check(
    "a file smaller than one sample has one window", len(triage.entropy_map(tiny, 3)["windows"]), 1
)
_, big = put(b"\x01" * (triage.ENTROPY_SAMPLE * 3))
check(
    "windows never exceed the cap",
    len(triage.entropy_map(big, 10**12)["windows"]),
    triage.ENTROPY_WINDOWS,
)

# ── strings: across read boundaries, with offsets ─────────────────────────────
triage.WINDOW = 1000
url = b"http://update.example.net/stage2"
pad = b"\x00" * (1000 - 10)  # the URL starts 10 bytes before the first boundary
body = pad + url + b"\x00" * 500 + b"/etc/passwd\x00" + b"\x01" * 2000 + b"cmd.exe /c whoami"
_, sfile = put(body)
found = triage.strings(sfile, len(body))
classes = found["classes"]
check("a URL that straddles a read boundary is found whole",
      [r["value"] for r in classes["url"]["shown"]], [url.decode()])  # fmt: skip
check("at its real file offset", classes["url"]["shown"][0]["at"], f"file:{len(pad):#x}")
check("a path is filed as a path", classes["file_path"]["shown"][0]["value"], "/etc/passwd")
check(
    "a string that ends the file is found",
    classes["command"]["shown"][0]["value"],
    "cmd.exe /c whoami",
)
check("the whole file was scanned", (found["scanned_bytes"], found["complete"]), (len(body), True))
# A run that ends exactly on a boundary, followed by binary: still seen, once.
exact = b"\x00" * (1000 - len(url)) + url + b"\x00" * 1500
_, efile = put(exact)
found = triage.strings(efile, len(exact))
check("a run ending exactly on a boundary is found once", found["classes"]["url"]["count"], 1)

part = triage.strings(sfile, len(body), max_bytes=1500)
check(
    "a byte budget stops the scan and says so",
    (part["scanned_bytes"], part["complete"]),
    (1500, False),
)
check_true("what it reached is still reported", "url" in part["classes"])
none = triage.strings(sfile, len(body), max_seconds=0)
check(
    "a spent time budget scans nothing and says so",
    (none["scanned_bytes"], none["complete"]),
    (0, False),
)
triage.WINDOW = 8 * 1024 * 1024

many = b"".join(b"http://host%03d.example/a\x00" % i for i in range(60))
_, mfile = put(many)
found = triage.strings(mfile, len(many))
check("a class shows at most its cap", len(found["classes"]["url"]["shown"]), views.PER_CLASS)
check("and counts all of them", found["classes"]["url"]["count"], 60)

# ── contents ──────────────────────────────────────────────────────────────────
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("bin/loader", b"\x7fELF" + b"\x00" * 5000)
    z.writestr("etc/config.ini", b"host=example.net\n")
    z.writestr("../../escape.txt", b"x")
_, zfile = put(buf.getvalue())
# The folder is shared by every file whose hash starts with the same two characters, and this
# zip's hash changes with the clock (zipfile stamps each member), so compare before and after.
beside = sorted(p.name for p in zfile.parent.iterdir())
got = triage.contents(zfile)
check("a zip is read as a container", got["readable"], True)
names = sorted(m["path"] for m in got["shown"])
check_true("its members are listed", "bin/loader" in names and "etc/config.ini" in names)
check("with sizes", next(m["size"] for m in got["shown"] if m["path"] == "bin/loader"), 5004)
check("the largest comes first", got["largest"][0]["path"], "bin/loader")
check(
    "nothing was extracted beside the file",
    sorted(p.name for p in zfile.parent.iterdir()),
    beside,
)
check_true("a member name that climbs out of the archive is only a name",
           not Path("/tmp/escape.txt").exists() and not (zfile.parent.parent / "escape.txt").exists())  # fmt: skip

tbuf = io.BytesIO()
with tarfile.open(fileobj=tbuf, mode="w") as t:
    for i in range(triage.MEMBERS_SHOWN + 25):
        info = tarfile.TarInfo(f"fs/file{i:04d}")
        info.size = 1
        t.addfile(info, io.BytesIO(b"x"))
_, tfile = put(tbuf.getvalue())
got = triage.contents(tfile)
check("a long listing is cut", (len(got["shown"]), got["not_shown"]), (triage.MEMBERS_SHOWN, 25))
check("and counted in full", got["files"], triage.MEMBERS_SHOWN + 25)

got = triage.contents(mixed)
check("a file that is no container says so", got["readable"], False)
check_true("with a reason", bool(got["why"]))

# ── the whole triage, and jobs ────────────────────────────────────────────────
result = triage.triage(zfile)
check("every part is present", sorted(k for k in result if k != "seconds"),
      ["contents", "entropy", "errors", "size", "strings", "type"])  # fmt: skip
check_true("the type is what `file` says", "Zip archive" in result["type"])
check("no part failed", result["errors"], {})

saved = triage.contents
triage.contents = lambda _p: (_ for _ in ()).throw(RuntimeError("7z crashed"))
result = triage.triage(zfile)
triage.contents = saved
check("a failing part is recorded", result["errors"], {"contents": "RuntimeError: 7z crashed"})
check_true(
    "and the others still answer", "type" in result and "entropy" in result and "strings" in result
)

zsha = zfile.name
check("an untriaged file is absent", triage.status(zsha)["state"], "absent")
check("starting it queues it", triage.start(zsha)["state"] in ("queued", "running", "done"), True)
deadline = time.time() + 60
while triage.status(zsha)["state"] not in ("done", "failed") and time.time() < deadline:
    time.sleep(0.2)
done = triage.status(zsha)
check("it finishes", done["state"], "done")
check(
    "the result is kept by sha256",
    json.loads((RESULTS / f"{zsha}.json").read_text())["sha256"],
    zsha,
)
check_true("and is a bounded size", len(json.dumps(done["result"])) < 200_000)
check("starting it again returns the stored result", triage.start(zsha)["result"]["sha256"], zsha)
try:
    triage.start("0" * 64)
    check("an unknown file cannot be started", "started", "LookupError")
except LookupError:
    check("an unknown file cannot be started", "LookupError", "LookupError")
# A stored result outlives the file: after the vault deletes the bytes it is still readable.
zfile.unlink()
check("a result outlives its file", triage.status(zsha)["state"], "done")

raise SystemExit(summary())
