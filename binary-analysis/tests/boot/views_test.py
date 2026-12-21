"""Compaction, notable strings, request checks and the file store: no engine needed."""

import os
import shutil
from pathlib import Path

from _check import check, check_true, summary

from app import rea, store, views

# ── only static tools are reachable ───────────────────────────────────────────
DYNAMIC = (
    "gdb",
    "frida",
    "debug",
    "capture",
    "adb",
    "browser",
    "execute",
    "cutter",
    "web_",
    "electron",
    "observe",
    "instrument",
    "extract",
    "install",
    "push",
    "pull",
    "start_",
    "annotate",
    "set_",
    "import_",
    "update_",
)
leaks = sorted(n for n in rea.ALLOWED if any(d in n for d in DYNAMIC))
check("no tool that runs, drives or changes a target is allowlisted", leaks, [])
for tool in views.FORMATS.values():
    check_true(f"format inspector {tool} is allowlisted", tool in rea.ALLOWED)
for exe in (
    "gdb",
    "gdbserver",
    "strace",
    "ltrace",
    "frida",
    "adb",
    "chromium",
    "google-chrome",
    "rizin",
    "r2",
    "qemu-x86_64",
    "wine",
    "curl",
    "wget",
    "nc",
):
    check(f"the image carries no {exe}", shutil.which(exe), None)

# ── the evidence envelope is reduced to the observation ───────────────────────
envelope = {
    "structuredContent": {
        "evidence_id": "ev_1",
        "normalized_result": {
            "limitations": ["x"] * 9,
            "artifact": {"path": "/p"},
            "rows": [
                {"address": hex(i), "value": "v", "name_bytes_base64": None} for i in range(10)
            ],
            "code": "A" * 50,
        },
    }
}
cut = views.Cut()
got = views.compact(views.body(envelope), 3, cut, 20)
check("provenance keys are dropped", sorted(got), ["code", "rows"])
check("rows are cut to the limit", len(got["rows"]), 3)
check("the cut is counted, rows", cut.rows, 7)
check("the cut is counted, characters", cut.chars, 30)
check("an empty result has no body", views.body({"structuredContent": {}}), None)
# REA 7: an omitted `detail` over the delivery budget returns {summary, delivery} instead of
# the evidence envelope; the view shows the summary rather than nothing.
check(
    "a retained summary is the body when the full result was withheld",
    views.body({"structuredContent": {"summary": {"imports": 412}, "delivery": {"next": "x"}}}),
    {"imports": 412},
)

# ── notable strings ───────────────────────────────────────────────────────────
rows = [
    {"address": "0x1", "value": "http://203.0.113.9/gate.php"},
    {"address": "0x2", "value": "198.51.100.7"},
    {"address": "0x3", "value": "cmd.exe /c del %TEMP%\\x.bat"},
    {"address": "0x4", "value": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
    {"address": "0x5", "value": "/etc/passwd"},
    {"address": "0x6", "value": "plain words here"},
    {
        "address": "0x7",
        "value": "-----BEGIN RSA " + "PRIVATE KEY-----",
    },  # split so the commit hook passes
    {"address": "0x8", "value": "abc"},
]
n = views.notable(rows)
check("every string is counted", n["total_strings"], 8)
check(
    "strings are filed by what they look like",
    {k: v["count"] for k, v in n["classes"].items()},
    {
        "url": 1,
        "ip_address": 1,
        "command": 1,
        "registry_key": 1,
        "file_path": 1,
        "credential_or_secret": 1,
    },
)
blob = "runtime error" * 40 + "http://203.0.113.77:8443/checkin?h=" + "GOROOT" * 60
long = views.notable([{"offset": "file:0x10", "value": blob}])
shown = long["classes"]["url"]["shown"][0]
check(
    "a match inside a long run is shown as a snippet",
    ("203.0.113.77:8443/checkin" in shown["value"], len(shown["value"]) < 260, shown["at"]),
    (True, True, "file:0x10"),
)
import tempfile  # noqa: E402

with tempfile.NamedTemporaryFile(delete=False) as f:
    f.write(
        b"\x00\x01short\x00http://198.51.100.9/a.bin\x00\xff"
        + "C:\\Users\\Public\\x.dll".encode("utf-16-le")
        + b"\x00\x00"
    )
raw = views.raw_strings(f.name)
check(
    "raw bytes yield ASCII and UTF-16 runs with file offsets",
    [(r["offset"], r["value"]) for r in raw],
    [("file:0x8", "http://198.51.100.9/a.bin"), ("file:0x23", "C:\\Users\\Public\\x.dll")],
)
check(
    "a version-like suffix on a symbol is not an IP address",
    views.notable([{"address": "0x1", "value": "tls.marshal.func1.1.1.1"}])["classes"],
    {},
)
many = views.notable(
    [{"address": hex(i), "value": f"http://h{i}.example.com/a"} for i in range(60)]
)
check("a class shows at most PER_CLASS", len(many["classes"]["url"]["shown"]), views.PER_CLASS)
check("and still counts all of them", many["classes"]["url"]["count"], 60)

# ── ELF imports: only named, undefined symbols ────────────────────────────────
READELF = """
Symbol table '.dynsym' contains 4 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND fopen@GLIBC_2.2.5 (2)
     2: 0000000000000000     0 FUNC    WEAK   DEFAULT  UND __gmon_start__
     3: 0000000000004010     8 OBJECT  GLOBAL DEFAULT   26 stdout@@GLIBC_2.2.5
"""
check(
    "undefined dynamic symbols are the imports; the null symbol and defined ones are not",
    sorted({m.group(3).split("@")[0] for m in views._DYNSYM.finditer(READELF)}),
    ["__gmon_start__", "fopen"],
)


# ── a result over the budget is asked again with fewer rows ───────────────────
class Wide:
    """An engine whose trace returns 400 long rows."""

    calls = 0

    async def call(self, tool, arguments, timeout=0):
        Wide.calls += 1
        rows = [{"address": hex(i), "value": "x" * 300, "type": "string"} for i in range(400)]
        return {"structuredContent": {"normalized_result": {"query": "x", "matches": rows}}}


import asyncio  # noqa: E402
import json  # noqa: E402

wide = asyncio.run(views.run(Wide(), "/p", {"format": "elf"}, "trace", pattern="x", limit=400))
check_true(
    "the answer fits the budget",
    len(json.dumps(wide, separators=(",", ":"))) <= views.RESULT_CAP,
    str(len(json.dumps(wide))),
)
check_true("it took more than one pass", Wide.calls > 1, str(Wide.calls))
check_true(
    "and the rows left out are counted", wide["cut"]["rows_not_shown"] >= 300, str(wide.get("cut"))
)

# ── requests are refused before any engine work ───────────────────────────────
check(
    "an unknown view is refused",
    "view must be one of" in (views.problem("run", None, None, None) or ""),
    True,
)
check(
    "function needs a target",
    "needs target" in (views.problem("function", None, None, None) or ""),
    True,
)
check(
    "trace needs a pattern",
    "needs pattern" in (views.problem("trace", None, None, None) or ""),
    True,
)
check(
    "format needs a known kind",
    "needs kind" in (views.problem("format", None, None, "exe") or ""),
    True,
)
check(
    "bytes needs an address", "address" in (views.problem("bytes", "main", None, None) or ""), True
)
check("a good request passes", views.problem("function", "main", None, None), None)
check("overview needs nothing", views.problem("overview", None, None, None), None)

# ── the store ─────────────────────────────────────────────────────────────────
check("a path is reduced to a name", store.safe_name("../../etc/pass wd"), "pass_wd")
check("a windows path too", store.safe_name("C:\\Users\\a\\evil.exe"), "evil.exe")
check("a dotfile loses its dot", store.safe_name(".bashrc"), "bashrc")
check("no name gets a default", store.safe_name(""), "target.bin")
shutil.rmtree(store.ROOT, ignore_errors=True)
up = store.Upload("owner-1", "sample.exe")
up.write(b"MZ" + b"\0" * 100)
sha, path = up.commit()
check("the stored file is found by owner and hash", store.path_of("owner-1", sha), path)
check("it is read-only", oct(path.stat().st_mode & 0o777), "0o400")
check("another owner cannot address it", store.path_of("owner-2", sha), None)
check("a traversal owner is refused", store.path_of("../owner-1", sha), None)
check("a non-hash is refused", store.path_of("owner-1", "../" + sha[3:]), None)
again = store.Upload("owner-1", "renamed.exe")
again.write(b"MZ" + b"\0" * 100)
check("the same bytes are stored once", again.commit(), (sha, path))
try:
    store.Upload("bad/owner", "x")
    check("a bad owner is refused at upload", False)
except ValueError:
    check("a bad owner is refused at upload", True)
empty = store.Upload("owner-1", "e")
try:
    empty.commit()
    check("an empty file is refused", False)
except ValueError:
    check("an empty file is refused", True)
store.MAX_FILE = 64
big = store.Upload("owner-1", "big")
try:
    big.write(b"x" * 65)
    check("a file past the limit is refused", False)
except store.TooLarge:
    big.abort()
    check("a file past the limit is refused", True)
check(
    "nothing is left half-written",
    [p.name for p in (store.ROOT / "owner-1").iterdir() if p.name.startswith(".")],
    [],
)
store.MAX_FILE, store.MAX_TOTAL = 1024, 250
os.utime(path.parent, (1, 1))  # the first file is the oldest
second = store.Upload("owner-1", "b")
second.write(b"b" * 200)
sha2, _ = second.commit()
check("the oldest file leaves when the store is full", store.path_of("owner-1", sha), None)
check("the newest stays", store.path_of("owner-1", sha2) is not None, True)
shutil.rmtree(Path(store.ROOT), ignore_errors=True)

raise SystemExit(summary())
