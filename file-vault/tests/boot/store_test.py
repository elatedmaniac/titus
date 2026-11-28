"""The store: an upload resumes where it stopped, lands under its sha256 once, counts
against its owner until it expires, and is swept when nobody holds it."""

from _check import check, check_true, summary  # noqa: E402
import hashlib
import tempfile
from pathlib import Path

from app import vault as V

clock = {"now": 1_800_000_000.0}
root = Path(tempfile.mkdtemp(prefix="vault-store-"))
V.MAX_FILE, V.MAX_OWNER, V.MAX_TOTAL, V.FREE_MARGIN = 1000, 2500, 4000, 0
V.MAX_CHUNK, V.MAX_OPEN = 400, 2
v = V.Vault(root, clock=lambda: clock["now"])
DATA = bytes(range(256)) * 3  # 768 bytes
SHA = hashlib.sha256(DATA).hexdigest()


def refused(fn, *args):
    try:
        fn(*args)
    except V.Refused as r:
        return r.status
    return None


def send(upload, owner, data, step=300):
    row = v.upload(upload)
    for i in range(row["offset"], len(data), step):
        chunk = v.begin(upload, owner, i)
        chunk.write(data[i : i + step])
        row = chunk.commit()
    return row


# ── creating ──────────────────────────────────────────────────────────────────
up = v.create("Op@Example.com", "tkt-0031", "../../etc/disk image (1).img", len(DATA), "disk_image")
check("the owner is lowercased and the ticket uppercased", (up["owner"], up["ticket"]),
      ("op@example.com", "TKT-0031"))  # fmt: skip
check("a name is its last component, made harmless", up["name"], "disk image (1).img")
check("an upload starts empty", (up["state"], up["offset"]), ("uploading", 0))
check("clients are told the chunk size", up["chunk"], V.CHUNK)
check("a nameless upload still has a name", V.safe_name("///"), "upload.bin")
check("too large is 413", refused(v.create, "op@example.com", "TKT-1", "big", 1001), 413)
check(
    "a size must be a positive whole number",
    refused(v.create, "op@example.com", "TKT-1", "x", 0),
    400,
)
check("an owner is required", refused(v.create, "", "TKT-1", "x", 10), 400)
check("an unknown upload is 404", refused(v.upload, "f" * 32), 404)
check("an id that is not an id is 404, not a path", refused(v.upload, "../../meta/vault"), 404)

# ── appending, and resuming ───────────────────────────────────────────────────
check("someone else's upload is 403", refused(v.begin, up["id"], "other@example.com", 0), 403)
check("a wrong offset is 409", refused(v.begin, up["id"], "op@example.com", 5), 409)
chunk = v.begin(up["id"], "op@example.com", 0)
chunk.write(DATA[:300])
row = chunk.commit()
check("a committed chunk moves the offset", row["offset"], 300)
chunk = v.begin(up["id"], "op@example.com", 300)
chunk.write(DATA[300:500])
chunk.abort()  # the connection dropped mid-chunk
check("an aborted chunk leaves the offset", v.upload(up["id"])["offset"], 300)
check("and no stray bytes", v.part(up["id"]).stat().st_size, 300)
chunk = v.begin(up["id"], "op@example.com", 300)
check("a chunk past the limit is 413", refused(chunk.write, b"x" * 401), 413)
chunk.abort()
chunk = v.begin(up["id"], "op@example.com", 300)
chunk.write(DATA[300:700])
check("writing past the declared size is 413", refused(chunk.write, b"z" * 100), 413)
chunk.abort()

v._hashes.clear()  # the service restarted: the running hash is gone
row = send(up["id"], "op@example.com", DATA)
check("the upload completes after a restart", row["state"], "complete")
check("with the sha256 of the whole file", row["sha256"], SHA)
stored = v.stored(SHA)
check("the bytes are stored under their sha256", stored.read_bytes(), DATA)
check("read-only", oct(stored.stat().st_mode & 0o777), "0o444")
check("the part is gone", v.part(up["id"]).exists(), False)
check(
    "a complete upload takes no more bytes",
    refused(v.begin, up["id"], "op@example.com", len(DATA)),
    409,
)

# ── registering, and the same bytes twice ─────────────────────────────────────
other = v.create("op@example.com", "TKT-0031", "unfinished.bin", 100)
check("an unfinished upload cannot be registered", refused(v.register, other["id"]), 409)
held = v.register(up["id"])
check("a registered file is present", (held["sha256"], held["present"], held["name"]),
      (SHA, True, "disk image (1).img"))  # fmt: skip
check("kept for a year", held["expires"], V.iso(clock["now"] + V.RETAIN))
check("a registered upload cannot be cancelled", refused(v.cancel, up["id"], "op@example.com"), 409)
v.cancel(other["id"], "op@example.com")
check("a cancelled upload is gone", refused(v.upload, other["id"]), 404)

again = v.create("second@example.com", "TKT-0040", "copy.img", len(DATA))
send(again["id"], "second@example.com", DATA)
v.register(again["id"])
check(
    "the same bytes are stored once", len(list((root / "store").rglob("*"))), 2
)  # one dir, one file
check("each holder is counted for them", v.owner_bytes("second@example.com"), len(DATA))
check("the store counts them once", v.total_bytes(), len(DATA))

# ── quotas ────────────────────────────────────────────────────────────────────
a = v.create("op@example.com", "TKT-1", "a", 900)
b = v.create("op@example.com", "TKT-1", "b", 800)
check("uploads in progress count against the owner", v.owner_bytes("op@example.com"), 768 + 1700)
check("a third open upload is 429", refused(v.create, "op@example.com", "TKT-1", "c", 10), 429)
v.cancel(b["id"], "op@example.com")
check("past the owner's limit is 413", refused(v.create, "op@example.com", "TKT-1", "c", 900), 413)
v.cancel(a["id"], "op@example.com")
V.MAX_TOTAL = 1000
check("a full store is 507", refused(v.create, "third@example.com", "TKT-1", "c", 500), 507)
V.MAX_TOTAL = 4000
V.FREE_MARGIN = 1 << 62
check("too little free disk is 507", refused(v.create, "third@example.com", "TKT-1", "c", 500), 507)
V.FREE_MARGIN = 0
check("usage reports the limits", v.usage("op@example.com")["owner_bytes"], 768)

# ── upkeep ────────────────────────────────────────────────────────────────────
idle = v.create("op@example.com", "TKT-1", "idle", 100)
done = v.create("third@example.com", "TKT-1", "never registered", 10)
send(done["id"], "third@example.com", b"0123456789")
orphan = v.upload(done["id"])["sha256"]
check("nothing is stale yet", v.sweep(), {"uploads_dropped": 0, "files_deleted": 0})
clock["now"] += V.UNREGISTERED + 1
check("a finished upload nobody registered is dropped, with its bytes", v.sweep(),
      {"uploads_dropped": 1, "files_deleted": 1})  # fmt: skip
check("its file is gone", v.stored(orphan).exists(), False)
check("the idle partial survives a day", v.upload(idle["id"])["state"], "uploading")
clock["now"] += V.PARTIAL_IDLE
check("and is dropped after a week", v.sweep()["uploads_dropped"], 1)
check("held files are untouched", v.stored(SHA).exists(), True)
clock["now"] += V.RETAIN
check("a year on, the bytes go", v.sweep()["files_deleted"], 1)
check("the file is no longer present", v.file(SHA)["present"], False)
check("and counts against nobody", (v.owner_bytes("op@example.com"), v.total_bytes()), (0, 0))

# The same bytes uploaded again after deletion are stored again.
back = v.create("op@example.com", "TKT-0031", "again.img", len(DATA))
send(back["id"], "op@example.com", DATA)
check_true("a deleted file can come back", v.register(back["id"])["present"])
check("nothing in the store is executable or writable",
      [oct(p.stat().st_mode & 0o333) for p in (root / "store").rglob("*") if p.is_file()], ["0o0"])  # fmt: skip
check("the part directory is empty", list((root / "incoming").iterdir()), [])

raise SystemExit(summary())
