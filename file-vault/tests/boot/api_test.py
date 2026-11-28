"""The HTTP front: the bot's routes answer only the bot, a browser's only nginx; an upload is
appended by its owner alone, with the header a cross-site page cannot send; and a dropped
connection loses nothing that was committed."""

from _check import check, check_true, summary  # noqa: E402
import asyncio
import hashlib
import json
import tempfile
from pathlib import Path

from app import server
from app import vault as V

V.MAX_FILE, V.MAX_CHUNK = 10_000, 4096
V.FREE_MARGIN = 0  # the suites run on a small scratch disk, not the vault's volume
server.vault = V.Vault(Path(tempfile.mkdtemp(prefix="vault-api-")))
server.state["ready"] = True
BOT, PROXY = server.BOT, server.PROXY
ME = "op@example.com"
PAGE = {
    "x-auth-email": ME,
    "origin": server.SITE,
    "sec-fetch-site": "same-origin",
    "x-requested-with": "titus-settings",
    "content-type": "application/offset+octet-stream",
}
DATA = b"firmware-" * 700  # 6300 bytes
SHA = hashlib.sha256(DATA).hexdigest()


async def call(method, path, peer, headers=None, body=b"", drop_after=None):
    """One request against the ASGI app. `drop_after` cuts the connection after that many
    body messages, as a browser going away would."""
    path, _, query = path.partition("?")
    scope = {
        "type": "http", "method": method, "path": path, "query_string": query.encode(),
        "client": (peer, 40000),
        "headers": [(k.encode(), str(v).encode()) for k, v in (headers or {}).items()],
    }  # fmt: skip
    pieces = [body[i : i + 1000] for i in range(0, len(body), 1000)] or [b""]
    sent = {"n": 0}
    out = {"status": None, "headers": {}, "body": b""}

    async def receive():
        if drop_after is not None and sent["n"] >= drop_after:
            return {"type": "http.disconnect"}
        i = sent["n"]
        sent["n"] += 1
        return {"type": "http.request", "body": pieces[i], "more_body": i < len(pieces) - 1}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
            out["headers"] = {k.decode(): v.decode() for k, v in msg["headers"]}
        else:
            out["body"] += msg.get("body", b"")

    await server.app(scope, receive, send)
    out["json"] = json.loads(out["body"]) if out["body"] else None
    return out


def post(path, payload, peer=BOT):
    return call(
        "POST", path, peer, {"content-type": "application/json"}, json.dumps(payload).encode()
    )


async def main() -> None:
    r = await call("GET", "/healthz", "203.0.113.9")
    check("health answers anyone", r["status"], 200)

    # ── who may call what ─────────────────────────────────────────────────────
    new = {
        "owner": ME,
        "ticket": "TKT-0031",
        "name": "fw.bin",
        "size": len(DATA),
        "declared": "firmware",
    }
    r = await post("/v1/uploads", new, peer=PROXY)
    check("the bot's routes refuse nginx", r["status"], 403)
    r = await post("/v1/uploads", new, peer="10.77.9.99")
    check("and any other address", r["status"], 403)
    r = await post("/v1/uploads", new)
    check("the bot creates an upload", r["status"], 201)
    up = r["json"]["id"]
    check("it is the caller's", (r["json"]["owner"], r["json"]["ticket"]), (ME, "TKT-0031"))
    r = await call("PATCH", f"/uploads/{up}", BOT, {**PAGE, "upload-offset": 0}, DATA[:10])
    check("a browser's routes refuse the bot's address", r["status"], 403)
    r = await post("/v1/uploads", {**new, "size": "6300"})
    check("a size that is not a number is 400", r["status"], 400)
    r = await post("/v1/uploads", {**new, "size": 10_001})
    check("an oversized file is 413", r["status"], 413)
    r = await call("POST", "/v1/uploads", BOT, {}, b"not json")
    check("a body that is not JSON is 400", r["status"], 400)

    # ── a browser appends, through nginx ──────────────────────────────────────
    path = f"/uploads/{up}"
    r = await call("HEAD", path, PROXY, {"x-auth-email": ME})
    check("HEAD reports the offset and length", (r["headers"]["upload-offset"], r["headers"]["upload-length"]),
          ("0", str(len(DATA))))  # fmt: skip
    r = await call("HEAD", path, PROXY, {"x-auth-email": "other@example.com"})
    check("not to someone else", r["status"], 403)
    r = await call("HEAD", path, PROXY, {})
    check("nor without an identity", r["status"], 401)

    for name, change, want in (
        ("someone else", {"x-auth-email": "other@example.com"}, 403),
        ("another origin", {"origin": "https://evil.example"}, 403),
        ("a cross-site fetch", {"sec-fetch-site": "cross-site"}, 403),
        ("a missing client header", {"x-requested-with": ""}, 403),
        ("a form content type", {"content-type": "multipart/form-data"}, 415),
        ("a wrong offset", {"upload-offset": 7}, 409),
        ("no offset", {"upload-offset": ""}, 400),
        ("a declared length past the chunk limit", {"content-length": 5000}, 413),
    ):
        r = await call("PATCH", path, PROXY, {**PAGE, "upload-offset": 0, **change}, DATA[:100])
        check(f"refused: {name}", r["status"], want)
    check("none of those wrote anything", server.vault.upload(up)["offset"], 0)

    r = await call("PATCH", path, PROXY, {**PAGE, "upload-offset": 0}, DATA[:3000])
    check("a chunk is accepted", (r["status"], r["headers"]["upload-offset"]), (204, "3000"))
    check_true("with no sha256 until the end", "upload-sha256" not in r["headers"])

    # The connection drops two messages into the next chunk: nothing of it is kept.
    r = await call(
        "PATCH", path, PROXY, {**PAGE, "upload-offset": 3000}, DATA[3000:6000], drop_after=2
    )
    check("a dropped chunk gets no reply", r["status"], None)
    r = await call("HEAD", path, PROXY, {"x-auth-email": ME})
    check("and the offset has not moved", r["headers"]["upload-offset"], "3000")

    r = await call("PATCH", path, PROXY, {**PAGE, "upload-offset": 3000}, DATA[3000:] + b"extra")
    check("more bytes than declared is 413", r["status"], 413)
    r = await call("PATCH", path, PROXY, {**PAGE, "upload-offset": 3000}, DATA[3000:])
    check(
        "the last chunk completes it",
        (r["status"], r["headers"]["upload-offset"]),
        (204, str(len(DATA))),
    )
    check("and names the sha256", r["headers"]["upload-sha256"], SHA)
    r = await call("PATCH", path, PROXY, {**PAGE, "upload-offset": len(DATA)}, b"more")
    check("a complete upload takes nothing more", r["status"], 409)

    # ── the bot registers it ──────────────────────────────────────────────────
    r = await call("GET", f"/v1/uploads/{up}", BOT)
    check("the bot sees it complete", (r["json"]["state"], r["json"]["sha256"]), ("complete", SHA))
    r = await call("GET", f"/v1/uploads/{up}/registered", BOT)
    check("registering is a POST", r["status"], 405)
    r = await post(f"/v1/uploads/{up}/registered", {})
    check(
        "registered, with its expiry",
        (r["status"], r["json"]["present"], len(r["json"]["expires"])),
        (200, True, 25),
    )
    r = await call("GET", f"/v1/files/{SHA}?owner={ME}&ticket=tkt-0031", BOT)
    check(
        "the file is found by sha256", (r["json"]["size"], r["json"]["name"]), (len(DATA), "fw.bin")
    )
    r = await call("GET", "/v1/files/" + "0" * 64, BOT)
    check("an unknown file is 404", r["status"], 404)
    r = await call("GET", f"/v1/usage?owner={ME}", BOT)
    check("usage counts it", r["json"]["owner_bytes"], len(DATA))
    r = await call("DELETE", path, PROXY, PAGE)
    check("a registered upload cannot be cancelled", r["status"], 409)

    # ── cancelling ────────────────────────────────────────────────────────────
    r = await post("/v1/uploads", {**new, "name": "second.bin"})
    second = r["json"]["id"]
    r = await call("DELETE", f"/uploads/{second}", PROXY, {"x-auth-email": ME})
    check("a cancel needs the client header too", r["status"], 403)
    r = await call("DELETE", f"/uploads/{second}", PROXY, PAGE)
    check("the owner cancels", r["status"], 204)
    r = await call("GET", f"/v1/uploads/{second}", BOT)
    check("and it is gone", r["status"], 404)
    r = await call("GET", "/uploads/" + up, PROXY, PAGE)
    check("there is no way to read a file back", r["status"], 405)
    r = await call("PATCH", "/uploads/../v1/usage", PROXY, {**PAGE, "upload-offset": 0})
    check("a path that is not an upload is 404", r["status"], 404)


asyncio.run(main())
raise SystemExit(summary())
