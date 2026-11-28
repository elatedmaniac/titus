"""The REA child: allowlist, error mapping, and replacement after a timeout or a death.
A stand-in process speaks the same line protocol, so no engine is started here."""

import asyncio
import sys
import tempfile

from _check import check, check_true, summary

from app.rea import Rea, ReaError

FAKE = r"""
import json, sys, time
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    name = (m.get("params") or {}).get("name")
    if m["method"] == "initialize":
        r = {"serverInfo": {"name": "fake", "version": "0"}}
    elif name == "open_binary":
        r = {"structuredContent": {"result": {"format": "elf", "path": m["params"]["arguments"]["path"]}}}
    elif name == "list_segments":
        time.sleep(30)
    elif name == "xrefs":
        sys.exit(3)
    elif name == "search_strings":
        r = {"isError": True, "content": [{"type": "text", "text": json.dumps({"error": {"code": "invalid_request", "message": "Bad pattern.", "details": {"issues": [{"message": "unterminated group"}]}}})}]}
    else:
        r = {"structuredContent": {"normalized_result": {"tool": name}}}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


async def main() -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(FAKE)
    rea = Rea(command=(sys.executable, f.name))
    try:
        await rea.call("capture_process_scenario", {})
        check("a dynamic tool is refused", False)
    except ReaError as exc:
        check("a dynamic tool is refused", exc.code, "not_offered")
    check("and no process was started for it", rea.alive(), False)

    opened = await rea.ensure_open("/a")
    check("open reports the format", opened.get("format"), "elf")
    check("the open path is remembered", rea.target, "/a")
    first = rea._proc.pid
    await rea.ensure_open("/a")
    check("the same file is not reopened", rea._proc.pid, first)
    got = await rea.call("binary_overview", {})
    check(
        "a tool result comes back",
        got["structuredContent"]["normalized_result"]["tool"],
        "binary_overview",
    )

    try:
        await rea.call("search_strings", {"pattern": "("})
        check("a tool error is raised", False)
    except ReaError as exc:
        check("a tool error carries its code", exc.code, "invalid_request")
        check_true("and the issue it names", "unterminated group" in str(exc), str(exc))
    check("a tool error keeps the process", rea.alive(), True)

    try:
        await rea.call("list_segments", {}, timeout=0.5)
        check("a slow call times out", False)
    except ReaError as exc:
        check("a slow call times out", exc.code, "timeout")
    check("the timed-out process is retired", rea.alive(), False)
    check("and the open file forgotten", rea.target, None)

    await rea.ensure_open("/b")
    check_true("the next call starts a fresh process", rea.alive() and rea._proc.pid != first)
    try:
        await rea.call("xrefs", {"address": "0x1000"})
        check("a dead process is reported", False)
    except ReaError as exc:
        check("a dead process is reported", exc.code, "engine_stopped")
    check("and retired", rea.alive(), False)
    await rea.stop()


asyncio.run(main())
raise SystemExit(summary())
