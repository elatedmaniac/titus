"""The real engine on a real file: REA and Ghidra open a system binary, and every view
answers from static analysis. This is the canary /healthz waits for."""

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path

from _check import check, check_true, summary

from app import store, views
from app.rea import Rea

SAMPLE = "/usr/bin/readelf"


def base64_intrinsics() -> str:
    """What a JVM started in this image says about its Base64 intrinsics."""
    out = subprocess.run(
        ["java", "-XX:+PrintFlagsFinal", "-version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1] == "UseBASE64Intrinsics":
            return parts[3]
    return "flag not reported"


async def main() -> None:
    check("the JVM runs with its Base64 intrinsics off", base64_intrinsics(), "false")
    Path(os.environ["HOME"]).mkdir(parents=True, exist_ok=True)
    shutil.rmtree(store.ROOT, ignore_errors=True)
    up = store.Upload("canary", "readelf")
    up.write(Path(SAMPLE).read_bytes())
    sha, path = up.commit()
    rea = Rea()
    try:
        async with rea.lock:
            opened = await rea.ensure_open(str(path))
            check("the engine identifies itself", rea.identity.get("name"), "rea")
            check("the file is recognised", opened.get("format"), "elf")
            check("its hash is the stored one", opened.get("sha256"), sha)

            out = await views.run(rea, str(path), opened, "overview")
            r = out["result"]
            check("overview: architecture", r.get("architecture"), "x86_64")
            check_true(
                "overview: segments were listed",
                len(r["analysis"].get("segments", [])) > 5,
                str(r["analysis"])[:300],
            )
            check_true(
                "overview: entropy was measured",
                0 < r["entropy"]["file_entropy"] < 8,
                str(r["entropy"]),
            )
            check_true(
                "overview: imports were read",
                "fopen" in r["imports"].get("imported_symbols", [])
                or r["imports"].get("count", 0) > 20,
                str(r["imports"])[:300],
            )
            check_true(
                "overview: strings were counted",
                r["notable_strings"]["total_strings"] > 100,
                str(r["notable_strings"])[:200],
            )
            check_true(
                "overview: raw bytes were scanned too",
                "raw_only_strings" in r["notable_strings"],
                str(r["notable_strings"])[:200],
            )
            check_true(
                "overview fits a tool result",
                len(json.dumps(out, separators=(",", ":"))) < 14_000,
                str(len(json.dumps(out))),
            )

            out = await views.run(rea, str(path), opened, "strings", pattern="ELF", limit=5)
            check_true("strings: a pattern finds matches", out["result"]["matches"] > 0)
            check_true("strings: the limit holds", len(out["result"]["strings"]) <= 5)

            out = await views.run(rea, str(path), opened, "functions", pattern="^entry$")
            check(
                "functions: the entry point is found",
                [f["name"] for f in out["result"]["functions"]],
                ["entry"],
            )

            out = await views.run(rea, str(path), opened, "function", target="entry")
            text = json.dumps(out)
            check_true("function: pseudocode came back", "__libc_start_main" in text, text[:600])

            out = await views.run(rea, str(path), opened, "assembly", target="entry")
            check_true(
                "assembly: instructions came back",
                "XOR" in json.dumps(out).upper(),
                json.dumps(out)[:300],
            )

            check_true(
                "overview: no toolchain section for a C program",
                "go_build_info" not in r and "rust_build_info" not in r,
                str(sorted(r)),
            )
            check_true(
                "overview: every import is a name",
                all(n and not n.endswith(":") for n in r["imports"]["imported_symbols"]),
                str(r["imports"])[:200],
            )

            out = await views.run(rea, str(path), opened, "trace", pattern="ELF")
            check_true(
                "a broad trace still fits the result budget",
                len(json.dumps(out, separators=(",", ":"))) <= views.RESULT_CAP
                or len(out["result"].get("matches", [])) <= 5,
                str(len(json.dumps(out))),
            )

            out = await views.run(rea, str(path), opened, "entropy")
            check_true(
                "entropy view answers", "file_entropy" in json.dumps(out), json.dumps(out)[:300]
            )
    finally:
        await rea.stop()
    check(
        "the submitted bytes are unchanged",
        store.Upload.__name__ and __import__("hashlib").sha256(path.read_bytes()).hexdigest(),
        sha,
    )
    shutil.rmtree(store.ROOT, ignore_errors=True)


asyncio.run(main())
raise SystemExit(summary())
