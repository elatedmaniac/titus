#!/usr/bin/env python3
"""One line of `scripts/test.sh status`: a service's /healthz answer (JSON on standard
input) as its health and boot verdict. Usage: status-line.py <service name>.

A service that runs boot suites reports them under `selftest`; one that reports no such
block is described as that, not as a suite run with unknown results. Exits non-zero, with
no output, when the input is not a health report.
"""

import json
import sys


def line(name: str, health: dict) -> str:
    head = f"  {name:<18} {health.get('status', '?'):<10} "
    boot = health.get("selftest")
    if not isinstance(boot, dict):
        return head + "no boot suites (answers /healthz)"
    text = head + (
        f"boot {boot.get('status', '?')} ({boot.get('passed', 0)} passed, "
        f"{boot.get('failed', 0)} failed, mode={boot.get('mode', '?')})"
    )
    if boot.get("flaky"):
        text += "  FLAKY: " + ",".join(boot["flaky"])
    live = health.get("selftest_live")
    if live is not None:
        text += (
            f"   live {live.get('status', '?')} "
            f"({live.get('passed', 0)} passed, {live.get('failed', 0)} failed)"
        )
        for suite, verdict in (live.get("suites") or {}).items():
            if not verdict.get("ok"):
                text += f"\n{'':22}live FAIL {suite}"
        if live.get("error"):
            text += f"\n{'':22}{live['error']}"
    return text


def main() -> int:
    try:
        health = json.load(sys.stdin)
    except ValueError:
        return 1
    if not isinstance(health, dict):
        return 1
    print(line(sys.argv[1], health))
    return 0


if __name__ == "__main__":
    sys.exit(main())
