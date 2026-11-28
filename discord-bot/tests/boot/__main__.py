"""`python -m tests.boot` / `python -m tests.live` -- run this directory's suites by hand."""

from __future__ import annotations

import logging
from pathlib import Path

from app import selftest


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s | %(message)s")
    root = Path(__file__).resolve().parent
    results = selftest.run(root, mode="warn")  # never raises; the exit code reports
    payload = selftest.status(results, mode="require")
    for name, s in payload["suites"].items():
        flag = "ok  " if s["ok"] else "FAIL"
        flaky = "  FLAKY" if s.get("flaky") else ""
        print(
            f"  {flag} {name:<20} {s['passed']:>4} passed {s['failed']:>3} failed {s['seconds']:>7.1f}s{flaky}"
        )
    if payload.get("flaky"):
        print(f"\n  FLAKY (passed only on retry): {', '.join(payload['flaky'])}")
    print(f"\n{payload['passed']} passed, {payload['failed']} failed")
    return 0 if payload["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
