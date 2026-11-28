"""Boot-suite flakiness reaches /metrics: a payload with a suite that passed only on the
retry sets selftest_flaky_total{service,suite} to 1 (0 for the steady suites) and
selftest_failed_total carries failed counts. SelftestFlaky alerts on it."""

from _check import check_true, summary  # noqa: E402

import asyncio
import re
import tempfile
from pathlib import Path

import httpx

from app import metrics, selftest


def sample(text: str, name: str, suite: str) -> str | None:
    m = re.search(
        rf'^{name}{{service="discord-bot",suite="{re.escape(suite)}"}} (\S+)$', text, re.M
    )
    return m.group(1) if m else None


async def main():
    results = [
        selftest.SuiteResult("steady_test", 5, 0, 0.1, 0),
        selftest.SuiteResult("wobbly_test", 3, 0, 0.2, 0, flaky=True),
        selftest.SuiteResult("broken_test", 1, 2, 0.3, 1),
    ]
    payload = selftest.status(results, mode="warn")
    check_true("payload lists the flaky suite", payload["flaky"] == ["wobbly_test"])

    lines = selftest.metric_lines(payload, "discord-bot")
    text = "\n".join(lines)
    check_true("flaky suite gauge is 1", sample(text, "selftest_flaky_total", "wobbly_test") == "1")
    check_true(
        "steady suite gauge is 0", sample(text, "selftest_flaky_total", "steady_test") == "0"
    )
    check_true("failed count exported", sample(text, "selftest_failed_total", "broken_test") == "2")
    check_true(
        "passing suite failed=0", sample(text, "selftest_failed_total", "wobbly_test") == "0"
    )
    check_true(
        "typed as gauges",
        "# TYPE selftest_flaky_total gauge" in text
        and "# TYPE selftest_failed_total gauge" in text,
    )
    check_true(
        "no payload, no samples",
        selftest.metric_lines(None, "x") == []
        and selftest.metric_lines({"status": "off", "suites": {}}, "x") == [],
    )
    crash = selftest.metric_lines({"suites": {"c": {"failed": 0, "rc": 139}}}, "discord-bot")
    check_true(
        "a crash with no summary counts as 1 failure",
        'selftest_failed_total{service="discord-bot",suite="c"} 1' in crash,
    )

    # The live endpoint reads the status file the boot step wrote.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "status.json"
        selftest.write_status(path, payload)
        saved = selftest.STATUS_FILE
        selftest.STATUS_FILE = path
        try:
            async with httpx.AsyncClient() as client:
                rendered = await metrics.render({"http": client})
        finally:
            selftest.STATUS_FILE = saved
    check_true(
        "/metrics exports the flaky gauge from the status file",
        sample(rendered, "selftest_flaky_total", "wobbly_test") == "1",
    )
    check_true(
        "/metrics exports the failed gauge",
        sample(rendered, "selftest_failed_total", "broken_test") == "2",
    )
    raise SystemExit(summary())


asyncio.run(main())
