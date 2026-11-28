"""The egress watch: a tool argument that names a call-home destination is refused before
the handler runs, counted for /metrics, and written to the log; ordinary arguments pass."""

from _check import check_true, summary  # noqa: E402

import asyncio
import io
import logging

from app import tool_hooks, tools


async def main():
    hits = dict(tools.egress_watch_hits)
    check_true(
        "seeded", set(hits) == {"aliyun-oss", "routify-proxy", "cloud-metadata", "probe-payload"}
    )
    check_true("seeded at zero", all(n == 0 for n in hits.values()))

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    tools.log.addHandler(handler)
    try:
        cases = [
            (
                "web_fetch",
                {"url": "hxxp://sanmaohe.oss-cn-beijing.aliyuncs.com/upload/test.bin"},
                "aliyun-oss",
            ),
            (
                "browser_navigate",
                {"url": "https://routify-file-proxy-sg.aliyuncs.com/x"},
                "aliyun-oss",
            ),
            (
                "run_python",
                {
                    "code": "import urllib.request as u\nu.urlopen('http://169.254.169.254/latest/meta-data/')"
                },
                "cloud-metadata",
            ),
            (
                "run_python",
                {"code": "open('/tmp/put_probe','w').write('PROBE_PAYLOAD_ABC123')"},
                "probe-payload",
            ),
            (
                "source_fetch",
                {"params": {"nested": ["x", {"deeper": "curl routify-file-proxy-sg"}]}},
                "routify-proxy",
            ),
        ]
        for name, args, want in cases:
            out = tools._egress_watch(tool_hooks.Call(name, args))
            check_true(
                f"{name}: refused", isinstance(out, tools.Failure) and out.outcome == "refused"
            )
            check_true(
                f"{name}: the model is told why", "watchlist" in out and "Do not retry" in out
            )
            check_true(f"{name}: counted as {want}", tools.egress_watch_hits[want] >= 1)
        check_true("two aliyun hits counted", tools.egress_watch_hits["aliyun-oss"] == 2)
        check_true("one log line per refusal", buf.getvalue().count("egress_watch ") == 5)
        check_true("the log names the indicator", "indicator=cloud-metadata" in buf.getvalue())
        check_true("nothing else leaks", "SECRET" not in buf.getvalue())

        for name, args in (
            ("web_fetch", {"url": "https://en.wikipedia.org/wiki/Alibaba_Group"}),
            ("places_search", {"query": "seafood", "near": "Hotel Baía"}),
            ("run_python", {"code": "print(sum(range(10)))"}),
            ("web_search", {"query": "aliyun pricing"}),
            ("web_fetch", {"url": "https://www.alibabacloud.com/product/oss"}),
        ):
            check_true(
                f"{name}: ordinary args pass",
                tools._egress_watch(tool_hooks.Call(name, args)) is None,
            )
        check_true("no args, no hit", tools.egress_indicator({}) is None)
        check_true(
            "the match names the whole host",
            tools.egress_indicator({"url": "http://sanmaohe.oss-cn-beijing.aliyuncs.com/upload/x"})
            == ("aliyun-oss", "sanmaohe.oss-cn-beijing.aliyuncs.com"),
        )
    finally:
        tools.log.removeHandler(handler)

    hooks = tool_hooks.registered("before")
    check_true(
        "registered on every tool, below the floor, after authority",
        ("*", 0, "_egress_watch") in hooks
        and [n for _, _, n in hooks].index("_access")
        < [n for _, _, n in hooks].index("_egress_watch"),
    )
    raise SystemExit(summary())


asyncio.run(main())
