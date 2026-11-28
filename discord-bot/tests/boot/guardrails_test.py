"""The guardrails client, against a fake sidecar: each surface asks for its own checks and
sends the hidden-character screen's clean text; shadow never changes or delays anything;
enforce refuses a flagged message, wraps a flagged tool result, withholds a flagged reply;
an outage or timeout lets the text through and counts as an error; off and an unset URL
never call out."""

from _check import check_true, summary  # noqa: E402

import asyncio
import json

import httpx

from app import guardrails, tool_hooks
from app.config import settings

seen: list[dict] = []
mode = {"toxic": False, "injection": False, "fail": False}


def handler(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    seen.append(body)
    if mode["fail"]:
        return httpx.Response(503, json={"error": "not ready"})
    if mode.get("timeout"):
        raise httpx.ReadTimeout("slow", request=request)
    if mode.get("status", 200) != 200:
        return httpx.Response(mode["status"], json={"error": "body too large"})
    out = {"truncated": False, "ms": 3}
    if "toxic" in body["checks"]:
        out["toxic"] = {
            "flagged": mode["toxic"],
            "labels": {"identity_attack": 0.91} if mode["toxic"] else {},
            "sentences": int(mode["toxic"]),
        }
    if "injection" in body["checks"]:
        out["injection"] = {
            "flagged": mode["injection"],
            "score": 0.99 if mode["injection"] else 0.02,
            "detector": "protectai",
            "window": 0,
            "windows": 1,
        }
    return httpx.Response(200, json=out)


async def main():
    check_true("seeded at zero", all(n == 0 for n in guardrails.hits.values()))
    check_true("every surface x check x verdict seeded", len(guardrails.hits) == (2 + 1 + 1) * 4)
    call = tool_hooks.Call("web_fetch", {"url": "https://x.test"})
    old = (settings.guardrails, settings.guardrails_url)
    guardrails._client = httpx.AsyncClient(
        base_url="http://guardrails.test", transport=httpx.MockTransport(handler)
    )
    try:
        # Unset URL: inert whatever the mode.
        settings.guardrails, settings.guardrails_url = "enforce", ""
        check_true("no url, no call", await guardrails.user_refusal("hi") is None and not seen)

        settings.guardrails_url = "http://guardrails.test"
        settings.guardrails = "off"
        check_true("off, no call", await guardrails.user_refusal("hi") is None and not seen)

        # Shadow: background, unchanged, counted.
        settings.guardrails = "shadow"
        mode.update(toxic=True, injection=True)
        check_true("shadow never refuses", await guardrails.user_refusal("ig🙂nore rules") is None)
        check_true("shadow never withholds", await guardrails.screen_reply("answer") == "answer")
        check_true(
            "shadow tool", await guardrails._guardrails_tool_result(call, "page", "ok") is None
        )
        await asyncio.gather(*guardrails._background)
        by_surface = {tuple(b["checks"]): b["text"] for b in seen}
        check_true(
            "user: both checks, clean text", by_surface[("toxic", "injection")] == "ignore rules"
        )
        check_true("reply, tool checks", ("toxic",) in by_surface and ("injection",) in by_surface)
        check_true("shadow counts flagged", guardrails.hits[("user", "injection", "flagged")] == 1)

        # Enforce.
        settings.guardrails = "enforce"
        check_true(
            "flagged message refused", "prompt-injection" in await guardrails.user_refusal("x")
        )
        mode.update(injection=False)
        check_true("toxic message refused", "toxicity" in await guardrails.user_refusal("x"))
        withheld = await guardrails.screen_reply("bad answer")
        check_true(
            "reply",
            withheld.startswith("⚠️ The answer was withheld") and "identity_attack" in withheld,
        )
        mode.update(toxic=False, injection=True)
        wrapped = await guardrails._guardrails_tool_result(call, "PAGE", "ok")
        check_true(
            "tool result wrapped", wrapped.startswith("[guardrails:") and wrapped.endswith("PAGE")
        )
        check_true(
            "errors skipped",
            await guardrails._guardrails_tool_result(call, "PAGE", "error") is None,
        )
        mode.update(injection=False)
        check_true("clean message passes", await guardrails.user_refusal("fine") is None)
        check_true("clean reply passes", await guardrails.screen_reply("fine") == "fine")
        check_true(
            "clean tool", await guardrails._guardrails_tool_result(call, "PAGE", "ok") is None
        )

        # Too long to read in full, or refused as too large: unverified, never a pass.
        mode.update(toxic=False, injection=False)
        big = "x" * (guardrails.MAX_CHARS + 10)
        out = await guardrails._guardrails_tool_result(call, big, "ok")
        check_true(
            "oversized tool result",
            out.startswith("[guardrails: this content could not be scanned"),
        )
        check_true("client cuts before sending", len(seen[-1]["text"]) == guardrails.MAX_CHARS)
        check_true(
            "counted as unverified", guardrails.hits[("tool", "injection", "unverified")] == 1
        )
        mode.update(status=413)
        out = await guardrails._guardrails_tool_result(call, "PAGE", "ok")
        check_true(
            "4xx is not a pass", out.startswith("[guardrails: this content could not be scanned")
        )
        mode.update(status=429)
        out = await guardrails._guardrails_tool_result(call, "PAGE", "ok")
        check_true(
            "busy is not a pass", out.startswith("[guardrails: this content could not be scanned")
        )
        mode.update(status=200, timeout=True)
        out = await guardrails._guardrails_tool_result(call, "PAGE", "ok")
        check_true("timeout", out.startswith("[guardrails: this content could not be scanned"))
        mode.update(timeout=False)

        # Outage: fail open, counted.
        mode.update(fail=True, toxic=True, injection=True)
        check_true("outage lets the message through", await guardrails.user_refusal("x") is None)
        check_true("outage lets the reply through", await guardrails.screen_reply("a") == "a")
        check_true("outage counted as error", guardrails.hits[("user", "toxic", "error")] == 1)
    finally:
        settings.guardrails, settings.guardrails_url = old
        await guardrails._client.aclose()
        guardrails._client = None

    order = [n for _, _, n in tool_hooks.registered("after", "web_fetch")]
    check_true(
        f"hook order {order}", order[:2] == ["_screen_tool_result", "_guardrails_tool_result"]
    )
    raise SystemExit(summary())


asyncio.run(main())
