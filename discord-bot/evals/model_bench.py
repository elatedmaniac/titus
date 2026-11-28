"""Measure inference serving latency and throughput. Run inside the bot image with python -m evals.model_bench --runs 3."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import statistics
import sys
import time

import httpx

FILLER = "Memory forensics is the analysis of volatile system state. " * 40
PROMPTS = [
    ("short", "Reply with exactly the word: acknowledged."),
    ("medium", FILLER[:2000] + "\n\nSummarise the passage above in one sentence."),
    ("long", FILLER * 6 + "\n\nSummarise the passage above in one sentence."),
]


def measure(base: str, api_key: str, runs: int, max_tokens: int) -> dict:
    out: dict = {"model": None, "rows": []}
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    # llama-cpp's certificate comes from the project CA (docs/encryption.md): name the CA
    # file in DISCORD_MODEL_CA when dialling it directly. Unset: the public CAs.
    verify = ssl.create_default_context(cafile=os.environ.get("DISCORD_MODEL_CA") or None)
    with httpx.Client(base_url=base, timeout=180, headers=headers, verify=verify) as c:
        r = c.get("/v1/models")
        if r.status_code == 401:
            raise SystemExit(
                f"{base} answered 401: set DISCORD_MODEL_API_KEY (the endpoint is --api-key guarded)"
            )
        r.raise_for_status()
        out["model"] = r.json()["data"][0]["id"]

        for label, prompt in PROMPTS:
            ttfts, decodes, totals, ntoks, ptoks = [], [], [], [], []
            for _ in range(runs + 1):  # first run is a warm-up
                nonce = f"[{time.time_ns()}] "
                body = {
                    "model": out["model"],
                    "messages": [{"role": "user", "content": nonce + prompt}],
                    "max_tokens": max_tokens,
                    "temperature": 0,
                    "stream": True,
                    "stream_options": {"include_usage": True},
                }
                t0 = time.monotonic()
                ttft, n, usage = None, 0, {}
                with c.stream("POST", "/v1/chat/completions", json=body) as resp:
                    resp.raise_for_status()
                    for line in resp.iter_lines():
                        if not line.startswith("data: "):
                            continue
                        chunk = line[6:]
                        if chunk.strip() == "[DONE]":
                            break
                        d = json.loads(chunk)
                        if d.get("usage"):
                            usage = d["usage"]
                        delta = (d.get("choices") or [{}])[0].get("delta", {})
                        if delta.get("content"):
                            if ttft is None:
                                ttft = time.monotonic() - t0
                            n += 1
                total = time.monotonic() - t0
                if ttft is None:  # a reply with no content
                    continue
                ttfts.append(ttft)
                totals.append(total)
                decodes.append((n - 1) / (total - ttft) if n > 1 and total > ttft else 0.0)
                ntoks.append(usage.get("completion_tokens", n))
                ptoks.append(usage.get("prompt_tokens", 0))
            if not ttfts:
                continue
            ttfts, decodes, totals = (
                ttfts[1:] or ttfts,
                decodes[1:] or decodes,
                totals[1:] or totals,
            )
            out["rows"].append(
                {
                    "prompt": label,
                    "prompt_tokens": statistics.median(ptoks) if ptoks else 0,
                    "completion_tokens": statistics.median(ntoks) if ntoks else 0,
                    "ttft_median": statistics.median(ttfts),
                    "ttft_min": min(ttfts),
                    "ttft_max": max(ttfts),
                    "decode_tps_median": statistics.median(decodes),
                    "decode_tps_min": min(decodes),
                    "decode_tps_max": max(decodes),
                    "total_median": statistics.median(totals),
                }
            )
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--max-tokens", type=int, default=128)
    ap.add_argument(
        "--base-url",
        default=os.environ.get("DISCORD_MODEL_BASE_URL", "https://llama-cpp:8000/v1").removesuffix(
            "/v1"
        ),
        help="the server root (no /v1); defaults to the bot's own endpoint",
    )
    ap.add_argument(
        "--label", default="", help="recorded in the JSON as `engine`, e.g. llama.cpp-b6xxx"
    )
    ap.add_argument(
        "--json", type=argparse.FileType("w"), help="write results here (inside the container)"
    )
    a = ap.parse_args()

    d = measure(
        a.base_url.rstrip("/"), os.environ.get("DISCORD_MODEL_API_KEY", ""), a.runs, a.max_tokens
    )
    d["engine"] = a.label or None

    print(f"model : {d['model']}")
    if a.label:
        print(f"engine: {a.label}")
    print(f"runs  : {a.runs} (plus a discarded warm-up), max_tokens={a.max_tokens}\n")
    print(
        f"{'prompt':<8} {'in':>7} {'out':>5} {'TTFT med':>10} {'TTFT spread':>16} "
        f"{'decode tok/s':>13} {'spread':>15}"
    )
    print("-" * 82)
    for r in d["rows"]:
        print(
            f"{r['prompt']:<8} {r['prompt_tokens']:>7.0f} {r['completion_tokens']:>5.0f} "
            f"{r['ttft_median']:>9.3f}s {r['ttft_min']:>6.3f}-{r['ttft_max']:<8.3f} "
            f"{r['decode_tps_median']:>12.1f} {r['decode_tps_min']:>6.1f}-{r['decode_tps_max']:<7.1f}"
        )
    print(
        "\nTTFT is prefill and scales with INPUT length; decode is per generated\n"
        "token and is bandwidth-bound. An engine change usually moves one, not\n"
        "both — read them separately or a regression hides behind a gain."
    )
    if a.json:
        json.dump(d, a.json, indent=2)
        a.json.write("\n")
        print(f"\nwrote {a.json.name} (inside the container; docker cp it out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
