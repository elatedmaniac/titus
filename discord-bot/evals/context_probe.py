"""Measure bounded long-context admission and recall. Run with python -m evals.context_probe --tokens 60000 --runs 3."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import time
import uuid
from pathlib import Path

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tokens", type=int, default=60_000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    if not 30_000 <= args.tokens <= 120_000 or not 1 <= args.runs <= 5:
        parser.error("Use 30,000–120,000 tokens and 1–5 runs.")
    model = os.environ.get("DISCORD_MODEL", "Qwen/Qwen3.8-27B")
    api_key = os.environ.get("DISCORD_MODEL_API_KEY", "")
    if not api_key:
        parser.error("DISCORD_MODEL_API_KEY is required.")
    report = {
        "target_tokens": args.tokens,
        "runs": [],
        "test": "single-fact recall amid repetitive filler",
    }
    with httpx.Client(
        base_url=os.environ.get("DISCORD_MODEL_BASE_URL", "https://llama-cpp:8000/v1").removesuffix(
            "/v1"
        ),
        headers={"Authorization": "Bearer " + api_key},
        timeout=240,
        trust_env=False,
        # llama-cpp's certificate comes from the project CA (docs/encryption.md): name the
        # CA file in DISCORD_MODEL_CA when dialling it directly. Unset: the public CAs.
        verify=ssl.create_default_context(cafile=os.environ.get("DISCORD_MODEL_CA") or None),
    ) as client:
        props = client.get("/props")
        props.raise_for_status()
        report["context"] = props.json()["default_generation_settings"]["n_ctx"]
        report["slots"] = props.json()["total_slots"]
        if args.tokens + 1024 > report["context"]:
            raise RuntimeError("Requested test does not leave sufficient output/template headroom.")
        denied = httpx.post(
            str(client.base_url).rstrip("/") + "/v1/chat/completions",
            json={"model": model, "messages": [{"role": "user", "content": "hello"}]},
            timeout=10,
            trust_env=False,
        )
        if denied.status_code != 401:
            raise RuntimeError("Anonymous inference was not refused with 401.")
        report["anonymous_status"] = denied.status_code
        filler = "Routine report: no change was recorded in this entry.\n"
        sample = client.post("/tokenize", json={"content": filler * 100})
        sample.raise_for_status()
        repeats = int((args.tokens - 150) / (len(sample.json()["tokens"]) / 100))
        for index in range(args.runs):
            marker = "marker-" + uuid.uuid4().hex[:12]
            # Move the fact through the beginning, middle and end on successive runs.
            position = (0.05, 0.5, 0.95)[index % 3]
            split = int(repeats * position)
            prompt = (
                f"Run {uuid.uuid4().hex}. Find the designated marker in these reports.\n"
                + filler * split
                + f"\nThe designated marker is {marker}.\n"
                + filler * (repeats - split)
                + "\nReturn only the designated marker, exactly as written."
            )
            started = time.monotonic()
            response = client.post(
                "/v1/chat/completions",
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 128,
                    "temperature": 0,
                    "chat_template_kwargs": {"enable_thinking": False},
                },
            )
            response.raise_for_status()
            result = response.json()
            content = result["choices"][0]["message"].get("content") or ""
            used = result["usage"]["prompt_tokens"]
            row = {
                "position": position,
                "prompt_tokens": used,
                "completion_tokens": result["usage"]["completion_tokens"],
                "seconds": round(time.monotonic() - started, 3),
                "recall_ok": content.strip() == marker,
                "finish_reason": result["choices"][0]["finish_reason"],
            }
            report["runs"].append(row)
            print(json.dumps(row), flush=True)
            if used <= 28_672 or abs(used - args.tokens) > 1024:
                raise RuntimeError(
                    "Server token usage does not substantiate the requested context test."
                )
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    if not all(row["recall_ok"] for row in report["runs"]):
        raise SystemExit("Exact recall failed; inspect the report before promoting this profile.")


if __name__ == "__main__":
    main()
