"""Embed-phase throughput: thread budget, batch size, and achieved parallelism."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

import onnxruntime as ort
from fastembed import TextEmbedding

from app.config import settings


def bench(model_name: str, n_texts: int, runs: int, threads: list[int], batches: list[int]) -> dict:
    # Shaped like a docling chunk: a few hundred tokens of prose.
    texts = [
        (
            "Volatility plugin output analysing kernel object scanning and "
            "rootkit detection across Windows memory images. " * 6
        )
        + f" {i}"
        for i in range(n_texts)
    ]
    out = {
        "onnxruntime": ort.__version__,
        "openmp_build": "openmp" in ort.get_build_info().lower(),
        "omp_env": os.environ.get("OMP_NUM_THREADS"),
        "affinity_cores": len(os.sched_getaffinity(0)),
        "model": model_name,
        "texts": n_texts,
        "runs": runs,
        "threads": [],
        "batches": [],
    }

    def timed(model, batch):
        w0, c0 = time.monotonic(), time.process_time()
        list(model.passage_embed(texts, batch_size=batch))
        return time.monotonic() - w0, time.process_time() - c0

    for n in threads:
        m = TextEmbedding(model_name=model_name, threads=n)
        timed(m, 32)  # warm up
        obs = [timed(m, 32) for _ in range(runs)]
        walls = sorted(o[0] for o in obs)
        cpus = sorted(o[1] for o in obs)
        wall, cpu = statistics.median(walls), statistics.median(cpus)
        out["threads"].append(
            {
                "threads": n,
                "wall_median": wall,
                "wall_min": walls[0],
                "wall_max": walls[-1],
                "cpu_median": cpu,
                "parallelism": cpu / wall,
                "os_threads": sum(1 for _ in Path("/proc/self/task").iterdir()),
            }
        )

    # The batch rows use the DEFAULT thread setting, deliberately: they answer "what does batch
    # size buy at the configuration the service runs", not "at the best thread count above".
    m = TextEmbedding(model_name=model_name)
    timed(m, 32)
    for b in batches:
        walls = sorted(timed(m, b)[0] for _ in range(runs))
        med = statistics.median(walls)
        out["batches"].append(
            {
                "batch": b,
                "wall_median": med,
                "wall_min": walls[0],
                "wall_max": walls[-1],
                "ms_per_text": med / n_texts * 1000,
            }
        )
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--texts", type=int, default=60)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--threads", default="4,32")
    ap.add_argument("--batches", default="8,32,128,256")
    ap.add_argument(
        "--model",
        default=settings.embedding_model,
        help="defaults to the model the service is configured with, so a benchmark "
        "cannot silently measure one the corpus does not use",
    )
    ap.add_argument("--json", type=argparse.FileType("w"))
    a = ap.parse_args()

    d = bench(
        a.model,
        a.texts,
        a.runs,
        [int(x) for x in a.threads.split(",")],
        [int(x) for x in a.batches.split(",")],
    )

    print(
        f"model {d['model']}  onnxruntime {d['onnxruntime']}  openmp_build={d['openmp_build']}"
        f"  OMP_NUM_THREADS={d['omp_env']}  affinity={d['affinity_cores']} cores"
    )
    if not d["openmp_build"]:
        print("  -> ORT ignores OMP_NUM_THREADS entirely; INGEST_THREADS cannot affect embedding.")
    print(f"payload: {d['texts']} chunks x {d['runs']} runs\n")

    print(
        f"{'threads':>8} {'wall med':>10} {'spread':>16} {'cpu med':>10} {'parallel':>9} {'os thr':>7}"
    )
    print("-" * 66)
    for r in d["threads"]:
        print(
            f"{r['threads']:>8} {r['wall_median']:>9.2f}s "
            f"{r['wall_min']:>6.2f}-{r['wall_max']:<8.2f} {r['cpu_median']:>9.2f}s "
            f"{r['parallelism']:>8.2f}x {r['os_threads']:>7}"
        )

    print(f"\n{'batch':>8} {'wall med':>10} {'spread':>16} {'per text':>10}")
    print("-" * 48)
    for r in d["batches"]:
        print(
            f"{r['batch']:>8} {r['wall_median']:>9.2f}s "
            f"{r['wall_min']:>6.2f}-{r['wall_max']:<8.2f} {r['ms_per_text']:>8.0f}ms"
        )

    print(
        "\nparallelism ~1.0 means serial regardless of the setting. If wall\n"
        "clock is flat while cpu and os-thread counts climb, the knob works\n"
        "and the workload simply has no parallelism to exploit -- raising it\n"
        "burns cores for nothing."
    )

    if a.json:
        json.dump(d, a.json, indent=2)
        a.json.write("\n")
        print(f"\nwrote {a.json.name} (inside the container; docker cp it out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
