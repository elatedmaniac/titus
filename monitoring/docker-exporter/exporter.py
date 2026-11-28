#!/usr/bin/env python3
"""Export container and optional GPU metrics in Prometheus format."""

from __future__ import annotations

import contextlib
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx

import cloudflare_audit

DOCKER_URL = os.environ.get("DOCKER_URL", "http://docker-read-api:2375")
# Allow container metrics to work without GPU support.
GPU_ENABLED = os.environ.get("EXPORTER_GPU", "1") not in ("0", "false", "")
PORT = int(os.environ.get("EXPORTER_PORT", "9101"))
# Read one-shot cumulative CPU counters.
TIMEOUT = float(os.environ.get("EXPORTER_TIMEOUT", "8"))

_errors = 0


def _client() -> httpx.Client:
    return httpx.Client(base_url=DOCKER_URL, timeout=TIMEOUT, trust_env=False)


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def collect() -> str:
    """Collect one scrape, recording errors while retaining successful metrics."""
    global _errors
    t0 = time.monotonic()
    out: list[str] = []
    rows: list[tuple[str, str, dict, int]] = []

    try:
        with _client() as c:
            containers = c.get("/containers/json").json()
            for meta in containers:
                name = (meta.get("Names") or ["/?"])[0].lstrip("/")
                image = meta.get("Image", "")
                cid = meta["Id"]
                try:
                    st = c.get(
                        f"/containers/{cid}/stats", params={"stream": "false", "one-shot": "true"}
                    ).json()
                except Exception:  # noqa: BLE001
                    _errors += 1
                    st = {}
                insp_restarts = meta.get("RestartCount")
                rows.append((name, image, st, insp_restarts or 0))
    except Exception:  # noqa: BLE001
        _errors += 1

    def add(metric: str, kind: str, help_: str, samples: list[str]) -> None:
        if not samples:
            return
        out.append(f"# HELP {metric} {help_}")
        out.append(f"# TYPE {metric} {kind}")
        out.extend(samples)

    up, cpu, mem, lim, rx, tx, res = [], [], [], [], [], [], []
    for name, image, st, restarts in rows:
        n, i = _esc(name), _esc(image)
        up.append(f'container_up{{name="{n}",image="{i}"}} 1')
        res.append(f'container_restart_count{{name="{n}"}} {restarts}')
        cs = (st.get("cpu_stats") or {}).get("cpu_usage") or {}
        if "total_usage" in cs:
            # Docker reports nanoseconds; Prometheus convention is seconds.
            cpu.append(
                f'container_cpu_usage_seconds_total{{name="{n}"}} {cs["total_usage"] / 1e9:.6f}'
            )
        ms = st.get("memory_stats") or {}
        if "usage" in ms:
            # Subtract inactive file cache to match Docker memory accounting.
            inactive = (ms.get("stats") or {}).get("inactive_file", 0)
            mem.append(
                f'container_memory_usage_bytes{{name="{n}"}} {max(ms["usage"] - inactive, 0)}'
            )
        if ms.get("limit"):
            lim.append(f'container_memory_limit_bytes{{name="{n}"}} {ms["limit"]}')
        nets = st.get("networks") or {}
        if nets:
            rx.append(
                f'container_network_receive_bytes_total{{name="{n}"}} '
                f"{sum(v.get('rx_bytes', 0) for v in nets.values())}"
            )
            tx.append(
                f'container_network_transmit_bytes_total{{name="{n}"}} '
                f"{sum(v.get('tx_bytes', 0) for v in nets.values())}"
            )

    add("container_up", "gauge", "1 for every running container.", up)
    add("container_cpu_usage_seconds_total", "counter", "Cumulative CPU seconds.", cpu)
    add("container_memory_usage_bytes", "gauge", "Memory less inactive page cache.", mem)
    add("container_memory_limit_bytes", "gauge", "Memory limit, or host total if unset.", lim)
    add("container_network_receive_bytes_total", "counter", "Bytes received, all interfaces.", rx)
    add("container_network_transmit_bytes_total", "counter", "Bytes sent, all interfaces.", tx)
    add("container_restart_count", "gauge", "Times the container has been restarted.", res)
    _add_gpu(add)
    add(
        "docker_exporter_scrape_duration_seconds",
        "gauge",
        "Seconds for this scrape.",
        [f"docker_exporter_scrape_duration_seconds {time.monotonic() - t0:.4f}"],
    )
    add(
        "docker_exporter_scrape_errors_total",
        "counter",
        "Failed API calls since start.",
        [f"docker_exporter_scrape_errors_total {_errors}"],
    )
    return "\n".join(out) + "\n" + cloudflare_audit.metrics()


_nvml_ready: bool | None = None


def _nvml():
    """Initialize pynvml once, returning None when unavailable."""
    global _nvml_ready
    if _nvml_ready is False or not GPU_ENABLED:
        return None
    try:
        import pynvml
    except Exception:  # noqa: BLE001
        _nvml_ready = False
        return None
    if _nvml_ready is None:
        try:
            pynvml.nvmlInit()
            _nvml_ready = True
        except Exception:  # noqa: BLE001
            _nvml_ready = False
            return None
    return pynvml


def _add_gpu(add) -> None:
    """Add available GPU gauges using the existing DCGM metric names."""
    global _errors
    nv = _nvml()
    if nv is None:
        return
    used, free, resv, gutil, mutil, temp, power = [], [], [], [], [], [], []
    try:
        for i in range(nv.nvmlDeviceGetCount()):
            h = nv.nvmlDeviceGetHandleByIndex(i)
            uuid = nv.nvmlDeviceGetUUID(h)
            model = nv.nvmlDeviceGetName(h)
            uuid = uuid.decode() if isinstance(uuid, bytes) else uuid
            model = model.decode() if isinstance(model, bytes) else model
            lbl = f'{{gpu="{i}",UUID="{_esc(uuid)}",modelName="{_esc(model)}"}}'
            # Read NVML v2 memory fields for separate used and reserved values.
            try:
                m = nv.nvmlDeviceGetMemoryInfo(h, version=nv.nvmlMemory_v2)
                reserved = m.reserved
            except Exception:  # noqa: BLE001
                m = nv.nvmlDeviceGetMemoryInfo(h)
                reserved = max(m.total - m.used - m.free, 0)
            # Report memory in MiB.
            used.append(f"DCGM_FI_DEV_FB_USED{lbl} {m.used // 1048576}")
            free.append(f"DCGM_FI_DEV_FB_FREE{lbl} {m.free // 1048576}")
            resv.append(f"DCGM_FI_DEV_FB_RESERVED{lbl} {reserved // 1048576}")
            # Collect each GPU measurement independently.
            with contextlib.suppress(Exception):
                u = nv.nvmlDeviceGetUtilizationRates(h)
                gutil.append(f"DCGM_FI_DEV_GPU_UTIL{lbl} {u.gpu}")
                mutil.append(f"DCGM_FI_DEV_MEM_COPY_UTIL{lbl} {u.memory}")
            with contextlib.suppress(Exception):
                temp.append(
                    f"DCGM_FI_DEV_GPU_TEMP{lbl} "
                    f"{nv.nvmlDeviceGetTemperature(h, nv.NVML_TEMPERATURE_GPU)}"
                )
            with contextlib.suppress(Exception):
                # NVML reports milliwatts; dcgm-exporter reports watts.
                power.append(
                    f"DCGM_FI_DEV_POWER_USAGE{lbl} {nv.nvmlDeviceGetPowerUsage(h) / 1000.0:.3f}"
                )
    except Exception:  # noqa: BLE001
        _errors += 1
        return
    src = "Read from NVML by docker-exporter; the DCGM_ name is kept for dashboard and history continuity."
    add("DCGM_FI_DEV_FB_USED", "gauge", f"Framebuffer memory used (MiB). {src}", used)
    add("DCGM_FI_DEV_FB_FREE", "gauge", f"Framebuffer memory free (MiB). {src}", free)
    add(
        "DCGM_FI_DEV_FB_RESERVED", "gauge", f"Framebuffer reserved by the driver (MiB). {src}", resv
    )
    add("DCGM_FI_DEV_GPU_UTIL", "gauge", f"GPU utilization (%). {src}", gutil)
    add("DCGM_FI_DEV_MEM_COPY_UTIL", "gauge", f"Memory bandwidth utilization (%). {src}", mutil)
    add("DCGM_FI_DEV_GPU_TEMP", "gauge", f"GPU temperature (C). {src}", temp)
    add("DCGM_FI_DEV_POWER_USAGE", "gauge", f"Power draw (W). {src}", power)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") not in ("/metrics", ""):
            self.send_error(404)
            return
        body = collect().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a) -> None:
        """Silence per-request logging: Prometheus scrapes every 15s forever and
        would otherwise bury every other line in `docker logs`."""


if __name__ == "__main__":
    cloudflare_audit.start()
    print(f"docker-exporter on :{PORT}, read API {DOCKER_URL}", flush=True)
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()  # noqa: S104
