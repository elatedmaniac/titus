"""A tiny metrics endpoint, and the ds-kernel bridge."""

from __future__ import annotations

import hmac
import logging
import time
from datetime import datetime
from typing import Any

import httpx
from beepboop_security import project_tls
from aiohttp import web

from .config import settings

log = logging.getLogger("discord-bot.metrics")

_started = time.monotonic()


def _fmt(name: str, kind: str, help_: str, samples: list[str]) -> list[str]:
    if not samples:
        return []
    return [f"# HELP {name} {help_}", f"# TYPE {name} {kind}", *samples]


async def _ds_kernel_sessions(client: httpx.AsyncClient) -> dict[str, Any] | None:
    """Ask ds-kernel for its sessions."""
    try:
        # Not the shared client: this server is verified against the project CA alone.
        async with httpx.AsyncClient(
            timeout=5, trust_env=False, verify=project_tls.verify(settings.ds_kernel_url)
        ) as ds:
            r = await ds.get(f"{settings.ds_kernel_url or 'http://ds-kernel:8100'}/healthz")
        r.raise_for_status()
        return r.json()
    except Exception:  # noqa: BLE001
        return None


async def render(app: web.Application) -> str:
    from . import feeds, tools

    out: list[str] = []
    out += _fmt(
        "discord_bot_up", "gauge", "1 when the gateway client is running.", ["discord_bot_up 1"]
    )
    out += _fmt(
        "discord_bot_uptime_seconds",
        "gauge",
        "Seconds since the listener started.",
        [f"discord_bot_uptime_seconds {time.monotonic() - _started:.0f}"],
    )
    out += _fmt(
        "discord_bot_tools",
        "gauge",
        "Tools offered to the model.",
        [f"discord_bot_tools {len(tools.build_tools('admin'))}"],
    )

    from . import agent, upstream_cache, user_credentials

    out += _fmt(
        "discord_bot_credential_probes_total",
        "counter",
        "API-key probes by provider and outcome: ok, refused, unreachable, budget.",
        [
            f'discord_bot_credential_probes_total{{provider="{p}",outcome="{o}"}} {n}'
            for (p, o), n in sorted(user_credentials.probe_counters.items())
        ],
    )

    out += _fmt(
        "discord_bot_upstream_cache_total",
        "counter",
        "Upstream fetches by outcome: hit, stale, miss, negative, coalesced, error_stale.",
        [
            f'discord_bot_upstream_cache_total{{tool="{t}",outcome="{o}"}} {n}'
            for (t, o), n in sorted(upstream_cache.counters.items())
        ],
    )
    from . import callauthz

    out += _fmt(
        "discord_bot_cedar_shadow_total",
        "counter",
        "Tool calls decided under policies/calls.cedar in shadow, by the live verdict and "
        "Cedar's (allow, ask, deny, error). live != cedar is a disagreement to review.",
        [
            f'discord_bot_cedar_shadow_total{{live="{lv}",cedar="{cv}"}} {n}'
            for (lv, cv), n in sorted(callauthz.shadow_counts.items())
        ],
    )
    out += _fmt(
        "discord_bot_egress_watch_total",
        "counter",
        "Tool calls refused because an argument named a call-home destination "
        "(aliyun-oss, routify-proxy, cloud-metadata, probe-payload). Seeded at 0.",
        [
            f'discord_bot_egress_watch_total{{indicator="{i}"}} {n}'
            for i, n in sorted(tools.egress_watch_hits.items())
        ],
    )
    from . import selftest  # type: ignore[attr-defined]  # copied in at image build from shared/selftest.py

    out += selftest.metric_lines(selftest.read_status(selftest.STATUS_FILE), "discord-bot")
    from . import guardrails, text_guard

    out += _fmt(
        "discord_bot_guardrails_total",
        "counter",
        "Guardrails sidecar verdicts (ToxicLanguage, ProtectAI injection) by surface (user, tool, "
        "reply), check and verdict (pass, flagged, error). Seeded at 0.",
        [
            f'discord_bot_guardrails_total{{surface="{s}",check="{c}",verdict="{v}"}} {n}'
            for (s, c, v), n in sorted(guardrails.hits.items())
        ],
    )

    out += _fmt(
        "discord_bot_text_guard_total",
        "counter",
        "Texts with hidden or evasive characters (tag/variation-selector smuggling, bidi, "
        "invisible, emoji-split, styled letters), by surface (user, tool). Seeded at 0.",
        [
            f'discord_bot_text_guard_total{{surface="{s}",kind="{k}"}} {n}'
            for (s, k), n in sorted(text_guard.hits.items())
        ],
    )
    from . import mangle

    out += _fmt(
        "discord_bot_reasoner_seconds",
        "histogram",
        "One run of the Mangle reasoner binary, by program (research, verdicts, operational, "
        "loop, next, runbooks). histogram_quantile(0.5, ...) is the median; the fullest bucket "
        "is the mode. A timed-out run is counted at the limit.",
        [
            *(
                f'discord_bot_reasoner_seconds_bucket{{program="{p}",le="{b:g}"}} '
                f"{mangle.timings.get((p, b), 0)}"
                for p in sorted(mangle.totals)
                for b in mangle.BUCKETS
            ),
            *(
                f'discord_bot_reasoner_seconds_bucket{{program="{p}",le="+Inf"}} {n}'
                for p, (n, _) in sorted(mangle.totals.items())
            ),
            *(
                f'discord_bot_reasoner_seconds_sum{{program="{p}"}} {s:.6f}'
                for p, (_, s) in sorted(mangle.totals.items())
            ),
            *(
                f'discord_bot_reasoner_seconds_count{{program="{p}"}} {n}'
                for p, (n, _) in sorted(mangle.totals.items())
            ),
        ],
    )
    out += _fmt(
        "discord_bot_reasoner_recent_median_seconds",
        "gauge",
        "Median of the last 256 reasoner runs, by program.",
        [
            f'discord_bot_reasoner_recent_median_seconds{{program="{p}"}} {mangle.median(p):.6f}'
            for p in sorted(mangle.recent)
            if mangle.median(p) is not None
        ],
    )
    out += _fmt(
        "discord_bot_model_input_tokens_total",
        "counter",
        "Prompt tokens sent to the model, summed over every model call.",
        [f"discord_bot_model_input_tokens_total {agent.usage['input_tokens']}"],
    )
    out += _fmt(
        "discord_bot_model_output_tokens_total",
        "counter",
        "Tokens generated by the model.",
        [f"discord_bot_model_output_tokens_total {agent.usage['output_tokens']}"],
    )
    out += _fmt(
        "discord_bot_model_calls_total",
        "counter",
        "Model calls (one agent turn makes several).",
        [f"discord_bot_model_calls_total {agent.usage['model_calls']}"],
    )
    out += _fmt(
        "discord_bot_agent_turns_total",
        "counter",
        "Agent turns answered (Discord and the MCP bridge).",
        [f"discord_bot_agent_turns_total {agent.usage['turns']}"],
    )
    out += _fmt(
        "discord_bot_claim_checks_total",
        "counter",
        "Answers that reached the claim check with facts on file, by whether the turn had "
        "called research_brief before drafting.",
        [
            f'discord_bot_claim_checks_total{{brief="yes"}} {agent.usage["checks_with_brief"]}',
            f'discord_bot_claim_checks_total{{brief="no"}} '
            f"{agent.usage['checks'] - agent.usage['checks_with_brief']}",
        ],
    )

    from . import tool_catalog

    out += _fmt(
        "discord_bot_tool_catalog_mismatch_total",
        "counter",
        "Turns where the shadow catalog and the bot's own tables disagreed.",
        [f"discord_bot_tool_catalog_mismatch_total {tool_catalog.counters['mismatch']}"],
    )
    out += _fmt(
        "discord_bot_tool_catalog_unavailable_total",
        "counter",
        "Catalog fetches that failed or returned a malformed list.",
        [f"discord_bot_tool_catalog_unavailable_total {tool_catalog.counters['unavailable']}"],
    )

    health = await _ds_kernel_sessions(app["http"])
    out += _fmt(
        "ds_kernel_up",
        "gauge",
        "1 when ds-kernel answered the bridge.",
        [f"ds_kernel_up {1 if health else 0}"],
    )
    if health:
        out += _fmt(
            "ds_kernel_sessions",
            "gauge",
            "Live sandbox sessions.",
            [f"ds_kernel_sessions {health.get('sessions', 0)}"],
        )

    # The feed index. Counts only -- no titles, and no links.
    try:
        with feeds._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            per = conn.execute("SELECT source, COUNT(*) FROM items GROUP BY source").fetchall()
            ingested = conn.execute("SELECT COUNT(*) FROM items WHERE ingested=1").fetchone()[0]
            polls = conn.execute("SELECT source, ok FROM polls").fetchall()
            # Enabled sources only; one never read successfully counts from when it was added.
            freshness = conn.execute(
                "SELECT s.key, COALESCE(r.last_success_at, s.created_at) FROM sources s "
                "LEFT JOIN source_runtime r ON r.source = s.key WHERE s.enabled = 1"
            ).fetchall()
            fetch_status = conn.execute(
                "SELECT status_code,COUNT(*) FROM fetches GROUP BY status_code"
            ).fetchall()
            revisions = conn.execute(
                "SELECT state,COUNT(*) FROM item_revisions GROUP BY state"
            ).fetchall()
            oldest = conn.execute("SELECT MIN(first_seen) FROM items WHERE ingested=0").fetchone()[
                0
            ]
        out += _fmt("feed_items", "gauge", "Items in the feed index.", [f"feed_items {total}"])
        out += _fmt(
            "feed_items_by_source",
            "gauge",
            "Items per source.",
            [f'feed_items_by_source{{source="{r[0]}"}} {r[1]}' for r in per],
        )
        out += _fmt(
            "feed_items_ingested",
            "gauge",
            "Feed items added to the corpus.",
            [f"feed_items_ingested {ingested}"],
        )
        out += _fmt(
            "feed_poll_ok",
            "gauge",
            "1 when a source's last poll succeeded.",
            [f'feed_poll_ok{{source="{r[0]}"}} {r[1]}' for r in polls],
        )
        read_at = []
        for key, stamp in freshness:
            try:
                read_at.append((key, datetime.fromisoformat(stamp).timestamp()))
            except (TypeError, ValueError):
                read_at.append((key, 0.0))
        out += _fmt(
            "feed_last_success_timestamp_seconds",
            "gauge",
            "When an enabled source was last read successfully (or added, if never).",
            [f'feed_last_success_timestamp_seconds{{source="{k}"}} {v:.0f}' for k, v in read_at],
        )
        out += _fmt(
            "feed_fetches_by_status",
            "gauge",
            "Retained bounded feed fetch records by HTTP status.",
            [f'feed_fetches_by_status{{status="{r[0]}"}} {r[1]}' for r in fetch_status],
        )
        out += _fmt(
            "feed_article_revisions",
            "gauge",
            "Article revisions by lifecycle state.",
            [f'feed_article_revisions{{state="{r[0]}"}} {r[1]}' for r in revisions],
        )
        if oldest:
            try:
                age = max(0, time.time() - datetime.fromisoformat(oldest).timestamp())
                out += _fmt(
                    "feed_backlog_oldest_seconds",
                    "gauge",
                    "Age of the oldest item awaiting successful ingestion.",
                    [f"feed_backlog_oldest_seconds {age:.0f}"],
                )
            except ValueError:
                pass
    except Exception as exc:  # noqa: BLE001
        log.warning("metrics: feed index unreadable: %s", exc.__class__.__name__)

    return "\n".join(out) + "\n"


async def _handler(request: web.Request) -> web.Response:
    return web.Response(text=await render(request.app), content_type="text/plain", charset="utf-8")


async def operation_completed(payload: dict[str, Any], bot: Any) -> str:
    """Post the verdict to the thread that asked; returns what happened, for the log."""
    from . import wakeup_delivery

    if not payload.get("operation_id") and payload.get("kind") != "goal_wakeup":
        return "no operation id"
    key = wakeup_delivery.enqueue(payload)
    return await wakeup_delivery.deliver(bot, key)


async def _operation_handler(request: web.Request) -> web.Response:
    expected = settings.operation_notify_token
    presented = request.headers.get("Authorization", "")
    if not expected or not presented.startswith("Bearer "):
        raise web.HTTPUnauthorized()
    if not hmac.compare_digest(presented[7:].strip(), expected):
        raise web.HTTPUnauthorized()
    if request.content_length is None or request.content_length > 8192:
        raise web.HTTPRequestEntityTooLarge(max_size=8192, actual_size=request.content_length or 0)
    try:
        payload = await request.json()
    except ValueError:
        raise web.HTTPBadRequest(text="JSON required") from None
    if not isinstance(payload, dict):
        raise web.HTTPBadRequest(text="object required")
    bot = request.app.get("bot")
    if bot is None:
        raise web.HTTPServiceUnavailable(text="no gateway client")
    from . import wakeup_delivery

    try:
        wakeup_delivery.enqueue(payload)
    except ValueError as exc:
        raise web.HTTPBadRequest(text=str(exc)) from None
    except Exception:
        log.exception("notification durable acceptance failed")
        raise web.HTTPServiceUnavailable(text="notification not durably accepted") from None
    outcome = "durably queued"
    log.info(
        "operation notify op=%s outcome=%s -> %s",
        str(payload.get("operation_id"))[:12],
        payload.get("outcome"),
        outcome,
    )
    return web.json_response({"ok": True, "delivery": outcome})


async def start(port: int, bot: Any = None) -> tuple[web.AppRunner, httpx.AsyncClient]:
    """Start the listener. Returns what close() needs to shut it down."""
    client = httpx.AsyncClient()
    app = web.Application()
    app["http"] = client
    app["bot"] = bot
    app.router.add_get("/metrics", _handler)
    if settings.operation_notify_token:
        app.router.add_post("/operations/completed", _operation_handler)
    runner = web.AppRunner(app, access_log=None)  # Prometheus scrapes forever
    await runner.setup()
    await web.TCPSite(runner, settings.metrics_host, port).start()
    log.info("metrics listening on %s:%d", settings.metrics_host, port)
    return runner, client
