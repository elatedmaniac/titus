"""Do the Grafana panels match the log lines the code actually emits?"""

from _check import check, summary  # noqa: E402

import asyncio
import io
import json
import logging
import os
import re
import sys
from pathlib import Path

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import agent, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402
import fakes  # noqa: E402 — sibling module, see fakes.py

toolauthz.load_policy()

DASHBOARD = os.environ.get("DASHBOARD", "/dashboards/overview.json")
COLLECTOR = os.environ.get("COLLECTOR", "/collector/config.alloy")
BOT_TOOLS = os.environ.get("BOT_TOOLS", "/app/app/tools.py")
BOT_BOT = os.environ.get("BOT_BOT", "/app/app/bot.py")


# ── capture what the code emits ──────────────────────────────────────────────
buf = io.StringIO()
handler = logging.StreamHandler(buf)
handler.setFormatter(
    logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
)
logging.getLogger().addHandler(handler)
logging.getLogger().setLevel(logging.INFO)


async def _ok(**kw):
    return "fine"


async def _empty(**kw):
    return tools.Failure("nothing found", "empty")


async def _boom(**kw):
    raise ValueError("kaboom")


async def _strict():
    """No **kw, so an unexpected argument really is a TypeError."""
    return "fine"


async def _approve(item):
    return True


async def _no_file(name, data):
    pass


def ctx():
    return RequestContext(
        google_email="eval@example.com",
        discord_id="1",
        channel_id="c",
        thread_id="t",
        is_admin=False,
        exec_preapproved=False,
        request_approval=_approve,
        emit_file=_no_file,
        request_id="ab12cd34ef56",
    )


EXPECTED = ["ok", "empty", "error", "unavailable", "bad_args"]


async def emit():
    for name, fn in (
        ("_t_ok", _ok),
        ("_t_empty", _empty),
        ("_t_boom", _boom),
        ("_t_strict", _strict),
    ):
        agent.DISPATCH[name] = fn
        tools.TOOL_TIER[name] = "reader"
        # ...and to Cedar, or authorize() refuses the fabrication before the
        # code under test runs. See fakes.declare_tools.
        fakes.declare_tools(**{name: "reader"})
    with bind(ctx()):
        await agent._run_tool("_t_ok", {})
        await agent._run_tool("_t_empty", {})
        await agent._run_tool("_t_boom", {})
        await agent._run_tool("_nope", {})
        await agent._run_tool("_t_strict", {"unexpected": 1})


# ── the fields the dashboard's logfmt parsers depend on ──────────────────────
_LOGFMT = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def logfmt(line: str) -> dict[str, str]:
    return {k: v.strip('"') for k, v in _LOGFMT.findall(line)}


# `sum by (a, b)` and `unwrap x` are how a panel names the fields it needs.
_BY = re.compile(r"\bby\s*\(([^)]*)\)")
_UNWRAP = re.compile(r"\bunwrap\s+(\w+)")


def dashboard_logfmt_fields() -> dict[str, set[str]]:
    d = json.loads(Path(DASHBOARD).read_text())
    out: dict[str, set[str]] = {}
    for panel in d["panels"]:
        ds = panel.get("datasource") or {}
        if (ds.get("type") if isinstance(ds, dict) else ds) != "loki":
            continue
        for t in panel.get("targets", []):
            expr = t.get("expr", "")
            if "| logfmt" not in expr:
                continue
            fields: set[str] = set()
            for group in _BY.findall(expr):
                fields |= {f.strip() for f in group.split(",") if f.strip()}
            fields |= set(_UNWRAP.findall(expr))
            if fields:
                out.setdefault(panel["title"], set()).update(fields)
    return out


def main():
    asyncio.run(emit())
    lines = [ln for ln in buf.getvalue().splitlines() if "tool_done" in ln]

    print("telemetry")
    check("one tool_done line per tool call", len(lines), len(EXPECTED))

    # The parse the dashboard actually performs, run on the lines the bot
    # actually emits.
    parsed = [logfmt(ln) for ln in lines]
    check("logfmt parses every tool_done line", all(bool(p) for p in parsed), True)
    for want in ("rid", "email", "name", "outcome", "ms"):
        missing = [i for i, pl in enumerate(parsed) if want not in pl]
        check(f"logfmt yields {want!r} on every line", missing, [])

    fields = dashboard_logfmt_fields()
    check("the dashboard still has loki panels parsed with logfmt", bool(fields), True)
    for title, want in sorted(fields.items()):
        absent = sorted(f for f in want if any(f not in pl for pl in parsed))
        check(f"panel {title!r}: logfmt supplies {sorted(want)}", absent, [])

    # ── the timestamp carries its own offset ────────────────────────────────
    iso_rx = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4}\s")
    check(
        "every line opens with an ISO-8601 timestamp carrying an offset",
        [ln[:34] for ln in lines if not iso_rx.match(ln)],
        [],
    )

    out_rx = re.compile(r"outcome=(?P<outcome>\w+)")
    check(
        "outcomes follow the code path taken",
        [out_rx.search(ln).group("outcome") for ln in lines],
        EXPECTED,
    )
    check(
        "every emitted outcome is in the closed vocabulary",
        sorted({out_rx.search(ln).group("outcome") for ln in lines} - set(tools.OUTCOMES)),
        [],
    )

    ms_rx = re.compile(r"ms=(?P<ms>\d+)")
    check(
        "ms is numeric, so `| unwrap ms` works",
        all(ms_rx.search(ln).group("ms").isdigit() for ln in lines),
        True,
    )

    check("the collector config is mounted", Path(COLLECTOR).exists(), True)
    alloy = Path(COLLECTOR).read_text() if Path(COLLECTOR).exists() else ""
    m = re.search(r'expression\s*=\s*"(rid=[^"]*)"', alloy)
    check("the collector's rid regex was found to test against", m is not None, True)
    rid_rx = re.compile(m.group(1)) if m else re.compile(r"(?!)")
    check(
        "the collector can extract rid from every line",
        sum(bool(rid_rx.search(ln)) for ln in lines),
        len(lines),
    )
    check(
        "...and the regex uses no PCRE syntax the Go collector would reject",
        any(tok in m.group(1) for tok in ("(?=", "(?!", "(?<", "\\b")) if m else True,
        False,
    )

    check(
        "tool_done does not collide with the 'tool rid=' panel",
        sum("tool rid=" in ln for ln in lines),
        0,
    )

    unjoinable = []
    for src in (Path(BOT_BOT), Path(BOT_TOOLS)):
        check(f"{src.name} is readable to sweep its log calls", src.exists(), True)
        if not src.exists():
            continue
        text = src.read_text()
        # log.info("gate deny ...", / log.warning("approval grant ...",
        for m in re.finditer(r'log\.(?:info|warning|error|exception)\(\s*"([^"]+)"', text):
            msg = m.group(1)
            # Only lines that describe a decision or an action need correlating;
            # startup and lifecycle lines have no turn to belong to.
            if (
                re.match(r"^(gate |approval |tool |tool_done|answered|endpoint |metered )", msg)
                and "rid=" not in msg
            ):
                unjoinable.append(f"{src.name}: {msg[:48]}")
    check("every gate/approval/tool audit line carries rid=", sorted(unjoinable), [])

    dash_now = json.loads(Path(DASHBOARD).read_text())

    def _panel_regex(title):
        for panel in dash_now["panels"]:
            if panel.get("title") == title:
                for t in panel.get("targets", []):
                    m = re.search(r'\|~\s*"((?:[^"\\]|\\.)*)"', t.get("expr", ""))
                    if m:
                        return re.compile(m.group(1).replace('\\"', '"'))
        return None

    audit_rx = _panel_regex("Audit trail")
    check("the Audit trail panel carries a |~ regex to check against", audit_rx is not None, True)
    FAMILIES = (
        "approval ",
        "gate allow",
        "gate deny",
        "turn suspended",
        "loop stopped",
        "metered budget",
        "tier deny",
    )
    unseen = []
    for src in (Path(BOT_BOT), Path(BOT_TOOLS), Path(BOT_TOOLS).with_name("agent.py")):
        check(f"{src.name} is readable to sweep its decision lines", src.exists(), True)
        if not src.exists():
            continue
        for m in re.finditer(
            r'log\.(?:info|warning|error|exception)\(\s*"([^"]+)"', src.read_text()
        ):
            msg = m.group(1)
            if not msg.startswith(FAMILIES):
                continue
            sample = re.sub(r"%(?:\.\d+)?[sdfr]", "x", msg)
            if audit_rx is not None and not audit_rx.search(sample):
                unseen.append(f"{src.name}: {msg[:40]}")
    check(
        "every approval/gate/loop decision line matches the Audit trail panel", sorted(unseen), []
    )

    dash = json.loads(Path(DASHBOARD).read_text())
    unnamed = []
    for panel in dash["panels"]:
        if panel.get("type") != "timeseries":
            continue
        pds = panel.get("datasource") or {}
        if (pds.get("type") if isinstance(pds, dict) else pds) != "loki":
            continue
        for t in panel.get("targets", []):
            labels: set[str] = set()
            for group in _BY.findall(t.get("expr", "")):
                labels |= {f.strip() for f in group.split(",") if f.strip()}
            if not labels:
                continue
            legend = (t.get("legendFormat") or "").replace(" ", "")
            missing = sorted(lb for lb in labels if "{{" + lb + "}}" not in legend)
            if missing:
                unnamed.append(f"{panel.get('title')}: {missing}")
    check("every by-label timeseries names its series after those labels", unnamed, [])

    lingering = sorted(
        f"{f.name}:{n}"
        for f in Path("/app/app").glob("*.py")
        for n, line in enumerate(f.read_text().splitlines(), 1)
        if "agent.TOOLS" in line and not line.lstrip().startswith("#")
    )
    check("no reference to the removed agent.TOOLS survives anywhere in the bot", lingering, [])

    sys.exit(summary())


main()
