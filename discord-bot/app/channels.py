"""The channel registry: where the bot answers, and where Python runs pre-approved.

The control plane owns the registry (`allowed_channel`) and renders it to
`/roster/channels` beside the principals roster on every change; this module reads that
file with the same last-known-good semantics as `principals.roster()`. The env seed
(`DISCORD_ALLOWED_CHANNELS`, `DISCORD_EXEC_CHANNELS`) is used until the first render
exists, and is what the control plane seeds its table from on first start.

Grammar, one channel per line: `<snowflake> chat|exec  # optional label`.
"""

import logging
from pathlib import Path

from .config import settings

_log = logging.getLogger(__name__)


class BadChannels(ValueError):
    pass


def parse_channels(text: str) -> dict[str, bool]:
    """channel_id -> exec pre-approved. Rejects anything that is not a snowflake."""
    out: dict[str, bool] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        fields = raw.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) > 2:
            raise BadChannels(f"line {n}: expected `<id> chat|exec`")
        cid = fields[0]
        if not (15 <= len(cid) <= 21 and cid.isdigit()):
            raise BadChannels(f"line {n}: {cid!r} is not a channel id")
        mode = fields[1] if len(fields) == 2 else "chat"
        if mode not in ("chat", "exec"):
            raise BadChannels(f"line {n}: mode must be chat or exec, not {mode!r}")
        out[cid] = mode == "exec"
    return out


_cache: tuple[float, dict[str, bool]] | None = None


def registry() -> dict[str, bool]:
    """The current registry, from the rendered file if it exists, else the env seed."""
    global _cache
    path: Path | None = settings.channels_file
    if path is not None and path.exists():
        try:
            mtime = path.stat().st_mtime
        except OSError as exc:
            if _cache is None:
                raise
            _log.warning("channels: cannot stat %s (%s); keeping last good", path, exc)
            return _cache[1]
        if _cache is None or _cache[0] != mtime:
            try:
                parsed = parse_channels(path.read_text())
            except (BadChannels, OSError) as exc:
                if _cache is None:
                    raise BadChannels(f"{path}: {exc}") from exc
                _log.warning("channels: %s rejected (%s); keeping last good", path, exc)
                return _cache[1]
            source = "seed" if _cache is None or _cache[0] == -1.0 else "file"
            _cache = (mtime, parsed)
            _log.info(
                "channels: loaded %d channel(s) (%d exec) from %s (was %s)",
                len(parsed),
                sum(parsed.values()),
                path,
                source,
            )
        return _cache[1]

    if _cache is None:
        seed = {cid: cid in settings.exec_allowed for cid in settings.allowed}
        _cache = (-1.0, seed)
        _log.info(
            "channels: loaded %d channel(s) from the env seed (no rendered file at %s yet)",
            len(seed),
            path,
        )
    return _cache[1]


def allowed() -> frozenset[str]:
    return frozenset(registry())


def exec_allowed() -> frozenset[str]:
    return frozenset(cid for cid, pre in registry().items() if pre)
