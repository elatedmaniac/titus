"""Service roster adapter using the shared tier vocabulary and parser."""

from beepboop_security.principals import (  # noqa: F401
    TIERS,
    BadPrincipals,
    at_least,
    parse_principals,
)


# ── service glue (may differ per service below this line) ────────────────────

import logging  # noqa: E402
from pathlib import Path  # noqa: E402

from .config import settings  # noqa: E402

# The shared names above are this module's interface too (toolauthz, command_policy).
__all__ = [
    "TIERS",
    "BadPrincipals",
    "at_least",
    "is_at_least",
    "parse_principals",
    "roster",
    "tier_of",
]

_log = logging.getLogger(__name__)
_cache: tuple[float, dict[str, str]] | None = None


def roster() -> dict[str, str]:
    """The current roster, from the rendered file if it exists, else the seed."""
    global _cache
    path: Path | None = settings.principals_file
    if path is not None and path.exists():
        try:
            mtime = path.stat().st_mtime
        except OSError as exc:
            if _cache is None:
                raise
            _log.warning("principals: cannot stat %s (%s); keeping last good", path, exc)
            return _cache[1]
        if _cache is None or _cache[0] != mtime:
            try:
                parsed = parse_principals(path.read_text())
            except (BadPrincipals, OSError) as exc:
                if _cache is None:
                    raise BadPrincipals(f"{path}: {exc}") from exc
                _log.warning("principals: %s rejected (%s); keeping last good", path, exc)
                return _cache[1]
            source = "seed" if _cache is None or _cache[0] == -1.0 else "file"
            _cache = (mtime, parsed)
            _log.info(
                "principals: loaded %d principal(s) from %s (was %s)", len(parsed), path, source
            )
        return _cache[1]

    if _cache is None:
        _cache = (-1.0, parse_principals(settings.principals))
        _log.info(
            "principals: loaded %d principal(s) from the env seed (no rendered file at %s yet)",
            len(_cache[1]),
            path,
        )
    return _cache[1]


def tier_of(email: str) -> str | None:
    return roster().get(email.lower())


def is_at_least(email: str, tier: str) -> bool:
    allowed: bool = at_least(roster(), email, tier)
    return allowed
