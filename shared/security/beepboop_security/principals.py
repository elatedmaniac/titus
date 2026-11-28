"""Shared tier vocabulary and roster parser."""

from __future__ import annotations

# Lowest to highest. Each tier contains the ones before it; that containment
# is what `at_least` means and what docling's Cedar Group chain encodes.
TIERS = ("reader", "operator", "admin")
_RANK = {t: i for i, t in enumerate(TIERS)}


class BadPrincipals(ValueError):
    """The roster is malformed. Raised at BOOT, so a typo is a refusal to start
    and never a silent demotion of whoever is on the bad line."""


def parse_principals(text: str) -> dict[str, str]:
    """`<email> [tier]` per line -> {email: tier}."""
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), start=1):
        parts = raw.split("#", 1)[0].split()
        if not parts:
            continue
        if len(parts) > 2:
            raise BadPrincipals(f"line {n}: expected '<email> [tier]', got {len(parts)} fields")
        email = parts[0].lower()
        tier = parts[1].lower() if len(parts) == 2 else "reader"
        # Compatibility for existing bootstrap rosters during the tier merger.
        if tier == "contributor":
            tier = "operator"
        if "@" not in email:
            raise BadPrincipals(f"line {n}: {email!r} is not an email")
        if tier not in TIERS:
            raise BadPrincipals(f"line {n}: unknown tier {tier!r}; one of {', '.join(TIERS)}")
        if email in out and out[email] != tier:
            raise BadPrincipals(
                f"line {n}: {email} listed twice with different tiers ({out[email]!r} and {tier!r})"
            )
        out[email] = tier
    if not out:
        raise BadPrincipals("no principals: nobody would be authorized")
    return out


def at_least(principals: dict[str, str], email: str, tier: str) -> bool:
    """Is `email` in `tier` or above? Absent -> False, always -- there is no
    default membership, which is what deny-by-default means in practice."""
    have = principals.get(email.lower())
    return have is not None and _RANK[have] >= _RANK[tier]
