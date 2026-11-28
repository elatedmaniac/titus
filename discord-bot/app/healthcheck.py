"""Check boot-suite status and Discord gateway DNS availability."""

from __future__ import annotations

import socket

from . import selftest  # type: ignore[attr-defined]  # copied in at image build from shared/selftest.py


def main() -> int:
    st = selftest.read_status(selftest.STATUS_FILE)
    if st is None:
        print(f"unhealthy: {selftest.STATUS_FILE} missing -- boot suites did not record a result")
        return 1
    if not selftest.healthy(st):
        print(f"unhealthy: boot suites {st.get('status')} (mode={st.get('mode')})")
        return 1
    try:
        socket.getaddrinfo("gateway.discord.gg", 443)
    except OSError as exc:
        print(f"unhealthy: gateway.discord.gg does not resolve ({exc})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
