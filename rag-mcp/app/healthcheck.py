"""The container HEALTHCHECK."""

from __future__ import annotations

import os
import socket

from . import selftest


def main() -> int:
    port = int(os.environ.get("RAG_MCP_PORT", "8091"))
    st = selftest.read_status(selftest.STATUS_FILE)
    if st is None:
        print(f"unhealthy: {selftest.STATUS_FILE} missing -- boot suites did not record a result")
        return 1
    if not selftest.healthy(st):
        print(f"unhealthy: boot suites {st.get('status')} (mode={st.get('mode')})")
        return 1
    try:
        socket.create_connection(("127.0.0.1", port), 3).close()
    except OSError as exc:
        print(f"unhealthy: port {port} not accepting connections ({exc})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
