import sys
import urllib.request

try:
    # A container's own health probe to its own loopback listener; nothing crosses a network.
    # nosemgrep: python.lang.security.audit.insecure-transport.urllib.insecure-urlopen.insecure-urlopen
    with urllib.request.urlopen("http://127.0.0.1:8120/healthz", timeout=5) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:  # noqa: BLE001
    sys.exit(1)
