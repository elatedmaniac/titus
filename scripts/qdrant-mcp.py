#!/usr/bin/env python3
"""Launch the host memory MCP with a collection-scoped JWT."""

import base64
import hashlib
import hmac
import json
import os
import time


def encode(value):
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).rstrip(b"=")


key = os.environ.pop("QDRANT_API_KEY", "")
if not key:
    raise SystemExit("QDRANT_API_KEY must be supplied by the host operator")
body = (
    encode({"alg": "HS256", "typ": "JWT"})
    + b"."
    + encode(
        {
            "exp": int(time.time()) + 12 * 3600,
            "access": [{"collection": "agent-memory", "access": "rw"}],
        }
    )
)
sig = base64.urlsafe_b64encode(hmac.new(key.encode(), body, hashlib.sha256).digest()).rstrip(b"=")
os.environ["QDRANT_API_KEY"] = (body + b"." + sig).decode()
os.execvp("mcp-server-qdrant", ["mcp-server-qdrant"])
