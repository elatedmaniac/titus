"""rag-mcp's docling identity: workload proof, acting grant, cache, service token and fallback."""

import asyncio
import json
import os
import sys

from _check import check_true, summary  # noqa: E402
import tempfile
import time
from urllib.parse import parse_qs

import httpx
import jwt


def grant(exp_in=300, aud="docling-ingest", actor="rag-mcp", typ="beepboop-task+jwt"):
    now = int(time.time())
    return jwt.encode(
        {"sub": "principal", "aud": aud, "actor": actor, "iat": now, "exp": now + exp_in},
        "x" * 32,
        algorithm="HS256",
        headers={"typ": typ},
    )


async def main():
    with tempfile.TemporaryDirectory() as root:
        os.environ["RAG_MCP_WORKLOAD_KEY_DIR"] = root + "/identity"
        from app import workload_identity as wi
        from beepboop_security import workload

        state = {
            "acting": 0,
            "audiences": [],
            "refuse": None,
            "grant": {},
            "seen": [],
        }

        def handler(request):
            path = request.url.path
            if path == workload.KEYS_PATH:
                return httpx.Response(200, json={"updated": True})
            if path == workload.TOKEN_PATH:
                form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
                assert form["client_id"] == "rag-mcp"
                state["audiences"].append(form["audience"])
                return httpx.Response(
                    200,
                    json={
                        "access_token": "workload-" + form["audience"],
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "audience": form["audience"],
                    },
                )
            if path == wi.ACTING_PATH:
                state["acting"] += 1
                state["seen"].append(request.headers.get("authorization"))
                assert json.loads(request.content) == {"audience": "docling-ingest"}
                if state["refuse"]:
                    return httpx.Response(state["refuse"])
                return httpx.Response(200, json={"grant": grant(**state["grant"])})
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        identity = wi.ActingIdentity(transport=transport)
        first = await identity.token()
        claims = jwt.decode(first, options={"verify_signature": False})
        check_true(
            "acting grant issued for docling with actor rag-mcp",
            claims["aud"] == "docling-ingest" and claims["actor"] == "rag-mcp",
        )
        check_true(
            "identity workload proof presented", state["seen"] == ["Bearer workload-identity"]
        )
        check_true(
            "cached until near expiry", await identity.token() == first and state["acting"] == 1
        )
        check_true(
            "service token is rag-mcp's docling token",
            await identity.service() == "workload-docling-ingest",
        )

        short = wi.ActingIdentity(transport=transport)
        state["grant"] = {"exp_in": 60}
        await short.token()
        before = state["acting"]
        await short.token()
        check_true("refreshed with less than 2 minutes left", state["acting"] == before + 1)

        for name, bad in (
            ("wrong audience refused", {"aud": "ds-kernel"}),
            ("wrong actor refused", {"actor": "discord-bot"}),
            ("identity token instead of a grant refused", {"typ": "strands+jwt"}),
        ):
            state["grant"] = bad
            try:
                await wi.ActingIdentity(transport=transport).token()
                check_true(name, False)
            except workload.WorkloadUnavailable:
                check_true(name, True)
        state["grant"] = {}

        state["refuse"] = 403
        try:
            await wi.ActingIdentity(transport=transport).token()
            check_true("refusal fails closed", False)
        except workload.WorkloadUnavailable:
            check_true("refusal fails closed", True)
        fallback = wi.ActingIdentity(static="legacy-agent-token", transport=transport)
        check_true(
            "static fallback only when configured", await fallback.token() == "legacy-agent-token"
        )

        seen = []

        def docling(request):
            seen.append(
                (request.headers.get("authorization"), request.headers.get("x-service-token"))
            )
            return httpx.Response(200, json=[])

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(docling),
            base_url="http://docling-ingest:8090",
            auth=wi.ActingAuth(fallback),
        )
        await client.get("/documents")
        check_true("static fallback carries no workload service token", seen[-1][1] is None)
        state["refuse"] = None

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(docling),
            base_url="http://docling-ingest:8090",
            auth=wi.ActingAuth(wi.ActingIdentity(transport=transport)),
        )
        await client.get("/documents")
        await client.aclose()
        auth, service = seen[-1]
        check_true(
            "docling requests carry the grant and rag-mcp's service token",
            auth.startswith("Bearer ey") and service == "workload-docling-ingest",
        )

    sys.exit(summary())


asyncio.run(main())
