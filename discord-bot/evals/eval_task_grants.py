"""Read-only live task-grant probe: python -m evals.eval_task_grants."""

import asyncio
import httpx
from unittest.mock import AsyncMock
from app import tools
from app.config import settings
from app.context import RequestContext, bind
from app.identity import LinkClient


async def main():
    identity = LinkClient()
    owner = await identity.resolve(settings.feed_owner_id)
    if owner != settings.public_corpus_owner:
        raise RuntimeError("Current curator link required for read-only probe")
    ctx = RequestContext(
        google_email=owner,
        discord_id=settings.feed_owner_id,
        channel_id="probe",
        thread_id="task-enforcement-probe",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
        tier="admin",
    )
    with bind(ctx):
        for client, path in [(tools._docling, "/documents"), (tools._ds, "/sessions")]:
            response = await client.get(path)
            if response.status_code != 200:
                raise RuntimeError("Valid scoped read rejected: " + str(response.status_code))
    grants = {
        name: token
        for bundle in ctx.task_grants.values()
        for name, token in bundle["grants"].items()
    }
    legacy = await identity.tokens(settings.feed_owner_id, tools.AUDIENCES)
    checks = 2
    async with httpx.AsyncClient(trust_env=False, timeout=30) as client:
        for url, grant, secret, audience in [
            (
                settings.docling_url + "/documents",
                grants["docling"],
                settings.docling_task_actor_token,
                tools.DOCLING_AUDIENCE,
            ),
            (
                settings.ds_kernel_url + "/sessions",
                grants["session"],
                settings.ds_task_actor_token,
                tools.DS_KERNEL_AUDIENCE,
            ),
        ]:
            for headers in [
                {"Authorization": "Bearer " + grant},
                {"Authorization": "Bearer " + grant, "X-Service-Token": "wrong"},
                {"Authorization": "Bearer " + legacy[audience], "X-Service-Token": secret},
            ]:
                assert (await client.get(url, headers=headers)).status_code == 401
                checks += 1
        assert (
            await client.get(
                settings.docling_url + "/documents",
                headers={
                    "Authorization": "Bearer " + grants["docling"],
                    "X-Service-Token": settings.docling_task_actor_token,
                    "X-RAG-Scope": "private",
                },
            )
        ).status_code == 401
        checks += 1
        assert (
            await client.post(
                settings.ds_kernel_url + "/exec",
                json={
                    "session": "task-enforcement-probe",
                    "code": 'raise RuntimeError("must never execute")',
                },
                headers={
                    "Authorization": "Bearer " + grants["session"],
                    "X-Service-Token": settings.ds_task_actor_token,
                },
            )
        ).status_code == 401
        checks += 1
    await identity.aclose()
    await tools._docling.aclose()
    await tools._ds.aclose()
    print(
        f"{checks} live endpoint checks passed: scoped reads accepted, invalid/legacy/cross-scope requests rejected; no code execution or corpus writes"
    )


if __name__ == "__main__":
    asyncio.run(main())
