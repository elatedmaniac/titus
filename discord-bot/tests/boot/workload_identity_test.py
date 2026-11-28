"""Identity calls carry a per-request workload token; static secrets are a logged fallback."""

from _check import expect, summary  # noqa: E402

import asyncio
from unittest.mock import AsyncMock, patch

import httpx
from beepboop_security import workload

from app import identity, inference_auth, workload_identity
from app.config import settings


async def main():
    seen = []

    def handler(request):
        seen.append(request.headers.get("authorization"))
        return httpx.Response(200, json={"google_email": "a@example.com"})

    fake = AsyncMock()
    fake.token = AsyncMock(return_value="workload-identity-token")
    with patch.object(workload_identity, "client", return_value=fake):
        link = identity.LinkClient()
        link._client._transport = httpx.MockTransport(handler)
        expect(await link.resolve("123") == "a@example.com")
        await link.aclose()
        expect(seen == ["Bearer workload-identity-token"])
        expect(fake.token.call_args.args == ("identity",))

        fake.token.side_effect = workload.WorkloadUnavailable("down")
        with patch.object(settings, "link_internal_token", "i" * 20):
            expect(
                await workload_identity.service_token("identity", "i" * 20, minimum=16)
                == ("i" * 20)
            )
        try:
            await workload_identity.service_token("ds-kernel", "short")
        except ValueError:
            pass
        else:
            raise AssertionError("A short or missing static secret must fail closed")

    # The workload client reuses the enrolled discord-bot keyring and publisher.
    workload_identity._client = None
    client = workload_identity.client()
    expect(client.client == "discord-bot" and client.publisher is inference_auth.PUBLISHER)
    workload_identity._client = None
    raise SystemExit(summary())


asyncio.run(main())
