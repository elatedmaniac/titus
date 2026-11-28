"""The SDK obtains a fresh request-context credential on each model call."""

from _check import expect, summary  # noqa: E402

import asyncio
from unittest.mock import AsyncMock, patch
import httpx
import openai
from app import agent, inference_auth
from app.config import settings
from app.context import RequestContext, bind, current


async def main():
    seen = []

    async def credential(scope):
        expect(scope == "model.invoke" and current().discord_id == "1")
        return "synthetic-inference-" + str(len(seen))

    def response(request):
        seen.append(request.headers["authorization"])
        return httpx.Response(
            200,
            json={
                "id": "test",
                "object": "chat.completion",
                "created": 0,
                "model": "test",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    real = openai.AsyncOpenAI

    def client(**kwargs):
        expect(kwargs["max_retries"] == 0)
        kwargs["http_client"] = httpx.AsyncClient(transport=httpx.MockTransport(response))
        return real(**kwargs)

    ctx = RequestContext(
        google_email="owner@example.com",
        discord_id="1",
        channel_id="test",
        thread_id="test",
        is_admin=True,
        exec_preapproved=False,
        request_approval=AsyncMock(),
        emit_file=AsyncMock(),
    )
    with (
        patch.object(settings, "inference_oauth", True),
        patch.object(settings, "model_base_url", "http://data-broker:8113/v1"),
        patch.object(inference_auth, "credential", credential),
        patch("openai.AsyncOpenAI", client),
        bind(ctx),
    ):
        model = agent._model()
        for _ in range(2):
            async with model._get_client() as sdk:
                result = await sdk.chat.completions.create(
                    model="test", messages=[{"role": "user", "content": "hello"}], max_tokens=5
                )
                expect(result.choices[0].message.content == "ok")
        expect(seen == ["Bearer synthetic-inference-0", "Bearer synthetic-inference-1"])
        with patch.object(settings, "model_base_url", "https://other.example/v1"):
            try:
                await inference_auth.model_credential()
            except ValueError:
                pass
            else:
                raise AssertionError("Credential could leave broker")
    raise SystemExit(summary())


asyncio.run(main())
