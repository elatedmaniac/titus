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

    given = []

    def client(**kwargs):
        expect(kwargs["max_retries"] == 0)
        # agent._model gives each SDK client its own HTTP client, built to verify the
        # endpoint against the project CA; the test answers in its place.
        given.append(kwargs["http_client"])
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
        patch.object(settings, "model_base_url", "https://data-broker:8113/v1"),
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
        # One HTTP client per request, each a distinct instance.
        expect(len(given) == 2 and given[0] is not given[1])
        expect(all(isinstance(made, httpx.AsyncClient) for made in given))
        for made in given:
            await made.aclose()
        # The plaintext address the broker used to answer on is refused before any request.
        with patch.object(settings, "model_base_url", "http://data-broker:8113/v1"):
            try:
                await inference_auth.model_credential()
            except ValueError:
                pass
            else:
                raise AssertionError("Credential offered to a plaintext broker address")
        with patch.object(settings, "model_base_url", "https://other.example/v1"):
            try:
                await inference_auth.model_credential()
            except ValueError:
                pass
            else:
                raise AssertionError("Credential could leave broker")
    raise SystemExit(summary())


asyncio.run(main())
