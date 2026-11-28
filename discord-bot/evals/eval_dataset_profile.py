"""Live scoped-admission and model-use check using a disposable synthetic session."""

import asyncio
import json
from unittest.mock import AsyncMock, patch
import uuid

from app import agent, principals, toolauthz, tools
from app.config import settings
from app.context import RequestContext, bind
from app.identity import LinkClient


async def main():
    link = LinkClient()
    owner = await link.resolve(settings.feed_owner_id)
    if not owner or not principals.is_at_least(owner, "operator"):
        raise RuntimeError("Linked operator required for live evaluation")
    tokens = await link.tokens(settings.feed_owner_id, [tools.DS_KERNEL_AUDIENCE])
    toolauthz.load_policy()
    session = "profile-eval-" + uuid.uuid4().hex[:12]
    ctx = RequestContext(
        owner,
        settings.feed_owner_id,
        "profile-eval",
        session,
        False,
        True,
        AsyncMock(return_value=False),
        AsyncMock(),
        tokens=tokens,
        tier=principals.tier_of(owner),
    )
    calls = []
    original = tools.dataset_profile

    async def observed(**kwargs):
        calls.append(kwargs)
        return await original(**kwargs)

    with bind(ctx):
        try:
            payload = b"record_id,value,category\n1,10,a\n2,20,a\n3,30,b\n4,,b\n"

            async def chunks():
                yield payload

            path, _ = await tools._stash_stream("profile-fixture.csv", chunks(), len(payload))
            assert path.startswith("/workspace/"), "Scoped data admission failed"
            report = await tools.dataset_profile("profile-fixture.csv")
            assert not isinstance(report, tools.Failure), str(report)
            assert '"rows_total": 4' in report and '"mean": 20.0' in report
            surface = [
                spec
                for spec in tools.build_tools(ctx.tier)
                if spec["function"]["name"] in {"dataset_profile", "run_python"}
            ]
            with (
                patch.object(agent, "build_tools", return_value=surface),
                patch.dict(tools.DISPATCH, {"dataset_profile": observed}),
                patch.object(tools, "_ticket_for_thread", AsyncMock(return_value=None)),
            ):
                async with asyncio.timeout(240):
                    answer = await agent.run(
                        [],
                        "Inspect the selected dataset profile-fixture.csv before analysis. "
                        "Report row count, missing values and descriptive statistics. "
                        "Use the installed profiling tool; do not invent any values.",
                    )
            print(
                json.dumps(
                    {
                        "scoped_profile_verified": True,
                        "model_profile_calls": len(calls),
                        "model_selected_correct_file": any(
                            c.get("filename") == "profile-fixture.csv" for c in calls
                        ),
                        "answer_characters": len(str(answer)),
                    }
                )
            )
            assert calls, "Model did not use profiling tool"
        finally:
            await tools._ds.delete(f"/sessions/{session}")


if __name__ == "__main__":
    asyncio.run(main())
