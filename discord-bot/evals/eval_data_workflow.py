"""Synthetic SDK -> session -> map -> removal workflow, no Discord messages."""

import asyncio, hashlib, json, uuid, sys
from pathlib import Path
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace as NS
from app import tools, toolauthz, data_sources, data_catalog, data_commands, principals
from app.config import settings
from app.identity import LinkClient
from app.context import RequestContext, bind


async def main():
    link = LinkClient()
    owner = await link.resolve(settings.feed_owner_id)
    if not owner or not principals.is_at_least(owner, "operator"):
        raise RuntimeError("No linked owner for test")
    tokens = await link.tokens(
        settings.feed_owner_id, [tools.DS_KERNEL_AUDIENCE, tools.DOCLING_AUDIENCE]
    )
    toolauthz.load_policy()
    session = "data-eval-" + uuid.uuid4().hex[:12]
    output = Path("/tmp/" + session)
    output.mkdir()

    async def emit(name, content):
        index = len(list(output.glob("*.png")))
        (output / f"{index + 1}-{name}").write_bytes(content)

    ctx = RequestContext(
        owner,
        settings.feed_owner_id,
        "data-eval",
        session,
        False,
        True,
        AsyncMock(return_value=False),
        emit,
        tokens=tokens,
        tier=principals.tier_of(owner),
    )
    with bind(ctx):
        try:
            # Official SDK discovery -> versioned preview -> real upload API.
            plan = await data_sources.resolve("huggingface", "lhoestq/demo1", "data/test.csv")
            asset = await data_sources.download(plan, approved=True)
            # A synthetic coordinate fixture is admitted through the same upload route.
            fixture = (
                b"name,latitude,longitude\nSynthetic Tehran,35.7,51.4\nSynthetic Haifa,32.8,35.0\n"
            )
            key = uuid.uuid4().hex[:16]
            filename = "asset-" + key + ".csv"

            async def chunks():
                yield fixture

            path, count = await tools._stash_stream(filename, chunks(), len(fixture))
            if not path.startswith("/workspace/"):
                raise RuntimeError("Fixture upload failed")
            data_catalog.create_asset(
                session, owner, "attachment", "Synthetic mapping test", filename, key
            )
            data_catalog.finish(
                key,
                session,
                "ready",
                {"sha256": hashlib.sha256(fixture).hexdigest(), "path": path, "bytes": count},
            )
            interaction = NS(edit_original_response=AsyncMock())
            with (
                patch.object(data_commands, "identity", AsyncMock(return_value=ctx)),
                patch.object(data_commands, "confirm", AsyncMock(return_value=ctx)),
            ):
                await data_commands.map_create.callback(interaction, asset=key, label="name")
            if not list(output.glob("*.png")):
                raise RuntimeError("No map emitted")
            result = await tools.run_python(
                "import json; print(json.dumps(json.load(open('map-manifest.json'))))"
            )
            if isinstance(result, tools.Failure):
                raise RuntimeError(str(result))
            agent_report = None
            if "--agent" in sys.argv:
                from app import agent

                bases = [
                    r
                    for r in data_catalog.assets(session)
                    if r["provider"] == "naturalearth" and r["state"] == "ready"
                ]
                surface = [
                    s for s in tools.build_tools(ctx.tier) if s["function"]["name"] == "run_python"
                ]
                assert len(surface) == 1
                image_count = len(list(output.glob("*.png")))
                with (
                    patch.object(agent, "build_tools", return_value=surface),
                    patch.object(tools, "_ticket_for_thread", AsyncMock(return_value=None)),
                ):
                    async with asyncio.timeout(240):
                        answer = await agent.run(
                            [],
                            (
                                f"Create a geographic map of the supplied synthetic test locations in {filename!r}, "
                                f"using admitted Natural Earth geography in {bases[0]['filename']!r}. "
                                "Use the installed session_maps API described by run_python, label the name column, "
                                "and set output='agent-map'. Do not generate replacement observations. "
                                "Display the map and report the plotted count and artifacts."
                            ),
                        )
                check_map = await tools.run_python(
                    "import json, hashlib; from pathlib import Path; "
                    "m=json.loads(Path('agent-map-manifest.json').read_text()); "
                    "assert m['renderer']=='session_maps' and m['plotted']==2 and m['basemap_features']>0; "
                    "assert m['png_sha256']==hashlib.sha256(Path('agent-map.png').read_bytes()).hexdigest(); "
                    "assert len(json.loads(Path('agent-map.geojson').read_text())['features'])==2; "
                    "print('AGENT_MAP_VERIFIED')"
                )
                if isinstance(check_map, tools.Failure) or "AGENT_MAP_VERIFIED" not in check_map:
                    raise RuntimeError("Model map artifacts failed independent verification")
                if len(list(output.glob("*.png"))) <= image_count:
                    raise RuntimeError("Model did not emit a map image")
                agent_report = {
                    "verified": True,
                    "turns": answer.turns,
                    "stop_reason": answer.stop_reason,
                    "tool_surface": ["run_python"],
                    "answer": answer.text,
                }
            # Owner-only removal exercises stop-before-unlink and a clean worker restart.
            removed = await tools._ds.delete(
                f"/sessions/{session}/data", params={"name": asset["filename"]}
            )
            removed.raise_for_status()
            check = await tools.run_python(
                'from pathlib import Path; print("REMOVED", not Path('
                + repr(asset["filename"])
                + ").exists())"
            )
            if isinstance(check, tools.Failure) or "REMOVED True" not in check:
                raise RuntimeError("Removal failed")
            report = {
                "session": session,
                "sdk_download_bytes": asset["bytes"],
                "sdk_revision": asset["revision"],
                "map_result": str(result),
                "removal_verified": True,
                "agent": agent_report,
                "discord_messages_sent": 0,
                "output": str(output),
            }
            (output / "report.json").write_text(json.dumps(report, indent=2))
            print(json.dumps(report), flush=True)
        finally:
            await tools._ds.delete(f"/sessions/{session}")


if __name__ == "__main__":
    asyncio.run(main())
