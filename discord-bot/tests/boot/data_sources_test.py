"""SDK discovery and the surrounding session/transport boundaries, without network."""

from _check import expect, summary  # noqa: E402

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import httpx
from app import (
    data_catalog as catalog,
    data_commands,
    data_sources as sources,
    dataset_sdk as sdk,
    tools,
)
from app.context import RequestContext, bind

from app import toolauthz

toolauthz.load_policy()

ctx = RequestContext(
    "eval@example.com", "1", "1", "session", False, False, AsyncMock(), AsyncMock(), tier="admin"
)


def refuses(fn):
    try:
        fn()
    except (ValueError, PermissionError):
        return
    raise AssertionError("unsafe operation accepted")


async def main():
    with (
        TemporaryDirectory() as tmp,
        patch.object(catalog.settings, "feed_db_path", str(Path(tmp) / "feeds.db")),
        bind(ctx),
    ):
        with patch.object(catalog.settings, "public_corpus_owner", "eval@example.com"):
            expect(catalog.policy("kaggle") == 1)
            refuses(lambda: catalog.enable("kaggle", False, "reader@example.com", 1))
            catalog.enable("kaggle", False, ctx.google_email, 1)
            refuses(lambda: catalog.policy("kaggle"))
            refuses(lambda: catalog.enable("kaggle", True, ctx.google_email, 1))
            catalog.enable("kaggle", True, ctx.google_email, 2)
            attack = "x'); DROP TABLE assets; --"
            catalog.propose("test", "https://example.com/", attack, ctx.google_email)
            expect(catalog.proposals(ctx.google_email)[0]["reason"] == attack)
        plan_nasa = await sources.resolve("nasa", "gistemp-global")
        expect(plan_nasa.url.endswith("/GLB.Ts+dSST.csv"))
        expect(
            (await sources.files("nasa", "gistemp-global"))[1][0]["name"] == "gistemp-global.csv"
        )
        for url in (
            "https://data.giss.nasa.gov/other.csv",
            plan_nasa.url + "?next=evil",
            "https://127.0.0.1/gistemp.csv",
        ):
            refuses(lambda url=url: sources.check_url("nasa", url))
        try:
            await sources.resolve("nasa", "https://evil.example/data.csv")
        except ValueError:
            pass
        else:
            raise AssertionError("NASA accepted an arbitrary reference")
        key = catalog.create_asset(
            "session", ctx.google_email, "kaggle", attack, "asset-1234567890abcdef.csv"
        )
        catalog.finish(key, "session", "ready", {"sha256": "test"})
        expect(catalog.asset("session", key)["reference"] == attack)
        refuses(lambda: catalog.asset("another-session", key))
        refuses(lambda: catalog.asset("session", "' OR 1=1 --"))
        for url in (
            "https://127.0.0.1/file",
            "https://www.kaggle.com.evil.test/",
            "https://name:secret@www.kaggle.com/a",
            "http://www.kaggle.com/a",
            "https://www.kaggle.com:8443/a",
        ):
            refuses(lambda url=url: sources.check_url("kaggle", url))
        for name in ("../x.csv", "/tmp/a.csv", "a/../../x.csv", "a.py", "a\\x.csv"):
            refuses(lambda name=name: sources.safe_file(name))
        with (
            patch.object(sources, "credentials", return_value=None),
            patch.object(sdk, "search_sync", return_value=["owner/data"]) as search,
        ):
            expect(await sources.search("huggingface", "test") == ["owner/data"])
            search.assert_called_once_with("huggingface", "test", None)
        with patch.object(
            sources,
            "files",
            AsyncMock(return_value=("a" * 40, [{"name": "a.csv", "size": 3}], False)),
        ):
            plan = await sources.resolve("huggingface", "owner/data", "a.csv")
            expect("/resolve/" + "a" * 40 + "/a.csv" in plan.url)
        with (
            patch.object(tools, "_ds", NS(post=AsyncMock(return_value=httpx.Response(403)))),
            patch.object(sources, "response") as fetch,
        ):
            try:
                await sources.download(plan, approved=True)
            except PermissionError:
                pass
            else:
                raise AssertionError("non-member download accepted")
            fetch.assert_not_called()
        # SDKs are passed anonymous credentials for a non-owner, regardless of env secrets.
        with (
            bind(replace(ctx, google_email="op@example.com")),
            patch.object(sources.settings, "hf_token", "owner-secret"),
        ):
            expect(sources.credentials("huggingface") is None)
            expect(sdk.hub(None).token is False)
        with sdk.ExplicitKaggleHTTP(None) as client:
            expect(client._session.auth is None)
            expect("Authorization" not in client._session.headers)
            expect(client._session.trust_env is False)
        # Redirect handling strips credentials on the CDN hop and checks the target first.
        requests = []

        async def send(client, request, **kwargs):
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(
                    302,
                    headers={"location": "https://storage.googleapis.com/signed.csv"},
                    request=request,
                )
            return httpx.Response(200, content=b"a,b\n", request=request)

        with (
            patch.object(sources, "_checked_addresses", return_value=["8.8.8.8"]),
            patch.object(httpx.AsyncClient, "send", send),
        ):
            async with sources.response("kaggle", "https://www.kaggle.com/a", "Basic owner-secret"):
                pass
        expect(requests[0].headers["authorization"] == "Basic owner-secret")
        expect("authorization" not in requests[1].headers)
        expect(requests[1].extensions["sni_hostname"] == "storage.googleapis.com")

        # Cancelled/failed uploads do not become ready receipts.
        @asynccontextmanager
        async def fake_response(*args):
            yield NS(headers={"content-length": "10"}, aiter_raw=lambda: chunks())

        async def chunks():
            yield b"short"

        async def stash(name, data, length):
            async for _ in data:
                pass
            return "/workspace/data.csv", 5

        with (
            patch.object(tools, "_ds", NS(post=AsyncMock(return_value=httpx.Response(200)))),
            patch.object(tools, "_hard_limit", AsyncMock(return_value=100)),
            patch.object(tools, "_stash_stream", stash),
            patch.object(sources, "response", fake_response),
        ):
            try:
                await sources.download(plan, approved=True)
            except ValueError:
                pass
            else:
                raise AssertionError("short transfer accepted")
        expect(any(r["state"] == "failed" for r in catalog.assets("session")))

        # Cancellation after completed admission must not turn ready bytes into a failed transfer.
        @asynccontextmanager
        async def complete_response(*args):
            yield NS(headers={"content-length": "5"}, aiter_raw=lambda: chunks())

        before = {row["id"] for row in catalog.assets("session")}
        with (
            patch.object(tools, "_ds", NS(post=AsyncMock(return_value=httpx.Response(200)))),
            patch.object(tools, "_hard_limit", AsyncMock(return_value=100)),
            patch.object(tools, "_stash_stream", stash),
            patch.object(sources, "response", complete_response),
            patch.object(tools, "dataset_profile", AsyncMock(side_effect=asyncio.CancelledError)),
        ):
            try:
                await sources.download(plan, approved=True)
            except asyncio.CancelledError:
                pass
            else:
                raise AssertionError("profiling cancellation was swallowed")
        added = [row for row in catalog.assets("session") if row["id"] not in before]
        expect(len(added) == 1 and added[0]["state"] == "ready")

        with (
            patch.object(tools, "_ds", NS(post=AsyncMock(return_value=httpx.Response(200)))),
            patch.object(tools, "_hard_limit", AsyncMock(return_value=100)),
            patch.object(sources, "resolve", AsyncMock(return_value=plan)) as resolve,
        ):
            args = {"ref": "owner/data", "source": "huggingface", "file": "a.csv"}
            first = await tools._precheck_dataset_fetch(args)
            second = await tools._precheck_dataset_fetch(args)
            expect(first == second and plan.revision in first.detail)
            resolve.assert_awaited_once()
        # A forged pagination URL is rejected before DNS or token-bearing IO.
        transport = sdk.MetadataTransport()
        try:
            with patch.object(sdk, "_checked_addresses") as dns:
                refuses(
                    lambda: transport.handle_request(
                        httpx.Request("GET", "https://evil.test/api/datasets")
                    )
                )
                dns.assert_not_called()
        finally:
            transport.close()
        # Geographic tools use the same concrete preview and session admission as datasets.
        revision, rows, truncated = await sources.files("naturalearth", "countries")
        expect(rows == [{"name": "countries.zip", "size": None}] and not truncated)
        expect("SHA-256" in revision)
        with (
            patch.object(tools, "_ds", NS(post=AsyncMock(return_value=httpx.Response(200)))),
            patch.object(tools, "_hard_limit", AsyncMock(return_value=100)),
        ):
            args = {"source": "naturalearth", "ref": "countries"}
            preview = await tools._precheck_dataset_fetch(args)
            expect(isinstance(preview, tools.Approval))
            expect(
                ctx.loop.dataset_plans[("countries", "naturalearth", "")].url
                == sources.NE["countries"]
            )
        for reference, file in (("https://attacker.test/map.zip", ""), ("countries", "land.zip")):
            try:
                await sources.resolve("naturalearth", reference, file)
            except ValueError:
                pass
            else:
                raise AssertionError("unlisted geography accepted")
        with patch.object(catalog.settings, "public_corpus_owner", ctx.google_email):
            version = catalog.policy("naturalearth")
            catalog.enable("naturalearth", False, ctx.google_email, version)
            try:
                await sources.files("naturalearth", "countries")
            except ValueError:
                pass
            else:
                raise AssertionError("disabled geography provider accepted")
        # Slash command schema imports and compiles in the production Discord SDK.
        from app import bot

        from app.command_groups import admin_group, corpus_group

        for group in (data_commands.data_group, corpus_group, admin_group):
            schema = group.to_dict(bot.bot.tree)
            expect(schema["options"])
        expect({c.name for c in corpus_group.commands} >= {"sources"})
        expect({c.name for c in admin_group.commands} >= {"providers-review", "providers-enable"})
        expect(
            {c.name for c in data_commands.data_group.commands}
            >= {
                "search",
                "files",
                "add",
                "list",
                "remove",
                "upload",
            }
        )


asyncio.run(main())
raise SystemExit(summary())
