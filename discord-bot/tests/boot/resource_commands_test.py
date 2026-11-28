"""Resource commands use the catalog path, bind deletion to a revision, and degrade safely."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import json
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from app import bot as gateway, resource_commands as commands, resource_tools
from app.context import RequestContext


def context():
    return RequestContext(
        google_email="op@example.com",
        discord_id="42",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(),
        emit_file=AsyncMock(),
        request_id="rid",
        tier="operator",
    )


def interaction():
    return NS(
        user=NS(id=42),
        channel_id=7,
        response=NS(defer=AsyncMock(), is_done=lambda: True, send_message=AsyncMock()),
        edit_original_response=AsyncMock(),
        original_response=AsyncMock(),
        followup=NS(send=AsyncMock()),
    )


def last_reply(it):
    return it.edit_original_response.call_args.kwargs["content"]


async def main():
    names = {c.name for c in commands.group.commands}
    check_true(
        names,
        names
        == {
            "list",
            "create",
            "inspect",
            "share",
            "unshare",
            "permissions",
            "delete",
            "import",
        },
    )
    expect("status" not in names and "cancel" not in names)  # buttons on /resources inspect now
    expect(any(c.name == "resources" for c in gateway.bot.tree.get_commands()))

    resource = {
        "id": "11111111-1111-4111-8111-111111111111",
        "name": "demo",
        "kind": "graph",
        "state": "ready",
        "revision": 7,
    }
    status = AsyncMock(return_value=json.dumps(resource))
    purge = AsyncMock(return_value=json.dumps({"state": "requested"}))
    approve = NS(result=True, wait=AsyncMock())
    with (
        patch.object(commands, "identity", AsyncMock(return_value=context())),
        patch.object(resource_tools, "status", status),
        patch.object(resource_tools, "purge", purge),
        patch.object(gateway, "ApprovalView", return_value=approve),
    ):
        # 1. A first delete only reveals the revision; nothing is purged.
        it = interaction()
        await commands.delete_cmd.callback(it, resource["id"])
        expect("revision:7" in last_reply(it) and purge.await_count == 0)

        # 2. A stale revision is refused before any approval card.
        it = interaction()
        try:
            await commands.delete_cmd.callback(it, resource["id"], 6)
        except ValueError as exc:
            expect("stale" in str(exc))
        else:
            raise AssertionError("stale revision accepted")
        expect(purge.await_count == 0)

        # 3. The exact revision plus a fresh approval purges with that revision.
        it = interaction()
        await commands.delete_cmd.callback(it, resource["id"], 7)
        expect(purge.await_args.args[:2] == (resource["id"], 7))
        expect("🔐" in it.edit_original_response.call_args_list[0].kwargs["content"])

        # 4. Declined approval never purges.
        approve.result = None
        it = interaction()
        await commands.delete_cmd.callback(it, resource["id"], 7)
        expect(purge.await_count == 1 and "Not approved" in last_reply(it))
        approve.result = True

        # 5. Backends that have not landed degrade to a clear reply, not a crash.
        expect(not hasattr(resource_tools, "__missing_backend__"))
        it = interaction()
        with patch.object(resource_tools, "operation_cancel", None, create=True):
            running = {"id": resource["id"], "action": "write", "state": "running", "revision": 7}
            view = commands.InspectView(42, resource["id"], [running])
            view.selected = resource["id"]
            view._sync()
            expect(not view.cancel.disabled and not view.status.disabled)
            click = interaction()
            click.user = NS(id=42)
            click.response.defer = AsyncMock()
            try:
                await view.cancel.callback(click)
            except ValueError as exc:
                expect(str(exc) == commands.UNAVAILABLE)
            else:
                raise AssertionError("missing backend did not degrade")
            # A finished operation cannot be cancelled; nothing selected disables both.
            done_view = commands.InspectView(42, resource["id"], [dict(running, state="succeeded")])
            done_view.selected = resource["id"]
            done_view._sync()
            expect(done_view.cancel.disabled and not done_view.status.disabled)
            expect(commands.InspectView(42, resource["id"], []).pick.disabled)

        # 6. Sharing resolves the member's stable principal and binds the revision.
        share = AsyncMock(return_value=json.dumps(resource))
        profile = AsyncMock(return_value={"principal_id": "22222222-2222-4222-8222-222222222222"})
        with (
            patch.object(resource_tools, "resource_share", share, create=True),
            patch.object(gateway.bot.link, "resolve_profile", profile),
        ):
            it = interaction()
            member = NS(id=43, mention="<@43>")
            await commands.share_cmd.callback(it, resource["id"], member, "writer")
            expect(
                share.await_args.args
                == (
                    resource["id"],
                    "22222222-2222-4222-8222-222222222222",
                    "writer",
                    7,
                )
            )
            profile.return_value = None
            try:
                await commands.share_cmd.callback(interaction(), resource["id"], member, "reader")
            except ValueError:
                pass
            else:
                raise AssertionError("unlinked member shared")

        # 7. /resources import needs no ids: it lists the plans waiting on the caller's
        #    resources, shows what the server holds, and approves or runs exactly that.
        digest = "a" * 64
        plan = "11111111-1111-4111-8111-111111111111"
        plan_status = {
            "id": plan,
            "state": "planned",
            "digest": digest,
            "destination": {"id": resource["id"], "kind": "graph", "revision": 4, "state": "ready"},
            "plan": {
                "sources": [{"name": "cpg-methods.jsonl", "session": "s1", "records": 1772}],
                "target": {"graph": {"nodes": [{"label": "Method"}], "relationships": []}},
                "expected": {"batches": 9},
            },
            "approval": None,
            "operation": None,
        }
        listing = AsyncMock(return_value=json.dumps({"resources": [resource]}))
        import_list = AsyncMock(side_effect=lambda rid: json.dumps({"plans": [plan_status]}))
        import_status = AsyncMock(side_effect=lambda *a, **k: json.dumps(plan_status))

        async def approve_plan(plan_id, d, resource_id, revision):
            plan_status["state"], plan_status["approval"] = (
                "approved",
                {"destination_revision": revision},
            )
            return json.dumps({"state": "approved", "digest": d})

        async def execute_plan(plan_id, resource_id, request_id):
            plan_status["state"], plan_status["operation"] = (
                "running",
                {"id": "op-1", "state": "requested"},
            )
            return json.dumps({"operation": {"id": "op-1", "state": "requested"}})

        approve_import = AsyncMock(side_effect=approve_plan)
        execute_import = AsyncMock(side_effect=execute_plan)
        watch = patch.object(commands.operation_watch, "record", return_value=True)
        recorded = watch.start()
        with (
            patch.object(resource_tools, "listing", listing),
            patch.object(resource_tools, "import_list", import_list, create=True),
            patch.object(resource_tools, "import_status", import_status, create=True),
            patch.object(resource_tools, "import_approve", approve_import, create=True),
            patch.object(resource_tools, "import_execute", execute_import, create=True),
        ):
            it = interaction()
            await commands.import_cmd.callback(it)
            view = it.edit_original_response.await_args.kwargs["view"]
            expect("1 import plan(s) waiting" in last_reply(it))
            option = view.select.options[0]
            expect("cpg-methods.jsonl" in option.label and "1772 records" in option.description)
            check_true(option.label, option.label.startswith("⏳ needs approval"))
            expect(view.approve.disabled and view.execute.disabled)

            # Selecting shows the card; the digest shown is the server's.
            click = interaction()
            click.response.edit_message = AsyncMock()
            click.user = NS(id=42)
            view.select._values = [option.value]
            await view.select.callback(click)
            shown = click.response.edit_message.await_args.kwargs["content"]
            expect(digest in shown and "revision 4" in shown and not view.approve.disabled)
            expect(view.execute.disabled)

            # Approve binds the server digest and revision; Execute then opens.
            click = interaction()
            click.user = NS(id=42)
            click.response.defer = AsyncMock()
            await view.approve.callback(click)
            expect(approve_import.await_args.args == (plan, digest, resource["id"], 4))
            expect(view.approve.disabled and not view.execute.disabled)
            expect(
                "Approved at revision 4"
                in click.edit_original_response.await_args.kwargs["content"]
            )
            # The menu is rebuilt from the server: the plan now reads as ready to run, and
            # it stays selected so Execute is one click away.
            check_true(
                view.select.options[0].label, view.select.options[0].label.startswith("✅ approved")
            )
            expect(view.selected == option.value and view.select.options[0].default)
            expect(not recorded.called)

            click = interaction()
            click.user = NS(id=42)
            click.response.defer = AsyncMock()
            await view.execute.callback(click)
            expect(execute_import.await_args.args[:2] == (plan, resource["id"]))
            # The running operation is watched for this thread, so it reports back here.
            expect(recorded.call_args.kwargs["thread_id"] == "7")
            expect(recorded.call_args.kwargs["tool"] == "import_execute")
            expect(json.loads(recorded.call_args.args[0])["operation"]["id"] == "op-1")
            # Nothing is actionable any more: the card says so and the menu is gone.
            final = click.edit_original_response.await_args.kwargs
            expect("op-1" in final["content"] and "Nothing left to do." in final["content"])
            expect(final["view"] is None and view.is_finished())
            watch.stop()

            # A plan author's strings never render as markdown or instructions on the card.
            hostile = dict(plan_status, state="planned", approval=None, operation=None)
            hostile["plan"] = {
                "sources": [
                    {
                        "name": "**APPROVED** @everyone\u202e.jsonl",
                        "session": "s\n1",
                        "records": "9e9",
                    }
                ],
                "target": {
                    "graph": {"nodes": [{"label": "`x` [link](http://evil)"}], "relationships": []}
                },
                "expected": {"batches": "many"},
            }
            hostile["digest"] = "not a digest"
            card = commands._plan_card(hostile, plan, resource["id"])
            expect("**APPROVED**" not in card and "@everyone" in card and "\u202e" not in card)
            # The link syntax is escaped (\\[link]), so Discord renders it as text.
            expect("\\[link]" in card and "digest `?`" in card and "0 batches" in card)
            expect("9e9" not in card)  # a non-integer count is shown as 0, never trusted
            opt = commands._option(resource, hostile)
            expect("**" not in opt.label and len(opt.label) <= 100 and "?" in opt.description)

            # Nothing waiting: a plain answer, no view.
            plan_status["state"] = "succeeded"
            it = interaction()
            await commands.import_cmd.callback(it)
            expect("No import plans are waiting" in last_reply(it))
            expect(
                "view" not in it.edit_original_response.await_args.kwargs
                or it.edit_original_response.await_args.kwargs.get("view") is None
            )
            # By id, whatever its state, it is still shown.
            it = interaction()
            await commands.import_cmd.callback(it, plan)
            expect("1 import plan(s) waiting" in last_reply(it))

        # 7b. Inspect and operation status show facts, never another member's query or its output.
        op = {
            "id": "op-7",
            "state": "succeeded",
            "action": "write",
            "revision": 9,
            "arguments": {"cypher": "MATCH (s:Secret) RETURN s.token"},
            "result": {"rows": [["hunter2"]], "error": None},
        }
        text = commands._operation_text(op)
        expect("op-7" in text and "succeeded" in text and "revision 9" in text)
        expect("Secret" not in text and "hunter2" not in text and "cypher" not in text)
        text = commands._inspect_text(dict(resource, operations=[op], backend={"dsn": "pg://x"}))
        expect("op-7" in text and "hunter2" not in text and "pg://" not in text)
        failed = commands._operation_text(
            dict(op, result={"error": "authorization_or_state_changed"})
        )
        expect(
            "error:" in failed and "state" in failed and "changed" in failed
        )  # escaped underscores

        # 7c. Create answers {resource, operation}; the card shows the resource, not "?".
        created = AsyncMock(
            return_value=json.dumps(
                {
                    "resource": dict(resource, state="starting"),
                    "operation": {"id": "op-c", "state": "requested"},
                }
            )
        )
        with (
            patch.object(resource_tools, "create", created, create=True),
            patch.object(commands.operation_watch, "record", lambda *a, **k: True),
        ):
            it = interaction()
            await commands.create_cmd.callback(it, "graph", "demo")
            text = last_reply(it)
            check_true(
                text, "Provisioning started" in text and "demo" in text and "starting" in text
            )
            check_true(text, "state ?" not in text and "revision ?" not in text)

        # 8. Refusals from the catalog surface as text, never as a crash.
        status.return_value = "Resource request refused or unavailable."
        try:
            with patch.object(
                resource_tools, "operations", AsyncMock(return_value="[]"), create=True
            ):
                await commands.inspect_cmd.callback(interaction(), resource["id"])
        except ValueError as exc:
            expect("refused" in str(exc))
        else:
            raise AssertionError("refusal not surfaced")
    raise SystemExit(summary())


asyncio.run(main())
