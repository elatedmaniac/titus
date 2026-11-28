"""Drive the HTTP session API through the real admission gate with synthetic identity."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import time
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from app import mcp_api, session_api
from app.config import settings
from app.context import Approval, current


def suspended(*items):
    return SimpleNamespace(
        suspended=True,
        interrupts=[SimpleNamespace(id=i, reason=r) for i, r in items],
        text="",
        stop_reason="interrupt",
    )


async def poll_until(client, name, kind, tries=40):
    """Long-poll the session's events until `kind` arrives; every event, in order."""
    seen, after = [], 0
    for _ in range(tries):
        r = await client.get(f"/api/sessions/{name}/events", params={"after": after, "wait": 1})
        check_true(r.text, r.status_code == 200)
        seen += r.json()["events"]
        after = r.json()["seq"]
        if any(e["kind"] == kind for e in seen):
            return seen
    raise AssertionError(f"no {kind} event; saw {[e['kind'] for e in seen]}")


async def main():
    bot = SimpleNamespace(link=SimpleNamespace(tokens=AsyncMock(return_value={})))
    with ExitStack() as stack:
        for name, value in {
            "agent_api_enabled": True,
            "agent_execution_enabled": True,
            "agent_api_proxy": "127.0.0.1",
            "feed_owner_id": "123",
            "public_corpus_owner": "owner@example.com",  # the debugger routes check it again
        }.items():
            stack.enter_context(patch.object(settings, name, value))
        identity = stack.enter_context(patch("app.local_api._identity", new_callable=AsyncMock))
        stack.enter_context(patch("app.revocations.require_current"))
        run = stack.enter_context(patch("app.session_api.agent.run", new_callable=AsyncMock))
        resume = stack.enter_context(patch("app.session_api.agent.resume", new_callable=AsyncMock))
        abandon = stack.enter_context(
            patch("app.session_api.agent.abandon", new_callable=AsyncMock)
        )
        app = mcp_api.create_app(bot)
        headers = {
            "Host": "agent.example.com",
            "X-Auth-Email": "owner@example.com",
            "X-Access-Expires": str(int(time.time()) + 60),
        }
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1234)),
            base_url="http://agent.example.com",
            headers=headers,
        ) as client:
            # ── the gate ─────────────────────────────────────────────────────
            r = await client.get("/api/openapi.json")
            expect(r.status_code == 200 and r.headers["cache-control"] == "no-store")
            paths = r.json()["paths"]
            expect("/api/sessions/{name}/approvals/{approval_id}" in paths)
            for debug_path in (
                "/api/logs",
                "/api/traces",
                "/api/traces/{rid}",
                "/api/sessions/{name}/trace",
            ):
                check_true(debug_path, debug_path in paths)
            expect("Trace" in r.json()["components"]["schemas"])
            expect(
                (await client.get("/api/sessions/s1/trace")).status_code == 404
            )  # no session yet
            expect((await client.get("/api/identity")).json()["email"] == "owner@example.com")
            expect((await client.put("/api/sessions/x")).status_code == 405)
            expect((await client.get("/api/nope")).status_code == 404)
            expect((await client.get("/other")).status_code == 404)
            expect((await client.get("/api/sessions/none")).status_code == 404)
            r = await client.get("/api/identity", headers={"X-Access-Expires": "0"})
            expect(r.status_code == 401)
            identity.side_effect = ValueError("no")
            r = await client.get("/api/identity")
            expect(r.status_code == 403)
            identity.side_effect = None

            # ── a turn that asks, answered here ──────────────────────────────
            async def asking(history, prompt):
                expect(history == [] and prompt == "hello")
                ctx = current()
                expect(ctx.approvals_available and not ctx.is_admin)
                expect(ctx.thread_id == session_api.thread_of("owner@example.com", "s1"))
                ctx.loop.ledger.append(("rag_search", "query=x", "ok"))
                return suspended(("int-1", Approval("Delete this?", "doc-1", record="APR-1")))

            run.side_effect = asking
            resume.return_value = SimpleNamespace(
                suspended=False, text="the answer", stop_reason="end_turn"
            )
            for body, status in (
                ({"prompt": ""}, 400),
                ({"prompt": "x", "session": "y"}, 400),
                ([], 400),
            ):
                expect(
                    (await client.post("/api/sessions/s1/prompts", json=body)).status_code == status
                )
            r = await client.post("/api/sessions/s1/prompts", json={"prompt": "hello"})
            check_true(r.text, r.status_code == 202)
            rid = r.json()["request_id"]
            events = await poll_until(client, "s1", "approval.asked")
            kinds = [e["kind"] for e in events]
            check_true(kinds, kinds == ["prompt.accepted", "tool.done", "approval.asked"])
            # The turn's trace: begun by the prompt, awaiting the approval it asked.
            r = await client.get("/api/sessions/s1/trace")
            check_true(r.text, r.status_code == 200)
            trace = r.json()
            check_true(trace, trace["origin"] == "api" and trace["session"] == "s1")
            check_true(trace, trace["state"] == "awaiting_approval" and trace["source"] == "memory")
            expect(
                trace["approvals"][0]["title"] == "Delete this?"
                and trace["approvals"][0]["answer"] is None
            )
            expect(trace["history"] == [trace["rid"]] and "brief" not in trace)
            r = await client.get(f"/api/traces/{trace['rid']}", params={"source": "memory"})
            expect(r.status_code == 200 and r.json()["rid"] == trace["rid"])
            expect([e["seq"] for e in events] == [1, 2, 3])
            expect(events[1]["tool"] == "rag_search" and events[1]["outcome"] == "ok")
            snap = (await client.get("/api/sessions/s1")).json()
            expect(snap["state"] == "awaiting_approval" and snap["request_id"] == rid)
            expect(
                snap["approvals"]
                == [
                    {
                        "id": "int-1",
                        "title": "Delete this?",
                        "detail": "doc-1",
                        "lang": "",
                        "kind": "tool",
                        "record": "APR-1",
                    }
                ]
            )
            expect(snap["text"] == "")
            r = await client.post("/api/sessions/s1/prompts", json={"prompt": "again"})
            expect(r.status_code == 409 and r.json()["state"] == "awaiting_approval")
            r = await client.post("/api/sessions/s1/approvals/nope", json={"approve": True})
            expect(r.status_code == 404)
            r = await client.post("/api/sessions/s1/approvals/int-1", json={"approve": "yes"})
            expect(r.status_code == 400)
            # Settlement by a different identity: another admitted person cannot see or
            # answer this session's approval; it stays pending and the turn does not resume.
            other = {"X-Auth-Email": "op@example.com"}
            r = await client.post(
                "/api/sessions/s1/approvals/int-1", json={"approve": True}, headers=other
            )
            check_true(
                "another identity cannot settle someone else's approval",
                r.status_code in (403, 404),
            )
            check_true(
                "...nor read that session",
                (await client.get("/api/sessions/s1", headers=other)).status_code == 404,
            )
            snap = (await client.get("/api/sessions/s1")).json()
            check_true(
                "...the owner's approval is still pending and nothing resumed",
                snap["state"] == "awaiting_approval"
                and snap["approvals"]
                and not resume.await_count,
            )
            # Consent is re-proven: a stale identity leaves the approval pending.
            identity.side_effect = ValueError("stale")
            r = await client.post("/api/sessions/s1/approvals/int-1", json={"approve": True})
            expect(r.status_code == 403)
            identity.side_effect = None
            expect((await client.get("/api/sessions/s1")).json()["approvals"])
            r = await client.post("/api/sessions/s1/approvals/int-1", json={"approve": True})
            check_true(r.text, r.status_code == 202 and r.json()["state"] == "running")
            events = await poll_until(client, "s1", "turn.finished")
            kinds = [e["kind"] for e in events]
            check_true(
                kinds,
                kinds
                == [
                    "prompt.accepted",
                    "tool.done",
                    "approval.asked",
                    "approval.answered",
                    "turn.resumed",
                    "turn.finished",
                ],
            )
            resume.assert_awaited_once()
            expect(resume.await_args.args[1] == {"int-1": True})
            snap = (await client.get("/api/sessions/s1")).json()
            expect(snap["state"] == "done" and snap["text"] == "the answer")
            expect(snap["stop_reason"] == "end_turn" and snap["approvals"] == [])
            abandon.assert_awaited_with(rid)
            r = await client.post("/api/sessions/s1/approvals/int-1", json={"approve": True})
            expect(r.status_code == 409)
            sessions = (await client.get("/api/sessions")).json()
            expect([s["name"] for s in sessions] == ["s1"])

            # ── an approval nobody answers expires as declined; a record stays pending ──
            run.side_effect = None
            run.return_value = suspended(("int-2", Approval("Run this?", "code", record="APR-2")))
            resume.reset_mock()
            resume.return_value = SimpleNamespace(
                suspended=False, text="declined path", stop_reason="end_turn"
            )
            with patch.object(settings, "approval_timeout_seconds", 0.2):
                r = await client.post("/api/sessions/s2/prompts", json={"prompt": "go"})
                expect(r.status_code == 202)
                events = await poll_until(client, "s2", "turn.finished")
            kinds = [e["kind"] for e in events]
            check_true(kinds, "approval.expired" in kinds and "approval.answered" not in kinds)
            expect(resume.await_args.args[1] == {"int-2": False})
            session = session_api._sessions(
                SimpleNamespace(state=SimpleNamespace(shared=app_state(app)))
            )
            expect("APR-2" in session[("owner@example.com", "s2")].ctx.loop.timed_out_records)

            # ── a running turn can be cancelled ──────────────────────────────
            entered = asyncio.Event()

            async def blocked(history, prompt):
                entered.set()
                await asyncio.Event().wait()

            run.side_effect = blocked
            r = await client.post("/api/sessions/s3/prompts", json={"prompt": "slow"})
            expect(r.status_code == 202)
            await asyncio.wait_for(entered.wait(), 2)
            r = await client.post("/api/sessions/s4/prompts", json={"prompt": "too"})
            expect(r.status_code == 429 and r.headers["retry-after"] == "5")
            r = await client.delete("/api/sessions/s3")
            check_true(r.text, r.status_code == 200 and r.json()["state"] == "cancelled")
            await asyncio.sleep(0)
            expect(not app_state(app)["busy"])

            # ── an answer that is not an answer ──────────────────────────────
            run.side_effect = None
            run.return_value = SimpleNamespace(suspended=False, text="", stop_reason="end_turn")
            r = await client.post("/api/sessions/s5/prompts", json={"prompt": "empty"})
            expect(r.status_code == 202)
            await poll_until(client, "s5", "turn.finished")
            snap = (await client.get("/api/sessions/s5")).json()
            expect(snap["state"] == "error" and snap["text"] == "Invalid final output.")
            with patch.object(settings, "agent_execution_enabled", False):
                r = await client.post("/api/sessions/s6/prompts", json={"prompt": "x"})
                expect(r.status_code == 503)
    raise SystemExit(summary())


def app_state(app):
    """The bridge state dict the admission wrapper shares with the routes."""
    return app.state


asyncio.run(main())
