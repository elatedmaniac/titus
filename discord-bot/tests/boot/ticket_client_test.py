"""Tickets through one client: the docling vault or the control plane's /v1/tickets.

Pins the caller side of docs/work-items-api.md: paths, methods, the grant operation and
capability per call, workload + grant headers, Idempotency-Key stability (same turn and
request → same key; another turn → a new key), X-Total-Count paging, error mapping that
callers see identically for both stores, and the ticket tools and /ticket command
plumbing running end to end against an in-memory /v1/tickets.
"""

from _check import check, summary  # noqa: E402

import asyncio
import os
import time
from dataclasses import replace

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

import fake_tickets  # noqa: E402 — sibling module, see fake_tickets.py
from app import toolauthz, tools, ticket_client, ticket_commands  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

OWNER = "eval@example.com"


def context(**overrides):
    async def approve(_item):
        return True

    async def emit(_name, _data):
        return None

    ctx = RequestContext(
        google_email=OWNER,
        discord_id="1",
        channel_id="1",
        thread_id="thread-cp",
        is_admin=False,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=emit,
        request_id="turn-1",
        tier="admin",
    )
    return replace(ctx, **overrides)


class FakeLink:
    """Records task-bundle requests; returns one grant per requested operation."""

    calls: list[dict] = []

    async def task_bundle(self, discord_id, **kwargs):
        FakeLink.calls.append({"discord_id": discord_id, **kwargs})
        (op,) = kwargs["operations"]
        return {
            "grants": {"control-plane": f"grant-{op}"},
            "expires_at": time.time() + 300,
            "task_id": "task-1",
        }

    async def aclose(self):
        return None


async def workload_token(audience, _static):
    return f"workload-{audience}"


async def main():
    toolauthz.load_policy()
    cp = fake_tickets.FakeTicketStore(acting={"email": OWNER, "admin": False})
    saved = (
        settings.ticket_backend,
        settings.graph_provisioner_url,
        ticket_client._transport,
        ticket_client.LinkClient,
        ticket_client.service_token,
    )
    settings.ticket_backend = "control-plane"
    settings.graph_provisioner_url = "http://cp.test"
    ticket_client._transport = httpx.MockTransport(cp.handle)
    ticket_client.LinkClient = FakeLink
    ticket_client.service_token = workload_token
    try:
        print("contract mapping")
        check(
            "1. reads need ticket.read",
            ticket_client.operation("GET", "/work/TKT-0013"),
            "ticket.read",
        )
        check(
            "1b. log entries need ticket.write",
            ticket_client.operation("POST", "/work/TKT-1/log"),
            "ticket.write",
        )
        check(
            "1c. handoffs need ticket.write",
            ticket_client.operation("PUT", "/work/TKT-1/checkpoint"),
            "ticket.write",
        )
        check(
            "1d. close needs ticket.close",
            ticket_client.operation("POST", "/work/TKT-1/close"),
            "ticket.close",
        )
        check(
            "1e. reopen needs ticket.close",
            ticket_client.operation("POST", "/work/TKT-1/reopen"),
            "ticket.close",
        )
        check(
            "1f. a close proposal is a write, not a close",
            ticket_client.operation("POST", "/work/TKT-1/close-proposal"),
            "ticket.write",
        )
        check(
            "1g. a PATCH is a write",
            ticket_client.operation("PATCH", "/work/TKT-1"),
            "ticket.write",
        )
        check(
            "1h. attach is a write",
            ticket_client.operation("POST", "/work/TKT-1/attach"),
            "ticket.write",
        )
        check("1i. search is a read", ticket_client.operation("GET", "/work/search"), "ticket.read")
        check(
            "1j. /work maps to /v1/tickets",
            ticket_client.control_path("/work/TKT-1/log"),
            "/v1/tickets/TKT-1/log",
        )

        print("the ticket tools against the control plane")
        with bind(context()):
            opened = await tools.ticket_start("Load the graph", "64 nodes loaded")
            check("2. ticket_start opens a TKT- ticket", opened.startswith("Opened TKT-0013"))
            method, path, body, headers = cp.seen[-1]
            check("2b. POST /v1/tickets", (method, path), ("POST", "/v1/tickets"))
            check("2c. the thread comes from the trusted context", body["thread"], "thread-cp")
            check("2d. the goal is the summary", body["summary"], "Load the graph")
            check(
                "2e. the grant is for ticket.write",
                headers["authorization"],
                "Bearer grant-ticket.write",
            )
            check(
                "2f. the workload token is for control-plane",
                headers["x-service-token"],
                "workload-control-plane",
            )
            check("2g. writes carry an Idempotency-Key", bool(headers.get("idempotency-key")))
            grant_call = FakeLink.calls[-1]
            check("2h. minted under ticket.use", grant_call["capabilities"], ["ticket.use"])
            check("2i. for exactly one operation", grant_call["operations"], ["ticket.write"])

            again = await tools.ticket_start("Load the graph again", "64 nodes loaded")
            check(
                "3. a second start on the thread returns the existing ticket",
                "already has TKT-0013" in again and not isinstance(again, tools.Failure),
            )
            check("3b. ...without opening a second one", sorted(cp.items), ["TKT-0013"])
            check("3c. ...and shows its context", "Done when: 64 nodes loaded" in again)

            await tools.ticket_log("note", "measured 64 nodes")
            note = cp.seen[-1]
            check("4. ticket_log posts to the log route", note[1], "/v1/tickets/TKT-0013/log")
            check("4b. ...with its kind", note[2]["kind"], "note")
            first_key = note[3]["idempotency-key"]
            await tools.ticket_log("note", "measured 64 nodes")
            check(
                "4c. the same entry retried in the same turn reuses its key",
                cp.seen[-1][3]["idempotency-key"],
                first_key,
            )
            check(
                "4d. ...so the store appends it once",
                sum(1 for e in cp.events if e["kind"] == "note"),
                1,
            )

        with bind(context(request_id="turn-2")):
            await tools.ticket_log("note", "measured 64 nodes")
            check(
                "4e. the same text in another turn is a new key",
                cp.seen[-1][3]["idempotency-key"] != first_key,
            )
            check("4f. ...and a new entry", sum(1 for e in cp.events if e["kind"] == "note"), 2)

            await tools.ticket_handoff(
                "Loaded", "64 nodes", "Validate counts", ["is the schema final?"]
            )
            method, path, body, _h = cp.seen[-1]
            check(
                "5. ticket_handoff PUTs the checkpoint",
                (method, path),
                ("PUT", "/v1/tickets/TKT-0013/checkpoint"),
            )
            check("5b. as a model handoff", body["auto"], False)
            check("5c. carrying open questions", body["open_questions"], ["is the schema final?"])
            await tools.ticket_handoff("(auto) ran x", "s", "n", auto=True)
            check("5d. the fallback is an auto trace", cp.seen[-1][2]["auto"], True)
            check(
                "5e. which never becomes the handoff",
                "Completed: Loaded" in cp.view("TKT-0013")["context"],
            )

        print("closing: owner or admin, otherwise a proposal")
        cp.acting = {"email": "someone@example.com", "admin": False}
        with bind(context(google_email="someone@example.com", request_id="turn-3")):
            reply = await tools.ticket_close("64 nodes loaded", ["abc1234"])
            check(
                "6. a non-owner's close is refused and becomes a proposal",
                "Close proposed" in reply,
            )
            closes = [s for s in cp.seen if s[1] == "/v1/tickets/TKT-0013/close"]
            check(
                "6b. the close was attempted with ticket.close",
                closes[-1][3]["authorization"],
                "Bearer grant-ticket.close",
            )
            check(
                "6c. the proposal is a ticket.write",
                cp.seen[-1][3]["authorization"],
                "Bearer grant-ticket.write",
            )
            check("6d. the ticket stays open", cp.items["TKT-0013"]["status"], "open")
        cp.acting = {"email": OWNER, "admin": False}
        with bind(context(request_id="turn-4")):
            reply = await tools.ticket_close("64 nodes loaded", ["abc1234", "n=64"])
            check("7. the owner closes", reply.startswith("Closed TKT-0013"))
            check(
                "7b. commit-like evidence becomes commits",
                cp.items["TKT-0013"]["commits"],
                ["abc1234"],
            )
            check("7c. the outcome is the reason", cp.seen[-1][2]["reason"], "64 nodes loaded")

        print("/ticket commands through the same client")
        with bind(context(request_id="turn-5")):
            ctx = context(request_id="turn-5")
            listing = await ticket_commands.vault(
                ctx, "GET", "/work", params={"status": "all", "limit": 20}
            )
            check("8. /ticket list reads /v1/tickets", cp.seen[-1][1], "/v1/tickets")
            check("8b. with the X-Total-Count header", listing.headers.get("x-total-count"), "1")
            shown = (await ticket_commands.vault(ctx, "GET", "/work/TKT-0013")).json()
            check("8c. /ticket show reads the ticket", shown["id"], "TKT-0013")
            try:
                await ticket_commands.vault(ctx, "GET", "/work/TKT-9999")
            except ValueError as exc:
                check(
                    "8d. an unknown ticket reads as a refusal", str(exc).startswith("Refused (404)")
                )
            else:
                check("8d. an unknown ticket reads as a refusal", False)
            cp.acting = {"email": "admin@example.com", "admin": True}
            reopened = (
                await ticket_commands.vault(
                    ctx, "POST", "/work/TKT-0013/reopen", json={"reason": "regressed"}
                )
            ).json()
            check("8e. an admin may reopen another's ticket", reopened["status"], "open")
            check(
                "8f. reopen uses ticket.close",
                cp.seen[-1][3]["authorization"],
                "Bearer grant-ticket.close",
            )
            events = (await ticket_client.events("TKT-0013")).json()
            check("8g. the audit trail is readable", events["events"][0]["kind"], "opened")
            back = (await ticket_client.events("TKT-0013", before=3, limit=5)).json()
            check(
                "8h. before= pages backwards, newest first",
                [e["seq"] for e in back["events"]],
                [2, 1],
            )

        print("grants are cached per operation")
        FakeLink.calls.clear()
        with bind(context(request_id="turn-6")):
            await ticket_client.get("TKT-0013")
            await ticket_client.get("TKT-0013")
            check("9. two reads mint one ticket.read grant", len(FakeLink.calls), 1)

    finally:
        (
            settings.ticket_backend,
            settings.graph_provisioner_url,
            ticket_client._transport,
            ticket_client.LinkClient,
            ticket_client.service_token,
        ) = saved

    return summary()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
