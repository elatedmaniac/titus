"""`ticket_ask` and its ping (app/tools.ticket_ask, app/ticket_notify): the agent asks a
person a typed question on the thread's ticket; the people named (or the owner) are pinged in
Discord with a link to the ticket page and nothing else is mentioned; asking is bounded."""

from _check import check, check_true, summary  # noqa: E402
import asyncio
import os
from types import SimpleNamespace

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import ticket_client, ticket_notify, toolauthz, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

toolauthz.load_policy()

recorded: list[dict] = []
state = {
    "status": 200,
    "ticket": {"id": "TKT-0031", "requester": "owner@example.com", "thread": "555"},
}
sent: list[tuple[str, str, object]] = []


async def fake_ticket():
    return state["ticket"]


async def fake_record(ref, kind, body):
    recorded.append({"ref": ref, "kind": kind, **body})
    request = httpx.Request("POST", "http://control-plane/v1/tickets/x/record")
    if state["status"] != 200:
        return httpx.Response(
            state["status"], json={"detail": "16 questions are already open"}, request=request
        )
    return httpx.Response(200, json={"event": {"id": f"q{len(recorded)}", **body}}, request=request)


class Channel:
    def __init__(self, name, fail=False):
        self.name, self.fail = name, fail

    async def send(self, text, allowed_mentions=None):
        if self.fail:
            raise __import__("discord").HTTPException(SimpleNamespace(status=403, reason="x"), "no")
        sent.append((self.name, text, allowed_mentions))


class User:
    def __init__(self, uid):
        self.uid = uid

    async def create_dm(self):
        return Channel(f"dm:{self.uid}")


PEOPLE = {"owner@example.com": "1001", "helper@example.com": "1002"}


class Link:
    async def person(self, email):
        return {"discord_id": PEOPLE[email]} if email in PEOPLE else None


class Bot:
    link = Link()
    thread_fails = False

    def get_channel(self, cid):
        return Channel(f"thread:{cid}", fail=self.thread_fails)

    def get_user(self, uid):
        return User(uid)


tools._ticket_for_thread = fake_ticket
ticket_client.record = fake_record
ticket_client.backend = lambda: "control-plane"


def ctx(tier="operator"):
    async def approve(_a):
        return True

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email="op@example.com",
        discord_id="1",
        channel_id="c",
        thread_id="555",
        is_admin=False,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        request_id="7c1e9a02",
        tier=tier,
    )


async def main() -> None:
    check("ticket_ask is dispatched", "ticket_ask" in tools.DISPATCH, True)
    check("it is operator tier", tools.TOOL_TIER["ticket_ask"], "operator")
    spec = next(s["function"] for s in tools._TICKET if s["function"]["name"] == "ticket_ask")
    check("only the question is required", spec["parameters"]["required"], ["text"])
    check("answer types are a closed set", spec["parameters"]["properties"]["answer_type"]["enum"],
          ["text", "choice", "yes_no", "number"])  # fmt: skip

    ticket_notify.install(Bot())

    # ── a choice question to the owner ────────────────────────────────────────
    with bind(ctx()):
        reply = await tools.ticket_ask(
            "Which copy of the loader should I decompile?", "choice", ["packed", "unpacked"],
            milestone=3, default="the unpacked copy after a day",
        )  # fmt: skip
    check("the question is recorded on the thread's ticket", recorded[-1],
          {"ref": "TKT-0031", "kind": "question", "text": "Which copy of the loader should I decompile?",
           "answer_type": "choice", "rid": "7c1e9a02", "options": ["packed", "unpacked"],
           "milestone": "m3", "default": "the unpacked copy after a day"})  # fmt: skip
    check_true(
        "the model is told who was pinged",
        "Asked q1 on TKT-0031; owner@example.com pinged" in str(reply),
    )
    where, text, mentions = sent[-1]
    check("the ping goes to the ticket's thread", where, "thread:555")
    check_true(
        "it mentions the owner", text.startswith("<@1001> `TKT-0031` has a question for you (q1):")
    )
    check_true("it carries the options", "Options: packed | unpacked" in text)
    check_true(
        "and a link to the ticket page",
        "<https://agent.example.com/tickets/#/t/TKT-0031>" in text,
    )
    check("only that person can be mentioned", [u.id for u in mentions.users], [1001])
    check("never a role or everyone", (mentions.roles, mentions.everyone), (False, False))

    # ── named people; someone not on the roster is not pinged ─────────────────
    sent.clear()
    with bind(ctx()):
        reply = await tools.ticket_ask("Proceed @everyone?", "yes_no",
                                       to=["Helper@Example.com", "stranger@example.com"])  # fmt: skip
    check("the named people are recorded, lowercased", recorded[-1]["to"],
          ["helper@example.com", "stranger@example.com"])  # fmt: skip
    check_true("only the rostered one is pinged", sent[-1][1].startswith("<@1002> "))
    check_true("a mention typed into the question is defused", "@everyone" not in sent[-1][1])
    check_true("the reply names who was reached", "helper@example.com pinged" in str(reply))

    # ── no thread, or a thread that refuses: a DM instead ─────────────────────
    sent.clear()
    state["ticket"] = {"id": "TKT-0032", "requester": "owner@example.com", "thread": "local-abc"}
    with bind(ctx()):
        await tools.ticket_ask("How many hosts?", "number")
    check("a ticket with no Discord thread pings by DM", sent[-1][0], "dm:1001")
    check_true("a DM carries no mention", not sent[-1][1].startswith("<@"))
    Bot.thread_fails = True
    state["ticket"] = {"id": "TKT-0031", "requester": "owner@example.com", "thread": "555"}
    sent.clear()
    recorded.clear()
    with bind(ctx()) as c:
        c.loop.questions_asked = 0
        await tools.ticket_ask("Still there?")
    check("a thread that refuses falls back to a DM", sent[-1][0], "dm:1001")
    Bot.thread_fails = False

    # ── nobody reachable ──────────────────────────────────────────────────────
    sent.clear()
    state["ticket"] = {"id": "TKT-0033", "requester": "ghost@example.com", "thread": "555"}
    with bind(ctx()):
        reply = await tools.ticket_ask("Anyone?")
    check("nobody linked means no message", sent, [])
    check_true("and the model is told to say it is waiting", "nobody could be pinged" in str(reply))
    state["ticket"] = {"id": "TKT-0031", "requester": "owner@example.com", "thread": "555"}

    # ── refusals ──────────────────────────────────────────────────────────────
    before = len(recorded)
    with bind(ctx()):
        for args, why in (
            (("", "text"), "Give the question"),
            (("Pick", "choice", ["only one"]), "2 to 8 options"),
            (("Pick", "multiple"), "answer_type must be"),
        ):
            check_true(f"refused: {why}", why in str(await tools.ticket_ask(*args)))
    check("a refused question records nothing", len(recorded), before)

    with bind(ctx()):
        for i in range(tools.QUESTIONS_PER_MESSAGE):
            await tools.ticket_ask(f"Question {i}?")
        over = await tools.ticket_ask("One more?")
    check_true("a message asks at most three questions", "already asked 3 questions" in str(over))

    state["status"] = 409
    sent.clear()
    with bind(ctx()):
        reply = await tools.ticket_ask("Too many open?")
    check_true("the store's refusal is passed on", "16 questions are already open" in str(reply))
    check("and nobody is pinged for it", sent, [])
    state["status"] = 200

    async def none():
        return None

    tools._ticket_for_thread = none
    with bind(ctx()):
        reply = await tools.ticket_ask("No ticket here?")
    check_true("a thread with no ticket says so", "ticket" in str(reply).lower())
    tools._ticket_for_thread = fake_ticket

    check("the page link is built from the setting", ticket_notify.ticket_url("TKT-0001"),
          "https://agent.example.com/tickets/#/t/TKT-0001")  # fmt: skip


asyncio.run(main())
raise SystemExit(summary())
