"""Sample tickets for the dev server: an in-memory stand-in for the control plane's ticket
routes, shaped like its real replies (docs/work-items-api.md). Answers and feedback change
the sample in memory; restarting the server restores it."""

from __future__ import annotations

import httpx

ME = "dev@example.com"
SHA = "9f2c4e1ab7d05836c1e4f7a9025bd3e86a17c4f09b2de5681f3a7c90d4e2b615"
QUESTION = {
    "id": "q2", "text": "The image holds a packed and an unpacked copy of the loader. Which should I decompile?",
    "answer_type": "choice", "options": ["packed", "unpacked", "both"], "milestone": "m3",
    "blocks": "Identify the persistence mechanism", "default": "the unpacked copy after one day",
    "at": "2026-11-10T14:02:00+00:00", "by": "titus",
}  # fmt: skip
EMPTY = {"questions": [], "feedback": [], "files": [], "turns": 0, "last_turn": None}


def item(num, summary, **change):
    base = {
        "id": f"TKT-{num:04d}", "status": "open", "summary": summary, "category": "operational-excellence",
        "opened": "2026-11-03T09:12:00+00:00", "requester": ME, "exit_criteria": "The behaviour is explained with evidence.",
        "success_definition": "", "constraints": [], "commits": [], "close_proposed_at": "", "close_proposed_by": "",
        "goal_state": None, "goal_status": None, "last_event_seq": 4, "blockers": [], "context": "", "record": dict(EMPTY),
    }  # fmt: skip
    base.update(change)
    return base


ITEMS = [
    item(
        31, "Explain what the firmware image from the lab router does on boot",
        goal_state="running", goal_status="working", last_event_seq=58,
        constraints=["Static analysis only; nothing from the image is executed."],
        context="Ticket TKT-0031 (open)\nDone: triaged the image, listed 412 members.\nState: /sbin/loader is packed (entropy 7.9).\nNext: decompile the unpacked copy and trace its network calls.",
        record={
            "questions": [QUESTION],
            "feedback": [
                {"id": "f3", "category": "wrong_fact", "by": ME, "at": "2026-11-10T15:10:00+00:00",
                 "text": "The service is installed by the dropper, not the loader.", "target": {"rid": "7c1e9a02", "claim": 4}},
            ],
            "files": [
                {"sha256": SHA, "name": "router-fw-2.4.1.bin", "size": 14_300_000_000, "state": "triaged",
                 "declared": "firmware", "expires": "2027-11-10T00:00:00+00:00"},
                {"sha256": SHA[::-1], "name": "sbin/loader", "size": 2_412_544, "state": "analyzed",
                 "declared": "executable", "expires": "2027-11-10T00:00:00+00:00", "parent": SHA},
            ],
            "turns": 12,
            "last_turn": {"rid": "7c1e9a02", "at": "2026-11-10T15:02:00+00:00"},
        },
    ),
    item(30, "Why did the nightly congress sync skip two chambers?", status="blocked",
         blockers=["Waiting on the upstream API key rotation"], requester="teammate@example.com",
         record={**EMPTY, "questions": [{**QUESTION, "id": "q1", "text": "May I rerun the sync against the staging key?",
                                         "answer_type": "yes_no", "options": [], "to": [ME], "milestone": "",
                                         "blocks": "", "default": ""}]}),
    # Unattended runs allowed but none scheduled in the dev bot: the page shows it stopped.
    item(29, "Compare the two memory dumps from the incident host",
         goal_state="ready", goal_status="working", close_proposed_at="2026-11-09T08:30:00+00:00", close_proposed_by="titus",
         record={**EMPTY, "turns": 7, "last_turn": {"rid": "5b0d7c11", "at": "2026-11-09T08:29:00+00:00"},
                 "files": [{"sha256": SHA, "name": "host-a.raw", "size": 8_589_934_592, "state": "analyzed"}]}),
    item(27, "Document the BYOK key rotation steps", status="done"),
]  # fmt: skip
EVENTS = [
    {"seq": 58, "kind": "feedback", "at": "2026-11-10T15:10:00+00:00", "actor": ME,
     "payload": {"id": "f3", "category": "wrong_fact", "text": "The service is installed by the dropper, not the loader.",
                 "target": {"rid": "7c1e9a02", "claim": 4}}},
    {"seq": 57, "kind": "turn", "at": "2026-11-10T15:02:00+00:00", "actor": ME,
     "payload": {"rid": "7c1e9a02", "surface": "discord", "stop": "end_turn", "tokens_in": 31200, "tokens_out": 940,
                 "tools": [{"name": "binary_inspect", "outcome": "ok", "ms": 812},
                           {"name": "binary_inspect", "outcome": "ok", "ms": 2210},
                           {"name": "web_fetch", "outcome": "error", "ms": 30010}],
                 "claims": {"claims": 6, "supported": 5}, "digest": "d" * 64}},
    {"seq": 56, "kind": "approval", "at": "2026-11-10T14:58:00+00:00", "actor": ME,
     "payload": {"approval": "APR-0042", "tool": "binary_open", "decision": "approved", "rid": "7c1e9a02"}},
    {"seq": 55, "kind": "question", "at": "2026-11-10T14:02:00+00:00", "actor": "titus", "payload": QUESTION},
    {"seq": 54, "kind": "file", "at": "2026-11-10T13:40:00+00:00", "actor": "titus",
     "payload": {"sha256": SHA[::-1], "name": "sbin/loader", "size": 2_412_544, "state": "analyzed"}},
    {"seq": 53, "kind": "goal_state", "at": "2026-11-10T13:00:00+00:00", "actor": "titus", "payload": {"state": "running"}},
    {"seq": 52, "kind": "answer", "at": "2026-11-10T12:44:00+00:00", "actor": ME,
     "payload": {"question": "q1", "answer_type": "yes_no", "value": True, "note": "Go ahead, static only."}},
    {"seq": 51, "kind": "finding", "at": "2026-11-10T12:10:00+00:00", "actor": "titus",
     "payload": {"text": "/sbin/loader has section entropy 7.9 and no import table: packed.",
                 "evidence": ["binary_inspect entropy"]}},
    {"seq": 50, "kind": "checkpoint", "at": "2026-11-10T12:00:00+00:00", "actor": "titus",
     "payload": {"completed": "Triaged the image and listed its 412 members.", "current_state": "", "next_step": ""}},
    {"seq": 1, "kind": "opened", "at": "2026-11-03T09:12:00+00:00", "actor": ME,
     "payload": {"summary": "Explain what the firmware image from the lab router does on boot"}},
]  # fmt: skip
GOAL = {
    "state": "running", "unattended": True,
    "criteria": [
        {"description": "Triage the image and list what it contains", "kind": "agent", "status": "done", "note": ""},
        {"description": "Find the boot-time entry points", "kind": "agent", "status": "done", "note": "init.d/S50loader"},
        {"description": "Identify the persistence mechanism", "kind": "human", "status": "blocked",
         "note": "Which copy of the loader should be decompiled?"},
        {"description": "Trace the network behaviour", "kind": "agent", "status": "pending", "note": ""},
    ],
}  # fmt: skip
TURN = {
    "rid": "7c1e9a02", "ticket": "TKT-0031", "at": "2026-11-10T15:02:00+00:00", "digest": "d" * 64, "size": 184_220,
    "body": {
        "surface": "discord", "asked_by": ME, "stop": "end_turn", "tokens_in": 31200, "tokens_out": 940,
        "question": "What does /sbin/loader do once it is unpacked?",
        "answer": "After unpacking, the loader resolves update.example.net, fetches /stage2 over HTTP and writes it to /tmp/.s2.\n\nIt then installs a service named netwatchd that starts on boot.",
        "trace": {
            "tools": [
                {"seq": 1, "name": "binary_inspect", "args": "view=strings pattern=http", "outcome": "ok", "ms": 812},
                {"seq": 2, "name": "binary_inspect", "args": "view=function target=main.fetch", "outcome": "ok", "ms": 2210},
                {"seq": 3, "name": "web_fetch", "args": "url=https://update.example.net/", "outcome": "error", "ms": 30010},
            ],
            "verdicts": [
                {"claim": "c0", "verdict": "supported", "sentence": "The loader fetches /stage2 over HTTP.",
                 "because": "main.fetch calls net_http Client Get with that path."},
                {"claim": "c4", "verdict": "unverified", "sentence": "It installs a service named netwatchd.",
                 "because": "No tool result names the installer."},
            ],
        },
    },
}  # fmt: skip
APPROVALS = [
    {"id": "APR-0043", "tool": "binary_open", "state": "pending", "origin": "discord",
     "title": "Send host-b.raw (8.6 GB) to the analysis sandbox?"},
]  # fmt: skip


def _write(found, body):
    """Apply one record event to the sample ticket, as the control plane's projection would."""
    record = found["record"]
    seq = max(e["seq"] for e in EVENTS) + 1
    payload = {k: v for k, v in body.items() if k != "kind"}
    if body["kind"] == "answer":
        asked = next((q for q in record["questions"] if q["id"] == body["question"]), None)
        if asked is None:
            return httpx.Response(409, json={"detail": f"no open question {body['question']}"})
        record["questions"] = [q for q in record["questions"] if q is not asked]
        if "other" in payload:
            payload = {**payload, "value": payload["other"], "other": True}
    elif body["kind"] == "feedback":
        payload["id"] = f"f{seq}"
        record["feedback"] = [*record["feedback"], {**payload, "by": ME}]
    if found["id"] == "TKT-0031":
        EVENTS.insert(0, {"seq": seq, "kind": body["kind"], "at": "2026-11-11T09:00:00+00:00",
                          "actor": ME, "payload": payload})  # fmt: skip
    return httpx.Response(200, json={"kind": body["kind"], "event": payload, "record": record})


async def request(method, path, *, json=None, params=None):  # noqa: A002 -- the client's name
    params = params or {}
    parts = path.split("/")[2:]
    if method == "POST" and len(parts) == 2 and parts[1] == "record":
        found = next((i for i in ITEMS if i["id"] == parts[0].upper()), None)
        return (
            _write(found, json) if found else httpx.Response(404, json={"detail": "no such item"})
        )
    if not parts:
        status = params.get("status", "open")
        rows = [
            i
            for i in ITEMS
            if status == "all"
            or (i["status"] != "done" and (status == "open" or i["close_proposed_at"]))
        ]
        start = int(params.get("offset", 0))
        page = rows[start : start + int(params.get("limit", 50))]
        return httpx.Response(200, json=page, headers={"x-total-count": str(len(rows))})
    if parts == ["search"]:
        words = str(params.get("q", "")).lower()
        hits = [{"ref": i["id"], "summary": i["summary"], "status": i["status"], "kind": "opened",
                 "snippet": i["summary"]} for i in ITEMS if words in i["summary"].lower()]  # fmt: skip
        return httpx.Response(200, json={"hits": hits})
    found = next((i for i in ITEMS if i["id"] == parts[0].upper()), None)
    if found is None:
        return httpx.Response(404, json={"detail": f"no such item {parts[0]!r}"})
    if len(parts) == 1:
        return httpx.Response(200, json=found)
    if parts[1] == "goal":
        return httpx.Response(200, json={"goal": GOAL})
    if parts[1] == "events":
        rows = EVENTS if found["id"] == "TKT-0031" else EVENTS[-1:]
        if "after" in params:
            rows = sorted(
                (e for e in rows if e["seq"] > int(params["after"])), key=lambda e: e["seq"]
            )
        else:
            rows = [e for e in rows if e["seq"] < int(params.get("before", 2**62))]
        return httpx.Response(200, json={"events": rows, "next": None})
    if parts[1] == "turns" and len(parts) == 3:
        if parts[2] != TURN["rid"]:
            return httpx.Response(404, json={"detail": "no stored turn"})
        return httpx.Response(200, json=TURN)
    return httpx.Response(200, json={"turns": []})
