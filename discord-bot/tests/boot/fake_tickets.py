"""An in-memory /v1/tickets that follows docs/work-items-api.md (phases 2 and 3).

Shared by the boot tests and evals/eval_tickets.py. It is deliberately simple but keeps
the rules callers depend on: TKT- numbering after the highest existing number, WI- refs
resolving only to themselves, one open ticket per thread (attachments included, most
recent wins), owner-or-admin close/reopen, blocker/unblocked status changes, amendments
as events, idempotent replays per Idempotency-Key, events paged with after/before, a
ranked word search, and the server-built context pack (last model handoff first, auto
traces never become the handoff).
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

REF = re.compile(r"(?i)^(WI|TKT)-(\d{4,})$")
CONTEXT_BUDGET = 2400
from app.ticket_client import LOG_KINDS  # noqa: E402 — the fake accepts what the client sends


def canonical(ref: str) -> str | None:
    match = REF.match(ref or "")
    if not match:
        return None
    return f"{match.group(1).upper()}-{int(match.group(2)):04d}"


class FakeTicketStore:
    def __init__(self, *, next_number: int = 13, acting: dict | None = None):
        self.items: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.seen: list[tuple[str, str, dict, dict]] = []
        self.replays: dict[str, tuple[int, Any]] = {}
        self.next_number = next_number
        self.acting = acting or {"email": "eval@example.com", "admin": False}
        self.clock = 0

    # ── state ───────────────────────────────────────────────────────────────

    def _now(self) -> str:
        self.clock += 1
        return f"2026-10-05T00:{self.clock // 60:02d}:{self.clock % 60:02d}+00:00"

    def _event(self, ref: str, kind: str, payload: dict) -> dict:
        event = {
            "seq": len(self.events) + 1,
            "item": ref,
            "kind": kind,
            "at": self._now(),
            "actor": self.acting["email"],
            "actor_principal": "p-" + self.acting["email"],
            "workload": "discord-bot",
            "task_id": "task-1",
            "payload": payload,
            "prev_hash": "0" * 64,
            "hash": f"{len(self.events) + 1:064x}",
            "imported": False,
        }
        self.events.append(event)
        self.items[ref]["last_event_seq"] = event["seq"]
        return event

    def _item_events(self, ref: str) -> list[dict]:
        return [e for e in self.events if e["item"] == ref]

    def _handoff(self, ref: str) -> dict | None:
        found = [e for e in self._item_events(ref) if e["kind"] == "checkpoint"]
        return found[-1] if found else None

    def _blockers(self, ref: str) -> list[str]:
        open_blockers: list[str] = []
        for e in self._item_events(ref):
            if e["kind"] == "blocker":
                open_blockers.append(e["payload"].get("text", ""))
            elif e["kind"] == "unblocked":
                open_blockers.clear()
        return list(reversed(open_blockers))

    def context(self, ref: str) -> str:
        item = self.items[ref]
        handoff = self._handoff(ref)
        sections: list[str] = []
        if handoff:
            p = handoff["payload"]
            lines = [
                f"Last handoff ({handoff['at']}, by {handoff['actor']}):",
                f"- Completed: {p.get('completed', '')}",
                f"- Current state: {p.get('current_state', '')}",
                f"- Next step: {p.get('next_step', '')}",
            ]
            if p.get("open_questions"):
                lines.append("- Open questions: " + "; ".join(p["open_questions"]))
            sections.append("\n".join(lines))
        else:
            sections.append("No handoff yet.")
        blockers = self._blockers(ref)
        if blockers:
            sections.append("Open blockers:\n" + "\n".join(f"- {b}" for b in blockers))
        after = handoff["seq"] if handoff else 0
        recent = [
            e
            for e in self._item_events(ref)
            if e["seq"] > after and e["kind"] in (*LOG_KINDS, "auto_trace")
        ]
        lines = []
        traces = [e for e in recent if e["kind"] == "auto_trace"]
        for e in reversed([e for e in recent if e["kind"] != "auto_trace"][-5:]):
            lines.append(f"{e['kind']} {e['at']}: {e['payload'].get('text', '')}")
        if traces:
            lines.append("tools ran: " + traces[-1]["payload"].get("completed", ""))
        if lines:
            sections.append("Since the handoff:\n" + "\n".join(lines))
        header = [
            f"Ticket {ref} [{item['status']}]: {item['summary']}",
            f"Done when: {item['exit_criteria']}",
        ]
        if item["constraints"]:
            header.append("Constraints: " + "; ".join(item["constraints"]))
        sections.append("\n".join(header))
        sections.append("Older history: call ticket_recall.")
        text = ""
        for section in sections:
            joined = (text + "\n\n" + section) if text else section
            if len(joined) > CONTEXT_BUDGET:
                break
            text = joined
        return text

    def view(self, ref: str) -> dict:
        item = dict(self.items[ref])
        handoff = self._handoff(ref)
        item["checkpoint"] = (
            "\n".join(
                [
                    f"- Completed: {handoff['payload'].get('completed', '')}",
                    f"- Current state: {handoff['payload'].get('current_state', '')}",
                    f"- Next step: {handoff['payload'].get('next_step', '')}",
                ]
            )
            if handoff
            else ""
        )
        notes = [e["payload"]["text"] for e in self._item_events(ref) if e["kind"] == "note"]
        item["recent_notes"] = list(reversed(notes))[:5]
        item["blockers"] = self._blockers(ref)
        item["context"] = self.context(ref)
        item["digest"] = item["context"][:1800]
        return item

    def _for_thread(self, thread: str) -> str | None:
        best, best_seq = None, -1
        for ref, item in self.items.items():
            if item["status"] not in ("open", "blocked"):
                continue
            for seq, attached in item["_attached"]:
                if attached == thread and seq > best_seq:
                    best, best_seq = ref, seq
        return best

    # ── HTTP ────────────────────────────────────────────────────────────────

    def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        headers = {k.lower(): v for k, v in request.headers.items()}
        self.seen.append((request.method, request.url.path, body, headers))
        key = headers.get("idempotency-key")
        if key and key in self.replays:
            status, payload = self.replays[key]
            return httpx.Response(status, json=payload)
        status, payload, extra = self.route(request, body)
        if key and request.method in {"POST", "PUT", "PATCH"} and status < 400:
            self.replays[key] = (status, payload)
        return httpx.Response(status, json=payload, headers=extra)

    def route(self, request: httpx.Request, body: dict) -> tuple[int, Any, dict]:
        path, method = request.url.path, request.method
        params = dict(request.url.params)
        if path == "/v1/tickets" and method == "POST":
            thread = body.get("thread", "")
            if (have := self._for_thread(thread)) is not None:
                return 409, {"detail": f"{have} is already open", "existing": have}, {}
            if len(body.get("summary", "")) < 3 or len(body.get("exit_criteria", "")) < 3:
                return 422, {"detail": "summary and exit_criteria need 3+ characters"}, {}
            ref = f"TKT-{self.next_number:04d}"
            self.next_number += 1
            self.items[ref] = {
                "id": ref,
                "ref_prefix": "TKT",
                "status": "open",
                "opened": self._now(),
                "requester": self.acting["email"],
                "owner_principal": "p-" + self.acting["email"],
                "category": body.get("category", "feature"),
                "summary": body["summary"],
                "exit_criteria": body["exit_criteria"],
                "success_definition": body.get("success_definition", ""),
                "constraints": body.get("constraints", []),
                "commits": [],
                "hints": body.get("hints", {}),
                "thread": thread,
                "threads": [thread],
                "close_proposed_at": "",
                "close_proposed_by": "",
                "close_proposal": "",
                "revision": 1,
                "_attached": [],
            }
            event = self._event(ref, "opened", {"summary": body["summary"]})
            self.items[ref]["_attached"].append((event["seq"], thread))
            return 201, self._public(ref), {}
        if path == "/v1/tickets" and method == "GET":
            if "thread" in params:
                ref = self._for_thread(params["thread"])
                found = [self._public(ref)] if ref else []
                return 200, found, {"X-Total-Count": str(len(found))}
            status = params.get("status", "open")
            refs = [
                r
                for r, i in self.items.items()
                if status == "all"
                or (status == "open" and i["status"] in ("open", "blocked"))
                or (status == "proposed" and i["close_proposed_at"] and i["status"] != "done")
            ]
            refs.sort(reverse=True)
            offset, limit = int(params.get("offset", 0)), int(params.get("limit", 200))
            page = [self._public(r) for r in refs[offset : offset + limit]]
            return 200, page, {"X-Total-Count": str(len(refs))}
        if path == "/v1/tickets/search" and method == "GET":
            return 200, {"hits": self.search(params.get("q", ""), params)}, {}
        parts = path.split("/")  # ['', 'v1', 'tickets', ref, verb?]
        ref = canonical(parts[3] if len(parts) > 3 else "")
        if ref is None or ref not in self.items:
            return 404, {"detail": f"unknown ticket {parts[3] if len(parts) > 3 else ''}"}, {}
        item = self.items[ref]
        verb = parts[4] if len(parts) > 4 else ""
        if method == "GET" and not verb:
            return 200, self._public(ref), {}
        if method == "GET" and verb == "events":
            return 200, self.page(ref, params), {}
        if method == "PATCH" and not verb:
            return self.patch(ref, body)
        if verb == "attach":
            thread = body.get("thread", "")
            other = self._for_thread(thread)
            if other is not None and other != ref:
                return 409, {"detail": f"thread has another open ticket {other}"}, {}
            event = self._event(ref, "attached", {"thread": thread})
            item["_attached"].append((event["seq"], thread))
            if thread not in item["threads"]:
                item["threads"].append(thread)
            return 200, self._public(ref), {}
        if item["status"] == "done" and verb in ("notes", "log", "checkpoint", "close-proposal"):
            return 409, {"detail": f"{ref} is done"}, {}
        if verb == "notes":
            self._event(ref, "note", {"text": body["text"]})
            return 200, self._public(ref), {}
        if verb == "log":
            kind = body.get("kind")
            if kind not in LOG_KINDS or not body.get("text"):
                return 422, {"detail": "kind must be note, decision, finding or blocker"}, {}
            self._event(ref, kind, {"text": body["text"], "evidence": body.get("evidence", [])})
            if kind == "blocker":
                item["status"] = "blocked"
            return 200, self._public(ref), {}
        if verb == "checkpoint":
            fields = ("completed", "current_state", "next_step")
            if any(not body.get(f) for f in fields):
                return 422, {"detail": "completed, current_state and next_step are required"}, {}
            kind = "auto_trace" if body.get("auto") else "checkpoint"
            self._event(
                ref, kind, {k: body.get(k) for k in (*fields, "evidence", "open_questions")}
            )
            return 200, self._public(ref), {}
        if verb == "close-proposal":
            item["close_proposal"] = body["outcome"]
            item["close_proposed_at"] = self._now()
            item["close_proposed_by"] = self.acting["email"]
            self._event(ref, "close_proposed", {"outcome": body["outcome"]})
            return 200, self._public(ref), {}
        if verb in ("close", "reopen"):
            if not (self.acting["admin"] or self.acting["email"] == item["requester"]):
                return 403, {"detail": f"only {ref}'s owner or an admin may {verb} it"}, {}
            if verb == "close":
                if item["status"] == "done":
                    return 409, {"detail": f"{ref} is already closed"}, {}
                item["status"] = "done"
                item["commits"] = body.get("commits", [])
                self._event(ref, "closed", {"reason": body.get("reason", "")})
            else:
                if item["status"] != "done":
                    return 409, {"detail": f"{ref} is not closed"}, {}
                item["status"] = "open"
                self._event(ref, "reopened", {"reason": body.get("reason", "")})
            return 200, self._public(ref), {}
        return 422, {"detail": "unsupported"}, {}

    def _public(self, ref: str) -> dict:
        view = self.view(ref)
        view.pop("_attached", None)
        return view

    def patch(self, ref: str, body: dict) -> tuple[int, Any, dict]:
        item = self.items[ref]
        if item["status"] == "done":
            return 409, {"detail": f"{ref} is done; reopen it first"}, {}
        reason = body.get("reason", "")
        if len(reason) < 3:
            return 422, {"detail": "reason needs 3+ characters"}, {}
        for field, value in (body.get("amend") or {}).items():
            before = item.get(field)
            item[field] = value
            self._event(ref, "amended", {"field": field, "before": before, "after": value})
        status = body.get("status")
        if status == "blocked" and item["status"] != "blocked":
            item["status"] = "blocked"
            self._event(ref, "blocker", {"text": reason})
        elif status == "open" and item["status"] == "blocked":
            item["status"] = "open"
            self._event(ref, "unblocked", {"text": reason})
        item["revision"] += 1
        return 200, self._public(ref), {}

    def page(self, ref: str, params: dict) -> dict:
        events = self._item_events(ref)
        limit = int(params.get("limit", 100))
        if "before" in params:
            before = int(params["before"])
            older = [e for e in events if e["seq"] < before]
            chosen = list(reversed(older))[:limit]
            more = len(older) > limit
            return {"events": chosen, "next": chosen[-1]["seq"] if more and chosen else None}
        after = int(params.get("after", 0))
        newer = [e for e in events if e["seq"] > after]
        chosen = newer[:limit]
        return {"events": chosen, "next": chosen[-1]["seq"] if len(newer) > limit else None}

    def search(self, query: str, params: dict) -> list[dict]:
        words = [w for w in re.findall(r"\w+", query.lower()) if len(w) > 1]
        hits = []
        for ref, item in self.items.items():
            if params.get("status") == "open" and item["status"] not in ("open", "blocked"):
                continue
            texts = [(0, "opened", item["opened"], f"{item['summary']} {item['exit_criteria']}")]
            for e in self._item_events(ref):
                p = e["payload"]
                text = p.get("text") or " ".join(
                    str(p.get(k) or "") for k in ("completed", "current_state", "next_step")
                )
                if text.strip():
                    texts.append((e["seq"], e["kind"], e["at"], text))
            for seq, kind, at, text in texts:
                score = sum(text.lower().count(w) for w in words)
                if score:
                    hits.append(
                        (
                            score,
                            {
                                "ref": ref,
                                "summary": item["summary"],
                                "status": item["status"],
                                "kind": kind,
                                "seq": seq,
                                "at": at,
                                "snippet": text[:300],
                            },
                        )
                    )
        hits.sort(key=lambda h: -h[0])
        return [h for _s, h in hits[: int(params.get("limit", 10))]]
