"""Drive the native tool-approval lifecycle against the live identity service.

As the bot workload, for the live administrator: open, reuse, decline, cancel and
approve records for rag_delete on a document id that does not exist; mint the
docling grant that consumes the approval and read its signed claim; prove replay,
unapproved and foreign-effect requests are refused. Nothing reaches docling. The
harness's approval rows and tasks are removed afterwards. Requires
CONTROL_TOOL_CATALOG=true and CONTROL_APPROVALS=monitor or enforce.
"""

import argparse
import base64
import json
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default=_control.CONTAINER)
args = parser.parse_args()

mode = _control.env(args.container).get("CONTROL_APPROVALS", "off")
assert mode in {"monitor", "enforce"}, f"CONTROL_APPROVALS is {mode!r}"
admin = _control.admin_identity(args.container)["discord_id"]
token = _control.workload_token("identity")
created, tasks = [], []


def call(path, body):
    reply = _control.http(
        args.container, "POST", path, headers={"Authorization": "Bearer " + token}, json=body
    )
    return reply["status"], reply["body"]


def claims(grant):
    payload = grant.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def open_record(doc_id):
    status, body = call(
        "/approvals",
        {
            "discord_id": admin,
            "tool": "rag_delete",
            "args": {"doc_id": doc_id, "scope": "private"},
            "bind": {"doc_id": doc_id},
            "workspace": "private",
        },
    )
    assert status == 200, ("open refused", status, body)
    created.append(body["id"])
    return body


def bundle(tool, approval_id=None, operation="delete"):
    body = {
        "discord_id": admin,
        "capabilities": ["research.read" if operation == "read" else "research.write"],
        "operations": [operation],
        "workspace": "private",
        "tool": tool,
    }
    if approval_id:
        body["approval_id"] = approval_id
    status, reply = call("/task-bundles", body)
    if status == 200:
        tasks.append(reply["task_id"])
    return status, reply


def decide(record, approve):
    status, body = call(
        f"/approvals/{record['id']}/decision", {"discord_id": admin, "approve": approve}
    )
    assert status == 200, ("decision refused", status, body)
    return body


try:
    doc = f"harness-{uuid.uuid4().hex[:12]}"
    first = open_record(doc)
    assert first["state"] == "pending" and first["card"]["lines"][0] == ["doc_id", doc]
    again = open_record(doc)
    assert again["id"] == first["id"], "the same call reuses its record"
    created.pop()

    # Unapproved: a presented pending approval never mints.
    status, _ = bundle("rag_delete", first["id"])
    assert status == 403, status
    approved = decide(first, True)
    assert approved["state"] == "approved"
    assert (
        call(f"/approvals/{first['id']}/decision", {"discord_id": admin, "approve": False})[0]
        == 409
    ), "decided once"

    status, reply = bundle("rag_delete", first["id"])
    assert status == 200, status
    signed = claims(reply["grants"]["docling"])
    assert signed["tool"] == "rag_delete"
    assert signed["approval"] == {"id": first["id"], "tool": "rag_delete", "bind": {"doc_id": doc}}
    # The tool's ordinary read is minted without consuming anything.
    status, reply = bundle("rag_delete", operation="read")
    assert status == 200 and "approval" not in claims(reply["grants"]["docling"])
    # Replay of a consumed approval is refused.
    assert bundle("rag_delete", first["id"])[0] == 403

    declined = decide(open_record(f"harness-{uuid.uuid4().hex[:12]}"), False)
    assert declined["state"] == "declined"
    assert bundle("rag_delete", declined["id"])[0] == 403

    pending = open_record(f"harness-{uuid.uuid4().hex[:12]}")
    status, body = call(f"/approvals/{pending['id']}/cancel", {"discord_id": admin})
    assert status == 200 and body["state"] == "cancelled"

    # Shape refusals: a bind that disagrees with the arguments, an ungated tool,
    # unknown fields, malformed ids.
    for bad in (
        {
            "tool": "rag_delete",
            "args": {"doc_id": "a", "scope": "private"},
            "bind": {"doc_id": "b"},
        },
        {"tool": "rag_search", "args": {"query": "q"}, "bind": {}},
        {"tool": "rag_delete", "args": {"doc_id": "a"}, "bind": {"doc_id": "a"}, "owner": "x"},
    ):
        status, _ = call("/approvals", {"discord_id": admin, "workspace": "private", **bad})
        assert status == 400, (bad["tool"], status)
    assert call("/approvals/APR-zz/decision", {"discord_id": admin, "approve": True})[0] == 400

    # A catalog tool asking outside its surface: counted in monitor, refused in enforce.
    status, _ = bundle("rag_search", operation="delete")
    assert status == (403 if mode == "enforce" else 200), (mode, status)

    status, listed = call("/approvals/list", {"discord_id": admin})
    assert status == 200 and {first["id"], pending["id"]} <= {a["id"] for a in listed["approvals"]}
    metrics = _control.http(
        args.container, "GET", "/control-plane/metrics", base="https://127.0.0.1:8120"
    )["body"]
    print(
        json.dumps(
            {
                "mode": mode,
                "approvals": len(created),
                "metrics_ok": "tool_approvals_total" in str(metrics),
            }
        )
    )
finally:
    volume = _control.mounts(args.container)["/data/link"]
    _control.sql(
        volume,
        "bindings.sqlite",
        [[f"DELETE FROM tool_approval WHERE id IN ({','.join('?' * len(created))})", created]]
        + (
            [
                [
                    f"DELETE FROM task_authorization WHERE task_id IN ({','.join('?' * len(tasks))})",
                    tasks,
                ]
            ]
            if tasks
            else []
        ),
        readonly=False,
    ) if created else None
