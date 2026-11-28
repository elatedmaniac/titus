"""Client scope selection, public health probe, renewal and fail-closed behavior."""

from _check import expect, summary  # noqa: E402

import asyncio
import time
from unittest.mock import AsyncMock, patch

import httpx

from app import task_grants, workload_identity
from beepboop_security import workload
from app.config import settings
from app.context import RequestContext


async def main():
    ctx = RequestContext(
        google_email="eval@example.com",
        discord_id="1",
        channel_id="123",
        thread_id="123",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
    )
    client = AsyncMock()
    client.task_bundle.return_value = {
        "task_id": "task-1",
        "expires_at": time.time() + 120,
        "grants": {"session": "scoped-token"},
    }
    issued = AsyncMock(return_value="workload-ds-kernel")
    fake = AsyncMock()
    fake.token = issued
    with (
        patch.object(task_grants, "LinkClient", return_value=client),
        patch.object(settings, "ds_task_actor_token", "s" * 40),
        patch.object(workload_identity, "client", return_value=fake),
    ):
        health = httpx.Request("GET", "http://ds/healthz")
        await task_grants.attach(health, "ds-kernel", ctx)
        client.task_bundle.assert_not_called()
        expect("authorization" not in health.headers)
        request = httpx.Request("POST", "http://ds/exec", json={"session": "123", "code": "1"})
        await task_grants.attach(request, "ds-kernel", ctx)
        expect(client.task_bundle.call_args.kwargs["operations"] == ["execute"])
        expect(client.task_bundle.call_args.kwargs["session"] == "123")
        expect(request.headers["authorization"] == "Bearer scoped-token")
        # The workload token for exactly this audience, not the static secret.
        expect(request.headers["x-service-token"] == "workload-ds-kernel")
        expect(issued.call_args.args == ("ds-kernel",))
        # Issuance unavailable: the configured static secret is a logged fallback only.
        issued.side_effect = workload.WorkloadUnavailable("down")
        fallback = httpx.Request("POST", "http://ds/exec", json={"session": "123", "code": "1"})
        await task_grants.attach(fallback, "ds-kernel", ctx)
        expect(fallback.headers["x-service-token"] == "s" * 40)
        with patch.object(settings, "ds_task_actor_token", ""):
            try:
                await task_grants.attach(
                    httpx.Request("POST", "http://ds/exec", json={"session": "123"}),
                    "ds-kernel",
                    ctx,
                )
            except ValueError:
                pass
            else:
                raise AssertionError("No credential must fail closed")
        issued.side_effect = None
        await task_grants.attach(request, "ds-kernel", ctx)
        expect(client.task_bundle.call_count == 1)
        client.task_bundle.return_value["expires_at"] = 0
        client.task_bundle.side_effect = ValueError("renewal refused")
        try:
            await task_grants.attach(request, "ds-kernel", ctx)
        except ValueError:
            expect(client.task_bundle.call_args.kwargs["task_id"] == "task-1")
        else:
            raise AssertionError("Renewal failure must not fall back")
        try:
            await task_grants.attach(
                httpx.Request("POST", "http://ds/exec", json={"session": "other"}), "ds-kernel", ctx
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Cross-session request accepted")


def renewal():
    """A grant is renewed under its task until the task's deadline is near; then a new task."""
    far = {"task_id": "task-1", "task_deadline": time.time() + 600}
    near = {"task_id": "task-1", "task_deadline": time.time() + 5}
    old = {"task_id": "task-1"}  # a control plane that did not report the deadline
    expect(task_grants.renewal_task(None) is None, "no bundle: a new task")
    expect(task_grants.renewal_task(far) == "task-1", "deadline far: renew under the task")
    expect(task_grants.renewal_task(near) is None, "deadline near: start a new task, not a 403")
    expect(task_grants.renewal_task(old) == "task-1", "no deadline reported: renew as before")


asyncio.run(main())
renewal()
raise SystemExit(summary())
