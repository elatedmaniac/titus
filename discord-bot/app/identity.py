"""Client for discord-link, plus the per-message authorization check."""

from __future__ import annotations


import httpx
from beepboop_security import project_tls

from . import principals
from .config import settings
from .workload_identity import IdentityAuth


class LinkClient:
    def __init__(self) -> None:
        self._client = httpx.AsyncClient(
            base_url=settings.link_url,
            # Short-lived workload token per request; static secret only as a logged fallback.
            auth=IdentityAuth(settings.link_internal_token),
            timeout=10.0,
            verify=project_tls.verify(settings.link_url),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def resolve(self, discord_id: str) -> str | None:
        """The verified Google email for a Discord account, or None."""
        r = await self._client.get(f"/bindings/{discord_id}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()["google_email"]

    async def resolve_profile(self, discord_id: str) -> dict | None:
        """The whole binding, including name and avatar."""
        r = await self._client.get(f"/bindings/{discord_id}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    async def person(self, email: str) -> dict | None:
        """The live person behind a verified email: `{"discord_id", "tier"}`, or None when
        the control plane refuses them (unlinked, revoked, banned, mid-offboarding)."""
        r = await self._client.post("/internal/person", json={"email": email})
        if r.status_code in (403, 404):
            return None
        r.raise_for_status()
        return r.json()

    # ── bring-your-own API keys (app/user_credentials.py, docs/byok.md) ─────
    async def _credentials(self, method: str, path: str, body: dict) -> dict:
        # Every caller in this class passes a literal /internal/... path on the identity client.
        # nosemgrep: project.python.httpx-url-not-fixed
        r = await self._client.request(method, path, json=body)
        r.raise_for_status()
        return r.json()

    async def credentials_list(self, email: str) -> list[dict]:
        out = await self._credentials("POST", "/internal/credentials", {"email": email})
        return list(out.get("credentials") or [])

    async def credential_set(
        self, email: str, name: str, value: str, hosts: list[str] | None = None
    ) -> dict:
        """`hosts` for a YAML source's key: the only hosts it will ever be sent to."""
        body: dict = {"email": email, "name": name, "value": value}
        if hosts is not None:
            body["hosts"] = hosts
        return await self._credentials("PUT", "/internal/credentials", body)

    async def credential_status(self, email: str, name: str, status: str) -> dict:
        """`verified` after a probe passed, `invalid` after the provider refused it on use."""
        return await self._credentials(
            "PATCH", "/internal/credentials", {"email": email, "name": name, "status": status}
        )

    async def credential_clear(self, email: str, name: str = "*") -> dict:
        return await self._credentials(
            "DELETE", "/internal/credentials", {"email": email, "name": name}
        )

    async def credential_send(self, described: dict, timeout: float) -> httpx.Response:
        """Have the control plane send one request under a person's key
        (app/credential_egress.py); the answer as it came, whatever its status."""
        return await self._client.post(
            "/internal/credentials/send", json=described, timeout=timeout
        )

    async def tokens(
        self, discord_id: str, audiences: list[str], *, rid: str = ""
    ) -> dict[str, str]:
        """Signed identity assertions to carry downstream, one per audience."""
        r = await self._client.post(
            "/tokens",
            json={"discord_id": discord_id, "audiences": audiences, "rid": rid},
        )
        if r.status_code == 503:
            return {}
        r.raise_for_status()
        return r.json()["tokens"]

    async def task_bundle(
        self,
        discord_id: str,
        *,
        capabilities: list[str],
        workspace: str = "public",
        session: str | None = None,
        task_id: str | None = None,
        operations: list[str] | None = None,
        graph_id: str | None = None,
        resource_id: str | None = None,
        tool: str | None = None,
        approval_id: str | None = None,
    ) -> dict:
        """Request an exact task grant; failures never fall back to broad tokens."""
        response = await self._client.post(
            "/task-bundles",
            json={
                "discord_id": discord_id,
                "capabilities": capabilities,
                "workspace": workspace,
                "session": session,
                "task_id": task_id,
                "operations": operations,
                **({"graph_id": graph_id} if graph_id else {}),
                **({"resource_id": resource_id} if resource_id else {}),
                **({"tool": tool} if tool else {}),
                **({"approval_id": approval_id} if approval_id else {}),
            },
        )
        response.raise_for_status()
        return response.json()

    async def tool_catalog(
        self, discord_id: str, *, workspace: str = "public", role: str | None = None
    ) -> dict:
        """The datastore tools this account may be offered; discord-link reads the tier."""
        response = await self._client.post(
            "/tools/catalog",
            json={
                "discord_id": discord_id,
                "workspace": workspace,
                **({"role": role} if role else {}),
            },
        )
        response.raise_for_status()
        return response.json()

    async def _approval(self, path: str, body: dict) -> dict:
        # Every caller in this class passes an /approvals/... path on the identity client.
        # nosemgrep: project.python.httpx-url-not-fixed
        response = await self._client.post(path, json=body)
        if response.status_code in (400, 403, 404, 409, 429):
            raise ApprovalRefused(response.status_code)
        response.raise_for_status()
        return response.json()

    async def approval_open(
        self,
        discord_id: str,
        tool: str,
        args: dict,
        bind: dict,
        *,
        workspace: str = "public",
        origin: str = "discord",
    ) -> dict:
        """Open (or reuse) discord-link's record for one gated tool call."""
        return await self._approval(
            "/approvals",
            {
                "discord_id": discord_id,
                "tool": tool,
                "args": args,
                "bind": bind,
                "workspace": workspace,
                "origin": origin,
            },
        )

    async def approval_decide(self, approval_id: str, discord_id: str, approve: bool) -> dict:
        """Record the clicking person's decision; only the requester or an admin may."""
        return await self._approval(
            f"/approvals/{approval_id}/decision", {"discord_id": discord_id, "approve": approve}
        )

    async def approval_list(self, discord_id: str) -> list[dict]:
        return (await self._approval("/approvals/list", {"discord_id": discord_id}))["approvals"]

    async def approval_cancel(self, approval_id: str, discord_id: str) -> dict:
        return await self._approval(f"/approvals/{approval_id}/cancel", {"discord_id": discord_id})

    async def mint_link(self, discord_id: str, discord_tag: str) -> tuple[str, int]:
        """Request a link URL for connecting a Discord account.

        Returns the URL and its expiry (epoch seconds) so messages state the real
        lifetime instead of a hardcoded one."""
        r = await self._client.post(
            "/nonces", json={"discord_id": discord_id, "discord_tag": discord_tag}
        )
        if r.status_code == 409:  # rate limited
            raise LinkUnavailable(r.json().get("detail", "Too many attempts."))
        r.raise_for_status()
        body = r.json()
        return body["url"], int(body.get("expires_at") or 0)

    async def invite_page(self, discord_id: str, discord_tag: str) -> tuple[str, int] | None:
        """The onboarding page link for an invited account: its URL and the invitation's expiry.

        None when the account has no live invitation (it is linked already, or was never
        invited) or the deployment has no onboarding page; the caller then uses `mint_link`."""
        r = await self._client.post(
            "/invite-pages", json={"discord_id": discord_id, "discord_tag": discord_tag}
        )
        if r.status_code in (404, 410):
            return None
        r.raise_for_status()
        body = r.json()
        return body["url"], int(body.get("expires_at") or 0)

    async def onboarding_event(self, discord_id: str, event: str) -> None:
        r = await self._client.post(f"/onboarding/{discord_id}/events", json={"event": event})
        r.raise_for_status()

    async def deauth(self, discord_id: str) -> dict:
        r = await self._client.post(f"/deauth/{discord_id}", timeout=15)
        r.raise_for_status()
        return r.json()

    async def set_tier(
        self, email: str, tier: str, *, by: str, rid: str = "", token: str = ""
    ) -> dict:
        """Change a principal's tier in the authorization graph."""
        headers = {"X-Request-Id": rid}
        if token:
            headers["X-Agent-Token"] = f"Bearer {token}"
        r = await self._client.put(
            f"/principals/{email}",
            json={"tier": tier},
            headers=headers,
        )
        if r.status_code == 403:
            raise LinkUnavailable(r.json().get("detail", "Not an admin."))
        r.raise_for_status()
        return r.json()

    async def set_channel(
        self, channel_id: str, *, label: str, exec: bool, rid: str = "", token: str = ""
    ) -> dict:
        """Register a channel (or change its exec flag) in the channel registry."""
        r = await self._client.put(
            f"/channels/{channel_id}",
            json={"label": label, "exec": exec},
            headers=self._admin_headers(rid, token),
        )
        self._refusal(r)
        return r.json()

    async def remove_channel(self, channel_id: str, *, rid: str = "", token: str = "") -> dict:
        r = await self._client.delete(
            f"/channels/{channel_id}", headers=self._admin_headers(rid, token)
        )
        self._refusal(r)
        return r.json()

    def _admin_headers(self, rid: str, token: str) -> dict[str, str]:
        headers = {"X-Request-Id": rid}
        if token:
            headers["X-Agent-Token"] = f"Bearer {token}"
        return headers

    @staticmethod
    def _refusal(r: httpx.Response) -> None:
        """403/409 are decisions to show the admin, not faults to retry."""
        if r.status_code in (401, 403, 409, 422):
            try:
                detail = r.json().get("detail", "Refused.")
            except ValueError:
                detail = "Refused."
            raise LinkUnavailable(detail if isinstance(detail, str) else "Refused.")
        r.raise_for_status()

    async def invite(
        self,
        discord_id: str,
        tier: str,
        *,
        notify: str = "",
        guild_id: str = "",
        channel_id: str = "",
        email: str = "",
        rid: str = "",
        token: str = "",
    ) -> dict:
        """Authorize a Discord account to link and receive `tier` (/onboard).

        `email` is the Google address the invitee must sign in with; with it the
        first link completes on sign-in, without it the browser asks to confirm."""
        body = {"discord_id": discord_id, "tier": tier}
        if email:
            body["email"] = email
        if notify:
            body["notify_discord_id"] = notify
        if guild_id:
            body["guild_id"] = guild_id
        if channel_id:
            body["channel_id"] = channel_id
        r = await self._client.post(
            "/invitations", json=body, headers=self._admin_headers(rid, token)
        )
        self._refusal(r)
        return r.json()

    async def redeemed_invitations(self) -> list[dict]:
        """Redemptions whose inviting admin has not been told yet."""
        r = await self._client.get("/invitations/redeemed")
        r.raise_for_status()
        return r.json()

    async def invitation_noticed(self, discord_id: str) -> None:
        r = await self._client.post(f"/invitations/{discord_id}/noticed")
        r.raise_for_status()

    async def invitation(self, discord_id: str) -> dict:
        r = await self._client.get(f"/invitations/{discord_id}")
        self._refusal(r)
        return r.json()

    async def onboarding_history(self, discord_id: str, *, rid: str, token: str) -> dict:
        r = await self._client.get(
            f"/onboarding/{discord_id}/history", headers=self._admin_headers(rid, token)
        )
        self._refusal(r)
        return r.json()

    async def revoke_invite(self, discord_id: str, *, rid: str = "", token: str = "") -> dict:
        r = await self._client.delete(
            f"/invitations/{discord_id}", headers=self._admin_headers(rid, token)
        )
        self._refusal(r)
        return r.json()

    async def offboard(
        self,
        discord_id: str,
        *,
        rid: str = "",
        token: str = "",
        remove_identity: bool = False,
        mfa_devices: str | None = None,
    ) -> dict:
        r = await self._client.post(
            f"/offboard/{discord_id}",
            headers=self._admin_headers(rid, token),
            timeout=20,
            params={
                "remove_identity": str(remove_identity).lower(),
                **({"mfa_devices": mfa_devices} if mfa_devices is not None else {}),
            },
        )
        self._refusal(r)
        return r.json()


class ApprovalRefused(Exception):
    """discord-link refused an approval request; `status` says why (403 = not yours)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Approval request refused ({status})")
        self.status = status


class LinkUnavailable(Exception):
    """discord-link declined or could not be reached. Never fall open."""


def is_authorized(email: str) -> bool:
    """Allowlist check, re-run on every message."""
    return principals.tier_of(email) is not None
