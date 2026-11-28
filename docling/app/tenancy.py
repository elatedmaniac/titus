"""Scope all RAG state together; collection and path names are server selected."""

import asyncio
import threading
import time
import re
from dataclasses import dataclass

import httpx
from beepboop_security import project_tls
from fastapi import HTTPException

from . import principals, workload_identity
from .config import settings
from .jobs import IngestPipeline
from .registry import Registry
from .store import VectorStore


class Credential:
    def __init__(self, principal="", scope="service", write=False):
        self.principal, self.scope, self.write = principal, scope, write
        self.value = None
        self.lock = threading.Lock()

    def __call__(self):
        # Check on every Qdrant call, including queued ingest writes. Cached JWTs
        # remain usable externally for at most 120s plus Qdrant's clock leeway.
        if self.scope != "service":
            tier = principals.tier_of(self.principal)
            if not tier or (self.write and tier == "reader"):
                raise HTTPException(403, "principal no longer authorized")
        with self.lock:
            if self.value is None or self.value["expires"] < time.time() + 30:
                with httpx.Client(
                    timeout=60, trust_env=False, verify=project_tls.context()
                ) as client:
                    response = client.post(
                        settings.provisioner_url + "/lease",
                        headers={
                            "Authorization": "Bearer "
                            + workload_identity.service_token(
                                "rag-provisioner", settings.provisioner_token
                            )
                        },
                        json={
                            "principal": self.principal,
                            "scope": self.scope,
                            "write": self.write,
                        },
                    )
                    response.raise_for_status()
                    self.value = response.json()
            return self.value["token"]


@dataclass
class Workspace:
    registry: Registry
    store: VectorStore
    pipeline: IngestPipeline


class Workspaces:
    def __init__(self, public, parser, embedder):
        self.public, self.parser, self.embedder = public, parser, embedder
        self.capacity = public.pipeline.capacity
        self.lock = asyncio.Lock()
        self.private = {}

    async def recover(self):
        """Discover accepted private jobs without requiring a new user login."""
        root = settings.data_dir / "private"
        if not root.exists():
            return
        for folder in root.iterdir():
            if not folder.is_dir() or not re.fullmatch(r"[0-9a-f]{32}", folder.name):
                continue
            registry = Registry(folder)
            try:
                # Startup runs before admission, including workspaces with no
                # accepted jobs whose upload was interrupted during staging.
                registry.discard_interrupted_staging()
                jobs = registry.recoverable_jobs()
                from .job_authority import JobCancelled, check

                active = []
                for job in jobs:
                    manifest = registry.job_authorization(job["job_id"])["manifest"]
                    try:
                        check(manifest, registry, job["job_id"], manifest["collection"])
                    except JobCancelled:
                        registry.update_job(
                            job["job_id"], state="cancelled", error="job authority revoked"
                        )
                    else:
                        active.append(job)
                jobs = active
                actors = {
                    registry.job_authorization(job["job_id"])["manifest"]["actor"] for job in jobs
                }
                for actor in actors:
                    if principals.tier_of(actor) not in {"operator", "admin"}:
                        for job in jobs:
                            registry.cancel_job(job["job_id"], "permission-revoked")
                            registry.update_job(
                                job["job_id"], state="cancelled", error="permission revoked"
                            )
                        continue
                    try:
                        workspace = await self.get(actor)
                    except httpx.HTTPStatusError as exc:
                        if exc.response.status_code != 410:
                            raise
                        for job in jobs:
                            registry.cancel_job(job["job_id"], "destination-deleted")
                            registry.update_job(
                                job["job_id"], state="cancelled", error="destination deleted"
                            )
                        continue
                    if workspace.registry.root != folder:
                        raise RuntimeError("Private job destination mapping changed")
            finally:
                registry._conn.close()

    async def get(self, email):
        async with self.lock:
            tier = principals.tier_of(email)
            if not tier:
                raise HTTPException(403, "registered identity required")
            # Include current read/write capability in the cache key: promotion
            # and demotion never inherit a cached broader credential.
            key = email
            if key in self.private:
                credential = self.private[key].store.credential
                if credential.write != (tier != "reader"):
                    credential.write = tier != "reader"
                    credential.value = None
                return self.private[key]
            credential = Credential(email, "private", tier != "reader")
            await asyncio.to_thread(credential)
            uid = credential.value["uid"]
            # The uid is from the provisioner's lease for this principal, not from the request.
            # nosemgrep: project.python.path-segment-unchecked
            registry = Registry(settings.data_dir / "private" / uid)
            store = VectorStore(
                collection=credential.value["collection"], token_provider=credential
            )
            store.credential = credential
            pipeline = IngestPipeline(
                self.parser, self.embedder, store, registry, capacity=self.capacity
            )
            await pipeline.start()
            workspace = Workspace(registry, store, pipeline)
            self.private[key] = workspace
            return workspace

    async def stop(self):
        for workspace in self.private.values():
            await workspace.pipeline.stop()
            workspace.store.client.close()
            workspace.registry._conn.close()
