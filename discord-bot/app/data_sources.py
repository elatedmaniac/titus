"""Provider adapters over one bounded, pinned streaming transport."""

import asyncio
import base64
from contextlib import asynccontextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
from urllib.parse import quote, urlsplit
import uuid

import httpx
from public_http import _checked_addresses, _pinned_request

from . import data_catalog as catalog, dataset_sdk, source_specs
from .config import settings
from .context import current

SUFFIXES = {".csv", ".tsv", ".parquet", ".json", ".jsonl", ".txt", ".zip", ".gz"}
NE = {
    "countries": "https://naturalearth.s3.amazonaws.com/50m_cultural/ne_50m_admin_0_countries.zip",
    "land": "https://naturalearth.s3.amazonaws.com/50m_physical/ne_50m_land.zip",
}
HOSTS = {
    "nasa": {"data.giss.nasa.gov"},
    "naturalearth": {"naturalearth.s3.amazonaws.com"},
    "geofabrik": {"download.geofabrik.de"},
    "huggingface": {
        "huggingface.co",
        "cdn-lfs.huggingface.co",
        "cdn-lfs.hf.co",
        "cdn-lfs-us-1.hf.co",
        "cas-bridge.xethub.hf.co",
    },
    "kaggle": {"www.kaggle.com", "storage.googleapis.com"},
    "discord": {"cdn.discordapp.com", "media.discordapp.net"},
}
# Declarative sources (sources/*.yaml) bring their own hosts; the checks below are the same.
HOSTS.update({spec.id: set(spec.hosts) for spec in source_specs.load().values()})


def check_url(provider, url):
    u = urlsplit(url)
    if (
        u.scheme != "https"
        or u.hostname not in HOSTS[provider]
        or u.port not in (None, 443)
        or u.username
        or u.password
        or u.fragment
    ):
        raise ValueError("Download destination is outside the provider's approved HTTPS endpoints.")
    if (
        provider == "nasa"
        and url != "https://data.giss.nasa.gov/gistemp/tabledata_v4/GLB.Ts+dSST.csv"
    ):
        raise ValueError("NASA downloads are restricted to the reviewed GISTEMP table.")


@asynccontextmanager
async def response(provider, url, credential=None, *, headers=None, statuses=(200,)):
    """Check EVERY hop; no ambient proxy, cookie sharing or credential forwarding.
    `headers` (a source's own auth header) go only to the origin host, like `credential`;
    `statuses` are the codes the caller handles itself (a 429 it wants to report)."""
    check_url(provider, url)
    origin = urlsplit(url).hostname
    extra = dict(headers or {})
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(30, read=60), trust_env=False, follow_redirects=False
    ) as client:
        for _ in range(6):
            check_url(provider, url)
            addresses = await asyncio.to_thread(_checked_addresses, url)
            headers = {"User-Agent": "strands-agents-data/1.0", "Accept-Encoding": "identity"}
            if credential and urlsplit(url).hostname == origin:
                headers["Authorization"] = credential
            if extra and urlsplit(url).hostname == origin:
                headers.update(extra)
            request = _pinned_request(client, url, addresses[0], headers=headers)
            # build_request can pick up cookies from preceding redirects.
            request.headers.pop("Cookie", None)
            result = await client.send(request, stream=True)
            try:
                if result.is_redirect:
                    location = result.headers.get("location")
                    if not location:
                        raise ValueError("Provider returned an invalid redirect.")
                    url = str(httpx.URL(url).join(location))
                    continue
                if result.status_code not in statuses:
                    # Do not expose signed CDN URLs or upstream response bodies.
                    raise ValueError(f"Provider refused the request (HTTP {result.status_code}).")
                if result.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("Provider ignored the bounded identity transfer encoding.")
                yield result
                return
            finally:
                await result.aclose()
        raise ValueError("Provider exceeded the redirect limit.")


async def metadata(provider, url, credential=None):
    async with asyncio.timeout(45), response(provider, url, credential) as r:
        data = bytearray()
        async for chunk in r.aiter_raw():
            data.extend(chunk)
            if len(data) > 8 * 1024**2:
                raise ValueError("Provider catalog exceeds the metadata limit.")
        return json.loads(data)


def ref_parts(ref):
    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", ref
    ) or any(p in {".", ".."} for p in ref.split("/")):
        raise ValueError("Use a provider dataset reference in owner/name form.")
    return ref


def safe_file(file):
    if not file or len(file) > 300 or "\\" in file or any(ord(c) < 32 for c in file):
        raise ValueError("Invalid dataset filename.")
    if (
        any(p in {"", ".", ".."} for p in file.split("/"))
        or PurePosixPath(file).suffix.lower() not in SUFFIXES
    ):
        raise ValueError(
            "Select an allowed data file; paths and executable formats are restricted."
        )
    return "/".join(quote(p, safe="") for p in file.split("/"))


def credentials(provider):
    # These are lab-owned credentials, not each user's provider account.
    if not catalog.owner(current().google_email):
        return None
    if provider == "huggingface" and settings.hf_token:
        return "Bearer " + settings.hf_token
    if provider == "kaggle" and settings.kaggle_username and settings.kaggle_key:
        return (
            "Basic "
            + base64.b64encode(
                f"{settings.kaggle_username}:{settings.kaggle_key}".encode()
            ).decode()
        )
    return None


@dataclass(frozen=True)
class Plan:
    provider: str
    reference: str
    file: str
    url: str
    revision: str
    policy_version: int
    size: int | None = None
    attribution: str = "Check dataset publisher licence"

    @property
    def summary(self):
        size = (
            f"{self.size:,} bytes"
            if self.size is not None
            else "size unknown; session limits apply"
        )
        return f"{self.provider}: {self.reference}\nFile: {self.file}\nVersion: {self.revision}\nDownload: {size}\n{self.attribution}"


async def search(provider, query):
    catalog.policy(provider)
    if provider == "nasa":
        return [
            "gistemp-global — GISTEMP v4 monthly and annual anomalies, degrees C, 1951-1980 baseline"
        ]
    if provider == "naturalearth":
        return [f"{key} — global 1:50 million geography (public domain)" for key in NE]
    if provider == "geofabrik":
        data = await metadata(provider, "https://download.geofabrik.de/index-v1.json")
        rows = data.get("features", [])
        return [
            f"{r['properties']['id']} — {r['properties']['name']}"
            for r in rows
            if query.casefold()
            in (r["properties"]["id"] + " " + r["properties"]["name"]).casefold()
        ][:15]
    return await dataset_sdk.call(
        dataset_sdk.search_sync, provider, query[:200], credentials(provider)
    )


async def files(provider, reference, revision="main"):
    catalog.policy(provider)
    if provider in {"naturalearth", "geofabrik", "nasa"}:
        plan = await resolve(provider, reference)
        return plan.revision, [{"name": plan.file, "size": plan.size}], False
    if provider not in {"huggingface", "kaggle"}:
        raise ValueError("Unsupported data provider.")
    ref_parts(reference)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", revision):
        raise ValueError("Use a branch, tag or full commit hash as revision.")
    return await dataset_sdk.call(
        dataset_sdk.files_sync, provider, reference, revision, credentials(provider)
    )


async def resolve(provider, reference, file="", revision="main"):
    version = catalog.policy(provider)
    if provider == "nasa":
        if reference != "gistemp-global" or file not in {"", "gistemp-global.csv"}:
            raise ValueError("Use NASA ref=gistemp-global and file=gistemp-global.csv.")
        return Plan(
            provider,
            reference,
            "gistemp-global.csv",
            "https://data.giss.nasa.gov/gistemp/tabledata_v4/GLB.Ts+dSST.csv",
            "GISTEMP v4 publisher snapshot; recorded by SHA-256",
            version,
            attribution="NASA GISS GISTEMP v4; anomalies in C relative to 1951-1980. Cite retrieval date and Lenssen et al. (2024).",
        )
    if provider == "naturalearth":
        if reference not in NE or file not in {"", reference + ".zip"}:
            raise ValueError(
                "Natural Earth reference must be countries or land with its matching archive."
            )
        return Plan(
            provider,
            reference,
            reference + ".zip",
            NE[reference],
            "publisher snapshot; recorded by SHA-256",
            version,
            attribution="Natural Earth — public domain; de facto/disputed boundaries",
        )
    if provider == "geofabrik":
        if file not in {"", "region.zip"}:
            raise ValueError("Geofabrik downloads use the listed region.zip archive.")
        data = await metadata(provider, "https://download.geofabrik.de/index-v1.json")
        row = next(
            (
                r["properties"]
                for r in data.get("features", [])
                if r["properties"]["id"] == reference
            ),
            None,
        )
        if not row or not row.get("urls", {}).get("shp"):
            raise ValueError("No shapefile download for that region; use /data search.")
        url = row["urls"]["shp"]
        check_url(provider, url)
        return Plan(
            provider,
            reference,
            "region.zip",
            url,
            "publisher snapshot; recorded by SHA-256",
            version,
            attribution="© OpenStreetMap contributors / Geofabrik — ODbL",
        )
    resolved, rows, truncated = await files(provider, reference, revision)
    selected = next((r for r in rows if r["name"] == file), None)
    if file and selected is None or provider == "huggingface" and not file:
        names = [r["name"] for r in rows if PurePosixPath(r["name"]).suffix in SUFFIXES][:12]
        raise ValueError("Select a listed file with file: " + ", ".join(names))
    if provider == "huggingface":
        if not re.fullmatch(r"[a-f0-9]{40}", resolved or ""):
            raise ValueError("Provider did not resolve an immutable dataset revision.")
        safe_file(file)
        return Plan(
            provider,
            reference,
            file,
            dataset_sdk.hub_url(reference, file, resolved),
            resolved,
            version,
            selected["size"],
        )
    if not resolved.isdigit() or int(resolved) < 1:
        raise ValueError("Kaggle did not resolve a dataset version.")
    suffix = "/" + safe_file(file) if file else ""
    url = f"https://www.kaggle.com/api/v1/datasets/download/{reference}{suffix}?datasetVersionNumber={resolved}"
    return Plan(
        provider,
        reference,
        file or "dataset.zip",
        url,
        resolved,
        version,
        selected["size"] if selected else None,
    )


async def download(plan, *, approved, progress=None):
    from . import tools

    ctx = current()
    if not approved:
        raise PermissionError("Download approval required.")
    from . import toolauthz

    if not toolauthz.may_invoke(ctx.google_email, "dataset_fetch"):
        raise PermissionError("Dataset acquisition is not authorized.")
    admission = await tools._ds.post(f"/sessions/{ctx.thread_id}/admission")
    if admission.status_code != 200:
        raise PermissionError("Session membership is required before downloading.")
    if catalog.policy(plan.provider) != plan.policy_version:
        raise ValueError("Source policy changed after preview; request a new approval.")
    ident = uuid.uuid4().hex[:16]
    cap = await tools._hard_limit()
    if cap is None:
        raise ValueError("Sandbox limits unavailable; try again when healthy.")
    count, digest = 0, hashlib.sha256()
    async with (
        asyncio.timeout(300),
        response(plan.provider, plan.url, credentials(plan.provider)) as r,
    ):
        length = r.headers.get("content-length")
        declared = int(length) if length and length.isdigit() else None
        if declared is not None and declared > cap:
            raise ValueError("Download exceeds the sandbox upload limit.")
        # Provider filenames are used only to select a permitted suffix.
        filename = tools._filename_of(r, plan.file)
        suffix = PurePosixPath(filename).suffix.lower()
        if suffix not in SUFFIXES:
            raise ValueError("Provider returned an unsupported data format.")
        stored = f"asset-{ident}{suffix}"
        catalog.create_asset(
            ctx.thread_id, ctx.google_email, plan.provider, plan.reference, stored, ident
        )

        async def chunks():
            nonlocal count
            async for chunk in r.aiter_raw():
                count += len(chunk)
                if count > cap:
                    raise ValueError("Download exceeds the sandbox upload limit.")
                digest.update(chunk)
                yield chunk
            if declared is not None and count != declared:
                raise ValueError("Provider transfer was incomplete.")
            if catalog.policy(plan.provider) != plan.policy_version:
                raise ValueError("Source disabled or changed during download.")

        admitted = False
        try:
            path, _ = await tools._stash_stream(stored, chunks(), declared)
            if not path.startswith("/workspace/"):
                raise ValueError(
                    "Sandbox refused staging; membership, quota or file admission changed."
                )
            receipt = {
                "bytes": count,
                "provider": plan.provider,
                "reference": plan.reference,
                "retrieved_at": catalog.now(),
                "source_url": plan.url if plan.provider == "nasa" else None,
                "sha256": digest.hexdigest(),
                "revision": plan.revision,
                "attribution": plan.attribution,
                "path": path,
                "validation": "staged bytes; format parsing occurs in the sandbox",
            }
            catalog.finish(ident, ctx.thread_id, "ready", receipt)
            admitted = True
            # Profiling is fixed code in the authorized worker, after durable admission.
            # A format/selection failure does not invalidate a successful download.
            try:
                profile = await tools.dataset_profile(stored)
            except Exception:  # noqa: BLE001 -- parsing must not undo completed admission
                profile = "Profiling unavailable. Use dataset_profile before analysis."
            return {"id": ident, "filename": stored, **receipt, "profile": str(profile)}
        except BaseException:
            if not admitted:
                catalog.finish(ident, ctx.thread_id, "failed", {"reason": "transfer not completed"})
            raise


async def stage_bytes(provider, reference, filename, data, extra=None):
    """Stage a bounded, already-fetched result (a query API's rows as CSV) as a session
    asset with a receipt: the same admission, policy, limit and catalog steps as a
    download, without the streaming transfer."""
    from . import tools

    ctx = current()
    admission = await tools._ds.post(f"/sessions/{ctx.thread_id}/admission")
    if admission.status_code != 200:
        raise PermissionError("Session membership is required before staging data.")
    catalog.policy(provider)
    suffix = PurePosixPath(filename).suffix.lower()
    if suffix not in SUFFIXES:
        raise ValueError("Unsupported staged format.")
    cap = await tools._hard_limit()
    if cap is not None and len(data) > cap:
        raise ValueError("Result exceeds the sandbox upload limit; narrow the query.")
    ident = uuid.uuid4().hex[:16]
    stored = f"asset-{ident}{suffix}"
    catalog.create_asset(ctx.thread_id, ctx.google_email, provider, reference, stored, ident)

    async def chunks():
        yield data

    try:
        path, _ = await tools._stash_stream(stored, chunks(), len(data))
        if not isinstance(path, str) or not path.startswith("/workspace/"):
            raise ValueError(
                "Sandbox refused staging; membership, quota or file admission changed."
            )
    except BaseException:
        catalog.finish(ident, ctx.thread_id, "failed", {"reason": "staging not completed"})
        raise
    receipt = {
        "bytes": len(data),
        "provider": provider,
        "reference": reference,
        "retrieved_at": catalog.now(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "path": path,
        "validation": "rows as returned by the source; parse in the sandbox",
        **(extra or {}),
    }
    catalog.finish(ident, ctx.thread_id, "ready", receipt)
    return {"id": ident, "filename": stored, **receipt}
