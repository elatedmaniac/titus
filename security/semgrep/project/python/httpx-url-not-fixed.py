import httpx

from app.config import settings

ARXIV = "https://export.arxiv.org/api/query"
_api = httpx.AsyncClient(base_url="https://api.example.com")


async def fixed(job_id, url, spec, client, ticket_client, queue, cache):
    # ok: httpx-url-not-fixed
    await _api.get("/healthz")
    # ok: httpx-url-not-fixed
    await _api.get("series", params={"id": job_id})
    # ok: httpx-url-not-fixed
    await _api.get(f"/jobs/{job_id}")
    # ok: httpx-url-not-fixed
    await client.post("https://export.arxiv.org/api/query", json={})
    # ok: httpx-url-not-fixed
    await client.get(f"https://api.example.com/v1/{job_id}")
    # ok: httpx-url-not-fixed
    await client.request("GET", "/work")
    # ok: httpx-url-not-fixed
    await client.post("http://discord-link:8110/internal/credentials", json={})
    # ok: httpx-url-not-fixed
    await client.get(ARXIV, params={"id_list": job_id})
    # ok: httpx-url-not-fixed
    await client.get(f"{ARXIV}/x")
    # ok: httpx-url-not-fixed
    await client.get(f"{settings.model_base_url.rstrip('/')}/models")
    # ok: httpx-url-not-fixed
    await client.get(settings.identity_url)
    # This repo's wrapper, checked where it calls httpx.
    # ok: httpx-url-not-fixed
    await ticket_client.get(url)
    # ok: httpx-url-not-fixed
    cache.get(url)
    # ok: httpx-url-not-fixed
    await queue.get()
    # ok: httpx-url-not-fixed
    await self._queue.put(url)
    # ok: httpx-url-not-fixed
    _index.get(url)
    # ok: httpx-url-not-fixed
    httpx.get(f"https://{settings.cf_access_team_domain}/cdn-cgi/access/get-identity")


async def dynamic(job_id, url, spec, client, host, path):
    # ruleid: httpx-url-not-fixed
    await client.get(url)
    # ruleid: httpx-url-not-fixed
    await client.post(spec.url, json={})
    # ruleid: httpx-url-not-fixed
    await client.get(f"https://{host}/v1/{job_id}")
    # ruleid: httpx-url-not-fixed
    await client.get(f"http://{host}/")
    # ruleid: httpx-url-not-fixed
    await client.request("GET", url)
    # ruleid: httpx-url-not-fixed
    async with client.stream("GET", url) as r:
        pass
    # ruleid: httpx-url-not-fixed
    httpx.get(url)
    # An absolute URL replaces a client's base_url.
    # ruleid: httpx-url-not-fixed
    await _api.get(path)
    # ruleid: httpx-url-not-fixed
    await self._client.post(path, json={})
    # ruleid: httpx-url-not-fixed
    client.get(url)
