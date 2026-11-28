import httpx

# ruleid: httpx-follow-redirects
a = httpx.AsyncClient(timeout=5, follow_redirects=True)
# ok: httpx-follow-redirects
b = httpx.AsyncClient(timeout=5, follow_redirects=False)
# ok: httpx-follow-redirects
c = httpx.AsyncClient(timeout=5)


async def f(client, url):
    # ruleid: httpx-follow-redirects
    await client.get(url, follow_redirects=True)
