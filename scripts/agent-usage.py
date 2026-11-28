"""How the agent uses its tools, from Loki: concurrent batches and fetches per search.
Run inside Loki's network: docker run --rm --network container:loki -v $PWD/scripts/agent-usage.py:/q.py:ro python:3.12-slim python /q.py
Baseline 2026-10-26..31: 97 messages with tool calls, 575 concurrent batches, 0.6 fetches per
search (112 after 187). Compare after the search-preview change (docs/goals.md)."""

import json, re, collections, time, urllib.parse, urllib.request

end = int(time.time() * 1e9)
start = end - 7 * 86400 * 10**9


def query(q):
    out = []
    cursor = start
    while True:
        url = "http://loki:3100/loki/api/v1/query_range?" + urllib.parse.urlencode(
            {"query": q, "start": cursor, "end": end, "limit": 5000, "direction": "forward"}
        )
        # Literal http://loki:3100 base; only the urlencoded query string varies.
        data = json.load(urllib.request.urlopen(url, timeout=60))["data"]["result"]  # noqa: S310
        rows = sorted((int(ts), line) for s in data for ts, line in s["values"])
        out += rows
        if len(rows) < 5000:
            return out
        cursor = rows[-1][0] + 1


calls = collections.defaultdict(list)
for _ts, line in query('{container="discord-bot"} |= "tool rid=" |= "name="'):
    m = re.search(r"tool rid=(\w+) email=\S+ name=(\w+)", line)
    if m:
        calls[m.group(1)].append(m.group(2))
batches = len(query('{container="discord-bot"} |= "mode=concurrent"'))
searched = [r for r, c in calls.items() if "web_search" in c]
s = sum(calls[r].count("web_search") for r in searched)
f = sum(calls[r].count("web_fetch") for r in searched)
first = min((ts for ts, _ in query('{container="discord-bot"} |= "answered rid="')), default=None)
print("window from", time.strftime("%Y-%m-%d %H:%M", time.gmtime(first / 1e9)) if first else None)
print("messages with tool calls", len(calls), "tool calls", sum(len(c) for c in calls.values()))
print("concurrent batches", batches)
print(
    "messages that searched",
    len(searched),
    "searches",
    s,
    "fetches",
    f,
    "fetches per search",
    round(f / s, 2) if s else None,
)
