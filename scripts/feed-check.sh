#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "usage: bash scripts/feed-check.sh KEY NAME FEED_URL [true|false]" >&2
  exit 2
fi

feed_key=$1
feed_name=$2
feed_url=$3
auto_ingest=${4:-false}
if [[ ! $auto_ingest =~ ^(true|false)$ ]]; then
  echo "auto_ingest must be true or false" >&2
  exit 2
fi

result_file=$(mktemp)
trap 'rm -f "$result_file"' EXIT

docker exec -e FEED_CHECK_URL="$feed_url" -i discord-bot python - <<'PY' >"$result_file"
import os

import httpx

from app.feeds import Source, _UA, _parse_feed, canonical_link

url = os.environ["FEED_CHECK_URL"]
source = Source("candidate", "Candidate", url)
response = httpx.get(url, headers=_UA, follow_redirects=True, timeout=45)
response.raise_for_status()
items = _parse_feed(response.content, source)
if not items:
    raise SystemExit("feed parsed but contained no usable titled links")
print(f"feed: {response.status_code}, {len(response.content)} bytes, {len(items)} items")
print(f"newest: {items[0]['title']}")
# Machine-readable final line for the Docling check below.
print(canonical_link(items[0]["link"]))
PY

sed '$d' "$result_file"
article_url=$(tail -n 1 "$result_file")

docker exec -e FEED_CHECK_ARTICLE="$article_url" -i docling-ingest python - <<'PY'
import asyncio
import os

from app.extract import article
from app.fetch import fetch_document


async def main():
    url = os.environ["FEED_CHECK_ARTICLE"]
    body, _filename, _content_type = await fetch_document(url)
    extracted = article(body, url=url)
    if extracted is None:
        raise SystemExit("linked page failed Docling's article admission gate")
    print(
        f"article: {len(body)} bytes, {len(extracted.text)} extracted characters, "
        f"published={extracted.date or 'unknown'}"
    )


asyncio.run(main())
PY

echo "admit in Discord:"
printf '/feed_add key:%s name:%q url:%s kind:rss auto_ingest:%s\n' \
  "$feed_key" "$feed_name" "$feed_url" "$auto_ingest"
