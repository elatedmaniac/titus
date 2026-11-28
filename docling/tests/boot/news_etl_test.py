"""Phase 1 news invariants: clean indexing input and replayable raw evidence."""

from _check import expect, summary  # noqa: E402

import hashlib
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

from app import extract, fetch
from app.registry import Registry


def main() -> int:
    article_body = (
        "<article><h1>Quarterly security update</h1>"
        "<p>The observed change was -12.5% for $MSFT; attribution remains provisional.</p>"
        "<table><tr><th>Metric</th><th>Value</th></tr><tr><td>Loss</td><td>$4.2M</td></tr></table>"
        + "<p>Preserved evidence and qualification. </p>" * 20
        + "</article>"
    )
    first = f"<html><body><nav>old chrome</nav>{article_body}</body></html>".encode()
    second = f"<html><body><nav>new chrome</nav>{article_body}</body></html>".encode()
    one = extract.article(first, "https://publisher.example/story")
    two = extract.article(second, "https://publisher.example/story")
    expect(one and two)
    expect(one.markdown == two.markdown)
    expect("-12.5%" in one.markdown and "$4.2M" in one.markdown)
    expect("Metric" in one.markdown and "Value" in one.markdown)
    expect(extract.ARTICLE_TRANSFORM_VERSION.startswith("trafilatura-2.0.0-"))
    with httpx.Client() as client:
        request = fetch._pinned_request(
            client,
            "https://publisher.example/feed.xml",
            "203.0.113.10",
            headers={"If-None-Match": '"revision-1"'},
        )
        expect(request.headers["If-None-Match"] == '"revision-1"')
        expect(request.headers["Host"] == "publisher.example")

    with patch.dict(sys.modules, {"trafilatura": None}):
        try:
            extract.article(first, "https://publisher.example/story")
        except extract.ExtractorUnavailable:
            pass
        else:
            raise AssertionError("missing extractor opened the article gate")

    with tempfile.TemporaryDirectory() as directory:
        registry = Registry(root=Path(directory))
        clean_id = hashlib.sha256(one.markdown.encode()).hexdigest()
        registry.save_evidence(clean_id, "story.html", first, {"fetched_at": "one"})
        registry.save_evidence(clean_id, "story.html", second, {"fetched_at": "two"})
        manifests = list((Path(directory) / "evidence" / clean_id).glob("*.json"))
        expect(len(manifests) == 2)

        registry.upsert_document("old", filename="old.md", metadata={"article_id": "source:item"})
        registry.upsert_document("new", filename="new.md", metadata={"article_id": "source:item"})
        expect(registry.active_article_revisions("source:item", "new") == ["old"])
        registry.mark_superseded("old", "new")
        expect(registry.get_document("old")["metadata"]["record_state"] == "superseded")
        raw_hash = registry.quarantine(
            source="https://publisher.example/paywall",
            reason="paywall",
            filename="paywall.html",
            data=b"subscribe to continue",
            metadata={"fetched_at": "now"},
        )
        row = registry._conn.execute(
            "SELECT reason FROM quarantines WHERE raw_sha256=?", (raw_hash,)
        ).fetchone()
        expect(row[0] == "paywall")
        registry.remember_request("feed:source:item:attempt", "job-1", "new")
        registry.remember_request("feed:source:item:attempt", "job-2", "other")
        expect(
            registry.request_result("feed:source:item:attempt")
            == {
                "job_id": "job-1",
                "doc_id": "new",
            }
        )

    raise SystemExit(summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
