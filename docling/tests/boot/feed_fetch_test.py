"""Conditional feed responses must not be treated as navigation redirects."""

import unittest
from unittest.mock import patch

import httpx

from app import fetch


class FeedFetchTests(unittest.IsolatedAsyncioTestCase):
    async def test_unchanged_feed_preserves_validators(self):
        def respond(request):
            self.assertEqual(request.headers["if-none-match"], '"revision"')
            return httpx.Response(304, headers={"ETag": '"revision"'})

        client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
        with (
            patch.object(fetch.httpx, "AsyncClient", return_value=client),
            patch.object(fetch, "_checked_addresses", return_value=["93.184.216.34"]),
        ):
            result = await fetch.fetch_url(
                "https://example.org/feed", etag='"revision"', last_modified="yesterday"
            )
        self.assertEqual(result.status_code, 304)
        self.assertEqual(result.body, b"")
        self.assertEqual(result.etag, '"revision"')
        self.assertEqual(result.last_modified, "yesterday")

    async def test_redirect_without_destination_is_rejected(self):
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(302))
        )
        with (
            patch.object(fetch.httpx, "AsyncClient", return_value=client),
            patch.object(fetch, "_checked_addresses", return_value=["93.184.216.34"]),
            self.assertRaisesRegex(fetch.UnsafeURLError, "Location"),
        ):
            await fetch.fetch_url("https://example.org/feed")


if __name__ == "__main__":
    result = unittest.TextTestRunner().run(
        unittest.defaultTestLoader.loadTestsFromTestCase(FeedFetchTests)
    )
    failed = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failed} passed, {failed} failed")
    raise SystemExit(bool(failed))
