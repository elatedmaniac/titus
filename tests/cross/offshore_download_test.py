"""offshore-leaks/crossmatch.py downloads a file whose URL comes out of GLEIF's API response:
only https on GLEIF's domain is fetched, a redirect elsewhere is refused before the body is
kept, and a body over the limit is dropped. No network: `urlopen` is replaced."""

import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("crossmatch", ROOT / "offshore-leaks/crossmatch.py")
assert spec and spec.loader
crossmatch = importlib.util.module_from_spec(spec)
sys.modules["crossmatch"] = crossmatch
spec.loader.exec_module(crossmatch)

GOOD = "https://goldencopy.gleif.org/storage/golden-copy-files/lei2.csv.zip"


class Response(io.BytesIO):
    def __init__(self, body: bytes, url: str):
        super().__init__(body)
        self.url = url


class Download(unittest.TestCase):
    def test_only_https_on_gleif(self):
        self.assertEqual(crossmatch._gleif_url(GOOD), GOOD)
        self.assertEqual(crossmatch._gleif_url("https://GLEIF.org/x"), "https://GLEIF.org/x")
        for bad in (
            "http://goldencopy.gleif.org/x",
            "file:///etc/passwd",
            "ftp://goldencopy.gleif.org/x",
            "https://gleif.org.evil.example/x",
            "https://evilgleif.org/x",
            "https://goldencopy.gleif.org@evil.example/x",
            "https://169.254.169.254/latest/meta-data",
            "//goldencopy.gleif.org/x",
            "",
        ):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                crossmatch._gleif_url(bad)

    def fetch(self, body: bytes, final: str, limit: int = 1 << 20) -> tuple[Path, list[str]]:
        opened: list[str] = []

        def urlopen(req, timeout=None):
            opened.append(req.full_url)
            return Response(body, final)

        dest = Path(self.enterContext(tempfile.TemporaryDirectory())) / "gleif.zip"
        with patch.object(crossmatch.urllib.request, "urlopen", urlopen):
            try:
                crossmatch._download(GOOD, dest, limit)
            finally:
                self.left = sorted(p.name for p in dest.parent.iterdir())
        return dest, opened

    def test_a_good_download_is_kept(self):
        dest, opened = self.fetch(b"zip", GOOD)
        self.assertEqual((dest.read_bytes(), opened, self.left), (b"zip", [GOOD], ["gleif.zip"]))

    def test_a_refused_url_is_never_opened(self):
        with patch.object(crossmatch.urllib.request, "urlopen") as urlopen:
            with self.assertRaises(ValueError):
                crossmatch._download("https://evil.example/x", Path("/nonexistent/x"))
            urlopen.assert_not_called()

    def test_a_redirect_off_the_domain_keeps_nothing(self):
        with self.assertRaises(ValueError):
            self.fetch(b"zip", "https://evil.example/lei2.csv.zip")
        self.assertNotIn("gleif.zip", self.left)

    def test_a_body_over_the_limit_keeps_nothing(self):
        with self.assertRaises(ValueError):
            self.fetch(b"x" * 2049, GOOD, limit=2048)
        self.assertEqual(self.left, [])


if __name__ == "__main__":
    unittest.main()
