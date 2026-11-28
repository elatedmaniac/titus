"""report_publish's release step: a hashed bundle on disk, a PDF that fetches nothing."""

from _check import run_unittest  # noqa: E402

import io
import json
import tempfile
import unittest

from PIL import Image

from app import reports


def png(color=(200, 30, 30)):
    buf = io.BytesIO()
    Image.new("RGB", (120, 80), color).save(buf, format="PNG")
    return buf.getvalue()


BODY = (
    "## Findings\n\nKalshi lobbied **$800K** in 2026 Q3 ([LDA](https://lda.senate.gov/api/)).\n\n"
    "| Entity | Spend |\n|---|---|\n| Kalshi | $800,000 |\n| OpenAI | $1,530,000 |\n\n"
    "Unicode survives: 294–134, “quotes”, → and €.\n\n"
    '<img src="http://127.0.0.1:1/x.png"> <script>alert(1)</script>\n\n'
    "## Limits\n\nSenate positions are not in the record. "
    + "The itemized receipts are one page of the FEC's schedule A, not its totals. " * 4
    + "\n"
)


class Reports(unittest.TestCase):
    def test_publish_writes_a_hashed_bundle_the_milestone_gate_can_see(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(reports.published("TKT-0020", tmp), [])
            bundle = reports.publish(
                "TKT-0020",
                "  AI lobbying:  money & votes  ",
                BODY,
                [("chart-1.png", png()), ("chart-2.png", png((20, 90, 200)))],
                "entity,spend\nKalshi,800000\n",
                root=tmp,
                url_base="https://example.test/artifacts/",
            )
            self.assertEqual(bundle.title, "AI lobbying: money & votes")
            self.assertTrue(bundle.path.name.endswith("-ai-lobbying-money-votes"), bundle.path)
            self.assertEqual(
                bundle.url, f"https://example.test/artifacts/reports/TKT-0020/{bundle.path.name}/"
            )
            names = sorted(p.name for p in bundle.path.iterdir())
            self.assertEqual(
                names,
                [
                    "chart-1.png",
                    "chart-2.png",
                    "data.csv",
                    "manifest.json",
                    "report.md",
                    "report.pdf",
                ],
            )
            self.assertTrue(bundle.pdf.startswith(b"%PDF"))
            self.assertEqual((bundle.path / "report.pdf").read_bytes(), bundle.pdf)
            manifest = json.loads((bundle.path / "manifest.json").read_text())
            self.assertEqual(manifest["sha256"], bundle.sha256)
            self.assertEqual(set(manifest["files"]), set(names) - {"manifest.json"})
            self.assertEqual(len(bundle.sha256), 64)
            # The gate reads the manifests back, oldest first.
            found = reports.published("TKT-0020", tmp)
            self.assertEqual([m["title"] for m in found], ["AI lobbying: money & votes"])
            self.assertEqual(reports.published("TKT-0021", tmp), [])
            self.assertEqual(reports.published("../etc", tmp), [])
            with self.assertRaises(ValueError):
                reports.publish("../etc", "t", BODY, [], root=tmp)

    def test_the_models_html_is_text_and_charts_come_from_bytes(self):
        html = reports.to_html(BODY)
        self.assertIn("<table>", html)
        self.assertIn("<strong>$800K</strong>", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("<script", html)
        self.assertIn("&lt;img src=", html)
        # Rendering fetches nothing: the policy is NONE, so a raw <img> would have failed the
        # render; as text it renders, and so do characters outside cp1252.
        pdf = reports.render_pdf(
            "T",
            BODY,
            [("chart-1.png", png())],
            ticket="TKT-0001",
            published_at="now",
            content_sha256="0" * 64,
        )
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(pdf), 2000)
        self.assertEqual(reports.slug("  Hello, World!  "), "hello-world")
        self.assertEqual(reports.slug("///"), "report")


if __name__ == "__main__":
    raise SystemExit(run_unittest(Reports))
