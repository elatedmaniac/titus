"""The wiki built from the tracked docs: one page per doc, and every link leaves the page whole.

Builds the wiki from this checkout into a temporary directory with scripts/wiki.py. Standard
library only; needs git.
"""

import importlib.util
from pathlib import Path
import re
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REPO = "example/titus"
WIKI = f"https://github.com/{REPO}/wiki"
spec = importlib.util.spec_from_file_location("wiki", ROOT / "scripts/wiki.py")
wiki = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wiki)
TARGET = re.compile(r"\]\(([^)\s]+)\)")


class NameTests(unittest.TestCase):
    def test_a_page_is_named_after_its_path(self):
        for rel, name in (
            ("README.md", "Home"),
            ("TESTS.md", "TESTS"),
            ("docs/goals.md", "goals"),
            ("docs/INDEX.md", "INDEX"),
            ("docs/legacy-data-broker/README.md", "legacy-data-broker"),
            (
                "docs/legacy-data-broker/mcp-portal-proposal.md",
                "legacy-data-broker-mcp-portal-proposal",
            ),
            ("congress/README.md", "congress"),
            ("security/joern/README.md", "security-joern"),
            ("vscode-extension/docs/keys-api.md", "vscode-extension-keys-api"),
        ):
            self.assertEqual(wiki.page_name(rel), name)

    def test_two_docs_with_one_name_are_refused(self):
        with self.assertRaises(SystemExit):
            wiki.names(["docs/goals.md", "goals/README.md"])


class LinkTests(unittest.TestCase):
    pages = {"docs/goals.md": "goals", "docs/SYSTEM.md": "SYSTEM", "README.md": "Home"}

    def rewritten(self, text, rel="docs/goals.md"):
        return wiki.rewrite(text, rel, self.pages, REPO)

    def test_a_link_to_a_doc_becomes_a_link_to_its_page(self):
        self.assertEqual(self.rewritten("[s](SYSTEM.md)"), f"[s]({WIKI}/SYSTEM)")
        self.assertEqual(self.rewritten("[s](SYSTEM.md#auth)"), f"[s]({WIKI}/SYSTEM#auth)")
        self.assertEqual(self.rewritten("[r](../README.md)"), f"[r]({WIKI})")
        self.assertEqual(self.rewritten("[g](docs/goals.md)", "README.md"), f"[g]({WIKI}/goals)")

    def test_a_link_to_code_goes_to_the_repository(self):
        blob = f"https://github.com/{REPO}/blob/main"
        self.assertEqual(self.rewritten("[l](../LICENSE)"), f"[l]({blob}/LICENSE)")
        self.assertEqual(
            self.rewritten("[d](../scripts)"), f"[d](https://github.com/{REPO}/tree/main/scripts)"
        )
        self.assertEqual(
            self.rewritten("[![b](https://img.example/b.svg)](docs/SYSTEM.md)", "README.md"),
            f"[![b](https://img.example/b.svg)]({WIKI}/SYSTEM)",
        )

    def test_other_targets_are_left_alone(self):
        for text in (
            "[a](#the-flow)",
            "[e](https://example.com/x.md)",
            "[m](mailto:someone@example.com)",
            "[n](no-such-file.md)",
            "`docs/goals.md`",
            "```sh\ncat [x](SYSTEM.md)\n```",
            "```mermaid\nflowchart LR\n  A[a](SYSTEM.md)\n```",
        ):
            self.assertEqual(self.rewritten(text), text)


class BuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name)
        cls.pages = wiki.build(cls.out, REPO)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_tracked_doc_has_a_page(self):
        self.assertIn("README.md", self.pages)
        self.assertIn("docs/INDEX.md", self.pages)
        self.assertGreater(len(self.pages), 40)
        for rel, name in self.pages.items():
            self.assertTrue((self.out / f"{name}.md").is_file(), rel)
        for extra in ("_Sidebar.md", "_Footer.md", "Home.md"):
            self.assertTrue((self.out / extra).is_file(), extra)

    def test_no_page_links_to_a_file_beside_it(self):
        # A wiki page has no neighbours on disk: a relative target that named a repository
        # file would be a dead link. Unresolvable targets are docs-index.py's to refuse.
        for page in self.out.glob("*.md"):
            body = wiki.FENCE.sub("", page.read_text())
            for target in TARGET.findall(body):
                if re.match(r"[a-z]+:|#", target):
                    continue
                self.assertFalse((ROOT / target.split("#")[0]).exists(), f"{page.name}: {target}")

    def test_the_sidebar_lists_every_page(self):
        sidebar = (self.out / "_Sidebar.md").read_text()
        for rel, name in self.pages.items():
            url = WIKI if name == "Home" else f"{WIKI}/{name}"
            self.assertIn(f"]({url})", sidebar, rel)

    def test_a_second_build_removes_a_page_whose_doc_is_gone(self):
        stale = self.out / "removed-doc.md"
        stale.write_text("old\n")
        (self.out / ".git").mkdir(exist_ok=True)
        wiki.build(self.out, REPO)
        self.assertFalse(stale.exists())
        self.assertTrue((self.out / ".git").is_dir())


if __name__ == "__main__":
    unittest.main()
