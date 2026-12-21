import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_links  # noqa: E402


class CheckLinksTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.docs = self.root / "docs"
        self.docs.mkdir()
        (self.root / "target.md").write_text("# Real heading\n", encoding="utf-8")

    def run_check(self):
        return check_links.check(self.docs, self.root)

    def test_resolving_relative_link_and_anchor_pass(self):
        (self.docs / "page.md").write_text(
            "[root](../target.md#real-heading) [sibling](sibling.md) [self](#own-heading)\n"
            "\n## Own heading\n",
            encoding="utf-8",
        )
        (self.docs / "sibling.md").write_text("# Sibling\n", encoding="utf-8")
        checked, external, problems = self.run_check()
        self.assertEqual(problems, [])
        self.assertEqual(checked, 3)
        self.assertEqual(external, 0)

    def test_missing_path_and_anchor_are_reported(self):
        (self.docs / "page.md").write_text(
            "[gone](nope.md) [anchor](../target.md#absent) [self](#absent)\n", encoding="utf-8"
        )
        checked, _, problems = self.run_check()
        self.assertEqual(checked, 2)
        self.assertEqual(len(problems), 3)
        self.assertTrue(problems[0].startswith("docs/page.md:1: missing nope.md"))
        self.assertIn("missing anchor #absent in target.md", problems[1])
        self.assertIn("missing anchor #absent in docs/page.md", problems[2])

    def test_external_and_fenced_links_are_skipped(self):
        (self.docs / "page.md").write_text(
            "[web](https://example.invalid/x)\n\n```text\n[fenced](absent.md)\n```\n",
            encoding="utf-8",
        )
        checked, external, problems = self.run_check()
        self.assertEqual((checked, external, problems), (0, 1, []))

    def test_cli_exit_status_follows_problems(self):
        (self.docs / "page.md").write_text("[ok](../target.md)\n", encoding="utf-8")
        self.assertEqual(check_links.main(["--docs", str(self.docs), "--root", str(self.root), "--quiet"]), 0)
        (self.docs / "page.md").write_text("[bad](absent.md)\n", encoding="utf-8")
        self.assertEqual(check_links.main(["--docs", str(self.docs), "--root", str(self.root), "--quiet"]), 1)


if __name__ == "__main__":
    unittest.main()
