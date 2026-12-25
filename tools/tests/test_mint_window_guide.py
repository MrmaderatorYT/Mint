"""Tests for the pages about the windows, which repeat the help of the app."""

from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import mint_window_guide as guide  # noqa: E402


class WindowGuideTest(unittest.TestCase):
    def test_pages_repeat_the_help_of_the_app(self):
        for folder in guide.PAGES:
            name, text = guide.page(folder)
            self.assertEqual((ROOT / "docs/user" / name).read_text(encoding="utf-8"), text,
                             "run python3 tools/mint_window_guide.py")

    def test_pages_have_the_windows_of_the_app_in_its_order(self):
        source = (ROOT / "app/src/main/java/com/ccs/mint/ui/WorkspaceHelp.java").read_text(encoding="utf-8")
        groups = re.search(r"GHIDRA_GROUPS = \{\s*\{[^}]*\},\s*\{([^}]*)\}", source)[1]
        self.assertEqual(guide.WINDOWS, tuple(int(number) for number in groups.split(",")))
        topics = re.search(r"WINDOW_TOPICS = \{([^}]*)\}", source)[1]
        self.assertEqual(set(guide.WINDOWS), {int(number) for number in topics.split(",")})

    def test_text_becomes_markdown(self):
        self.assertEqual("**What**\n\nOne line:\n\n- an entry\n- another one\n\nThe end.",
                         guide.spaced(guide.body("# What\nOne line:\n• an entry\n• another one\n\nThe end.")))

    def test_markdown_does_not_take_names_for_its_own(self):
        self.assertEqual("sub_1080 and \\_start, \\<name> \\[4\\]", guide.markdown("sub_1080 and _start, <name> [4]"))

    def test_text_of_a_resource(self):
        self.assertEqual('Two\n"lines"', guide.unescape('"Two\\n\\"lines\\""'))
        self.assertEqual("program's", guide.unescape("program\\'s"))

    def test_anchor_is_that_of_github(self):
        self.assertEqual("intermediate-code-ir-between-instructions-and-c",
                         guide.anchor("Intermediate Code (IR): between instructions and C"))


if __name__ == "__main__":
    unittest.main()
