import contextlib
import io
import unittest

from tools import mint_baseline as baseline


def stored(**coverage):
    values = {"functions": 10, "complete": 8, "gotos": 5, **coverage}
    return {"inputs": {"a.elf": "1"}, "coverage": {"a.elf": values}, "cost": {"host a.elf": {"instructions": 1000, "peak_bytes": 1000}}}


class CompareTest(unittest.TestCase):
    def compare(self, current):
        return baseline.compare(stored(), current, {})

    def test_equal_values_have_no_difference(self):
        self.assertEqual(self.compare(stored()), [])

    def test_direction_decides_what_is_worse(self):
        for change, worse in (({"complete": 7}, True), ({"complete": 9}, False), ({"gotos": 6}, True), ({"gotos": 4}, False), ({"functions": 9}, True)):
            found = self.compare(stored(**change))
            self.assertEqual([bad for _, bad in found], [worse], change)

    def test_cost_has_a_tolerance(self):
        current = stored()
        current["cost"] = {"host a.elf": {"instructions": 1049, "peak_bytes": 1149}}
        self.assertEqual(self.compare(current), [])
        current["cost"] = {"host a.elf": {"instructions": 1051, "peak_bytes": 900}}
        self.assertEqual([bad for _, bad in self.compare(current)], [True])

    def test_changed_input_and_missing_input_are_reported(self):
        current = stored()
        current["inputs"] = {"a.elf": "2"}
        self.assertIn("differs", self.compare(current)[0][0])
        current["coverage"] = {}
        self.assertTrue(any(bad and "no longer measured" in text for text, bad in self.compare(current)))

    def test_update_needs_reason_and_reviewer(self):
        for extra in ([], ["--cost", "--reason", "x"], ["--cost", "--reviewed-by", "x"], ["--reason", "x", "--reviewed-by", "x"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                baseline.main(["update", "tool", "cc", "clang", "corpus", *extra])


if __name__ == "__main__":
    unittest.main()
