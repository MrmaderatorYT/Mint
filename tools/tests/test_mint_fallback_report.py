from pathlib import Path
import tempfile
import unittest

from tools import mint_fallback_report as report


def entry(state, *reasons):
    return {"state": state, "entries": [{"state": "partial", "reason": reason} for reason in reasons]}


class FallbackReport(unittest.TestCase):
    def test_reasons_count_once_per_function(self):
        summary = report.summarize([
            entry("complete"),
            entry("partial", "Instruction semantics are unmodeled: foo", "Instruction semantics are unmodeled: foo", "Unresolved indirect transfer"),
            entry("partial", "Instruction semantics are unmodeled: bar", "Instruction semantics are unmodeled: foo"),
        ])
        self.assertEqual(summary["functions"], 3)
        self.assertEqual(summary["states"], {"partial": 2, "complete": 1})
        self.assertEqual(summary["reasons"], {"Instruction semantics are unmodeled": 2, "Unresolved indirect transfer": 1})
        self.assertEqual(summary["unmodelled_instructions"], {"foo": 2, "bar": 1})

    def test_sample_is_spaced_and_bounded(self):
        self.assertEqual(report.spaced(list(range(10)), 5), [0, 2, 4, 6, 8])
        self.assertEqual(report.spaced([1, 2], 0), [1, 2])
        self.assertEqual(report.spaced([1, 2], 9), [1, 2])

    def test_stubs_are_left_out_and_a_lost_report_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory) / "tool"
            tool.write_text("#!/usr/bin/env python3\nimport json, sys\n"
                            "if sys.argv[2] == 'functions':\n"
                            "    print('0x10\\ta\\tsymbol\\tproven\\n0x20\\tb@plt\\tplt-stub\\tproven\\n0x30\\tc\\tunwind\\tproven')\n"
                            "else:\n"
                            "    lines = open(sys.argv[3]).read().splitlines()\n"
                            "    for line in lines[:1 if sys.argv[1] == 'short' else None]:\n"
                            "        print(json.dumps({'state': 'complete', 'entries': []}))\n", encoding="utf-8")
            tool.chmod(0o755)
            measured = report.measure(str(tool), "full", 0, 30)
            self.assertEqual((measured["discovered"], measured["plt_stubs"], measured["functions"]), (2, 1, 2))
            with self.assertRaises(RuntimeError):
                report.measure(str(tool), "short", 0, 30)


if __name__ == "__main__":
    unittest.main()
