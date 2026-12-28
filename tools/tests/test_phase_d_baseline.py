import csv
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class PhaseDBaseline(unittest.TestCase):
    def test_protocol_and_pinned_corpus(self):
        manifest = json.loads((ROOT / "quality/performance/phase-d.json").read_text())
        protocol = manifest["protocol"]
        self.assertEqual([protocol[k] for k in ("minimum_samples_per_case", "soak_minutes",
                         "ui_p95_ms", "cancel_p95_ms", "cancel_max_ms")], [20, 120, 100, 2000, 5000])
        for profile, goals in (("ordinary", [10, 100000, 15000, 3000, 3000, 25]),
                               ("large", [50, 1000000, 120000, 10000, 10000, 25])):
            values = manifest["profiles"][profile]
            self.assertEqual([values[k] for k in ("max_mib", "instructions", "import_ms",
                             "first_decompile_ms", "warm_ms", "max_pss_percent")], goals)
        self.assertEqual(manifest["profiles"]["stress"]["max_mib"], 200)
        baselines = [(ROOT / item["baseline"]).read_text() for item in manifest["devices"].values()]
        self.assertEqual({item["profile"] for item in manifest["fixtures"]}, set(manifest["profiles"]))
        self.assertEqual(len({item["sha256"] for item in manifest["fixtures"]}), 5)
        for item in manifest["fixtures"]:
            self.assertTrue((ROOT / item["origin"]).is_file())
            self.assertTrue(any(item["sha256"] in line and f'{item["bytes"]:,}' in line
                                and "0x" + item["entry"] in line
                                for report in baselines for line in report.splitlines()))
            device = manifest["profiles"][item["profile"]]["device"]
            self.assertTrue(manifest["devices"][device]["build"])

    def test_report_matches_observations(self):
        data = ROOT / "quality/roadmap/evidence/PERF-02"
        with (data / "tablet.csv").open() as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual([int(row["sample"]) for row in rows], list(range(1, 21)))
        report = (data / "report.md").read_text()
        for field in ("cold_ns", "first_decompile_ns", "warm_ns", "cancel_ui_ns", "cancel_idle_ns"):
            values = sorted(int(row[field]) for row in rows)
            self.assertGreater(values[0], 0)
            self.assertIn(f"| {values[18] / 1e6:.2f} | {values[-1] / 1e6:.2f} |", report)
