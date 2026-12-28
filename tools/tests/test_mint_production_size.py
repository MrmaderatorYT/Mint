"""QA-04. A corpus needs measured, distinct source programs on every profile."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "quality/corpus"))
import production_size as size
import programs


class ProductionSize(unittest.TestCase):
    def setUp(self):
        self.report = size.read(size.EVIDENCE)
        self.rows = self.report["rows"]

    def test_real_measurements_count_overlaps_once(self):
        summary = size.audit(self.report)
        self.assertEqual(summary["programs"], len({r["source_sha256"] for r in self.rows}))
        self.assertGreaterEqual(summary["programs"], 200)
        self.assertEqual(summary["checks"], sum(summary["profiles"].values()))
        self.assertGreater(summary["checks"], summary["programs"])

    def test_no_credit_for_missing_duplicated_or_relabelled_inputs(self):
        for change in ("missing", "duplicate", "swapped", "reused"):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                report = copy.deepcopy(self.report)
                rows = report["rows"]
                if change == "missing":
                    rows.pop()
                elif change == "duplicate":
                    rows.append(rows[0])
                elif change == "swapped":
                    rows[0]["source_sha256"] = rows[2]["source_sha256"]
                else:
                    rows[0]["binary_sha256"] = rows[1]["binary_sha256"]
                size.audit(report)

    def test_renaming_a_source_does_not_create_a_program(self):
        read = size.read

        def rename(path):
            spec = read(path)
            if path.name == "programs.json":
                spec["programs"].append(dict(spec["programs"][0], source="copies/other.c"))
            return spec

        with patch.object(size, "read", rename), self.assertRaisesRegex(RuntimeError, "duplicate"):
            size.inventory()

    def test_explicit_quotas_cannot_be_met_by_extra_variants(self):
        # Keep the measurement set consistent with an undersized declaration.
        for profile, limit in (("elf64-x64", 59), ("raw-x64", 9), (None, 199)):
            with self.subTest(profile=profile):
                expected, profiles = size.inventory()
                names = {r["source"] for r in self.rows if not profile or r["profile"] == profile}
                keep = sorted(names)[:limit]
                rows = [r for r in self.rows if r["source"] in keep or
                        (profile and r["profile"] != profile)]
                reduced = {(r["source"], r["profile"]): expected[r["source"], r["profile"]] for r in rows}
                with self.assertRaisesRegex(RuntimeError, "below quota|distinct programs"):
                    size.quotas(reduced, profiles, rows)

    def test_no_silent_partial_or_skipped_result(self):
        row = next(r for r in self.rows if r["decompile"] == "partial")
        for field, value in (("reason", ""), ("status", "skipped"), ("unmodelled", 1),
                             ("decompile", "budget-exhausted")):
            with self.subTest(field=field), patch.dict(row, {field: value}), self.assertRaises(RuntimeError):
                size.audit(self.report)

    def test_stale_report_or_missing_raw_recipe(self):
        with patch.dict(self.report["manifests"], {"programs.json": "0" * 64}), self.assertRaises(RuntimeError):
            size.audit(self.report)
        self.report["portable_targets"].pop("raw-x64")
        with self.assertRaisesRegex(RuntimeError, "missing build recipes"):
            size.audit(self.report)

    def test_archive_digest_checked_before_unpacking(self):
        with tempfile.TemporaryDirectory() as work:
            archive = Path(work) / "bad.tar.gz"
            archive.write_bytes(b"not an archive")
            with self.assertRaisesRegex(RuntimeError, "archive checksum mismatch"):
                programs.read_sources(size.read(size.CORPUS / "programs.json"), archive, Path(work))

    def test_new_header_over_stale_engine_is_rejected(self):
        with tempfile.TemporaryDirectory() as work, patch.object(size, "engine_identity", return_value="a" * 64):
            mint = Path(work) / "mint_headless"
            header = mint.parent / "generated/mint_analysis_engine_id.h"
            header.parent.mkdir()
            header.write_text('#define MINT_ANALYSIS_ENGINE_ID "' + ("a" * 64) + '"')
            engine = mint.with_name("libmint_engine.dylib")
            engine.write_bytes(b"b" * 64)
            with self.assertRaisesRegex(RuntimeError, "rebuild Mint"):
                size.engine_id(mint)
            engine.write_bytes(b"a" * 64)
            self.assertEqual(size.engine_id(mint), "a" * 64)

    def test_cfg_boundaries_use_independent_instruction_addresses(self):
        disassembly = "  10: 55 pushq %rbp\n  11: 48 89 e5 movq %rsp, %rbp\n  14: c3 retq"
        programs.check_boundaries(disassembly, "0 16 20 1\n1 20 21", 16, 5, 3)
        for cfg in ("0 16 19 1\n1 19 21", "0 16 17 1\n1 20 21", "0 16 20"):
            with self.subTest(cfg=cfg), self.assertRaises(RuntimeError):
                programs.check_boundaries(disassembly, cfg, 16, 5, 3)


if __name__ == "__main__":
    unittest.main()
