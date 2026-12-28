"""Cross-tool comparisons require identical inputs and actual machine addresses."""
import unittest
from quality.corpus.ghidra.compare import check_log, measure, summarize


class Compare(unittest.TestCase):
    def setUp(self):
        self.sample = dict(source="a.c", profile="elf64-a64-le", entry="0x10",
                           instructions=3, binary_sha256="1" * 64, decompile="partial")
        common = dict(index=0, address=16, binary_sha256="1" * 64,
                      functions=5, starts=[16, 20, 24], edges=[[16, 24]], calls=[64])
        self.mint = dict(common, source="a.c", profile="elf64-a64-le", decompile="partial",
                         listing_only_edges=[], indirect_edges=[])
        self.ghidra = dict(common, found=True, decompiled=True)

    def row(self, **changes):
        return measure(0, self.sample, self.mint, dict(self.ghidra, **changes))

    def test_same_transfers_despite_different_names_and_symbol_counts(self):
        row = self.row(name="FUN_10", functions=7)
        self.assertEqual(row["functions"], [5, 7])
        stats = summarize([row])
        self.assertEqual(stats["identical_structure"], 1)
        self.assertEqual(stats["mint_status"], {"partial": 1})

    def test_equal_counts_can_hide_different_targets(self):
        change = self.row(edges=[[16, 20]], calls=[72])
        self.assertEqual(change["differences"]["edges"]["mint_only"], [(16, 24)])
        self.assertEqual(change["differences"]["calls"]["ghidra_only"], [72])
        self.assertEqual(summarize([change])["identical_structure"], 0)

    def test_not_found_is_never_equal_to_an_empty_reference(self):
        row = self.row(found=False, decompiled=False)
        self.assertEqual(summarize([row])["ghidra_found"], 0)
        self.assertEqual(summarize([row])["programs_with_differences"], 1)

    def test_input_identity_and_address_are_mandatory(self):
        for field, value in (("binary_sha256", "2" * 64), ("index", 1), ("address", 20)):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.row(**{field: value})

    def test_listing_does_not_mask_a_missing_cfg_edge(self):
        self.mint.update(edges=[], listing_only_edges=[[16, 24]])
        row = self.row()
        self.assertIn("edges", row["differences"])
        self.assertEqual(row["listing_only_edges"], [[16, 24]])

    def test_script_output_alone_cannot_hide_incomplete_analysis(self):
        text = ("INFO  IMPORTING: file:///input/q0001.elf\n"
                "ERROR  DW_OP_fbreg (DWARFImportSummary)\n"
                "INFO  REPORT: Post-analysis succeeded for file: file:///input/q0001.elf\n")
        with self.assertRaisesRegex(RuntimeError, "incomplete Ghidra"):
            check_log(text, [1])
        text += "INFO  REPORT: Analysis succeeded for file: file:///input/q0001.elf\n"
        self.assertEqual(check_log(text, [1]), {1})


if __name__ == "__main__":
    unittest.main()
