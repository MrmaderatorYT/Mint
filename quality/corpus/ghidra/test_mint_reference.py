"""Static cross-tool reference invariants on small Mint-format samples."""
import unittest
from pathlib import Path

from quality.corpus.ghidra.mint_reference import branch_edges, edge_details, instructions, locations


class MintReference(unittest.TestCase):
    def test_raw_mapping_uses_main_as_entry_but_compares_helper(self):
        row = dict(source="quality/corpus/portable/a.c", file="a.bin", profile="raw-x64",
                   base=32, entry=48, helper=36)
        self.assertEqual(locations(row), (Path("portable/a.bin"), 36,
                                         ["--raw", "x86-64", "0x20", "0x30"]))

    def test_external_main_and_path_guard(self):
        row = dict(source="group/a.c", profile="elf64-a64-le", entry="0x4321")
        self.assertEqual(locations(row), (Path("programs/elf64-a64-le/group/a.elf"), 0x4321, []))
        with self.assertRaises(RuntimeError):
            locations(dict(row, source="../a.c"))

    def test_listing_pages_exclude_unreachable_padding(self):
        pages = {
            "0x10": "0x10\teb 01   jmp 0x13\t\n0x12\t90   db 0x90\t",
            "0x13": "0x13\tc3   ret\t\n0x14\t90   nop\t",
        }
        code = instructions(lambda _, pc: pages[pc], 16, 4)
        self.assertEqual(code, {16: (18, "jmp 0x13"), 19: (20, "ret")})
        self.assertEqual(branch_edges("0 16 18 1\n1 19 20", code), [[16, 19]])

    def test_predicated_blocks_only_count_machine_transfer(self):
        code = {32: (36, "movne r2, #1"), 36: (40, "beq 0x2c"),
                40: (44, "bx lr"), 44: (48, "bx lr")}
        cfg = "0 32 40 1 2\n1 32 32 3\n2 36 36 4\n3 40 44\n4 44 48"
        self.assertEqual(branch_edges(cfg, code), [[36, 44]])

    def test_direct_and_indirect_destinations_stay_distinct(self):
        code = {16: (20, "tbz w13, #0, 0x1c"), 20: (24, "br x10"),
                24: (28, "bl 0x10"), 28: (32, "ret")}
        edges = branch_edges("0 16 24 1 2\n1 24 28 2\n2 28 32", code)
        self.assertEqual(edges, [[20, 28]])
        self.assertEqual(edge_details(code, edges),
                         {"listing_only_edges": [[16, 28]], "indirect_edges": [[20, 28]]})

    def test_dangling_successor_fails(self):
        with self.assertRaisesRegex(RuntimeError, "unknown CFG successor"):
            branch_edges("0 16 18 1", {16: (18, "jmp 0x30")})


if __name__ == "__main__":
    unittest.main()
