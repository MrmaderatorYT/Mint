"""Regression tests for the QA-04 portable cohort oracle."""
import unittest

from quality.corpus.portable.qualify import families, load_manifest, loop_graph


class PortableCohort(unittest.TestCase):
    def test_profiles_have_recipes(self):
        manifest = load_manifest()
        recipes = families(manifest)
        self.assertEqual(set(recipes) | {"raw-a64-le", "raw-x64"}, set(manifest["profiles"]))
        self.assertIn("-mthumb", recipes["elf32-thumb-base"]["flags"])
        self.assertIn("-marm", recipes["elf32-arm-base"]["flags"])
        self.assertEqual(183, recipes["elf64-a64-le"]["elf_machine"])
        self.assertEqual(62, recipes["elf64-x64"]["elf_machine"])
        for recipe in recipes.values():
            if recipe["link"] == "macho":
                self.assertFalse(any(flag.startswith("-g") for flag in recipe["flags"]))

    def test_connected_loop(self):
        cfg = "0 32 36 1\n1 36 40 2 3\n2 40 44 1\n3 44 48"
        self.assertEqual(4, loop_graph(cfg, 32, 16, ""))

    def test_disconnected_loop_is_not_source_evidence(self):
        with self.assertRaisesRegex(RuntimeError, "no reachable loop"):
            loop_graph("0 32 36 2\n1 36 40 1\n2 40 44", 32, 12, "")

    def test_reject_bad_edges_and_bounds(self):
        for cfg in ("0 32 36 1\n1 36 40 0 7", "0 32 36 1\n1 36 41 0"):
            with self.subTest(cfg=cfg), self.assertRaises(RuntimeError):
                loop_graph(cfg, 32, 8, "")

    def test_predicated_exit_needs_an_ir_return(self):
        cfg = "0 32 36 0 1\n1 34 34"
        ir = "  block 1 [0x22..0x22)\n    return t0:4"
        self.assertEqual(2, loop_graph(cfg, 32, 4, ir))
        with self.assertRaisesRegex(RuntimeError, "empty synthetic block"):
            loop_graph(cfg, 32, 4, ir.replace("return", "branch"))

    def test_predicated_action_needs_matching_successor(self):
        cfg = "0 32 36 1\n1 34 34 2\n2 36 40 0"
        ir = "  block 1 [0x22..0x22) -> 2\n    r2 = copy 1:4"
        self.assertEqual(3, loop_graph(cfg, 32, 8, ir))
        with self.assertRaisesRegex(RuntimeError, "empty synthetic block"):
            loop_graph(cfg, 32, 8, ir.replace("-> 2", "-> 1"))


if __name__ == "__main__":
    unittest.main()
