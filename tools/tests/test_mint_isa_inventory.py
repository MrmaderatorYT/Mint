import copy
import json
import unittest

from tools import mint_isa_inventory as inventory

RULES = {"aarch64": {"integer": "add|sub", "control": "ret|b{cc}"}, "arm": {}, "riscv": {}, "x86": {}}
TABLE = "aarch64\tadd\t10\t10\t3\t3\t3\t1\tadd x0, x0, #1\naarch64\tret\t4\t3\t1\t1\t0\t1\tret\n"
COVERAGE = "aarch64\tadd\t4,8\t\t1\naarch64\tadd\t8\tw\t0\n"


def measure(table=TABLE, coverage=COVERAGE, rules=None):
    return inventory.measure(inventory.read(table), rules or RULES, inventory.read_coverage(coverage))


class IsaInventory(unittest.TestCase):
    def test_stages_are_separate_and_coverage_is_merged(self):
        measured, problems = measure()
        self.assertEqual(problems, [])
        self.assertEqual(measured["aarch64"]["integer"]["shown"], {"widths": [4, 8], "flags": "w", "aliasing": 1})
        self.assertEqual(measured["aarch64"]["integer"]["missing"], {})
        self.assertEqual(measured["aarch64"]["control"]["missing"], {"lifted": ["ret"], "executed": ["ret"], "verified": ["ret"]})

    def test_a_mnemonic_without_a_family_is_reported_from_either_input(self):
        self.assertEqual(measure(TABLE + "aarch64\tfoo\t1\t1\t1\t1\t1\t0\tfoo\n")[1], ["aarch64 foo: no family"])
        self.assertEqual(measure(coverage=COVERAGE + "aarch64\tbar\t4\t\t0\n")[1], ["aarch64 bar: ran, but no family"])

    def test_a_lost_stage_fails_and_a_gained_one_does_not(self):
        baseline, _ = measure()
        worse, _ = measure(TABLE.replace("add\t10\t10", "add\t10\t9"), "aarch64\tsub\t8\t\t0\n")
        self.assertEqual(inventory.compare(worse, baseline), ["aarch64 integer: add is no longer lifted", "aarch64 integer: add is no longer verified"])
        better, _ = measure(TABLE.replace("ret\t4\t3", "ret\t4\t4"))
        self.assertEqual(inventory.compare(better, baseline), [])
        absent = copy.deepcopy(baseline)
        del absent["aarch64"]["control"]
        self.assertEqual(inventory.compare(absent, baseline), ["aarch64 control: absent from the corpus"])
        self.assertEqual(inventory.compare(baseline, absent), ["aarch64 control: not in the baseline"])

    def test_an_aspect_needs_a_measurement_a_test_or_a_reason(self):
        measured, _ = measure()
        self.assertEqual(inventory.check_aspects(measured, {}, set()), [f"aarch64 control: nothing shows {aspect}" for aspect in inventory.ASPECTS])
        stated = {"aarch64": {"control": {"widths": "not applicable", "flags": ["known"], "aliasing": "none", "compiler": ["known"]}}}
        self.assertEqual(inventory.check_aspects(measured, stated, {"known"}), [])
        self.assertEqual(inventory.check_aspects(measured, stated, set()), ["unknown test known"] * 2)

    def test_the_recorded_baseline_is_complete(self):
        document = json.loads(inventory.BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(set(document["modes"]), {"aarch64", "x86_64", "x86_32", "arm32", "thumb", "riscv32", "riscv64"})
        self.assertEqual(inventory.check_aspects(document["modes"], document["tests"], inventory.registered_tests()), [])


if __name__ == "__main__":
    unittest.main()
