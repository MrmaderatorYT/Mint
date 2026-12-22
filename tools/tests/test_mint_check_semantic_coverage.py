import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import mint_check_semantic_coverage as checker  # noqa: E402

DOCUMENT = json.loads((ROOT / checker.MAP).read_text(encoding="utf-8"))
EMITTER = "app/src/main/cpp/mint/decompile/c_emitter.cpp"


class Coverage(unittest.TestCase):
    def rejected(self, change, expected):
        document = copy.deepcopy(DOCUMENT)
        change(document)
        found = checker.problems(ROOT, document)
        self.assertTrue(any(expected in line for line in found), found)

    def test_repository_map_is_complete(self):
        self.assertEqual(checker.problems(ROOT, DOCUMENT), [])

    def test_new_pass_needs_a_test(self):
        self.rejected(lambda d: d["passes"].pop(EMITTER), "is not mapped to a semantic test")

    def test_model_test_alone_is_not_enough(self):
        self.rejected(lambda d: d["passes"].update({EMITTER: ["control_flow_ast"]}), "no test that executes")

    def test_unregistered_test_is_rejected(self):
        self.rejected(lambda d: d["tests"].update(ghost={"kind": "recovered-c", "proof": "x"}), "ghost is not registered")

    def test_snapshot_is_not_a_kind(self):
        self.rejected(lambda d: d["tests"]["semantic_differential"].update(kind="snapshot"), "needs a kind")

    def test_class_cannot_disappear(self):
        self.rejected(lambda d: d["classes"].pop(), "classes must be exactly")

    def test_fixture_function_must_exist(self):
        self.rejected(lambda d: d["classes"][0]["functions"].append("no_such"), "missing fixture function")

    def test_removed_file_is_reported(self):
        self.rejected(lambda d: d["passes"].update({"app/gone.cpp": ["semantic_differential"]}), "does not exist")

    def test_exemption_needs_a_reason(self):
        self.rejected(lambda d: d["not_passes"].update({next(iter(d["not_passes"])): " "}), "without a reason")


if __name__ == "__main__":
    unittest.main()
