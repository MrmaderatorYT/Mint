"""Tests for the support-matrix verifier.

Positive: the committed matrix passes. Negative: a mutated copy must fail for
the qualification tie, an unknown status and a duplicate key.
"""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/production"
TOOL = ROOT / "tools/mint_verify_support_matrix.py"
MATRIX = DOCS / "support-matrix.json"


def run(matrix_path):
    return subprocess.run([sys.executable, str(TOOL)], capture_output=True, text=True,
                          cwd=ROOT, env={"MATRIX_DIR": str(matrix_path.parent),
                                         "PATH": "/usr/bin:/bin"})


class SupportMatrixTest(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads(MATRIX.read_text(encoding="utf-8"))

    def verify_copy(self, mutate, *, duplicate=False):
        matrix = json.loads(json.dumps(self.matrix))
        mutate(matrix)
        text = json.dumps(matrix, indent=2)
        if duplicate:
            text = text.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1', 1)
        with tempfile.TemporaryDirectory() as temporary:
            # The verifier reads sibling documentation through its DOCS root, so
            # the copy needs the real folder around it.
            target = Path(temporary) / "production"
            shutil.copytree(DOCS, target)
            (target / "support-matrix.json").write_text(text, encoding="utf-8")
            return self.check_copy(target / "support-matrix.json")

    def check_copy(self, matrix_path):
        """Run the verifier against a copy by pointing DOCS at its folder."""
        script = (
            "import json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT / 'tools')!r})\n"
            "import mint_verify_support_matrix as verifier\n"
            f"verifier.DOCS = Path({str(matrix_path.parent)!r})\n"
            "try:\n"
            f"    matrix = json.loads(Path({str(matrix_path)!r}).read_text(),\n"
            "                       object_pairs_hook=verifier.unique_object)\n"
            "    verifier.verify(matrix)\n"
            "except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:\n"
            "    print(error, file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "print('ok')\n"
        )
        return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                              cwd=ROOT)

    def test_committed_matrix_passes(self):
        self.assertEqual(run(MATRIX).returncode, 0, run(MATRIX).stderr)

    def test_production_cell_without_qualification_suite_fails(self):
        def mutate(matrix):
            matrix["capabilities"]["elf64_scalar_assembler"]["suites"] = ["PatchReviewDeviceTest"]

        result = self.verify_copy(mutate)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("elf64_scalar_assembler cites no qualification suite", result.stderr)

    def test_unknown_status_fails(self):
        def mutate(matrix):
            matrix["capabilities"]["raw_core_cfg"]["status"] = "supported"

        result = self.verify_copy(mutate)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("invalid status", result.stderr)

    def test_duplicate_key_fails(self):
        result = self.verify_copy(lambda matrix: None, duplicate=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("duplicate JSON key", result.stderr)


if __name__ == "__main__":
    unittest.main()
