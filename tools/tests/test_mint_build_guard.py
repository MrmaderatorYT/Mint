"""QA-10 regression for the CORE-01 `fieldBase` crash: a build that overlaps a
source edit must not be reported as a usable build.

The original failure linked objects compiled against two revisions of
memory_analysis.h because a `git stash push` landed in the middle of a running
build. These tests drive the guard with commands that do the same thing to a
temporary tree, so they need no compiler.
"""

import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

TOOL = Path(__file__).resolve().parents[1] / "mint_build_guard.py"
spec = importlib.util.spec_from_file_location("mint_build_guard", TOOL)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class BuildGuard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(os.path.realpath(tmp.name))
        self.src = self.base / "src"
        self.build = self.base / "build"
        self.header = self.write("src/mint/ir/memory_analysis.h", "struct MemoryAnalysis { int a; };\n")
        self.source = self.write("src/mint/ir/type_recovery.cpp", '#include "mint/ir/memory_analysis.h"\n')
        self.unrelated = self.write("src/mint/other/unbuilt_tool.cpp", "int main() {}\n")
        self.write("src/CMakeLists.txt", "add_library(x)\n")
        self.java = self.write("src/java/Probe.java", "class Probe {}\n")
        # A Makefile-generator depfile, with one relative path, as the compiler writes it.
        self.depfile = self.write(
            "build/CMakeFiles/engine.dir/type_recovery.cpp.o.d",
            f"CMakeFiles/engine.dir/type_recovery.cpp.o: \\\n  {self.source} \\\n"
            f"  {os.path.relpath(self.header, self.build)}\n")

    def write(self, relative, text):
        path = self.base / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def guarded(self, script):
        """Run `python -c script` under the guard; return (exit code, stderr text)."""
        command = [sys.executable, "-c", script]
        with mock.patch.object(sys, "stderr", new_callable=lambda: _Capture()) as err:
            status = guard.main(["run", "--build-dir", str(self.build), "--root", str(self.src), "--", *command])
        return status, err.text

    def test_quiet_tree_passes_and_says_so(self):
        status, err = self.guarded("pass")
        self.assertEqual(status, 0)
        self.assertIn("build inputs stable during the build", err)

    def test_header_edit_during_build_fails(self):
        status, err = self.guarded(f"open({str(self.header)!r}, 'a').write('int b;\\n')")
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("modified: ", err)
        self.assertIn("memory_analysis.h", err)
        self.assertIn("does not retry", err)

    def test_stash_push_and_pop_inside_one_build_still_fails(self):
        # Same bytes at the end; objects compiled in between saw the other revision.
        original = self.header.read_text(encoding="utf-8")
        script = (f"import time, pathlib\np = pathlib.Path({str(self.header)!r})\n"
                  f"p.write_text('struct MemoryAnalysis {{ int a; int b; }};\\n')\n"
                  f"time.sleep(0.05)\np.write_text({original!r})\n")
        status, err = self.guarded(script)
        self.assertEqual(self.header.read_text(encoding="utf-8"), original)
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("memory_analysis.h", err)

    def test_source_added_or_removed_during_build_fails(self):
        status, err = self.guarded(f"open({str(self.src / 'mint/ir/new_pass.cpp')!r}, 'w').write('')")
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("added: ", err)
        status, err = self.guarded(f"import os; os.remove({str(self.unrelated)!r})")
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("removed: ", err)

    def test_cmake_edit_during_build_fails(self):
        status, err = self.guarded(f"open({str(self.src / 'CMakeLists.txt')!r}, 'a').write('# edit\\n')")
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("CMakeLists.txt", err)

    def test_edit_outside_the_build_dependencies_is_not_a_mixed_build(self):
        status, _ = self.guarded(f"open({str(self.unrelated)!r}, 'a').write('// edit\\n')")
        self.assertEqual(status, 0)
        status, _ = self.guarded(f"open({str(self.java)!r}, 'a').write('// edit\\n')")
        self.assertEqual(status, 0)

    def test_without_depfiles_every_modified_input_counts(self):
        self.depfile.unlink()
        status, err = self.guarded(f"open({str(self.unrelated)!r}, 'a').write('// edit\\n')")
        self.assertEqual(status, guard.CHANGED_EXIT)
        self.assertIn("unbuilt_tool.cpp", err)

    def test_failed_command_keeps_its_own_status(self):
        status, err = self.guarded("raise SystemExit(7)")
        self.assertEqual(status, 7)
        self.assertNotIn("stable during the build", err)
        status, err = self.guarded(f"open({str(self.header)!r}, 'a').write('x')\nraise SystemExit(7)")
        self.assertEqual(status, 7)
        self.assertIn("build guard warning", err)

    def test_usage_requires_a_command(self):
        with mock.patch.object(sys, "stderr", new_callable=lambda: _Capture()):
            with self.assertRaises(SystemExit) as raised:
                guard.main(["run", "--build-dir", str(self.build), "--"])
        self.assertEqual(raised.exception.code, 2)


class _Capture:
    def __init__(self):
        self.parts = []

    def write(self, text):
        self.parts.append(text)
        return len(text)

    def flush(self):
        pass

    @property
    def text(self):
        return "".join(self.parts)


if __name__ == "__main__":
    unittest.main()
