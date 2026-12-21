"""CLI contracts for the batch orchestrator; no Android SDK required."""
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
import zipfile
import zlib

RUNNER = Path(__file__).resolve().parents[2] / "tools" / "mint_batch.py"
# These tests check exit status and output. The watchdog covers cold ASan
# process startup on a loaded CI worker and still fails a blocked FIFO open.
HEADLESS_WATCHDOG = 30


def dex_header(file_size=112, type_count=0, type_offset=0):
    header = bytearray(112)
    header[:8] = b"dex\n035\0"
    struct.pack_into("<III", header, 32, file_size, len(header), 0x12345678)
    struct.pack_into("<II", header, 64, type_count, type_offset)
    struct.pack_into("<I", header, 8, zlib.adler32(header[12:]))
    return header


class BatchTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mint batch ")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.tool = self.root / "fake headless"
        self.tool.write_text(f"#!{sys.executable}\n" + '''import json, os, subprocess, sys, time
from pathlib import Path
name = Path(sys.argv[1]).name
if name == 'slow':
    print('partial', flush=True)
    time.sleep(30)
if name == 'held-pipe':
    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4)'], start_new_session=True)
    print('partial', flush=True)
    sys.exit(0)
if name == 'crashslow':
    time.sleep(2)
if name == 'rewritten':
    path = Path(sys.argv[1])
    initial = path.stat()
    data = path.read_bytes()
    path.write_bytes(b'temporary content')
    path.write_bytes(data)
    os.utime(path, ns=(initial.st_atime_ns, initial.st_mtime_ns))
if name == 'flaky' and not Path(sys.argv[1]).with_name('ready').exists():
    sys.exit(1)
if name == 'largeerr':
    sys.stderr.write('e' * 100000)
    sys.stderr.flush()
if name == 'large':
    sys.stdout.write('x' * 100000)
    sys.stdout.flush()
if name == 'bad':
    print('invalid input', file=sys.stderr)
    sys.exit(1)
if sys.argv[-2] == 'decompile':
    if name == 'missing-header':
        print('plain output')
        sys.exit(0)
    if name == 'oversized-header':
        print('/* Decompilation status: ' + 'x' * 1000 + ' */')
        sys.exit(0)
    if name == 'header-only':
        print('/* Decompilation status: complete */')
        sys.exit(0)
    if name == 'plain-130':
        sys.exit(130)
    status, code = {
        'partial-result': ('partial', 0),
        'unsupported-result': ('unsupported', 1),
        'budget-result': ('budget-exhausted', 1),
        'error-result': ('error', 1),
        'old-error-result': ('error', 0),
        'cancelled-result': ('cancelled', 130),
        'inconsistent-result': ('complete', 1),
    }.get(name, ('complete', 0))
    print(f'/* Decompilation status: {status} */')
    print(json.dumps({'input': sys.argv[1], 'args': sys.argv[2:]}))
    sys.exit(code)
print(json.dumps({'input': sys.argv[1], 'args': sys.argv[2:]}))
''')
        self.tool.chmod(0o700)
        self.output = self.root / "results"

    def run_batch(self, *inputs, options=(), environment=None, create_inputs=True):
        if create_inputs:
            for name in inputs:
                path = self.root / name
                if not path.exists():
                    path.touch()
        return subprocess.run([sys.executable, str(RUNNER),
                               *[str(self.root / name) for name in inputs],
                               "--tool", str(self.tool), "--output", str(self.output),
                               *options], capture_output=True, text=True, timeout=15, env=environment)

    def report(self):
        return json.loads((self.output / "report.json").read_text())["results"]

    def test_failure_isolated_ordered_and_shell_characters_literal(self):
        result = self.run_batch("first", "bad", "$(touch injected); file", "first",
                                options=("--jobs", "2"))
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = self.report()
        self.assertEqual([r["status"] for r in rows], ["ok", "failed", "ok", "ok"])
        self.assertEqual(len({r["output"] for r in rows}), 4)
        self.assertTrue(rows[1]["output"].endswith(".partial"))
        self.assertIn("invalid input", (self.output / rows[1]["stderr"]).read_text())
        data = json.loads((self.output / rows[2]["output"]).read_text())
        self.assertEqual(data["input"], str((self.root / "$(touch injected); file").resolve()))

    def test_timeout_preserves_partial_and_continues(self):
        result = self.run_batch("slow", "next", options=("--timeout", "2"))
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = self.report()
        self.assertEqual([r["status"] for r in rows], ["timeout", "ok"])
        self.assertEqual((self.output / rows[0]["output"]).read_text().strip(), "partial")

    def test_timeout_includes_draining_inherited_output(self):
        result = self.run_batch("held-pipe", "next", options=("--timeout", "1"))
        self.assertEqual(result.returncode, 1, result.stderr)
        first, second = self.report()
        self.assertEqual(first["status"], "timeout")
        self.assertEqual(first["exit_code"], 0)
        self.assertTrue(first["output"].endswith(".partial"))
        self.assertEqual((self.output / first["output"]).read_text().strip(), "partial")
        self.assertEqual(second["status"], "ok")

    def test_output_limit_preserves_bounded_partial(self):
        result = self.run_batch("large", options=("--max-output-bytes", "1024"))
        self.assertEqual(result.returncode, 1, result.stderr)
        row = self.report()[0]
        self.assertEqual(row["status"], "output_limit")
        self.assertTrue(row["output"].endswith(".partial"))
        self.assertEqual((self.output / row["output"]).stat().st_size, 1024)

    def test_stderr_limit(self):
        result = self.run_batch("largeerr", options=("--max-output-bytes", "2048"))
        self.assertEqual(result.returncode, 1, result.stderr)
        row = self.report()[0]
        self.assertEqual(row["status"], "output_limit")
        self.assertEqual((self.output / row["stderr"]).stat().st_size, 2048)

    def test_mapping_and_output_reuse_guard(self):
        result = self.run_batch("raw file", options=("--raw", "aarch64", "0x1000", "0x1000"))
        self.assertEqual(result.returncode, 0, result.stderr)
        before = (self.output / "report.json").read_bytes()
        row = self.report()[0]
        data = json.loads((self.output / row["output"]).read_text())
        self.assertEqual(data["args"], ["--raw", "aarch64", "0x1000", "0x1000", "json"])
        self.assertEqual(self.run_batch("other").returncode, 2)
        self.assertEqual((self.output / "report.json").read_bytes(), before)

    def test_raw_big_endian_is_forwarded(self):
        result = self.run_batch("raw file", options=("--raw", "aarch64", "0x1000", "0x1000", "--raw-endian", "big"))
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.report()[0]
        data = json.loads((self.output / row["output"]).read_text())
        self.assertEqual(data["args"], ["--raw", "aarch64", "0x1000", "0x1000", "--raw-endian", "big", "json"])

    def test_address_command_forwarding_and_resume_identity(self):
        (self.root / "first").write_text("input")
        options = ("--command", "ir", "--address", "18446744073709551615")
        result = self.run_batch("first", options=options)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.report()[0]
        data = json.loads((self.output / row["output"]).read_text())
        self.assertEqual(data["args"], ["ir", "0xffffffffffffffff"])
        self.assertEqual(json.loads((self.output / "report.json").read_text())["address"], "0xffffffffffffffff")
        same = self.run_batch("first", options=("--resume", "--command", "ir", "--address", "0xFFFFFFFFFFFFFFFF"))
        self.assertEqual(same.returncode, 0, same.stderr)
        self.assertEqual(self.report()[0]["output"], row["output"])
        changed = self.run_batch("first", options=("--resume", "--command", "ir", "--address", "0x1"))
        self.assertEqual(changed.returncode, 2)
        self.assertEqual(self.report()[0]["output"], row["output"])

    def test_command_address_validation(self):
        for options in (("--command", "ir"), ("--command", "json", "--address", "1"),
                        ("--command", "cfg", "--address", "-1"), ("--command", "cfg", "--address", "0x10000000000000000"),
                        ("--command", "cfg", "--address", "1; touch injected"), ("--command", "cfg", "--address", "1" * 5000)):
            with self.subTest(options=options):
                self.assertEqual(self.run_batch("first", options=options).returncode, 2)
                self.assertFalse(self.output.exists())

    def test_all_additional_read_only_commands_are_forwarded(self):
        for command in ("types", "types-c", "prototypes", "signatures", "cxx", "dwarf"):
            with self.subTest(command=command):
                self.output = self.root / command
                result = self.run_batch("first", options=("--command", command))
                self.assertEqual(result.returncode, 0, result.stderr)
                data = json.loads((self.output / self.report()[0]["output"]).read_text())
                self.assertEqual(data["args"], [command])
        for command in ("listing", "decompile", "ir", "cfg", "refs", "provenance", "abi", "locals", "source"):
            with self.subTest(command=command):
                self.output = self.root / ("at-" + command)
                result = self.run_batch("first", options=("--command", command, "--address", "0"))
                self.assertEqual(result.returncode, 0, result.stderr)
                row = self.report()[0]
                body = (self.output / row["output"]).read_text()
                if command == "decompile":
                    self.assertEqual(row["analysis_status"], "complete")
                    body = body.split("\n", 1)[1]
                data = json.loads(body)
                self.assertEqual(data["args"], [command, "0x0"])

    def test_decompilation_outcomes_and_diagnostic_artifacts(self):
        names = ("complete-result", "partial-result", "unsupported-result", "budget-result",
                 "error-result", "old-error-result", "cancelled-result")
        for name in names:
            (self.root / name).write_text("fixture")
        options = ("--command", "decompile", "--address", "0", "--jobs", "2")
        result = self.run_batch(*names, options=options)
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = self.report()
        self.assertEqual([row["status"] for row in rows],
                         ["ok", "ok", "failed", "failed", "failed", "failed", "cancelled"])
        self.assertEqual([row["analysis_status"] for row in rows],
                         ["complete", "partial", "unsupported", "budget-exhausted", "error", "error", "cancelled"])
        self.assertEqual([row["exit_code"] for row in rows], [0, 0, 1, 1, 1, 0, 130])
        for row in rows:
            path = self.output / row["output"]
            self.assertFalse(path.name.endswith(".partial"))
            self.assertEqual(path.name.endswith(".diagnostic.txt"), row["status"] != "ok")
            self.assertTrue(path.read_text().startswith(
                f"/* Decompilation status: {row['analysis_status']} */\n"))
        resumed = self.run_batch(*names, options=(*options, "--resume"))
        self.assertEqual(resumed.returncode, 1, resumed.stderr)
        for previous, current in zip(rows, self.report()):
            self.assertEqual(previous["analysis_status"], current["analysis_status"])
            self.assertEqual(previous["output"] == current["output"], current["status"] == "ok")

    def test_decompilation_does_not_publish_untrusted_or_truncated_output(self):
        result = self.run_batch("missing-header", "oversized-header", "header-only", "inconsistent-result", "plain-130", "large",
                                options=("--command", "decompile", "--address", "0", "--max-output-bytes", "4096"))
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = self.report()
        self.assertEqual([row["status"] for row in rows],
                         ["failed", "failed", "failed", "failed", "failed", "output_limit"])
        self.assertEqual([row["analysis_status"] for row in rows], [None, None, None, "complete", None, None])
        self.assertTrue(all(row["output"].endswith(".partial") for row in rows))
        self.assertEqual((self.output / rows[-1]["output"]).stat().st_size, 4096)

    def test_input_list_paths_relative_to_list_and_spaces_preserved(self):
        folder = self.root / "list directory"
        folder.mkdir()
        manifest = folder / "inputs.txt"
        (folder / "one").touch()
        (folder / " space ").touch()
        manifest.write_text("one\n\n space \n", encoding="utf-8")
        result = self.run_batch(options=("--input-list", str(manifest)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([r["input"] for r in self.report()],
                         [str((folder / "one").resolve()), str((folder / " space ").resolve())])

    def test_invalid_resource_limits_rejected_before_output(self):
        for option, value in (("--jobs", "0"), ("--jobs", "65"),
                              ("--timeout", "nan"), ("--timeout", "inf"), ("--timeout", "-1")):
            with self.subTest(option=option, value=value):
                self.assertEqual(self.run_batch("input", options=(option, value)).returncode, 2)
                self.assertFalse(self.output.exists())

    def test_cancellation_publishes_report(self):
        for name in ("slow", "queued"):
            (self.root / name).touch()
        process = subprocess.Popen([sys.executable, str(RUNNER), str(self.root / "slow"),
                                    str(self.root / "queued"), "--tool", str(self.tool),
                                    "--output", str(self.output)], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                partials = list(self.output.glob("*.partial"))
                if partials and partials[0].stat().st_size:
                    break
                time.sleep(0.05)
            else:
                self.fail("worker did not start")
            process.terminate()
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 130, stderr)
            rows = self.report()
            self.assertEqual([r["status"] for r in rows], ["cancelled", "cancelled"])
            self.assertIsNone(rows[1]["output"])
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_resume_retries_failed_and_changed_inputs(self):
        for name, content in (("first", "one"), ("second", "two"), ("flaky", "fail")):
            (self.root / name).write_text(content)
        self.assertEqual(self.run_batch("first", "second", "flaky").returncode, 1)
        before = self.report()
        (self.root / "second").write_text("changed")
        (self.root / "ready").write_text("ready")
        result = self.run_batch("first", "second", "flaky", options=("--resume",))
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.report()
        self.assertEqual(before[0]["output"], after[0]["output"])
        self.assertNotEqual(before[1]["output"], after[1]["output"])
        self.assertNotEqual(before[2]["output"], after[2]["output"])
        self.assertEqual([r["status"] for r in after], ["ok", "ok", "ok"])

    def test_rewrite_with_restored_bytes_and_mtime_is_not_published(self):
        binary = self.root / "rewritten"
        binary.write_bytes(b"original")
        initial = binary.stat()
        result = self.run_batch("rewritten", "stable", options=("--command", "decompile", "--address", "0"))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(binary.read_bytes(), b"original")
        self.assertEqual(binary.stat().st_mtime_ns, initial.st_mtime_ns)
        first, second = self.report()
        self.assertEqual(first["status"], "failed")
        self.assertEqual(first["error"], "input changed during analysis")
        self.assertIsNone(first["analysis_status"])
        self.assertTrue(first["output"].endswith(".partial"))
        self.assertEqual(second["status"], "ok")

    def test_missing_and_non_regular_input_never_launch_headless(self):
        os.mkfifo(self.root / "fifo")
        result = self.run_batch("missing", "fifo", create_inputs=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        for row in self.report():
            self.assertEqual(row["status"], "failed")
            self.assertIsNone(row["output"])
            self.assertIsNone(row["exit_code"])

    def test_resume_rechecks_environment(self):
        first = dict(os.environ, MINT_TEST_WRAPPER_MODE="one")
        second = dict(first, MINT_TEST_WRAPPER_MODE="two")
        self.assertEqual(self.run_batch("first", environment=first).returncode, 0)
        initial = self.report()[0]["output"]
        self.assertEqual(self.run_batch("first", options=("--resume",), environment=second).returncode, 0)
        self.assertNotEqual(self.report()[0]["output"], initial)

    def test_resume_after_kill_preserves_completed_job(self):
        for name in ("first", "crashslow"):
            (self.root / name).write_text(name)
        command = [sys.executable, str(RUNNER), str(self.root / "first"), str(self.root / "crashslow"),
                   "--tool", str(self.tool), "--output", str(self.output)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    with sqlite3.connect(self.output / "checkpoint.sqlite3") as db:
                        row = db.execute("SELECT result FROM jobs WHERE idx=0").fetchone()
                    if row:
                        break
                except sqlite3.Error:
                    pass
                time.sleep(0.05)
            else:
                self.fail("first job did not checkpoint")
            original = json.loads(row[0])["output"]
            process.kill()
            process.wait(timeout=5)
            resumed = subprocess.run(command + ["--resume"], capture_output=True, text=True, timeout=10)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            self.assertEqual(self.report()[0]["output"], original)
            self.assertEqual([r["status"] for r in self.report()], ["ok", "ok"])
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()

    def test_changed_input_during_job_is_not_published(self):
        source = self.root / "crashslow"
        source.write_text("before")
        command = [sys.executable, str(RUNNER), str(source), "--tool", str(self.tool), "--output", str(self.output)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not list(self.output.glob("*.partial")):
                time.sleep(0.05)
            self.assertTrue(list(self.output.glob("*.partial")))
            source.write_text("after")
            _, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 1, stderr)
            self.assertEqual(self.report()[0]["status"], "failed")
            self.assertTrue(self.report()[0]["output"].endswith(".partial"))
            resumed = subprocess.run(command + ["--resume"], capture_output=True, text=True, timeout=10)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            self.assertEqual(self.report()[0]["status"], "ok")
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_changed_tool_and_artifact_invalidate_reuse(self):
        (self.root / "first").write_text("one")
        self.assertEqual(self.run_batch("first").returncode, 0)
        first = self.report()[0]["output"]
        (self.output / first).write_text("damaged")
        self.assertEqual(self.run_batch("first", options=("--resume",)).returncode, 0)
        second = self.report()[0]["output"]
        self.assertNotEqual(first, second)
        self.tool.write_text(self.tool.read_text() + "\n# new engine\n")
        self.assertEqual(self.run_batch("first", options=("--resume",)).returncode, 0)
        self.assertNotEqual(second, self.report()[0]["output"])

    def test_corrupt_checkpoint_and_parameter_mismatch_rejected(self):
        (self.root / "first").write_text("one")
        self.assertEqual(self.run_batch("first").returncode, 0)
        before = (self.output / "report.json").read_bytes()
        self.assertEqual(self.run_batch("first", options=("--resume", "--command", "summary")).returncode, 2)
        (self.output / "checkpoint.sqlite3").write_bytes(b"broken")
        self.assertEqual(self.run_batch("first", options=("--resume",)).returncode, 2)
        self.assertEqual((self.output / "report.json").read_bytes(), before)

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_real_engine_address_commands(self):
        source = self.root / "function.bin"
        source.write_bytes(b"\xb8\x2a\x00\x00\x00\xc3")  # mov eax,42; ret
        for command in ("listing", "decompile", "ir", "cfg"):
            with self.subTest(command=command):
                output = self.root / ("real-" + command)
                result = subprocess.run([sys.executable, str(RUNNER), str(source),
                                         "--tool", os.environ["MINT_BATCH_TOOL"], "--output", str(output),
                                         "--raw", "x86-64", "0x1000", "0x1000",
                                         "--command", command, "--address", "0x1000"],
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["results"][0]["status"], "ok")
                if command == "decompile":
                    self.assertEqual(report["results"][0]["analysis_status"], "complete")
                self.assertTrue((output / report["results"][0]["output"]).read_text().strip())

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_real_engine_partial_and_missing_function(self):
        source = self.root / "indirect.bin"
        source.write_bytes(bytes.fromhex("20 00 80 d2 20 00 1f d6"))  # mov x0,#1; br x1
        for address, status, code in (("0x1000", "partial", 0),
                                      ("0xffffffffffffffff", "error", 1)):
            with self.subTest(status=status):
                output = self.root / status
                result = subprocess.run([sys.executable, str(RUNNER), str(source),
                                         "--tool", os.environ["MINT_BATCH_TOOL"], "--output", str(output),
                                         "--raw", "aarch64", "0x1000", "0x1000",
                                         "--command", "decompile", "--address", address],
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, code, result.stderr)
                row = json.loads((output / "report.json").read_text())["results"][0]
                self.assertEqual(row["exit_code"], code)
                self.assertEqual(row["analysis_status"], status)
                self.assertEqual(row["status"], "ok" if code == 0 else "failed")
                body = (output / row["output"]).read_text()
                self.assertTrue(body.startswith(f"/* Decompilation status: {status} */\n"))
                if status == "partial":
                    self.assertIn("unresolved", body.lower())
                else:
                    self.assertIn("no analyzed function", body)

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_headless_rejects_fifo_directly_without_waiting_for_writer(self):
        source = self.root / "fifo"
        os.mkfifo(source)
        result = subprocess.run([os.environ["MINT_BATCH_TOOL"], str(source), "summary"],
                                capture_output=True, text=True, timeout=HEADLESS_WATCHDOG)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a regular file", result.stderr)

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_dex_reads_only_tables_inside_declared_size(self):
        tool = os.environ["MINT_BATCH_TOOL"]
        for name, fixture, diagnostic in (
            ("short.dex", dex_header(file_size=8), "invalid DEX sizes"),
            ("trailer.dex", dex_header(type_count=1, type_offset=112) + b"\0" * 4, "DEX table extends"),
        ):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(fixture)
                result = subprocess.run([tool, str(path), "summary"],
                                        capture_output=True, text=True, timeout=HEADLESS_WATCHDOG)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(diagnostic, result.stderr)

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_dex_and_apk_summary_with_explicit_json_failure(self):
        tool = os.environ["MINT_BATCH_TOOL"]
        dex = self.root / "empty.dex"
        apk = self.root / "baseline.apk"
        dex.write_bytes(dex_header())
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("classes.dex", dex_header())
        for path, label in ((dex, "DEX"), (apk, "APK (classes.dex)")):
            with self.subTest(container=label):
                summary = subprocess.run([tool, str(path), "summary"],
                                         capture_output=True, text=True, timeout=HEADLESS_WATCHDOG)
                self.assertEqual(summary.returncode, 0, summary.stderr)
                self.assertIn(f"Format: {label} | Dalvik", summary.stdout)
                report = subprocess.run([tool, str(path), "json"],
                                        capture_output=True, text=True, timeout=HEADLESS_WATCHDOG)
                self.assertEqual(report.returncode, 1, report.stderr)
                self.assertIn("not supported", json.loads(report.stdout)["error"])
                # The export is unsupported for DEX, not an error: the JSON says which
                # analysis and contract cell the verdict belongs to.
                completeness = json.loads(report.stdout)["completeness"]
                self.assertEqual(completeness["state"], "unsupported")
                self.assertEqual(completeness["analysis"], "export-json")
                self.assertEqual(completeness["profile"], "dex-dalvik" if label == "DEX" else "apk-dalvik")
                self.assertEqual(completeness["contract"], "outside-1.0")
        result = subprocess.run([sys.executable, str(RUNNER), str(apk), "--tool", tool,
                                 "--output", str(self.output)], capture_output=True, text=True, timeout=HEADLESS_WATCHDOG)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.report()[0]["status"], "failed")

    @unittest.skipUnless(os.environ.get("MINT_BATCH_TOOL"), "requires built mint_headless")
    def test_real_engine_success_and_missing_input(self):
        result = subprocess.run([sys.executable, str(RUNNER),
                                 str(RUNNER.parent.parent / "app/src/main/assets/libmintdemo.so"),
                                 str(self.root / "missing.so"),
                                 "--tool", os.environ.get("MINT_BATCH_TOOL", ""),
                                 "--output", str(self.output), "--jobs", "2"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = self.report()
        self.assertEqual([r["status"] for r in rows], ["ok", "failed"])
        data = json.loads((self.output / rows[0]["output"]).read_text())
        self.assertTrue(data["functions"])


if __name__ == "__main__":
    unittest.main()
