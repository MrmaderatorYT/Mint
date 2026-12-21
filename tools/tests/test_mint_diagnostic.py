"""Tests for the bug report bundle collector.

The positive cases prove a bundle can be written from ordinary facts and that the
generated template already carries every field a report needs, so a reporter who
has never seen the engine can file without the private binary. The negative cases
are the safety claims: a path outside the checkout is redacted instead of
published, the input's bytes never enter the bundle, the destination is refused
when it is not the target directory, and unknown device facts are named.

SEC-07 adds the consent half. The default bundle is structural only, so the tests
here hold a default export to a scan: no absolute path, no byte blob, no token, no
notes, no environment. Every inclusion is a flag with its own artifact, each one
checked both off (nothing appears) and on (exactly that field appears), and the
help text has to name what leaves the machine. Log size is bounded twice: the
window has a byte cap and ``trim`` caps a local file, each driven past its limit.

The drift case imports both the quality entry point and this tool and requires
the same engine identity, because two hashes for one recipe would silently split
the identity of a report from the identity of a build.
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/mint_diagnostic.py"
QUALITY = ROOT / "tools/mint_quality.py"
MARKER = b"MINT-REL08-UNIQUE-BINARY-CONTENT"
OUTSIDE = "/opt/acme-rnd/secret-samples/libweird.so"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


diagnostic = load(TOOL, "mint_diagnostic")


class BundleTest(unittest.TestCase):
    """Every case runs against a copy of the engine sources in a temp root."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.addCleanup(self.restore_environment)
        # The quality identity needs inputs to hash; a copy keeps the real tree out.
        for relative in ("tools", "app/src/main/cpp/mint", "app/third_party/capstone"):
            source = ROOT / relative
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
        (self.root / "app/build.gradle").write_text(
            'android {\n  defaultConfig {\n    versionCode 8\n'
            '    versionName "0.8 Preview"\n    applicationId "com.ccs.mint"\n  }\n}\n',
            encoding="utf-8")
        # A revision is part of every report; an empty commit provides one without
        # staging the copied sources.
        self.assertEqual(subprocess.run(("git", "init", "-q"), cwd=self.root,
                                        capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(
            ("git", "-c", "user.email=t@example.com", "-c", "user.name=test",
             "commit", "--allow-empty", "-qm", "fixture"), cwd=self.root,
            capture_output=True).returncode, 0)
        self.log = self.root / "log.txt"
        self.binary = self.root / "private-lib.so"
        self.binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + MARKER + b"\x00" * 8)
        self.window = "last"
        self.output = "quality/diagnostics/case"

    def tearDown(self):
        pass

    def restore_environment(self):
        for key in ("MINT_STATE_DEVICE", "ASAN_OPTIONS"):
            os.environ.pop(key, None)

    def invoke(self, *extra, output=None):
        return subprocess.run(
            [sys.executable, str(TOOL), "collect", "--root", str(self.root),
             "--output", output or self.output, *extra],
            cwd=self.root, capture_output=True, text=True,
        )

    def bundle(self, output=None):
        directory = self.root / (output or self.output)
        return json.loads((directory / "bundle.json").read_text(encoding="utf-8"))

    def files(self, output=None):
        directory = self.root / (output or self.output)
        return {path.name: path.read_text(encoding="utf-8") for path in directory.iterdir()}

    # ------------------------------------------------------------- positive

    def test_collect_writes_a_complete_template(self):
        self.log.write_text("MintCore: engine mintcore/1 capstone/5.0.3\n"
                            "MintCore: open failed: error\n", encoding="utf-8")
        result = self.invoke("--log", str(self.log), "--input", str(self.binary),
                             "--device", "model=Pixel-7a", "--device", "sdk=34")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.bundle()
        self.assertEqual(bundle["schema_version"], 2)
        self.assertEqual(bundle["device"], {"model": "Pixel-7a", "sdk": "34"})
        self.assertEqual(bundle["app"]["version_name"], "0.8 Preview")
        self.assertEqual(bundle["app"]["application_id"], "com.ccs.mint")
        self.assertEqual(len(bundle["engine"]["sha256"]), 64)
        self.assertEqual(bundle["input"]["container"], "elf")
        self.assertEqual(len(bundle["input"]["sha256"]), 64)
        self.assertIn("never_included", bundle)
        template = self.files()["bundle.md"]
        for required in ("**Expected:**", "**Observed:**", "**Steps:**", "**Repeatable:**",
                         "Engine identity:", "sha256 `" + bundle["input"]["sha256"]):
            self.assertIn(required, template)
        # Every opt-in that was given is named in the report itself.
        for flag in ("--log", "--input", "--device"):
            self.assertIn(f"`{flag}` —", template)
        # The narrative is the only part left for the reporter.
        self.assertIn("MintCore: open failed", self.files()["log-window.txt"])
        self.assertEqual(bundle["log"]["kept_lines"], 2)
        self.assertEqual(bundle["log"]["dropped_lines"], 0)

    def test_log_window_keeps_only_the_tail(self):
        self.log.write_text("\n".join(f"line {number}" for number in range(1, 11)),
                            encoding="utf-8")
        result = self.invoke("--log", str(self.log), "--window", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.files()["log-window.txt"].strip().splitlines(),
                         ["line 8", "line 9", "line 10"])
        self.assertEqual(self.bundle()["log"], {
            "kept_lines": 3, "dropped_lines": 7, "total_lines": 10,
            "kept_bytes": 21, "dropped_bytes": 0,
            "redactions": {"path": 0, "token": 0}})

    def test_sanitizer_environment_is_recorded(self):
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1"
        result = self.invoke("--environment")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.bundle()["environment"], {"ASAN_OPTIONS": "halt_on_error=1"})

    # ------------------------------------------------------------- redaction

    def test_path_outside_the_root_is_redacted(self):
        self.log.write_text(
            f"MintCore: open {self.root}/private-lib.so\n"
            f"load {OUTSIDE}\nfetch https://github.com/MrmaderatorYT/Mint/issues\n",
            encoding="utf-8")
        result = self.invoke("--log", str(self.log))
        self.assertEqual(result.returncode, 0, result.stderr)
        window = self.files()["log-window.txt"]
        self.assertNotIn("/opt/acme-rnd", window)
        self.assertNotIn("secret-samples", window)
        self.assertIn("<abs>/libweird.so", window)
        self.assertIn("open <repo>/private-lib.so", window)
        # A public URL keeps its shape: shortening it would hide the host.
        self.assertIn("https://github.com/MrmaderatorYT/Mint/issues", window)
        self.assertEqual(self.bundle()["log"]["redactions"]["path"], 2)

    def test_tokens_and_mail_addresses_are_redacted(self):
        self.log.write_text("Authorization: Bearer abcdef1234567890\n"
                            "contact reporter.name@example.com\n"
                            "key ghp_abcdefghijklmnopqrstuvwxyz0123\n", encoding="utf-8")
        result = self.invoke("--log", str(self.log))
        self.assertEqual(result.returncode, 0, result.stderr)
        window = self.files()["log-window.txt"]
        self.assertNotIn("abcdef1234567890", window)
        self.assertNotIn("reporter.name@example.com", window)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123", window)
        self.assertIn("Bearer <token>", window)
        self.assertIn("<email>", window)
        self.assertEqual(self.bundle()["log"]["redactions"]["token"], 3)

    def test_marker_text_is_not_shortened_twice(self):
        text = f"{self.root}/app/build.gradle"
        rules = diagnostic.redaction_rules(self.root)
        once, _ = diagnostic.redact(text, rules)
        twice, _ = diagnostic.redact(once, rules)
        self.assertEqual(once, "<repo>/app/build.gradle")
        self.assertEqual(twice, once)

    # ------------------------------------------------------------ omission

    def test_input_bytes_are_not_copied(self):
        result = self.invoke("--input", str(self.binary))
        self.assertEqual(result.returncode, 0, result.stderr)
        files = self.files()
        self.assertEqual(sorted(files),
                         ["bundle.json", "bundle.md", "export-manifest.json"])
        for name, text in files.items():
            self.assertNotIn(MARKER.decode(), text, f"{name} carries input bytes")
        self.assertEqual(self.bundle()["input"]["name"], "private-lib.so")
        self.assertEqual(self.bundle()["input"]["bytes"], self.binary.stat().st_size)

    def test_settings_keep_scalars_and_redact_paths(self):
        settings = self.root / "settings.json"
        settings.write_text(json.dumps({
            "theme": "dark", "listingWidth": 24, "lastDirectory": OUTSIDE,
            "debugger": {"host": "127.0.0.1", "port": 1234},
        }), encoding="utf-8")
        result = self.invoke("--settings", str(settings))
        self.assertEqual(result.returncode, 0, result.stderr)
        recorded = self.bundle()["settings"]
        self.assertEqual(recorded["theme"], "dark")
        self.assertEqual(recorded["listingWidth"], 24)
        self.assertEqual(recorded["lastDirectory"], "<abs>/libweird.so")
        self.assertEqual(recorded["debugger"], {"host": "127.0.0.1", "port": 1234})

    def test_no_host_absolute_path_survives_in_the_bundle(self):
        self.log.write_text(f"open {self.root}/private-lib.so\n", encoding="utf-8")
        result = self.invoke("--log", str(self.log), "--input", str(self.binary))
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.bundle()
        flat = json.dumps(bundle)
        # The rule list names markers, not the machine's home or checkout path.
        self.assertNotIn(str(Path.home()), flat)
        self.assertNotIn(str(self.root), flat)
        self.assertEqual(set(bundle["redaction_rules"][:3]), {"<tmp>", "<repo>", "<home>"})
        self.assertEqual(bundle["redaction_rules"][3:],
                         ["<abs>/<last component> for any other absolute path",
                          "<token>", "<email>"])

    # -------------------------------------------------------------- consent

    # A reviewer-runnable scan: a leading-slash path with at least two segments, a
    # credential shape, and the marker bytes the fixture input carries.
    SCAN_PATH = re.compile(r"(?<![:/\w])/(?:[^\s/\"'()\[\],:]+/)+[^\s/\"'()\[\],:]+")
    SCAN_TOKEN = (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*"),
        re.compile(r"\b(?:sk|pk|ghp|gho|ghs|ghr|xox[abp])[-_][A-Za-z0-9_-]{12,}"),
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    )
    DEEP = "/Users/dana.private/clients/acme-nda/samples/libweird.so"
    TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123"

    def assert_structural(self, files):
        """The claim under test: no absolute path, no token, no input bytes."""
        for name, text in files.items():
            found = self.SCAN_PATH.findall(text)
            self.assertEqual(found, [], f"{name} carries an absolute path: {found}")
            for pattern in self.SCAN_TOKEN:
                leaked = pattern.findall(text)
                self.assertEqual(leaked, [], f"{name} carries a credential: {leaked}")
            self.assertNotIn(MARKER.decode(), text, f"{name} carries input bytes")

    def test_default_export_is_structural_only(self):
        # Everything that could leak exists and is left unread by default.
        self.log.write_text(f"MintCore: open {self.DEEP}\nkey {self.TOKEN}\n", encoding="utf-8")
        notes = self.root / "notes.txt"
        notes.write_text(f"Customer sees {self.DEEP}\n", encoding="utf-8")
        settings = self.root / "settings.json"
        settings.write_text(json.dumps({"lastDirectory": self.DEEP}), encoding="utf-8")
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1"
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.bundle()
        files = self.files()
        self.assertEqual(sorted(files), ["bundle.json", "bundle.md", "export-manifest.json"])
        self.assertIsNone(bundle["notes"])
        self.assertEqual(bundle["environment"], {})
        self.assertIsNone(bundle["input"])
        self.assertEqual(bundle["log"]["total_lines"], 0)
        manifest = json.loads(files["export-manifest.json"])
        self.assertEqual(manifest["default"], "structural only")
        self.assertFalse(any(info["given"] for info in manifest["opt_ins"].values()))
        self.assertIn("input bytes", manifest["never"])
        self.assert_structural(files)

    def test_notes_need_the_flag_and_are_redacted(self):
        notes = self.root / "notes.txt"
        notes.write_text(f"# analyst note\nTried {self.DEEP}\nkey {self.TOKEN}\n",
                         encoding="utf-8")
        self.assertEqual(self.invoke().returncode, 0)
        self.assertNotIn("notes.md", self.files())
        self.assertIsNone(self.bundle()["notes"])
        result = self.invoke("--notes", str(notes), "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.bundle()
        self.assertEqual(bundle["notes"]["file"], "notes.txt")
        self.assertGreater(bundle["notes"]["redactions"]["path"], 0)
        self.assertEqual(bundle["notes"]["redactions"]["token"], 1)
        written = self.files()["notes.md"]
        self.assertIn("analyst note", written)
        self.assertIn("<abs>/libweird.so", written)
        self.assertNotIn(self.TOKEN, written)
        self.assertIn("## Notes (opt-in: --notes)", self.files()["bundle.md"])

    def test_environment_is_off_by_default_and_named_explicitly(self):
        os.environ["ASAN_OPTIONS"] = "halt_on_error=1"
        os.environ["MINT_NOT_ALLOWLISTED"] = "/private/place"
        self.addCleanup(os.environ.pop, "MINT_NOT_ALLOWLISTED", None)
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(self.bundle()["environment"], {})
        # --env alone records only that variable, still redacted.
        self.assertEqual(self.invoke("--env", "MINT_NOT_ALLOWLISTED", "--force").returncode, 0)
        self.assertEqual(self.bundle()["environment"],
                         {"MINT_NOT_ALLOWLISTED": "<abs>/place"})
        # --environment alone takes the allowlist and not the extra name.
        self.assertEqual(self.invoke("--environment", "--force").returncode, 0)
        self.assertEqual(self.bundle()["environment"], {"ASAN_OPTIONS": "halt_on_error=1"})
        self.assert_structural(self.files())

    def test_dirty_sample_needs_its_flag(self):
        # The fixture root copies untracked sources, so the sample is always full.
        (self.root / "aaa-private-notes.txt").write_text("x\n", encoding="utf-8")
        self.assertEqual(self.invoke().returncode, 0)
        bundle = self.bundle()
        self.assertGreater(bundle["revision"]["dirty_files"], 20)
        self.assertEqual(bundle["revision"]["dirty_sample"], [])
        self.assertEqual(self.invoke("--dirty-sample", "--force").returncode, 0)
        sample = self.bundle()["revision"]["dirty_sample"]
        self.assertEqual(len(sample), 20)
        self.assertIn("aaa-private-notes.txt", " ".join(sample))

    def test_deep_private_path_does_not_survive_an_opted_in_bundle(self):
        self.log.write_text(f"open {self.DEEP}\n", encoding="utf-8")
        settings = self.root / "settings.json"
        settings.write_text(json.dumps({"lastDirectory": self.DEEP}), encoding="utf-8")
        result = self.invoke("--log", str(self.log), "--settings", str(settings),
                             "--input", str(self.binary), "--environment")
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, text in self.files().items():
            self.assertNotIn("/Users/", text, f"{name} still names the home directory")
            self.assertNotIn("dana.private", text)
            self.assertNotIn("acme-nda", text)
        self.assert_structural(self.files())

    def test_help_names_what_leaves_the_machine(self):
        result = subprocess.run([sys.executable, str(TOOL), "collect", "--help"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("structural only", result.stdout)
        for flag in ("--input", "--log", "--notes", "--settings", "--environment",
                     "--env", "--device", "--dirty-sample"):
            self.assertIn(flag, result.stdout)
        self.assertIn("opt-in: the analysed file's basename", result.stdout)
        self.assertIn("never its bytes", result.stdout)

    def test_documentation_classifies_every_field(self):
        document = (ROOT / "docs/production/security-model.md").read_text(encoding="utf-8")
        for path, klass, _ in diagnostic.FIELDS:
            self.assertIn(path, document, f"{path} is not classified in the security model")
            self.assertIn(klass.split(":")[0], document)
        self.assertIn("export-manifest.json", document)

    # --------------------------------------------------------- bounded log

    def test_log_window_respects_the_byte_cap(self):
        self.log.write_text("\n".join(f"line {number:04d} " + "x" * 30
                                      for number in range(1, 401)), encoding="utf-8")
        result = self.invoke("--log", str(self.log), "--window", "400", "--max-bytes", "500")
        self.assertEqual(result.returncode, 0, result.stderr)
        facts = self.bundle()["log"]
        self.assertLessEqual(facts["kept_bytes"], 500)
        self.assertGreater(facts["dropped_bytes"], 0)
        window = self.files()["log-window.txt"]
        self.assertIn("line 0400", window)
        self.assertNotIn("line 0001", window)
        self.assertLessEqual(len(window.encode("utf-8")), 501)

    def test_trim_caps_a_local_log_and_keeps_the_newest(self):
        payload = "\n".join(f"line {number:05d} " + "y" * 40 for number in range(1, 4001))
        self.log.write_text(payload + "\n", encoding="utf-8")
        self.assertGreater(self.log.stat().st_size, 200_000)
        result = subprocess.run([sys.executable, str(TOOL), "trim", "--log", str(self.log),
                                 "--cap", "4096"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLessEqual(self.log.stat().st_size, 4096 + 60)
        text = self.log.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("[mint_diagnostic] trimmed "))
        self.assertIn("line 04000", text)
        self.assertNotIn("line 00001", text)
        self.assertIn("trimmed", result.stdout)

    def test_trim_leaves_a_small_log_untouched(self):
        self.log.write_text("only line\n", encoding="utf-8")
        result = subprocess.run([sys.executable, str(TOOL), "trim", "--log", str(self.log),
                                 "--cap", "4096"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text(encoding="utf-8"), "only line\n")
        self.assertIn("trimmed 0 byte(s)", result.stdout)

    def test_trim_missing_log_is_a_usage_error(self):
        result = subprocess.run([sys.executable, str(TOOL), "trim", "--log",
                                 str(self.root / "absent.log")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read log", result.stderr)

    # -------------------------------------------------------------- refusal

    def test_output_outside_the_root_is_refused(self):
        outside = str(Path(tempfile.gettempdir()) / "mint-rel08-outside")
        result = self.invoke(output=outside)
        self.assertEqual(result.returncode, 3)
        self.assertIn("outside the root", result.stderr)
        self.assertFalse((Path(outside) / "bundle.json").exists())

    def test_existing_bundle_needs_force(self):
        self.assertEqual(self.invoke().returncode, 0)
        again = self.invoke()
        self.assertEqual(again.returncode, 3)
        self.assertIn("--force", again.stderr)
        forced = self.invoke("--force")
        self.assertEqual(forced.returncode, 0, forced.stderr)

    def test_file_symlinked_outside_the_bundle_is_refused(self):
        outside = Path(tempfile.gettempdir()) / "mint-rel08-escaped-bundle.json"
        outside.write_text("stale\n", encoding="utf-8")
        self.addCleanup(outside.unlink, missing_ok=True)
        directory = self.root / self.output
        directory.mkdir(parents=True)
        (directory / "bundle.json").symlink_to(outside)
        result = self.invoke("--force")
        self.assertEqual(result.returncode, 3)
        self.assertIn("resolves out of", result.stderr)

    def test_unknown_device_fact_is_named(self):
        result = self.invoke("--device", "carrier=Vodafone")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown device fact 'carrier'", result.stderr)
        self.assertIn("model", result.stderr)

    def test_missing_log_is_a_usage_error(self):
        result = self.invoke("--log", str(self.root / "absent.log"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read log", result.stderr)

    # --------------------------------------------------------------- drift

    def test_engine_identity_matches_the_quality_tool(self):
        quality = load(QUALITY, "mint_quality_under_test")
        recipe = diagnostic.quality_engine_identity(quality, ROOT)
        here = load(TOOL, "mint_diagnostic_under_test")
        ours = here.quality_engine_identity(quality, ROOT)
        self.assertEqual(recipe, ours)
        # A real bundle carries that value, not a second hash.
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(self.bundle()["engine"]["sha256"], recipe)

    def test_recipe_string_matches_the_quality_source(self):
        source = QUALITY.read_text(encoding="utf-8")
        self.assertIn(f'"{diagnostic.ENGINE_ID_RECIPE}"', source.replace(
            '"engine_identity_source": ', '"'))


if __name__ == "__main__":
    unittest.main()
