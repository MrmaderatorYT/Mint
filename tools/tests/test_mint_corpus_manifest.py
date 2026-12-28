"""Tests for the corpus manifest checker.

Positive: the committed manifest passes, and so does a minimal generated
manifest whose digests match the files beside it.

Negative: a table over copies of the committed manifest drops one requirement at
a time — reason, licence, origin, digest, expected properties, limits, public
flag — and one closed binary is leaked into the published set. The generated
manifest gets the same treatment: an unhashed file, a digest that moved, a
stripped entry without its parent, a missing compiler identity.
"""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "quality/corpus/manifest_check.py"
MANIFEST = ROOT / "quality/corpus/manifest.json"
SOURCE = ROOT / "examples/demo.c"


def run(manifest, *arguments):
    return subprocess.run([sys.executable, str(TOOL), str(manifest), *arguments],
                          capture_output=True, text=True, cwd=ROOT)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def check_copy(self, mutate, *, arguments=()):
        """Run the checker on a mutated copy of the committed manifest."""
        manifest = json.loads(json.dumps(self.manifest))
        mutate(manifest)
        path = self.directory / "manifest.json"
        path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return run(path, *arguments)

    def assertFails(self, result, message):
        self.assertEqual(result.returncode, 1, result.stderr or result.stdout)
        self.assertIn(message, result.stderr)

    # -- positive ---------------------------------------------------------

    def test_committed_manifest_is_complete(self):
        result = run(MANIFEST)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("is complete", result.stdout)

    # -- required declaration ---------------------------------------------

    def test_linux_cannot_depend_on_host_libc_headers(self):
        for name in ("aarch64-linux", "x86_64-linux"):
            with self.subTest(target=name):
                self.assertFails(self.check_copy(lambda manifest:
                    manifest["targets"][name]["extra_flags"].remove("-ffreestanding")),
                    "Linux corpus needs -ffreestanding")

    def test_program_without_reason_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][0].pop("reason")),
                         "program workspace-demo: missing reason")

    def test_program_without_license_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][1].pop("license")),
                         "program record-reader: missing license")

    def test_program_with_unlisted_license_fails(self):
        def mutate(manifest):
            manifest["programs"][0]["license"] = "GPL-3.0"

        self.assertFails(self.check_copy(mutate), "unknown license 'GPL-3.0'")

    def test_program_without_origin_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][0].pop("origin")),
                         "program workspace-demo: missing origin")

    def test_program_without_format_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][0].pop("format")),
                         "program workspace-demo: missing format")

    def test_program_without_expected_properties_fails(self):
        def mutate(manifest):
            manifest["programs"][0]["expect"].pop("functions")

        self.assertFails(self.check_copy(mutate),
                         "program workspace-demo: missing expect.functions")

    def test_program_without_limits_fails(self):
        def mutate(manifest):
            manifest["limits"].pop("max_file_bytes")

        self.assertFails(self.check_copy(mutate), "manifest: missing limits.max_file_bytes")

    def test_program_without_public_flag_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][0].pop("public")),
                         "program workspace-demo: missing public flag")

    def test_unhashed_source_fails(self):
        self.assertFails(self.check_copy(lambda manifest:
                                         manifest["programs"][1].pop("source_sha256")),
                         "program record-reader: missing source_sha256")

    def test_moved_source_fails(self):
        def mutate(manifest):
            manifest["programs"][1]["source_sha256"] = "0" * 64

        self.assertFails(self.check_copy(mutate),
                         "program record-reader: source_sha256 mismatch")

    # -- closed and customer binaries -------------------------------------

    def test_non_public_entry_in_public_set_fails(self):
        def mutate(manifest):
            manifest["programs"][0]["public"] = False

        self.assertFails(self.check_copy(mutate),
                         "program workspace-demo: non-public entry is reachable "
                         "from the public artifact set")

    def test_public_entry_missing_from_public_set_fails(self):
        def mutate(manifest):
            manifest["distribution"]["public"].remove("record-reader")
            manifest["distribution"]["private"].append("record-reader")

        self.assertFails(self.check_copy(mutate),
                         "program record-reader: public entry is missing "
                         "from the public artifact set")

    def test_closed_entry_in_neither_list_fails(self):
        def mutate(manifest):
            manifest["distribution"]["public"].remove("workspace-demo")
            manifest["programs"][0]["public"] = False

        self.assertFails(self.check_copy(mutate),
                         "program workspace-demo: non-public entry is missing "
                         "from the private artifact set")

    def test_distribution_listing_unknown_id_fails(self):
        def mutate(manifest):
            manifest["distribution"]["public"].append("absent-program")

        self.assertFails(self.check_copy(mutate),
                         "distribution: unknown ids: ['absent-program']")

    def test_missing_distribution_block_fails(self):
        self.assertFails(self.check_copy(lambda manifest: manifest.pop("distribution")),
                         "distribution: missing distribution block")

    # -- generated manifest ------------------------------------------------

    def generated(self, mutate=None):
        """A one-sample generated manifest whose digests match the files."""
        binary = self.directory / "demo-debug.elf"
        binary.write_bytes(b"fixture")
        text = self.directory / "demo.text"
        text.write_bytes(b"code")
        limits = {"max_file_bytes": 262144, "analysis_command_seconds": 30}
        document = {
            "schema": 2,
            "distribution": {"public": ["demo"], "private": []},
            "limits": limits,
            "compiler_flags": ["-O2"],
            "strip_flags": ["--strip-all"],
            "samples": [{
                "program": "demo", "file": binary.name, "variant": "debug",
                "sha256": digest(binary), "source": "examples/demo.c",
                "source_sha256": digest(SOURCE), "origin": "fixture", "license": "MIT",
                "public": True, "reason": "kept to exercise the generated shape",
                "format": "ELF64 little-endian", "mint_arch": "arm64", "abi": "AAPCS64",
                "target": "aarch64-linux-android28", "toolchain": "android",
                "elf_machine": 183, "limits": limits, "compiler_flags": ["-O2"],
                "toolchain_versions": {"clang": "clang 19", "lld": "LLD 19"},
                "expect": {"functions": ["main"]},
            }],
            "raw": [{
                "program": "demo", "file": text.name, "sha256": digest(text),
                "source": "examples/demo.c", "source_sha256": digest(SOURCE),
                "origin": "fixture", "license": "MIT", "public": True,
                "reason": "kept to exercise the generated shape",
                "format": "raw .text mapping", "mint_arch": "arm64", "abi": "AAPCS64",
                "target": "aarch64-linux-android28", "toolchain": "android",
                "base": 0x10000, "entry": 0x10000, "limits": limits,
                "compiler_flags": ["-O2"],
                "toolchain_versions": {"clang": "clang 19"},
                "expect": {"functions": ["main"]},
            }],
        }
        if mutate:
            mutate(document)
        path = self.directory / "generated.json"
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        return path

    def test_generated_manifest_with_matching_digests_passes(self):
        result = run(self.generated(), "--base", self.directory)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_generated_unhashed_file_fails(self):
        result = run(self.generated(lambda document: document["samples"][0].pop("sha256")),
                     "--base", self.directory)
        self.assertFails(result, "sample demo-debug.elf: missing sha256")

    def test_generated_changed_digest_fails(self):
        result = run(self.generated(lambda document: document["samples"][0].update(
            sha256="0" * 64)), "--base", self.directory)
        self.assertFails(result, "sample demo-debug.elf: sha256 mismatch")

    def test_generated_closed_sample_in_public_set_fails(self):
        result = run(self.generated(lambda document: document["samples"][0].update(
            public=False)), "--base", self.directory)
        self.assertFails(result, "sample demo: non-public entry is reachable "
                                 "from the public artifact set")

    def test_generated_stripped_without_parent_fails(self):
        def mutate(document):
            document["samples"][0].update(variant="stripped", stripped_from="absent.elf",
                                          strip_flags=["--strip-all"])

        result = run(self.generated(mutate), "--base", self.directory)
        self.assertFails(result, "sample demo-debug.elf: missing stripped_from parent absent.elf")

    def test_generated_without_compiler_identity_fails(self):
        result = run(self.generated(lambda document: document["samples"][0].pop(
            "toolchain_versions")), "--base", self.directory)
        self.assertFails(result, "sample demo-debug.elf: missing toolchain_versions")

    def test_generated_without_reason_fails(self):
        result = run(self.generated(lambda document: document["samples"][0].pop("reason")),
                     "--base", self.directory)
        self.assertFails(result, "sample demo-debug.elf: missing reason")


if __name__ == "__main__":
    unittest.main()
