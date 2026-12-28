"""Independent v1 consumer. Uses the CLI, published schema and support matrix only."""
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/production"
SCHEMA = json.loads((DOCS / "automation-v1.schema.json").read_text(encoding="utf-8"))
MATRIX = json.loads((DOCS / "support-matrix.json").read_text(encoding="utf-8"))
RAW = ("--raw", "x86-64", "0x1000", "0x1000")


def matches(value, spec):
    """Evaluate the local schema's keyword subset without a package download."""
    if "$ref" in spec and not matches(value, SCHEMA["$defs"][spec["$ref"].split("/")[-1]]):
        return False
    if "oneOf" in spec and sum(matches(value, case) for case in spec["oneOf"]) != 1:
        return False
    if "const" in spec and value != spec["const"]:
        return False
    if "enum" in spec and value not in spec["enum"]:
        return False
    if "type" in spec:
        kinds = spec["type"] if isinstance(spec["type"], list) else [spec["type"]]
        types = {"null": (type(None),), "string": (str,), "integer": (int,), "number": (int, float),
                 "boolean": (bool,), "object": (dict,), "array": (list,)}
        if not any(type(value) in types[kind] for kind in kinds):
            return False
    if type(value) in (int, float):
        if value < spec.get("minimum", value) or value > spec.get("maximum", value):
            return False
        if "exclusiveMinimum" in spec and value <= spec["exclusiveMinimum"]:
            return False
    if isinstance(value, str) and "pattern" in spec:
        return bool(re.fullmatch(spec["pattern"], value))
    if isinstance(value, list):
        return len(value) >= spec.get("minItems", 0) and all(matches(item, spec["items"]) for item in value)
    if isinstance(value, dict):
        if not set(spec.get("required", [])).issubset(value):
            return False
        return all(matches(value[key], subschema) for key, subschema in spec.get("properties", {}).items()
                   if key in value)
    return True


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def read_report(raw, kind):
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not matches(document, SCHEMA) or not matches(document, SCHEMA["$defs"][kind]):
        raise ValueError(f"invalid {kind} v1 report: {str(document)[:300]}")
    if kind == "completeness":
        if document["usable"] != (document["state"] in ("complete", "partial")):
            raise ValueError("inconsistent usability")
    if kind == "export" and "functions" in document:
        rows = document["functions"]
        if [row["entry"] for row in rows] != sorted({row["entry"] for row in rows}):
            raise ValueError("function order")
        for index, row in enumerate(rows):
            if row["index"] != index or any(target >= len(rows) for target in row["calls"]):
                raise ValueError("invalid call graph")
            for field in ("calls", "exitsTo"):
                if row[field] != sorted(set(row[field])):
                    raise ValueError("edge order")
        keys = [(row["address"], row["kind"]) for row in document["userAnnotations"]]
        if keys != sorted(set(keys)):
            raise ValueError("annotation order")
    return document


class AutomationConsumer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mint json ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "two.bin"
        self.source.write_bytes(bytes.fromhex("e8 01 00 00 00 c3 b8 2a 00 00 00 c3"))

    def invoke(self, *args, code=0):
        result = subprocess.run(args, capture_output=True, timeout=45)
        self.assertEqual(result.returncode, code, (result.stderr[-500:], args))
        return result.stdout

    def assert_cell(self, scope, profile, operation):
        row = next(item for item in MATRIX["profiles"] if item["id"] == profile)
        cell = row["operations"][operation]
        self.assertEqual(scope["profile"], profile)
        self.assertEqual(scope["cell"], cell)
        self.assertEqual(scope["contract"], MATRIX["capabilities"][cell]["status"])

    def test_large_addresses_call_indices_and_compatibility(self):
        base = 2 ** 53 + 1
        args = (TOOL, self.source, "--raw", "x86-64", hex(base), hex(base), "json")
        raw = self.invoke(*args)
        self.assertEqual(raw, self.invoke(*args))
        doc = read_report(raw, "export")
        self.assertEqual(doc["completeness"]["analysis"], "discovery")
        self.assert_cell(doc["completeness"], "raw-x64", "listing")
        self.assertEqual([row["entry"] for row in doc["functions"]], [base, base + 6])
        self.assertEqual(doc["functions"][0]["calls"], [1])
        for row in doc["functions"]:
            self.assert_cell(row["completeness"], "raw-x64", "listing")
        doc["future_field"] = True
        read_report(json.dumps(doc).encode(), "export")
        for version in (2, True, "1"):
            with self.assertRaises(ValueError):
                read_report(json.dumps(dict(doc, schema=version)).encode(), "export")
        doc["functions"][0]["calls"] = [2]
        with self.assertRaisesRegex(ValueError, "call graph"):
            read_report(json.dumps(doc).encode(), "export")

    def test_complete_partial_and_missing_are_distinct_queries(self):
        self.source.write_bytes(bytes.fromhex("b8 2a 00 00 00 c3"))
        indirect = self.root / "indirect.bin"
        indirect.write_bytes(bytes.fromhex("20 00 80 d2 20 00 1f d6"))
        for file, arch, profile, address, state in (
                (self.source, "x86-64", "raw-x64", "0x1000", "complete"),
                (indirect, "aarch64", "raw-a64-le", "0x1000", "partial"),
                (self.source, "x86-64", "raw-x64", "0xffffffffffffffff", "error")):
            args = (TOOL, file, "--raw", arch, "0x1000", "0x1000")
            raw = self.invoke(*args, "completeness", address)
            self.assertEqual(raw, self.invoke(*args, "completeness", address))
            doc = read_report(raw, "completeness")
            self.assertEqual(doc["address"], int(address, 16))
            self.assertEqual(doc["state"], state)
            self.assertEqual(doc["analysis"], "decompile")
            self.assert_cell(doc, profile, "decompile")
            for entry in doc["entries"]:
                self.assert_cell(entry, profile, "decompile")
            self.invoke(*args, "decompile", address, code=int(not doc["usable"]))
            with self.assertRaisesRegex(ValueError, "usability"):
                read_report(json.dumps(dict(doc, usable=not doc["usable"])).encode(), "completeness")

    def test_input_failures_and_explicit_budget(self):
        self.invoke(TOOL, code=2)
        for command, kind in ((("json",), "export"), (("completeness", "0x1000"), "completeness")):
            doc = read_report(self.invoke(TOOL, self.root / "missing", *command, code=1), kind)
            self.assertEqual(doc["error_code"], "io-error")
            self.assertEqual(doc.get("completeness", doc)["state"], "error")
        project = self.root / "oversized.mint"
        with project.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        raw = self.invoke(TOOL, self.source, *RAW, "--project", project, "json", code=1)
        doc = read_report(raw, "export")
        self.assertEqual(doc["error_code"], "too-large")
        self.assertEqual(doc["completeness"]["state"], "budget-exhausted")
        dex = bytearray(112)
        dex[:8] = b"dex\n035\0"
        struct.pack_into("<III", dex, 32, len(dex), len(dex), 0x12345678)
        struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]))
        self.source.write_bytes(dex)
        doc = read_report(self.invoke(TOOL, self.source, "json", code=1), "export")
        self.assertEqual(doc["error_code"], "unsupported")
        self.assertEqual(doc["completeness"]["state"], "unsupported")
        self.assertEqual(doc["completeness"]["analysis"], "export-json")

    def test_edited_project_reopens_with_valid_unicode(self):
        args = (TOOL, self.source, *RAW, "--project", self.root / "edits.mint")
        self.invoke(*args, "edit", "0x1006", "comment", b'bad\xff\x01"\\')
        self.invoke(*args, "edit", "0x1000", "comment", 'Зміни\t"✓"')
        raw = self.invoke(*args, "json")
        self.assertEqual(raw, self.invoke(*args, "json"))
        rows = read_report(raw, "export")["userAnnotations"]
        self.assertEqual([row["value"] for row in rows if row["kind"] == "comment"],
                         ['Зміни\t"✓"', 'bad\ufffd\x01"\\'])

    def test_cancelled_analysis_has_one_json_result_and_clean_retry(self):
        project = self.root / "cancel.mint"
        args = (TOOL, self.source, *RAW, "--project", project, "json")
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict(os.environ, MINT_TEST_STOP_AT="before-rename")) as child:
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    pid, status = os.waitpid(child.pid, os.WUNTRACED | os.WNOHANG)
                    if pid:
                        self.assertTrue(os.WIFSTOPPED(status))
                        break
                    time.sleep(0.01)
                else:
                    self.fail("project checkpoint was not reached")
                child.send_signal(signal.SIGINT)
                child.send_signal(signal.SIGCONT)
                raw, stderr = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 130, stderr)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        doc = read_report(raw, "export")
        self.assertEqual(doc["completeness"]["state"], "cancelled")
        self.assertEqual(doc["error_code"], "cancelled")
        self.assertFalse(project.exists())
        self.assertTrue(read_report(self.invoke(*args), "export")["functions"])

    def test_parallel_batch_input_order_and_limits(self):
        other = self.root / "other.bin"
        other.write_bytes(bytes.fromhex("b8 2a 00 00 00 c3"))
        missing = self.root / "missing"
        args = (sys.executable, ROOT / "tools/mint_batch.py", other, missing, self.source,
                "--tool", TOOL, *RAW, "--jobs", "2")
        for cap, status in ((4096, "ok"), (32, "output_limit")):
            output = self.root / str(cap)
            self.invoke(*args, "--output", output, "--max-output-bytes", str(cap), code=1)
            doc = read_report((output / "report.json").read_bytes(), "batch")
            rows = doc["results"]
            self.assertEqual([row["input"] for row in rows],
                             [str(path.resolve()) for path in (other, missing, self.source)])
            self.assertEqual([row["status"] for row in rows], [status, "failed", status])
            if status == "ok":
                for row in (rows[0], rows[2]):
                    read_report((output / row["output"]).read_bytes(), "export")

    def test_merge_preview_conflict_publish_and_reopen(self):
        projects = [self.root / name for name in ("base", "ours", "theirs")]
        for project in projects:
            self.invoke(TOOL, self.source, *RAW, "--project", project, "summary")
        incoming = (TOOL, self.source, *RAW, "--project", projects[2], "edit")
        for address in ("0x1006", "0x1000"):
            self.invoke(*incoming, address, "comment", "incoming")
        args = (sys.executable, ROOT / "tools/mint_merge.py", *projects)
        preview = self.invoke(*args)
        self.assertEqual(preview, self.invoke(*args))
        doc = read_report(preview, "merge")
        self.assertEqual([row["address"] for row in doc["changes"]], ["0x1000", "0x1006"])
        self.assertTrue(doc["ready"])
        self.assertFalse(doc["published"])
        merged = self.root / "merged"
        self.assertTrue(read_report(self.invoke(*args, "--output", merged), "merge")["published"])
        raw = self.invoke(TOOL, self.source, *RAW, "--project", merged, "json")
        rows = read_report(raw, "export")["userAnnotations"]
        self.assertEqual([row["value"] for row in rows if row["kind"] == "comment"], ["incoming"] * 2)
        self.invoke(TOOL, self.source, *RAW, "--project", projects[1], "edit", "0x1000", "comment", "local")
        conflict = read_report(self.invoke(*args, code=1), "merge")
        self.assertFalse(conflict["ready"])
        self.assertEqual(conflict["conflicts"][0]["ours"], "local")


if __name__ == "__main__":
    TOOL = Path(sys.argv.pop(1)).resolve()
    unittest.main()
