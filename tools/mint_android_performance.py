#!/usr/bin/env python3
"""Run the opt-in workspace performance probe on an isolated Android build."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid


PACKAGE = "com.ccs.mint.prod006test"
TEST_CLASS = "com.ccs.mint.ui.WorkspacePerformanceProbe#probe"
RUNNER = PACKAGE + ".test/androidx.test.runner.AndroidJUnitRunner"
ARCHITECTURES = {62: "x86_64", 183: "aarch64"}
MODES = ("measure", "native", "texts", "cancel")


def fixture_info(path):
    with path.open("rb") as source:
        header = source.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError(f"Expected a little-endian ELF64 fixture: {path}")
        arch = ARCHITECTURES.get(int.from_bytes(header[18:20], "little"))
        if arch is None:
            raise ValueError(f"Expected an AArch64 or x86-64 ELF fixture: {path}")
        digest = hashlib.sha256(header)
        size = len(header)
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return {"fixture": path.name, "fixture_arch": arch, "fixture_sha256": digest.hexdigest(), "fixture_bytes": size}


def read_result(text, mode, fixture):
    rows = re.findall(r"^INSTRUMENTATION_STATUS: mintPerf=(.+)$", text, re.MULTILINE)
    if len(rows) != 1 or not re.search(r"^[ \t]*OK \(1 test\)[ \t]*\r?$", text, re.MULTILINE):
        raise RuntimeError(f"Android performance probe failed:\n{text}")
    result = json.loads(rows[0])
    expected = {
        "schema": 1, "package": PACKAGE, "mode": mode,
        "fixture_bytes": fixture["fixture_bytes"], "fixture_sha256": fixture["fixture_sha256"],
    }
    for key, value in expected.items():
        if result.get(key) != value:
            raise RuntimeError(f"Android performance probe returned mismatched {key}: {result.get(key)}")
    if mode == "measure":
        cold = result.get("cold", {}).get("analysis_mode")
        warm = result.get("warm", {}).get("analysis_mode")
        if cold != "full" or warm not in {"restored", "full"}:
            raise RuntimeError(f"Unexpected analysis modes: cold={cold}, warm={warm}")
    elif mode == "native" and result.get("native", {}).get("analysis_mode") != "full":
        raise RuntimeError("Standalone native probe did not run full analysis")
    elif mode == "texts" and not result.get("texts", {}).get("decompile_ns"):
        raise RuntimeError("Android performance probe returned no texts")
    return result


def run_probe(adb, path, fixture, mode, entry, further, cancel_progress):
    name = "mint-perf-" + uuid.uuid4().hex
    workspace = f"cache/{name}"

    def shell(*args):
        return subprocess.run([*adb, "shell", *args], check=True, text=True, capture_output=True)

    shell("run-as", PACKAGE, "mkdir", "-p", workspace)
    try:
        with path.open("rb") as source:
            subprocess.run(
                [*adb, "shell", "-T", f"run-as {PACKAGE} sh -c 'cat > {workspace}/fixture.elf'"],
                stdin=source,
                stdout=subprocess.DEVNULL,
                check=True,
            )
        # Each am instrument invocation starts a fresh test process. Each gets
        # an independent fixture copy and neither mode reads user projects.
        instrument = shell(
            "am", "instrument", "-w", "-r",
            "-e", "class", TEST_CLASS,
            "-e", "mint_perf_run", name,
            "-e", "mint_perf_mode", mode,
            "-e", "mint_perf_entry", format(entry, "x"),
            "-e", "mint_perf_entries", ",".join(format(address, "x") for address in [entry, *further]),
            "-e", "mint_perf_cancel_progress", str(cancel_progress),
            RUNNER,
        )
        result = read_result(instrument.stdout, mode, fixture)
        if mode == "measure" and result.get("decompile_entry") != format(entry, "x"):
            raise RuntimeError(f"Android performance probe decompiled an unexpected entry: {result.get('decompile_entry')}")
        return result
    finally:
        # The generated directory exclusively contains this probe's files.
        try:
            shell("run-as", PACKAGE, "rm", "-r", workspace)
        except subprocess.CalledProcessError as error:
            print(f"Could not remove test-owned {workspace}: {error.stderr or error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--entry", type=lambda value: int(value, 16), help="Verified decompile entry, hexadecimal")
    parser.add_argument("--further", type=lambda value: [int(address, 16) for address in value.split(",")], default=[],
                        help="Entries that mode texts shows after --entry, hexadecimal, separated by commas")
    parser.add_argument("--build-label", required=True, help="Provenance label for the installed APK, such as the Git SHA")
    parser.add_argument("--mode", choices=MODES, action="append", help="Select modes; defaults to measure")
    parser.add_argument("--cancel-progress", type=int, default=11, help="Request cancel at this progress or later (default: 11)")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", help="Select one Android device by adb serial")
    args = parser.parse_args()
    modes = args.mode or ["measure"]
    if {"measure", "texts"} & set(modes) and (args.entry is None or not 0 <= args.entry < 1 << 64):
        parser.error("measure and texts require --entry with a 64-bit hexadecimal address")
    if args.repeat <= 0 or not 10 <= args.cancel_progress < 100:
        parser.error("--repeat must be positive and --cancel-progress must be between 10 and 99")
    adb = [args.adb, "-s", args.serial] if args.serial else [args.adb]
    try:
        fixture = fixture_info(args.fixture)
        for attempt in range(1, args.repeat + 1):
            for mode in modes:
                result = run_probe(adb, args.fixture, fixture, mode, args.entry or 0, args.further, args.cancel_progress)
                result.update(fixture, build_label=args.build_label, attempt=attempt)
                print(json.dumps(result, sort_keys=True), flush=True)
    except subprocess.CalledProcessError as error:
        print(error.stderr or error, file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
