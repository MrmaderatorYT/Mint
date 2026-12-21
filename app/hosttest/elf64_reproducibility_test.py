"""Compare fresh and restored analysis through the shipped headless commands."""

import argparse
import itertools
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


RAW_SCORE = {
    "aarch64": ("arm64", "a8 06 80 52 08 00 08 4a 00 1d 00 11 c0 03 5f d6"),
    "x86_64": ("x86-64", "83 f7 35 8d 47 07 c3"),
}
PROGRAMS = {
    "workspace-demo": ("checksum", "add_wide", "names_match"),
    "record-reader": ("record_entry", "count_category"),
}
EXPORT_MARKER = '\n{\n  "schema": '


def headless(tool, fixture, *args):
    result = subprocess.run([tool, fixture, *args], capture_output=True, text=True,
                            timeout=30, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{fixture.name}: {' '.join(map(str, args))} exited {result.returncode}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout


def compare(expected, actual, label):
    for number, (left, right) in enumerate(itertools.zip_longest(expected.splitlines(keepends=True),
                                                                actual.splitlines(keepends=True)), 1):
        if left != right:
            raise RuntimeError(f"{label}: first difference at line {number}\n"
                               f"expected {left!r}\nactual   {right!r}")


def exercise(tool, fixture, directory, entries, options=()):
    script = directory / (fixture.stem + ".mint-script")
    commands = ["summary", "json", "functions"]
    for address in entries:
        commands.extend(f"{command} {address:#x}" for command in
                        ("listing", "cfg", "ir", "refs", "provenance", "decompile"))
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    reordered = script.with_suffix(".reordered.mint-script")
    # Prime the independently rebuilt Session in a different function order
    # before requesting the same outputs as the baseline.
    warmup = [f"decompile {address:#x}" for address in reversed(entries)]
    reordered.write_text("\n".join(warmup + commands) + "\n", encoding="utf-8")

    def snapshot(project, expected_mode, query_script=script):
        output = headless(tool, fixture, *options, "--project", project, "--script", query_script)
        summary, marker, result = output.partition(EXPORT_MARKER)
        modes = re.findall(r"^mode=(\S+)", summary, re.MULTILINE)
        if modes != [expected_mode] or not marker:
            raise RuntimeError(f"{fixture.name}: expected {expected_mode} analysis and JSON export\n{summary}")
        exported, _ = json.JSONDecoder().raw_decode(marker.lstrip("\n") + result)
        discovered = {function["entry"] for function in exported["functions"] if function["instructions"]}
        if not set(entries) <= discovered:
            raise RuntimeError(f"{fixture.name}: missing selected entries {set(entries) - discovered}")
        statuses = re.findall(r"^/\* Decompilation status: (complete|partial) \*/$", result, re.MULTILINE)
        if len(statuses) != len(entries):
            raise RuntimeError(f"{fixture.name}: expected a usable diagnostic and Pseudo-C for each entry")
        return marker + result

    project = directory / (fixture.stem + ".mint")
    fresh = snapshot(project, "full")
    independent = snapshot(project.with_suffix(".independent.mint"), "full", reordered)
    compare(fresh, independent, fixture.name + " independent full analysis")
    reopened = snapshot(project, "restored")
    compare(fresh, reopened, fixture.name + " restored analysis")
    print(f"{fixture.name}: independent full analyses and validated cache restore agree")


STATES = {"complete", "partial", "unsupported", "budget-exhausted", "cancelled", "error"}


def headless_json(tool, fixture, *args):
    result = subprocess.run([tool, fixture, *args], capture_output=True, text=True,
                            timeout=30, check=False)
    text = result.stdout
    start = text.find('{\n  "schema"')
    if start < 0 and text.lstrip().startswith("{"):
        start = text.index("{")
    if start < 0:
        raise RuntimeError(f"{fixture.name}: no JSON in {' '.join(map(str, args))}\n{text}")
    return json.loads(text[start:]), result.returncode


def verify_completeness(tool, fixture, entries, cell, options=(), listing_cell=None):
    """Every surface states the outcome token and the contract cell it belongs to."""
    for address in entries:
        result = subprocess.run([tool, fixture, *options, "completeness", f"{address:#x}"],
                                capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"{fixture.name}: completeness exited {result.returncode}\n{result.stderr}")
        document = json.loads(result.stdout)
        if document["state"] not in STATES or document["analysis"] != "decompile":
            raise RuntimeError(f"{fixture.name}: bad completeness header {document}")
        if document["cell"] != cell:
            raise RuntimeError(f"{fixture.name}: decompile cell {document['cell']!r} != {cell!r}")
        if not document["usable"] or not document["entries"]:
            raise RuntimeError(f"{fixture.name}: usable function without a verdict")
        for item in document["entries"]:
            if item["state"] not in STATES or not item["analysis"] or not item["cell"]:
                raise RuntimeError(f"{fixture.name}: incomplete scope in {item}")

    # A missing function is an error, and it is not reported as anything else.
    missing = subprocess.run([tool, fixture, *options, "completeness", "0xdead"],
                             capture_output=True, text=True, timeout=30, check=False)
    absent = json.loads(missing.stdout)
    if absent["state"] != "error" or absent["usable"]:
        raise RuntimeError(f"{fixture.name}: missing function reported {absent}")

    exported, code = headless_json(tool, fixture, *options, "json")
    if code != 0:
        raise RuntimeError(f"{fixture.name}: full export exited {code}")
    header = exported["completeness"]
    if header["analysis"] != "discovery" or header["state"] not in {"complete", "partial"}:
        raise RuntimeError(f"{fixture.name}: export verdict {header}")
    if header["cell"] != (listing_cell or cell) or header["contract"] != "production":
        raise RuntimeError(f"{fixture.name}: export scope {header}")
    for function in exported["functions"]:
        scope = function["completeness"]
        if scope["analysis"] != "discovery" or scope["state"] not in STATES:
            raise RuntimeError(f"{fixture.name}: function scope {scope}")


def verify(tool, architecture, corpus, directory):
    for program, functions in PROGRAMS.items():
        debug = corpus / f"{program}-{architecture}-debug.elf"
        inventory = json.loads(headless(tool, debug, "json"))
        by_name = {function["name"]: function["entry"] for function in inventory["functions"]}
        entries = [by_name[name] for name in functions]
        exercise(tool, debug, directory, entries)
        exercise(tool, corpus / f"{program}-{architecture}-stripped.elf", directory, entries)
        verify_completeness(tool, debug, entries, "elf64_scalar_decompile", listing_cell="elf64_listing")

    raw = directory / "raw-score.bin"
    mode, instructions = RAW_SCORE[architecture]
    raw.write_bytes(bytes.fromhex(instructions))
    raw_options = ("--raw", mode, "0x4000", "0x4000")
    exercise(tool, raw, directory, [0x4000], options=raw_options)
    verify_completeness(tool, raw, [0x4000], "raw_core_decompile",
                        options=raw_options, listing_cell="raw_core_listing")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("architecture", choices=RAW_SCORE)
    parser.add_argument("corpus", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix=f"mint-elf64-reproducibility-{args.architecture}-") as temporary:
        try:
            verify(args.tool, args.architecture, args.corpus, Path(temporary))
        except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
            parser.exit(1, f"{args.architecture}: {error}\n")
