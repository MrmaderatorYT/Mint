#!/usr/bin/env python3
"""Count why decompiled functions of a corpus are incomplete.

For each binary: the outcome of every function (or of N evenly spaced ones), each
distinct reason counted once per function, and unmodelled instructions by mnemonic.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

INTRINSIC = "Instruction semantics are unmodeled: "


def run(tool, binary, *arguments, timeout):
    result = subprocess.run([tool, binary, *arguments], capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{binary}: {result.stderr.strip()[-400:]}")
    return result.stdout


def spaced(items, limit):
    if not limit or len(items) <= limit:
        return items
    return [items[i * len(items) // limit] for i in range(limit)]


def summarize(reports):
    states, reasons, mnemonics = Counter(), Counter(), Counter()
    for report in reports:
        states[report["state"]] += 1
        found = {re.sub(r" \d+ ", " N ", entry["reason"]) for entry in report["entries"] if entry["state"] != "complete"}
        mnemonics.update({reason[len(INTRINSIC):] for reason in found if reason.startswith(INTRINSIC)})
        reasons.update({INTRINSIC.rstrip(": ") if reason.startswith(INTRINSIC) else reason for reason in found})
    return {"functions": sum(states.values()), "states": dict(states.most_common()),
            "reasons": dict(reasons.most_common()), "unmodelled_instructions": dict(mnemonics.most_common())}


def measure(tool, binary, limit, timeout):
    rows = [line.split("\t") for line in run(tool, binary, "functions", timeout=timeout).splitlines() if line.startswith("0x")]
    # A PLT stub is the linker's jump through the GOT, not code of the program.
    addresses = [row[0] for row in rows if "plt-stub" not in row]
    chosen = spaced(addresses, limit)
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as script:
        script.write("".join(f"completeness {address}\n" for address in chosen))
        script.flush()
        output = run(tool, binary, "--script", script.name, timeout=timeout)
    reports = [json.loads(line) for line in output.splitlines() if line.startswith('{"state"')]
    if len(reports) != len(chosen):
        raise RuntimeError(f"{binary}: {len(chosen)} functions asked, {len(reports)} reported")
    return {"discovered": len(addresses), "plt_stubs": len(rows) - len(addresses), **summarize(reports)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool"); parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--limit", type=int, default=0, help="evenly spaced functions per binary; 0 means all")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    with ThreadPoolExecutor(args.jobs) as pool:
        results = dict(zip((binary.name for binary in args.binaries),
                           pool.map(lambda binary: measure(args.tool, binary, args.limit, args.timeout), args.binaries)))
    if args.json:
        args.json.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    for name, result in results.items():
        complete = result["states"].get("complete", 0)
        print(f"{name}: {complete}/{result['functions']} complete of {result['discovered']} discovered")
        for title in ("reasons", "unmodelled_instructions"):
            for key, count in list(result[title].items())[:25]:
                print(f"  {count:6} {key}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
