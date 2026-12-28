"""Produce independent Ghidra headless measurements on the QA-04 build."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import production_size


def stage(run, work, rows, indices):
    batches = defaultdict(list)
    for i in indices:
        row = rows[i]
        key = f"q{i:04}"
        profile = row["profile"]
        if "helper" in row:
            path = run / "portable" / row["file"]
            entry, focus = row["entry"], row["helper"]
            kind = profile if profile.startswith("raw-") else "fixed"
        else:
            path = (run / "programs" / profile / row["source"]).with_suffix(".elf")
            entry = focus = int(row["entry"], 16)
            kind = "pie"
        if run.resolve() not in path.resolve().parents or hashlib.sha256(path.read_bytes()).hexdigest() != row["binary_sha256"]:
            raise ValueError(f"input changed: {path}")
        batch = kind if kind.startswith("raw-") else "native"
        directory = work / batch
        directory.mkdir(exist_ok=True)
        shutil.copyfile(path, directory / (key + path.suffix))
        (work / (key + ".query")).write_text(f"{entry} {focus} {kind}\n")
        batches[batch].append(i)
    return batches


def analyze(home, work, rows, batches):
    for batch, indices in batches.items():
        args = [home / "support/analyzeHeadless", work, "mint_" + batch,
                "-import", work / batch, "-readOnly", "-analysisTimeoutPerFile", "60",
                "-max-cpu", "3", "-scriptPath", Path(__file__).resolve().parent]
        if batch != "native":
            bases = {rows[i]["base"] for i in indices}
            if len(bases) != 1:
                raise ValueError(f"expected a single declared base for {batch}")
            language = {"raw-a64-le": "AARCH64:LE:64:v8A", "raw-x64": "x86:LE:64:default"}[batch]
            args += ["-processor", language, "-loader", "BinaryLoader", "-loader-baseAddr",
                     hex(bases.pop()), "-preScript", "MintCorpus.java", "raw-entry", work]
        args += ["-postScript", "MintCorpus.java", "report", work]
        log = work / (batch + ".log")
        with log.open("w") as stream:
            subprocess.run(args, check=True, stdout=stream, stderr=subprocess.STDOUT,
                           timeout=120 + 90 * len(indices))
        for i in indices:
            record = json.loads((work / f"q{i:04}.json").read_text())
            if record["index"] != i or record["binary_sha256"] != rows[i]["binary_sha256"]:
                raise ValueError(f"Ghidra image mismatch: {i}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sample", action="store_true", help="smoke check one input per format and ISA")
    args = parser.parse_args()
    report = json.loads((args.run / "results.json").read_text())
    production_size.audit(report)
    rows = report["rows"]
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    indices = list(range(len(rows)))
    if args.sample:
        indices = list({(r["profile"], "helper" in r): i for i, r in enumerate(rows)}.values())
    batches = stage(args.run, work, rows, indices)
    analyze(args.home.resolve(), work, rows, batches)
    results = [json.loads((work / f"q{i:04}.json").read_text()) for i in indices]
    (work / "reference.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"Measured {len(results)} images, {sum(bool(r.get('decompiled')) for r in results)} bodies")


if __name__ == "__main__":
    main()
