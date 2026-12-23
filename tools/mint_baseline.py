"""Compare coverage, cost and reviewed pseudo-C with the stored baseline (QA-09).

`check` fails on any difference. `update` stores the new values only with a reason and a reviewer, only after
the reviewed pseudo-C has been run beside its source, and it records every value that became worse.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "quality/baselines"
sys.path.insert(0, str(ROOT / "app/hosttest"))
import semantic_differential_test as semantic  # noqa: E402

INPUTS = [f"{arch}-O2.elf" for arch in ("aarch64", "x86_64", "arm", "thumb", "x86_32", "riscv32", "riscv64")] + [
    f"upstream/{name}-{arch}-{kind}.elf" for name, kind in (("lua", "stripped"), ("llvm-openmp", "packaged"), ("llvm-libcxx", "packaged"))
    for arch in semantic.ARCHES]
SAMPLE = 60  # Decompiled functions of one input, spread evenly over its address range.
REVIEWED = ("branch_phi", "short_circuit", "loop_exits", "switch_dense", "string_length", "local_array", "signed_divide",
            "alias_words", "stack_after_call", "tail_framed", "wide_multiply", "unknown_call")
HIGHER = {"functions", "complete"}  # Every other number is better when it is lower.
TOLERANCE = {"instructions": 0.05, "peak_bytes": 0.30}
# The allocator of macOS keeps memory for each processor and gives it back late. A busy machine then doubles the peak
# of the same run. With these settings the peak depends on the program.
ALLOCATOR = {"MallocMaxMagazines": "1", "MallocMediumZone": "0", "MallocLargeCache": "0"}


def decompiled(tool, binary, entries, directory):
    """One report for each entry. A function without usable C ends a script, so the rest runs in the next one."""
    reports, script, project = [], directory / "commands.txt", directory / f"{binary.name}.mint"
    while len(reports) < len(entries):
        script.write_text("".join(f"decompile {entry:#x}\n" for entry in entries[len(reports):]), encoding="utf-8")
        result = subprocess.run([tool, binary, "--project", project, "--script", script], capture_output=True, text=True, timeout=600, check=False)
        found = re.split(r"(?m)^(?=/\* Decompilation status: )", result.stdout)[1:]
        if not found:
            raise SystemExit(f"{binary.name} {entries[len(reports)]:#x}: no report\n{result.stderr[-800:]}")
        reports += found
    return reports


def coverage(tool, binary, directory):
    listed = json.loads(subprocess.run([tool, binary, "json"], capture_output=True, text=True, timeout=600, check=True).stdout)["functions"]
    entries = sorted(item["entry"] for item in listed)
    sample = entries if len(entries) <= SAMPLE else [entries[i * len(entries) // SAMPLE] for i in range(SAMPLE)]
    values = {"functions": len(entries), "incomplete": sum(item["incomplete"] for item in listed), "complete": 0, "partial": 0, "none": 0,
              "lines": 0, "gotos": 0, "casts": 0}
    usable = []
    for entry, report in zip(sample, decompiled(tool, binary, sample, directory)):
        state = re.match(r"/\* Decompilation status: ([\w-]+)", report).group(1)
        values["complete" if state == "complete" else "partial" if state == "partial" else "none"] += 1
        if state in ("complete", "partial"):
            usable.append(f"decompile {entry:#x}")
        code = re.sub(r"(?s)/\*.*?\*/", "", report)
        values["lines"] += sum(bool(line.strip()) for line in code.splitlines())
        values["gotos"] += len(re.findall(r"\bgoto\b", code))
        values["casts"] += len(re.findall(r"\((?:u?int\d+_t|uintptr_t|__u?int128_t)\*?\)", code))
    return values, usable


def cost(tool, binary, lines, directory):
    """The smaller of two runs; instructions hardly depend on what else the machine does."""
    script = directory / "commands.txt"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    best = {}
    for _ in range(2):
        text = subprocess.run(["/usr/bin/time", "-l", tool, binary, "--script", script], capture_output=True, text=True, timeout=600, check=False,
                              env={**os.environ, **ALLOCATOR}).stderr
        for name, label in (("instructions", "instructions retired"), ("peak_bytes", "peak memory footprint")):
            value = int(re.search(rf"(\d+)\s+{label}", text).group(1))
            best[name] = min(best.get(name, value), value)
    return best


def pseudo_c(tool, compiler, clang, directory):
    """Recovered text of the reviewed functions, and what running it beside the source found."""
    fixture = ROOT / "app/hosttest/fixtures/semantic_differential.c"
    (directory / "original.c").write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    texts, wrong = {}, []
    for arch in semantic.ARCHES:
        stem, reports = semantic.measure(tool, clang, fixture, semantic.FUNCTIONS, arch, "O2", directory)
        for name, (state, detail) in semantic.execute(compiler, semantic.FUNCTIONS, arch, stem, reports, directory).items():
            if state != "ok" and (stem, name) not in semantic.ALLOWED_PARTIAL:
                wrong.append(f"{stem} {name}: {state}: {detail}")
        texts[stem] = "\n".join(reports[name].strip() + "\n" for name in REVIEWED)
    return texts, wrong


def differences(group, name, old, new):
    """(text, worse) for every value outside its tolerance."""
    found = []
    for key in sorted(set(old) | set(new)):
        before, after = old.get(key), new.get(key)
        if before is None or after is None:
            found.append((f"{group} {name} {key}: {before} -> {after}", after is None))
        elif abs(after - before) > TOLERANCE.get(key, 0) * before:
            found.append((f"{group} {name} {key}: {before} -> {after}", (after < before) == (key in HIGHER)))
    return found


def compare(stored, current, texts):
    found = []
    for name, digest in current["inputs"].items():
        if stored["inputs"].get(name) != digest:
            found.append((f"input {name} differs from the one measured before", False))
    for group in ("coverage", "cost"):
        for name, values in current[group].items():
            before = stored[group].get(name)
            found += [(f"{group} {name}: new", False)] if before is None else differences(group, name, before, values)
        if group == "coverage":
            found += [(f"coverage {name}: no longer measured", True) for name in sorted(set(stored[group]) - set(current[group]))]
    for stem, text in texts.items():
        path = STORE / f"pseudo-c-{stem}.txt"
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            found.append((f"reviewed pseudo-C {stem} changed", False))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "update"))
    parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang"); parser.add_argument("corpus", type=Path)
    parser.add_argument("--cost", action="store_true", help="also compare instructions and memory; needs an optimized tool without sanitizers")
    parser.add_argument("--reason"); parser.add_argument("--reviewed-by")
    args = parser.parse_args(argv)
    if args.action == "update" and not (args.reason and args.reviewed_by and args.cost):
        parser.error("update needs --cost, --reason and --reviewed-by")
    path, host = STORE / "host.json", f"{platform.system()}-{platform.machine()}"
    stored = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"schema": 1, "inputs": {}, "coverage": {}, "cost": {}, "changes": []}
    current = {"inputs": {}, "coverage": {}, "cost": {}}
    with tempfile.TemporaryDirectory(prefix="mint-baseline-") as temporary:
        directory = Path(temporary)
        def measured(name):
            own = directory / name.replace("/", "-")
            own.mkdir()
            return coverage(args.tool, args.corpus / name, own)

        with ThreadPoolExecutor(3) as pool:
            measurements = dict(zip(INPUTS, pool.map(measured, INPUTS)))
        for name, (values, lines) in measurements.items():
            current["inputs"][name] = hashlib.sha256((args.corpus / name).read_bytes()).hexdigest()
            current["coverage"][name] = values
            if args.cost and platform.system() == "Darwin" and name.startswith("upstream/"):
                current["cost"][f"{host} {name}"] = cost(args.tool, args.corpus / name, lines, directory)
        texts, wrong = pseudo_c(args.tool, args.compiler, args.clang, directory)
    if wrong:
        print("the recovered C differs from its source; a baseline cannot accept this\n" + "\n".join(wrong))
        return 1
    if args.cost and not any(name.startswith(host) for name in stored["cost"]) and args.action == "check":
        print(f"cost: no baseline for {host}, not compared")
        current["cost"] = {}
    found = compare(stored, current, texts)
    if args.action == "check":
        for text, worse in found:
            print(("worse: " if worse else "changed: ") + text)
        print(f"baseline: {len(current['coverage'])} inputs, {len(current['cost'])} cost rows, {len(texts) * len(REVIEWED)} reviewed bodies, {len(found)} differences")
        return 1 if found else 0
    STORE.mkdir(parents=True, exist_ok=True)
    worse = [text for text, bad in found if bad]
    stored["changes"].append({"date": datetime.date.today().isoformat(), "reason": args.reason, "reviewed_by": args.reviewed_by, "worse": worse,
                              "other": len(found) - len(worse)})
    stored["inputs"], stored["coverage"] = current["inputs"], current["coverage"]
    stored["cost"].update(current["cost"])
    path.write_text(json.dumps(stored, indent=1) + "\n", encoding="utf-8")
    for stem, text in texts.items():
        (STORE / f"pseudo-c-{stem}.txt").write_text(text, encoding="utf-8")
    print(f"stored {len(found)} differences, {len(worse)} of them worse" + "".join(f"\nworse: {text}" for text in worse))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
