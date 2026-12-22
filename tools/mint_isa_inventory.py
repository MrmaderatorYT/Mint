#!/usr/bin/env python3
"""Group the instructions of a compiled corpus into families and hold the result to a baseline.

Input: rows printed by mint_isa_inventory. A mnemonic is decoded when it has a row at all. The other
four stages are separate: lifted, understood by the optimizer, executed by the interpreter, rebuilt by
the assembler. A fifth one, verified, comes from machine_execution_test.py --coverage: the instruction ran in
a compiled function whose result equals the host build of the same source. The baseline lists the mnemonics
that miss a stage. A new entry in such a list or a mnemonic outside every family is an error. So is an aspect
(widths, flags, aliasing, compiler) that neither the coverage nor a named test shows and that has no stated reason.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "quality/isa-inventory.json"
STAGES = ("lifted", "optimized", "executed", "assembled", "verified")
COUNTED = ("optimized", "executed", "assembled")
ASPECTS = ("widths", "flags", "aliasing", "compiler")
CONDITION = r"(?:eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)"


def read(text):
    """Return {mode: {mnemonic: row}}; one mode may appear in several runs."""
    modes = defaultdict(dict)
    for line in text.splitlines():
        mode, mnemonic, uses, lifted, samples, optimized, executed, assembled, example = line.split("\t")
        row = modes[mode].setdefault(mnemonic, dict.fromkeys(("uses", "modelled", "samples", *COUNTED), 0) | {"example": example})
        for key, value in zip(("uses", "modelled", "samples", *COUNTED), (uses, lifted, samples, optimized, executed, assembled)):
            row[key] += int(value)
    return modes


def read_coverage(text):
    """Return {mode: {mnemonic: [widths, flags, aliased]}} merged over fixtures and levels."""
    modes = defaultdict(dict)
    for line in text.splitlines():
        mode, mnemonic, widths, flags, aliased = line.split("\t")
        row = modes[mode].setdefault(mnemonic, [set(), set(), False])
        row[0] |= {int(width) for width in widths.split(",") if width}
        row[1] |= set(flags)
        row[2] |= aliased == "1"
    return modes


def rule_group(mode):
    return "x86" if mode.startswith("x86") else "riscv" if mode.startswith("riscv") else "arm" if mode in ("arm32", "thumb") else mode


def family(rules, mode, mnemonic):
    for name, pattern in rules[rule_group(mode)].items():
        if re.fullmatch(pattern.replace("{cc}", CONDITION), mnemonic):
            return name
    return None


def measure(modes, rules, coverage):
    result, problems = {}, []
    problems += [f"{mode} {mnemonic}: ran, but no family" for mode, rows in coverage.items() for mnemonic in sorted(rows) if family(rules, mode, mnemonic) is None]
    for mode, rows in sorted(modes.items()):
        families = {}
        for mnemonic, row in sorted(rows.items()):
            name = family(rules, mode, mnemonic)
            if name is None:
                problems.append(f"{mode} {mnemonic}: no family")
                continue
            entry = families.setdefault(name, {"mnemonics": 0, "uses": 0, "shown": {"widths": [], "flags": "", "aliasing": 0}, "missing": {}})
            entry["mnemonics"] += 1
            entry["uses"] += row["uses"]
            done = {"lifted": row["modelled"] == row["uses"], **{stage: row[stage] > 0 for stage in COUNTED},
                    "verified": mnemonic in coverage.get(mode, {})}
            for stage in STAGES:
                if not done[stage]:
                    entry["missing"].setdefault(stage, []).append(mnemonic)
        for mnemonic, (widths, flags, aliased) in coverage.get(mode, {}).items():
            entry = families.get(family(rules, mode, mnemonic))
            if entry:
                shown = entry["shown"]
                shown["widths"] = sorted(widths | set(shown["widths"]))
                shown["flags"] = "".join(sorted(flags | set(shown["flags"])))
                shown["aliasing"] += aliased
        result[mode] = families
    return result, problems


def compare(measured, baseline):
    problems = []
    for mode, families in baseline.items():
        for name, expected in families.items():
            actual = measured.get(mode, {}).get(name)
            if actual is None:
                problems.append(f"{mode} {name}: absent from the corpus")
                continue
            for stage, mnemonics in actual["missing"].items():
                for mnemonic in sorted(set(mnemonics) - set(expected["missing"].get(stage, []))):
                    problems.append(f"{mode} {name}: {mnemonic} is no longer {stage}")
    for mode, families in measured.items():
        problems += [f"{mode} {name}: not in the baseline" for name in families if name not in baseline.get(mode, {})]
    return problems


def check_aspects(measured, tests, known):
    """Every family of every mode shows each aspect, by measurement, by a named test or by a stated reason."""
    problems = [f"unknown test {test}" for group in tests.values() for entry in group.values()
                for value in entry.values() if isinstance(value, list) for test in value if test not in known]
    for mode, families in measured.items():
        for name, entry in families.items():
            shown, stated = entry["shown"], tests.get(rule_group(mode), {}).get(name, {})
            verified = entry["mnemonics"] > len(entry["missing"].get("verified", []))
            evident = {"widths": shown["widths"], "flags": shown["flags"], "aliasing": shown["aliasing"], "compiler": verified}
            problems += [f"{mode} {name}: nothing shows {aspect}" for aspect in ASPECTS if not evident[aspect] and not stated.get(aspect)]
    return problems


def registered_tests():
    text = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "app/hosttest").rglob("*") if path.name == "CMakeLists.txt" or path.suffix == ".cmake")
    return set(re.findall(r"add_test\(\s*NAME\s+(\w+)", text)) | {"semantic_differential", "semantic_differential_fp"}


def summary(measured):
    lines = [f"{'mode':8} {'mnemonics':>9} {'uses':>7}" + "".join(f" {stage:>10}" for stage in STAGES)]
    for mode, families in measured.items():
        total = sum(entry["mnemonics"] for entry in families.values())
        missing = [sum(len(entry["missing"].get(stage, [])) for entry in families.values()) for stage in STAGES]
        lines.append(f"{mode:8} {total:9} {sum(entry['uses'] for entry in families.values()):7}" + "".join(f" {total - count:10}" for count in missing))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", type=Path)
    parser.add_argument("coverage", type=Path)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--update", action="store_true", help="record the measured state as the new baseline")
    arguments = parser.parse_args()
    document = json.loads(arguments.baseline.read_text(encoding="utf-8"))
    measured, problems = measure(read(arguments.table.read_text(encoding="utf-8")), document["rules"],
                                 read_coverage(arguments.coverage.read_text(encoding="utf-8")))
    problems += check_aspects(measured, document["tests"], registered_tests())
    print(summary(measured))
    if arguments.update and not problems:
        document["modes"] = measured
        arguments.baseline.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        problems += compare(measured, document["modes"])
    for problem in problems:
        print(f"isa inventory: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
