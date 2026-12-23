#!/usr/bin/env python3
"""Layouts that cross calls in compiled code against the offsets its compiler wrote into the image (TYPE-04).

usage: compiled_layouts_test.py layouts_tool clang fixture.c [filter]

Eight conventions at four optimization levels. A field that is no member, a member that is missing where the fixture
says it has to be visible, a wrong kind or size, and variants that are joined into one object are all errors.
"""
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from isa_inventory_targets import TARGETS
from memory_trace_test import build


def main():
    tool, clang, fixture = Path(sys.argv[1]), Path(sys.argv[2]).resolve(), Path(sys.argv[3])
    wanted = sys.argv[4] if len(sys.argv) > 4 else ""
    modes, errors, totals = [mode for mode in (*TARGETS, "windows64") if wanted in mode], [], [0] * 9
    with tempfile.TemporaryDirectory(prefix="mint-layouts-") as temporary, ThreadPoolExecutor(4) as pool:
        results = dict(zip(modes, pool.map(lambda mode: build(tool, clang, fixture, Path(temporary), mode), modes)))
    for mode, levels in results.items():
        for level, result in levels.items():
            label, rows = f"{mode}-{level}", [line.split("\t") for line in result.stdout.splitlines()]
            errors += [f"{label}: {' '.join(row[1:])}" for row in rows if row[0] == "wrong"]
            facts = next((list(map(int, row[1:])) for row in rows if row[0] == "facts"), None)
            if result.returncode not in (0, 1) or facts is None:
                errors.append(f"{label}: exit {result.returncode}: {result.stderr[-600:]}")
                continue
            functions, modelled, layouts, exact, part, wide, foreign, expected, passed = facts
            strict = [row[1] for row in rows if row[0] == "strict"]
            print(f"{label}: {modelled} of {functions} functions modelled{' (not ' + ', '.join(strict) + ')' if strict else ''}; {layouts} layouts, {exact} fields are members, {part} parts of one, {wide} wider than one; {foreign} shown by other functions, {expected} had to be there; {passed} arguments only handed on")
            print("\n".join(f"    {' '.join(row)}" for row in rows if row[0] == "wide"))
            totals = [total + fact for total, fact in zip(totals, facts)]
    print("\n".join(errors[:80]))
    print(f"compiled layouts: {sum(map(len, results.values()))} builds, {totals[2]} layouts, {totals[3]} fields are members, {totals[4]} parts, {totals[5]} wider, {totals[6]} shown by other functions, {totals[7]} had to be there, {len(errors)} differences")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
