"""Reads the cases of computed jumps that nothing limits from their tables on ARM and Thumb (BLK-14).

The images are only analyzed. Every label of fixtures/open_tables.s returns a number of its own.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent / "fixtures" / "open_tables.s"
CASES = {
    "arm_gaps": (0, 2, 4), "arm_constants": (0, 2), "arm_data_behind": (0, 1, 2), "arm_more_data": (0, 1, 2), "arm_named_end": (0, 1),
    "arm_relocated": (0, 1), "thumb_odd": (0, 1, 2), "thumb_early": (0, 1, 2, 3), "thumb_data_behind": (), "thumb_half": (0, 2, 3),
    "thumb_two_tables": (0, 1, 2, 3, 4), "thumb_labels": (0, 1, 2), "last_labels": (0, 2),
}
# Values with the label of another one, and the outer switch of the two.
SAME = {("thumb_early", 2): 0, ("thumb_two_tables", 2): 0, ("thumb_two_tables", 4): 0xf00}
# A shared library names its functions also without symbols. In a program without them only calls say where one starts.
FORMS = {"shared": ["-shared", "-DSHARED"], "shared, stripped": ["-shared", "-DSHARED", "-s"],
         "static": ["-static", "-Wl,-e,_start"], "static, stripped": ["-static", "-Wl,-e,_start", "-s"]}


def run(*command):
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120, check=False)
    if done.returncode:
        raise SystemExit(f"{command[0]}: {done.stderr[-800:]}")
    return done.stdout


def expected(form, name):
    values = CASES[name]
    if name == "arm_relocated" and form.startswith("shared"):
        values = ()
    # Whole addresses can be those of other functions when nothing says where this one ends.
    if name in ("thumb_labels", "last_labels") and form == "static, stripped":
        values = ()
    return {value: 0x5000 + SAME.get((name, value), value) for value in values}


def shown(text):
    """The number that each case returns."""
    found, waiting = {}, []
    for line in text.splitlines():
        if case := re.match(r"\s*case (\d+)ULL:", line):
            waiting.append(int(case[1]))
        elif (result := re.match(r"\s*return (0x[0-9a-f]+);", line)) and waiting:
            found.update(dict.fromkeys(waiting, int(result[1], 16)))
            waiting = []
    return found | dict.fromkeys(waiting)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool"); parser.add_argument("clang"); parser.add_argument("--keep")
    arguments = parser.parse_args()
    failures = checked = 0
    with tempfile.TemporaryDirectory(prefix="mint-tables-") as directory:
        directory = Path(arguments.keep or directory)
        for number, (form, options) in enumerate(FORMS.items()):
            def build(name, flags):
                image = directory / name
                run(arguments.clang, "--target=armv7a-linux-gnueabi", "-x", "assembler-with-cpp", SOURCE, *flags, "-nostdlib", "-fuse-ld=lld",
                    "-Wl,-z,notext", "-o", image)
                return image
            image = build(f"tables-{number}", options)
            # The twin with symbols has the same layout.
            twin = build(f"named-{number}", [flag for flag in options if flag != "-s"])
            rows = [line.split("\t") for line in run(arguments.tool, twin, "functions").splitlines()]
            names = {row[1]: int(row[0], 16) for row in rows if len(row) > 2 and row[1] in CASES}
            for name in CASES:
                if name == "arm_more_data" and "stripped" in form:
                    continue
                text = run(arguments.tool, image, "decompile", hex(names[name])) if name in names else ""
                checked += 1
                problem = None
                if "(void)" not in text and "switch" not in text:
                    problem = f"no function at {names.get(name)}"
                elif shown(text) != expected(form, name):
                    problem = f"cases {shown(text)}, expected {expected(form, name)}"
                elif "proven table indices" in text or "Decompilation status: complete" in text:
                    problem = "nothing limits the index, but the list is shown as proved"
                if problem:
                    failures += 1
                    print(f"open tables: {form}: {name}: {problem}", file=sys.stderr)
    print(f"{checked} tables in {len(FORMS)} images, {failures} problems")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
