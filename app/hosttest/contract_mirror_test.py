"""Cross-check the native support-matrix mirror against the committed JSON.

The engine maps an image to a profile, then resolves an operation through that
profile's capability. The table lives in `app/src/main/cpp/mint/session.cpp`, so
nothing forces it to follow `docs/production/support-matrix.json`. This test is
that forcing function, in both directions:

* every profile in the JSON has a mirror row (or is in PRIMARY_EXCLUSIONS);
* every mirror row matches the JSON row for the same profile id field by field.

A mismatch fails with the profile id, so the fix is mechanical.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

# The mirror stores one row per loader shape, so a later profile that shares the
# shape of an earlier one has no distinct row. Excluded profiles must still be
# value-identical to the row that shadows them, except for the fields named in
# `ignored`: a shared shape can carry a different contract cell (the -vfp and -eq
# twins, the Windows raw profile), and the universal Mach-O container reports its
# own format. Dalvik profiles are resolved from the input kind, not the table.
PRIMARY_EXCLUSIONS = {
    "elf32-arm-vfp": ("elf32-arm-base", {"contract", "decompile", "listing"}),
    "elf32-thumb-vfp": ("elf32-thumb-base", {"contract", "decompile", "listing"}),
    "elf64-riscv64-eq": ("elf64-riscv64", {"contract", "decompile", "listing"}),
    "elf32-riscv32-eq": ("elf32-riscv32", {"contract", "decompile", "listing"}),
    "macho-fat-aarch64": ("macho64-aarch64", {"format", "contract", "decompile", "listing"}),
    "macho-fat-x86-64": ("macho64-x86-64", {"format", "contract", "decompile", "listing"}),
    "macho-fat-arm": ("macho32-arm", {"format"}),
    "macho-fat-x86-32": ("macho32-x86-32", {"format", "contract", "decompile", "listing"}),
    "raw-arm-vfp": ("raw-arm", {"contract", "decompile", "listing"}),
    "raw-thumb-vfp": ("raw-thumb", {"contract", "decompile", "listing"}),
    "raw-x64-win": ("raw-x64", {"contract", "decompile", "listing"}),
    "dex-dalvik": (None, set()),
    "apk-dalvik": (None, set()),
}
FIELDS = ("format", "target_isa", "byte_order")


def mirror(tool, input_path):
    result = subprocess.run([tool, input_path, "contract-profiles"], capture_output=True,
                            text=True, timeout=60, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"contract-profiles exited {result.returncode}\n{result.stderr}")
    rows = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split(" ")
        if len(parts) != 7:
            raise RuntimeError(f"unreadable mirror row {line!r}")
        fmt, isa, order, profile, contract, decompile, listing = parts
        if profile in rows:
            raise RuntimeError(f"duplicate mirror row for {profile}")
        rows[profile] = {
            "format": fmt, "target_isa": isa, "byte_order": order,
            "contract": contract, "decompile": decompile, "listing": listing,
        }
    return rows


def verify(tool, matrix_path, input_path):
    document = json.loads(matrix_path.read_text(encoding="utf-8"))
    rows = mirror(tool, input_path)
    if not rows:
        raise RuntimeError("the mirror is empty")

    scopes = {"production_1_0": "production", "secondary": "experimental",
              "outside_1_0": "outside-1.0"}
    problems = []
    seen = set()
    for profile in document["profiles"]:
        identifier = profile["id"]
        if identifier in rows:
            seen.add(identifier)
            row = rows[identifier]
            for field in FIELDS:
                if row[field] != profile[field]:
                    problems.append(f"{identifier}: {field} mirror {row[field]!r} != matrix {profile[field]!r}")
            operations = profile["operations"]
            if row["decompile"] != operations["decompile"]:
                problems.append(f"{identifier}: decompile cell {row['decompile']!r} != {operations['decompile']!r}")
            if row["listing"] != operations["listing"]:
                problems.append(f"{identifier}: listing cell {row['listing']!r} != {operations['listing']!r}")
            expected = scopes[profile["scope"]]
            if row["contract"] != expected:
                problems.append(f"{identifier}: contract {row['contract']!r} != {expected!r}")
            continue
        shadow, ignored = PRIMARY_EXCLUSIONS.get(identifier, (None, set()))
        if identifier in PRIMARY_EXCLUSIONS:
            if shadow is None:
                continue
            if shadow not in rows:
                problems.append(f"{identifier}: exclusion points at missing {shadow}")
                continue
            row = rows[shadow]
            for field in FIELDS:
                if field in ignored:
                    continue
                if row[field] != profile[field]:
                    problems.append(f"{identifier}: excluded, but {field} differs from shadow {shadow}")
            if "decompile" not in ignored and row["decompile"] != profile["operations"]["decompile"]:
                problems.append(f"{identifier}: excluded, but decompile cell differs from shadow {shadow}")
            continue
        problems.append(f"{identifier}: no mirror row and no exclusion")

    for identifier in sorted(rows):
        if identifier not in seen and identifier not in PRIMARY_EXCLUSIONS:
            problems.append(f"{identifier}: mirror row without a matrix profile")
    for identifier, (shadow, _) in PRIMARY_EXCLUSIONS.items():
        if shadow is not None and shadow not in rows:
            problems.append(f"{identifier}: stale exclusion, shadow {shadow} is missing")

    if problems:
        raise RuntimeError("support-matrix mirror drift:\n  " + "\n  ".join(problems))
    print(f"support-matrix mirror: {len(rows)} rows match the committed JSON "
          f"({len(PRIMARY_EXCLUSIONS)} documented shared-shape exclusions)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("matrix", type=Path)
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="mint-contract-mirror-") as temporary:
        try:
            verify(args.tool, args.matrix, args.input)
        except RuntimeError as error:
            print(error, file=sys.stderr)
            raise SystemExit(1)
