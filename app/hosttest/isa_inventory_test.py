"""Compiles ordinary C for the seven execution modes and checks the inventory against its baseline (ISA-01)."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile

from isa_inventory_targets import TARGETS

INVENTORY, EXECUTION, COMPILER, CLANG = sys.argv[1:5]
SOURCE, CORPUS = (Path(argument).resolve() for argument in sys.argv[5:7])
UPDATE = sys.argv[7:] == ["--update"]
FIXTURES = SOURCE / "app/hosttest/fixtures"
LUA = sorted(path for path in (SOURCE / "app/third_party/lua-5.5.1/src").glob("*.c") if path.name not in ("lua.c", "luac.c"))


def run(command, **options):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=300, check=False, **options)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def build(mode, directory):
    common = [CLANG, *TARGETS[mode], "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-w", "-Wl,--unresolved-symbols=ignore-all"]
    binaries = [CORPUS / f"{mode}-{level}.elf" for level in ("O0", "O2", "O3")]
    jobs = [(f"{name}-{level}", [f"-{level}", "-ffreestanding", FIXTURES / f"{name}.c"])
            for name in ("semantic_differential", "semantic_differential_fp") for level in ("O0", "O2")]
    jobs.append(("atomics", ["-O2", "-ffreestanding", FIXTURES / "isa_atomics.c"]))
    if mode != "riscv32":  # The toolchain has no C library for it.
        jobs.append(("lua", ["-O2", *LUA]))
    for name, arguments in jobs:
        binaries.append(directory / f"{name}-{mode}.elf")
        run([*common, *arguments, "-o", binaries[-1]])
    return run([INVENTORY, *binaries])


with tempfile.TemporaryDirectory(prefix="mint-isa-") as temporary:
    with ThreadPoolExecutor(4) as pool:
        rows = "".join(pool.map(lambda mode: build(mode, Path(temporary)), TARGETS))
    table = Path(temporary) / "inventory.tsv"
    table.write_text(rows, encoding="utf-8")
    coverage = Path(temporary) / "coverage.tsv"
    run([sys.executable, SOURCE / "app/hosttest/machine_execution_test.py", EXECUTION, COMPILER, CLANG, "--coverage", coverage])
    command = [sys.executable, SOURCE / "tools/mint_isa_inventory.py", table, coverage]
    print(run([*command, "--update"] if UPDATE else command))
