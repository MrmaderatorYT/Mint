"""Frames, guards, tail transfers, callees that remove their arguments and calls that do not return in compiled code (ISA-02, MEM-03)."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from isa_inventory_targets import TARGETS

TOOL, CLANG, FIXTURE = sys.argv[1], sys.argv[2], Path(sys.argv[3])
ONE, TWO = "uint32_t(uint32_t a)", "uint32_t(uint32_t a, uint32_t b)"
PROTOTYPES = {
    "callee_two": TWO, "fill_bytes": "void(uint8_t* p, uint32_t seed)", "guarded_buffer": ONE, "checked_divide": TWO,
    "always_aborts": "void(uint32_t code)", "calls_aborting": ONE, "globals": ONE, "tail_after_frame": TWO,
    "callee_near": TWO, "tail_condition": TWO, "frame_still_open": TWO, "link_replaced": TWO, "mixed_target": TWO,
}
EXCHANGES = {f"exchange_{name}": "uint32_t(uint32_t* p, uint32_t a, uint32_t b)" if name == "often" else "uint32_t(uint32_t* p, uint32_t a)" for name in ("larger", "often", "after_call")}
REMOVING = {"removes_two": "@stdcall32 " + TWO, "removes_by_jump": "@stdcall32 " + TWO, "around_removed": TWO}
# Without a frame pointer the locals are found through the stack pointer, which the calls move.
# Vector code of RISC-V is not lifted, and bare-metal targets have no unwind tables unless asked for.
EXTRA = {"x86_32": ["-fomit-frame-pointer"], "riscv64": ["-march=rv64gc"], "riscv32": ["-fasynchronous-unwind-tables"]}
LEAVES = "Branch leaves the recovered function"


def run(*command):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"compiler idioms: {label}\n{text}")


def measure(arch, level, directory):
    stem, prototypes = f"{arch}-{level}", {**PROTOTYPES, **{"x86_32": REMOVING, "x86_64": EXCHANGES}.get(arch, {})}
    binary, code = directory / f"{stem}.so", directory / f"{stem}.o"
    run(CLANG, *TARGETS[arch], *EXTRA.get(arch, []), f"-{level}", "-fPIC", "-fstack-protector-strong", "-c", FIXTURE, "-o", code)
    run(Path(CLANG).resolve().parent / "ld.lld", "-shared", "-X", "-Bsymbolic-functions", "--unresolved-symbols=ignore-all", code, "-o", binary)
    rows = [line.split("\t") for line in run(TOOL, binary, "functions").splitlines() if line.startswith("0x")]
    names = {row[1]: row[0] for row in rows}
    check(set(prototypes) <= set(names), f"{stem}: functions missing", str(names))
    # The labels sit inside one unwind range; the body must stay whole. ARM tables have no ranges.
    others = [name for name in names if name not in prototypes and name != "threaded" and not name.endswith("@plt") and not name.startswith("__Thumb")]
    check(not others or arch in ("arm", "thumb"), f"{stem}: labels became functions {others}")
    script = directory / f"{stem}.txt"
    order = list(prototypes)
    script.write_text("".join(f"edit {names[n]} prototype {prototypes[n]}\n" for n in order) +
                      "".join(f"decompile {names[n]}\n" for n in order), encoding="utf-8")
    output = run(TOOL, binary, "--project", directory / f"{stem}.mint", "--script", script)
    reports = dict(zip(order, re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]))
    # ARM has no divide instruction at this baseline: the helper it calls has no prototype here.
    unfinished = ("frame_still_open", "link_replaced", "mixed_target", *(["checked_divide"] if arch in ("arm", "thumb") else []))
    for name in order:
        expected = "partial" if name in unfinished else "complete"
        check(reports[name].startswith(f"/* Decompilation status: {expected} */"), f"{stem} {name}: not {expected}", reports[name])
    for name in ("frame_still_open", "link_replaced"):
        check(LEAVES in reports[name] and "return callee" not in reports[name], f"{stem} {name}: an open frame was accepted", reports[name])
    check("Indirect call target unproven" in reports["mixed_target"], f"{stem} mixed_target: the unknown target is not named", reports["mixed_target"])
    for name, callee in (("guarded_buffer", "__stack_chk_fail"), ("checked_divide", "abort"), ("calls_aborting", "always_aborts")):
        check(re.search(rf"{callee}\w*\)?\(.*\);\n\s*__builtin_unreachable\(\); /\* the callee does not return \*/", reports[name]),
              f"{stem} {name}: the call to {callee} does not end its path", reports[name])
    check(len(re.findall(r"\bcallee_two\)?\(", reports["tail_after_frame"])) >= 2 or level == "O0",
          f"{stem} tail_after_frame: the tail transfer is not a call", reports["tail_after_frame"])
    check(re.search(r"\bcallee_near\)?\(", reports["tail_condition"]), f"{stem} tail_condition: no call", reports["tail_condition"])
    for name in EXCHANGES if arch == "x86_64" and level != "O0" else ():
        check("__atomic_compare_exchange_n" in reports[name] and "?" not in reports[name] and "0xffffffff00000000" not in reports[name],
              f"{stem} {name}: the choice between two equal values is shown", reports[name])
    if arch == "x86_32":
        removed_arguments(stem, binary, directory, names, reports["around_removed"])
    return len(prototypes)


def removed_arguments(stem, binary, directory, names, body):
    # The local is written before the first call and read behind both, at the same place.
    check(re.search(r"(?s)\*(mint_stack_\w+) = [^;]*\+[^;]*;.*removes_two.*removes_by_jump.*= \*\1;", body), f"{stem} around_removed: the stack pointer drifts", body)
    leaves = [line.split("\t")[0] for line in run(TOOL, binary, "listing", names["removes_two"]).splitlines() if "ret 8" in line]
    check(len(leaves) == 1, f"{stem} removes_two: returns", str(leaves))
    # The reopened project derives it again, and a patched return moves the callers of both.
    script, caller = directory / f"{stem}-patch.txt", names["around_removed"]
    script.write_text(f"decompile {caller}\nedit {leaves[0]} patch c2 04 00\ndecompile {caller}\nundo\ndecompile {caller}\n", encoding="utf-8")
    output = run(TOOL, binary, "--project", directory / f"{stem}.mint", "--script", script)
    reopened, patched, undone = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    check(reopened.strip() == body.strip() and undone.strip() == body.strip(), f"{stem} around_removed: another text after a reload", reopened + undone)
    slots = [sorted(set(re.findall(r"entry SP - \d+", text))) for text in (body, patched)]
    check(slots[0] != slots[1], f"{stem} around_removed: the patched callee changes nothing", patched)


with tempfile.TemporaryDirectory(prefix="mint-idioms-") as temporary:
    with ThreadPoolExecutor(4) as pool:
        counts = list(pool.map(lambda job: measure(*job, Path(temporary)), [(arch, level) for arch in TARGETS for level in ("O0", "O1", "O2", "Os")]))
print(f"compiler idioms: {len(counts)} binaries, {sum(counts)} functions as expected")
