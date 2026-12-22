"""Frames, guards, tail transfers and calls that do not return in compiled code (ISA-02)."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG, FIXTURE = sys.argv[1], sys.argv[2], Path(sys.argv[3])
ONE, TWO = "uint32_t(uint32_t a)", "uint32_t(uint32_t a, uint32_t b)"
PROTOTYPES = {
    "callee_two": TWO, "fill_bytes": "void(uint8_t* p, uint32_t seed)", "guarded_buffer": ONE, "checked_divide": TWO,
    "always_aborts": "void(uint32_t code)", "calls_aborting": ONE, "globals": ONE, "tail_after_frame": TWO,
    "callee_near": TWO, "tail_condition": TWO, "frame_still_open": TWO, "link_replaced": TWO,
}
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
    stem = f"{arch}-{level}"
    binary = directory / f"{stem}.so"
    run(CLANG, f"--target={arch}-linux-android28", f"-{level}", "-fPIC", "-shared", "-nostdlib", "-fstack-protector-strong",
        "-fuse-ld=lld", "-Wl,-Bsymbolic-functions", FIXTURE, "-o", binary)
    rows = [line.split("\t") for line in run(TOOL, binary, "functions").splitlines() if line.startswith("0x")]
    names = {row[1]: row[0] for row in rows}
    check(set(PROTOTYPES) <= set(names), f"{stem}: functions missing", str(names))
    # The labels sit inside one unwind range; the body must stay whole.
    others = [name for name in names if name not in PROTOTYPES and name != "threaded" and not name.endswith("@plt")]
    check(not others, f"{stem}: labels became functions {others}")
    script = directory / f"{stem}.txt"
    order = list(PROTOTYPES)
    script.write_text("".join(f"edit {names[n]} prototype {PROTOTYPES[n]}\n" for n in order) +
                      "".join(f"decompile {names[n]}\n" for n in order), encoding="utf-8")
    output = run(TOOL, binary, "--project", directory / f"{stem}.mint", "--script", script)
    reports = dict(zip(order, re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]))
    for name in order:
        expected = "partial" if name in ("frame_still_open", "link_replaced") else "complete"
        check(reports[name].startswith(f"/* Decompilation status: {expected} */"), f"{stem} {name}: not {expected}", reports[name])
    for name in ("frame_still_open", "link_replaced"):
        check(LEAVES in reports[name] and "return callee" not in reports[name], f"{stem} {name}: an open frame was accepted", reports[name])
    for name, callee in (("guarded_buffer", "__stack_chk_fail"), ("checked_divide", "abort"), ("calls_aborting", "always_aborts")):
        check(re.search(rf"{callee}\w*\)?\(.*\);\n\s*__builtin_unreachable\(\); /\* the callee does not return \*/", reports[name]),
              f"{stem} {name}: the call to {callee} does not end its path", reports[name])
    check(len(re.findall(r"\bcallee_two\)?\(", reports["tail_after_frame"])) >= 2 or level == "O0",
          f"{stem} tail_after_frame: the tail transfer is not a call", reports["tail_after_frame"])
    check(re.search(r"\bcallee_near\)?\(", reports["tail_condition"]), f"{stem} tail_condition: no call", reports["tail_condition"])


with tempfile.TemporaryDirectory(prefix="mint-idioms-") as temporary:
    count = 0
    for target in ("aarch64", "x86_64"):
        for optimization in ("O0", "O1", "O2", "Os"):
            measure(target, optimization, Path(temporary))
            count += 1
print(f"compiler idioms: {count} binaries, {count * len(PROTOTYPES)} functions as expected")
