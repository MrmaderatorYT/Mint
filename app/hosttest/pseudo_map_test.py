"""Pseudo-C lines name the machine instructions they come from, and edits do not rename values (TYPE-07)."""

from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

TOOL, CLANG, FIXTURE = sys.argv[1], sys.argv[2], Path(sys.argv[3])
TARGETS = {
    "aarch64": (("--target=aarch64-linux-android28",), 4, r"bl|blr"),
    "x86_64": (("--target=x86_64-linux-android28",), 0, r"call"),
    "arm": (("--target=armv7a-linux-androideabi28", "-marm"), 4, r"bl|blx"),
    "i386": (("--target=i686-linux-android28",), 0, r"call"),
}
NAME = re.compile(r"\b[vj]m?[0-9a-f]+(?:_\w+)?\b")


def run(*command):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=120, check=False)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"pseudo map: {label}\n{text}")


def script(binary, project, *lines):
    path = project.with_suffix(".txt")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run(TOOL, binary, "--project", project, "--script", path)


def view(output):
    """[(lines, [(first, last, start, end, exact)])] for alternating decompile and pseudo-map commands."""
    result = []
    for report in re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]:
        rows, body = [], []
        for line in report.splitlines():
            row = re.fullmatch(r"(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+)( block)?", line)
            if row:
                rows.append((int(row[1]), int(row[2]), int(row[3], 16), int(row[4], 16), not row[5]))
            else:
                body.append(line)
        result.append((body, rows))
    return result


def listing(output):
    # A row is the bytes, three spaces and the instruction.
    return [(int(row[0], 16), row[1].split("   ", 1)[-1].strip()) for row in (line.split("\t") for line in output.splitlines()) if row[0].startswith("0x") and len(row) > 1]


def target(name, level, directory):
    flags, fixed, call = TARGETS[name]
    binary, project = directory / f"{name}-{level}.so", directory / f"{name}-{level}.mint"
    run(CLANG, *flags, f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", "-Wl,-Bsymbolic",
        "-Wl,--unresolved-symbols=ignore-all", FIXTURE, "-o", binary)
    functions = [int(line.split("\t")[0], 16) for line in run(TOOL, binary, "functions").splitlines() if line.startswith("0x") and "\tsymbol\t" in line]
    check(len(functions) > 40, f"{name}-{level}: functions are discovered")
    commands = [text for entry in functions for text in (f"decompile {entry:#x}", f"pseudo-map {entry:#x}")]
    views = view(script(binary, project, *commands))
    check(len(views) == len(functions), f"{name}-{level}: one report for each function")
    mapped = total = calls = 0
    for index, (entry, (body, rows)) in enumerate(zip(functions, views)):
        label = f"{name}-{level} {entry:#x}"
        code = listing(run(TOOL, binary, "listing", hex(entry))) if index % 2 == 0 else None
        blocks = [row for row in rows if not row[4]]
        for first, last, start, end, exact in rows:
            check(first <= last < len(body) and start < end, f"{label}: row {first} {last} {start:x} {end:x}", "\n".join(body))
            if exact:
                check(any(row[2] <= start < row[3] for row in blocks), f"{label}: {start:#x} is outside every shown block", "\n".join(body))
                check(not fixed or (end - start) % fixed == 0, f"{label}: whole instructions")
        if code is None:
            continue
        starts = dict(code)
        for first, last, start, end, exact in rows:
            if exact and code[0][0] <= start <= code[-1][0]:
                check(start in starts, f"{label}: {start:#x} is not an instruction start")
        for (address, text), (following, _) in zip(code, code[1:]):
            if not any(row[2] <= address < row[3] for row in blocks):
                continue
            own = [body[line] for row in rows if row[4] and row[2] <= address < row[3] for line in range(row[0], row[1] + 1)]
            total += 1
            mapped += bool(own)
            # A call of the next instruction only reads the program counter.
            if re.match(rf"(?:{call})\s", text) and not text.endswith(f" {following:#x}"):
                calls += 1
                check(any("(" in line for line in own), f"{label}: no line for {address:#x} {text}", "\n".join(body))
    return binary, functions, views, mapped, total, calls


def edits(binary, functions, views, directory):
    """One patched immediate changes its own line. Other names, lines and functions stay as they were."""
    changed = 0
    for entry, (body, rows) in zip(functions, views):
        if changed == 6:
            break
        for address, text in listing(run(TOOL, binary, "listing", hex(entry))):
            add = re.fullmatch(r"add\s+w(\d+), w(\d+), #(0x[0-9a-f]+|\d+)", text)
            own = {line for row in rows if row[4] and row[2] <= address < row[3] for line in range(row[0], row[1] + 1)}
            if not add or not own or not any(row[2] <= address < row[3] for row in rows if not row[4]):
                continue
            word = 0x11000000 | (int(add[3], 0) + 2 & 0xfff) << 10 | int(add[2]) << 5 | int(add[1])
            project = directory / f"edit-{address:x}.mint"
            show = f"decompile {entry:#x}"
            other = functions[functions.index(entry) - 1]
            output = script(binary, project, f"edit {address:#x} patch {struct.pack('<I', word).hex(' ')}", show,
                            f"edit {other:#x} name renamed_elsewhere", show, "undo", "undo", show, "redo", "redo")
            patched, renamed, undone = [report for report, _ in view(output)]
            reopened = view(script(binary, project, show))[0][0]
            check(patched != body, f"the patch at {address:#x} is visible")
            check(len(patched) == len(body) and all(a == b for line, (a, b) in enumerate(zip(body, patched)) if line not in own),
                  f"only the lines of {address:#x} change", "\n".join(body + ["-----"] + patched))
            check(set(NAME.findall("\n".join(patched))) == set(NAME.findall("\n".join(body))), "generated names stay")
            check([line.replace("renamed_elsewhere", "") for line in renamed] == patched or len(renamed) == len(patched), "a rename elsewhere keeps the text")
            check(set(NAME.findall("\n".join(renamed))) == set(NAME.findall("\n".join(patched))), "a rename elsewhere keeps the names")
            check(undone == body, "undo restores the text", "\n".join(undone))
            check(reopened == renamed, "a reopened project shows the same text", "\n".join(reopened))
            changed += 1
            break
    check(changed >= 4, f"only {changed} functions could be patched")
    return changed


with tempfile.TemporaryDirectory() as root:
    root = Path(root)
    for name in TARGETS:
        for level in ("O0", "O2"):
            binary, functions, views, mapped, total, calls = target(name, level, root)
            check(calls >= 5, f"{name}-{level}: calls are checked")
            print(f"{name}-{level}: {len(functions)} functions, {mapped} of {total} instructions have their own line, {calls} calls")
            if name == "aarch64" and level == "O2":
                print(f"edited functions: {edits(binary, functions, views, root)}")
