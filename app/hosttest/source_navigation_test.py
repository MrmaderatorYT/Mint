"""Source navigation on compiled files: chosen folders, missing files, several units (DBGDATA-06)."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG = sys.argv[1], sys.argv[2]
SHARED = "static inline __attribute__((always_inline)) int twice(int v) {\n  int r = v * 2;\n  return r ^ 5;\n}\n"
UNITS = {
    "a/unit.c": '#include "../inc/shared.h"\nint first(int v) {\n  int q = v + 41;\n  return twice(q);\n}\n',
    "b/unit.c": '#include "../inc/shared.h"\nint second(int v) {\n  int q = v - 17;\n  return twice(q) * 3;\n}\n',
}


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"source navigation: {label}\n{text}")


def run(*command, cwd=None):
    result = subprocess.run([str(part) for part in command], cwd=cwd, capture_output=True, text=True, timeout=120)
    check(result.returncode == 0, f"{command[0]} exits {result.returncode}", result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


def main():
    with tempfile.TemporaryDirectory(prefix="mint-source-") as temporary:
        base = Path(temporary).resolve()
        recorded, moved = base / "recorded", base / "moved"
        for name, text in {**UNITS, "inc/shared.h": SHARED}.items():
            (recorded / name).parent.mkdir(parents=True, exist_ok=True)
            (recorded / name).write_text(text)
        for level in ("O0", "O2"):
            binary, project = base / f"{level}.so", base / f"{level}.mint"
            run(CLANG, "--target=aarch64-linux-android28", f"-{level}", "-g", "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld",
                *(recorded / name for name in UNITS), "-o", binary)

            def mint(*lines):
                script = base / "script.txt"
                script.write_text("\n".join(lines) + "\n")
                return run(TOOL, binary, "--project", project, "--script", script)

            entries = dict(line.split("\t")[1::-1] for line in run(TOOL, binary, "functions").splitlines() if line.startswith("0x"))
            first, second = entries["first"], entries["second"]
            # Optimized code may start with an instruction of the inlined header function.
            if level == "O2":
                first, second = (next(row.split("\t")[0] for line in range(2, 6) for row in mint(f"source-lines {name}:{line}").splitlines()) for name in UNITS)
            line = {address: int(mint(f"source-map {address}").split("\t")[1]) for address in (first, second)}
            check(f"{recorded}/a/unit.c:{line[first]}" in mint(f"source {first}") and f"{recorded}/b/unit.c:{line[second]}" in mint(f"source {second}"),
                  f"{level}: files with one name stay apart")
            # The recorded files exist on this machine, and still nothing is opened without a chosen folder.
            text = mint(f"source-text {first}")
            check("no source folder is set" in text and "int first" not in text, f"{level}: recorded path is not opened", text)
            check(mint(f"source-map {first}").startswith(f"no-folder\t{line[first]}\t"), f"{level}: state without a folder")
            if not moved.exists():
                recorded.rename(moved)
            mint(f"source-root {recorded} {moved}")
            text = mint(f"source-text {first} 1", f"source-text {second} 1")
            for unit, address in (("a/unit.c", first), ("b/unit.c", second)):
                number = line[address]
                check(f"> {number}\t{UNITS[unit].splitlines()[number - 1]}" in text and f"  {number - 1}\t" in text, f"{level}: moved files are found", text)
            check(mint("source-roots") == f"{recorded}\t{moved}\n", f"{level}: the folder survives a reopen")
            # One header line has code in both units.
            lines = mint("source-lines shared.h:2").splitlines()
            check({row.split("\t")[3] for row in lines} == {"first", "second"}, f"{level}: header line in two units", "\n".join(lines))
            for row in lines:
                start, _, place, _ = row.split("\t")
                check(re.fullmatch(re.escape(f"{recorded}/") + r"(a/\.\./|b/\.\./)?inc/shared\.h:2(:\d+)?", place), f"{level}: place text", row)
                check("inlined twice, called at " in mint(f"source-text {start}"), f"{level}: the inlined call is shown", row)
                check("int r = v * 2;" in mint(f"source-text {start} 0"), f"{level}: address leads back to the line", row)
            check({row.split("\t")[3] for row in mint(f"source-lines unit.c:{line[first]}").splitlines()} >= {"first"} and all(
                  row.split("\t")[3] == "first" for row in mint(f"source-lines a/unit.c:{line[first]}").splitlines()), f"{level}: a longer name is exact")
            # A shorter file is another version of the source, not an empty line.
            (moved / "b/unit.c").write_text("int x;\n")
            check("may be another version" in mint(f"source-text {second}"), f"{level}: outdated file is reported")
            (moved / "b/unit.c").unlink()
            check("has no file b/unit.c" in mint(f"source-text {second}"), f"{level}: missing file is reported")
            (moved / "b/unit.c").write_text(UNITS["b/unit.c"])
            Path(f"{project}.sources").write_text("damaged")
            check("no-folder" in mint(f"source-map {first}"), f"{level}: a damaged folder list does not close the project")
            moved.rename(recorded)
        stripped = base / "stripped.so"
        run(CLANG, "--target=aarch64-linux-android28", "-O2", "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", recorded / "a/unit.c", "-o", stripped)
        entry = next(line.split("\t")[0] for line in run(TOOL, stripped, "functions").splitlines() if "\tfirst\t" in line)
        check("No source line" in run(TOOL, stripped, "source-text", entry), "a file without debug data says so")
    print("source navigation: folders, several units, missing and outdated files agree at two levels")


main()
