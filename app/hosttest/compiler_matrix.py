"""QA-05. Build Mint's arithmetic fixture on two runners and read every result.

python app/hosttest/compiler_matrix.py windows out/compiler   # x64 VsDevCmd
python3 app/hosttest/compiler_matrix.py linux out/compiler
python3 app/hosttest/compiler_matrix.py verify out/compiler build/host/mint_headless

Merge the two output trees before verification. No generated image is executed.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parent / "fixtures/compiler_matrix.c"
LEVELS = ("O0", "O1", "O2", "O3", "Os")
# MSVC has no /O3. Keep its native settings distinct from Clang's levels.
MSVC = {"Od": ["/Od"], "O1": ["/O1"], "O2": ["/O2"], "Ox": ["/Ox"], "Os": ["/O2", "/Os"]}
FUNCTIONS = {"matrix_tag": "0x2437", "matrix_add": " + ", "matrix_xor": " ^ "}


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=90)
    # LINK prints its banner and exits 1100 on /? with no input objects.
    help_banner = (command == ("link.exe", "/?") and result.returncode == 1100
                   and "Microsoft (R) Incremental Linker Version" in result.stdout + result.stderr)
    if result.returncode and not help_banner:
        raise RuntimeError(f"{' '.join(map(str, command))} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def require(ok, note):
    if not ok:
        raise AssertionError(note)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_digest():
    # Git checkouts on the Windows runner may use CRLF.
    return hashlib.sha256(SOURCE.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def cases(platform):
    if platform == "windows":
        compilers, targets, kinds = ("msvc", "clang-cl"), ("x86_64",), ("exe", "dll")
    else:
        compilers, targets, kinds = ("gcc", "clang"), ("x86_64", "aarch64"), ("pie", "so")
    for compiler, arch in itertools.product(compilers, targets):
        for opt, lto, kind in itertools.product(MSVC if compiler == "msvc" else LEVELS, (False, True), kinds):
            stem = f"{compiler}-{arch}-{opt}-{'lto' if lto else 'native'}"
            yield compiler, arch, opt, lto, f"{stem}-debug.{kind}", f"{stem}-stripped.{kind}"


def windows(compiler, arch, opt, lto, debug, stripped):
    msvc = compiler == "msvc"
    cc, linker = ("cl.exe", "link.exe") if msvc else ("clang-cl", "lld-link")
    options = MSVC[opt] if msvc else ["--target=x86_64-pc-windows-msvc", f"/clang:-{opt}"]
    if lto:
        options = [*options, "/GL" if msvc else "/clang:-flto"]
    with tempfile.TemporaryDirectory() as scratch:
        obj = Path(scratch) / "fixture.obj"
        log = run(cc, "/nologo", "/c", "/Z7", "/GS-", "/WX", *options, f"/Fo{obj}", *([] if msvc else ["--"]), SOURCE)
        require("D9002" not in log and "D9025" not in log, log)
        if not msvc:
            require(obj.read_bytes().startswith(b"BC\xc0\xde") == lto, f"{debug}: unexpected object format")
        mode = ["/dll", "/noentry"] if debug.suffix == ".dll" else ["/subsystem:console", "/entry:matrix_tag"]
        if msvc and lto:
            mode.append("/ltcg")
        for image in (debug, stripped):
            symbols = ["/debug:full", f"/pdb:{image.with_name(image.name + '.pdb')}"] if image == debug else ["/debug:none"]
            run(linker, "/nologo", "/nodefaultlib", "/dynamicbase", "/fixed:no", "/incremental:no",
                "/opt:ref", "/opt:noicf", f"/implib:{scratch}/fixture.lib", *mode, *symbols, f"/out:{image}", obj)


def linux(compiler, arch, opt, lto, debug, stripped):
    if compiler == "gcc":
        cc = ["gcc" if arch == "x86_64" else "aarch64-linux-gnu-gcc", "-fuse-ld=bfd"]
    else:
        cc = ["clang", f"--target={arch}-linux-gnu", "-fuse-ld=lld"]
    mode = ["-fPIE", "-pie", "-Wl,-E,-e,matrix_tag"] if debug.suffix == ".pie" else ["-fPIC", "-shared"]
    run(*cc, "-nostdlib", "-g", f"-{opt}", "-flto" if lto else "-fno-lto", *mode, SOURCE, "-o", debug)
    run("llvm-strip", "--strip-all", "-o", stripped, debug)


def build(platform, root):
    directory = root / platform
    directory.mkdir(parents=True, exist_ok=True)
    if platform == "windows":
        tools = [("cl.exe", "/?"), ("link.exe", "/?"), ("clang-cl", "--version"), ("lld-link", "--version")]
    else:
        tools = [(name, "--version") for name in ("gcc", "ld.bfd", "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-ld.bfd", "clang", "ld.lld")]
    versions = {}
    for tool, option in tools:
        lines = run(tool, option).strip().splitlines()
        # cl writes the version banner to stderr after the options on stdout.
        versions[tool] = next((s for s in lines if "Compiler Version" in s), lines[0])
    print(versions, flush=True)
    hashes = {}
    for compiler, arch, opt, lto, a, b in cases(platform):
        debug, stripped = directory / a, directory / b
        (windows if platform == "windows" else linux)(compiler, arch, opt, lto, debug, stripped)
        files = [debug, stripped]
        if platform == "windows":
            files.append(debug.with_name(debug.name + ".pdb"))
        for path in files:
            hashes[path.name] = digest(path)
    manifest = {"source": source_digest(), "tools": versions, "sha256": hashes}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{platform}: {len(hashes)} files, source SHA-256 {manifest['source']}")


def exports(image, arch, debug, pe):
    data = run("llvm-readobj", "--file-headers", "--sections", "--dyn-symbols", "--dynamic-table",
               "--coff-exports", "--coff-debug-directory", image)

    def field(label):
        return int(re.search(rf"\b{label}: (0x[0-9a-fA-F]+)", data)[1], 16)

    if pe:
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in data and "Magic: 0x20B" in data, "wrong PE machine")
        require("IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE" in data and field("BaseRelocationTableRVA"), "missing PE relocation")
        require(("IMAGE_FILE_DLL" in data) == (image.suffix == ".dll"), "wrong PE kind")
        require(("PDBFileName:" in data) == debug and "SymbolCount: 0\n" in data, "wrong PE debug mode")
        if debug:
            pdb = image.with_name(image.name + ".pdb")
            require(pdb.name in data and pdb.read_bytes().startswith(b"Microsoft C/C++ MSF 7.00"), "missing PDB")
        base = field("ImageBase")
        entry = field("AddressOfEntryPoint")
    else:
        machine = "EM_X86_64" if arch == "x86_64" else "EM_AARCH64"
        require(f"Machine: {machine}" in data and "Type: SharedObject" in data, "wrong ELF machine or type")
        require(bool(re.search(r"FLAGS_1.*\bPIE\b", data)) == (image.suffix == ".pie"), "wrong PIE flag")
        for name in (".debug_info", ".symtab"):
            require((f"Name: {name} " in data) == debug, f"wrong ELF {name} mode")
        base, entry = 0, field("Entry")
    symbols = re.findall(r"Name: (matrix_\w+)[^\n]*\n\s*(?:RVA|Value): (0x[0-9a-fA-F]+)", data)
    addresses = {name: base + int(value, 16) for name, value in symbols if name in FUNCTIONS}
    require(addresses.keys() == FUNCTIONS.keys() and len(set(addresses.values())) == 3, f"exports: {addresses}")
    expected = addresses["matrix_tag"] - base if image.suffix in (".exe", ".pie") else 0
    require(entry == expected, f"entry {entry:#x}, expected {expected:#x}")
    return addresses


def verify_image(tool, image, arch, debug, pe, script):
    addresses = exports(image, arch, debug, pe)
    commands = ["summary", "functions", *(f"decompile {addresses[name]:#x}" for name in FUNCTIONS)]
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    output = run(tool, image, "--script", script)
    summary, *bodies = re.split(r"(?m)^(?=/\* Decompilation status: )", output)
    fmt, isa = "PE32+" if pe else "ELF64", "arm64" if arch == "aarch64" else "x86-64"
    require(f"Format: {fmt} | {isa} |" in summary and "mode=full" in summary, summary)
    require(len(bodies) == len(FUNCTIONS), output)
    for (name, expr), body in zip(FUNCTIONS.items(), bodies):
        require(f"{addresses[name]:#x}\t{name}\t" in summary, f"{name} at wrong address\n{summary}")
        require(body.startswith("/* Decompilation status: complete */") and f" {name}(" in body, body)
        result = re.search(r"(?m)^ +return ([^;]+);", body)
        require(result and expr in result[1], f"{name} missing {expr!r}\n{body}")


def verify(root, tool):
    with tempfile.TemporaryDirectory() as scratch:
        for platform in ("linux", "windows"):
            directory = root / platform
            manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
            require(manifest["source"] == source_digest(), f"{platform} source mismatch")
            print(manifest["tools"], flush=True)
            expected, count = {}, 0
            for compiler, arch, opt, lto, a, b in cases(platform):
                for name in (a, b):
                    path = directory / name
                    expected[name] = digest(path)
                    if platform == "windows" and name == a:
                        pdb = path.with_name(path.name + ".pdb")
                        expected[pdb.name] = digest(pdb)
                    print(f"{expected[name]}  {name}", flush=True)
                    verify_image(tool, path, arch, name == a, platform == "windows", Path(scratch) / "read.txt")
                    count += 1
            require(expected == manifest["sha256"], f"{platform}: incomplete or changed artifacts")
            print(f"PASS {platform}: {count} binaries, {count * len(FUNCTIONS)} function checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("windows", "linux", "verify"))
    parser.add_argument("root", type=Path)
    parser.add_argument("tool", type=Path, nargs="?")
    args = parser.parse_args()
    if args.mode == "verify":
        if not args.tool:
            parser.error("verify requires mint_headless")
        verify(args.root, args.tool)
    else:
        build(args.mode, args.root)
