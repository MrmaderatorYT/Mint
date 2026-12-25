#!/usr/bin/env python3
"""A library contract belongs to one function of one library, not to a name (MEM-03).

usage: library_contract_test.py contracts_tool clang [filter]

Images import the same names from the reviewed library, from another one, in another version, without a version, by
ordinal, or define them themselves. Only the first kind may have a contract. The reviewed tables are compared with the
stub libraries and the headers of the NDK next to `clang` and with the macOS SDK when they are there. Nothing is executed.
"""
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from container_matrix_test import ELF_TARGETS, Check, Facts, run

CALL = {"aarch64": "bl", "x86_64": "call", "arm": "bl", "x86_32": "call", "riscv64": "call"}


def assembled(clang, target, path, text):
    source, output = path.with_suffix(".s"), path.with_suffix(".o")
    source.write_text(text)
    run(clang, f"--target={target}", "-c", source, "-o", output)
    return output


# ---------------------------------------------------------------------------------------------------- ELF
def elf_image(clang, directory, arch, name, providers, imports, own=()):
    """`providers`: soname to {version or "": names}. `imports`: names called and stored in a table, in that library order."""
    target, build = ELF_TARGETS[arch], directory / f"elf-{arch}-{name}"
    build.mkdir()
    libraries = []
    for index, (soname, versions) in enumerate(providers):
        names = [symbol for group in versions.values() for symbol in group]
        code = assembled(clang, target, build / f"provider{index}", ".text\n" + "".join(f".globl {s}\n.type {s},%function\n{s}:\n.long 0\n.size {s},.-{s}\n" for s in names or ["nothing"]))
        library, options = build / f"provider{index}.so", []
        if any(versions):
            script = build / f"provider{index}.map"
            script.write_text("".join(f"{version} {{ global: {'; '.join(group)}; }};\n" for version, group in versions.items() if version))
            options = [f"-Wl,--version-script={script}"]
        run(clang, f"--target={target}", "-shared", "-nostdlib", "-fuse-ld=lld", f"-Wl,-soname,{soname}", *options, code, "-o", library)
        libraries.append(library)
    word = ".long" if arch in ("arm", "x86_32") else ".quad"
    plt = "@PLT" if arch == "x86_32" else ""
    text = ".text\n.globl caller\n.type caller,%function\ncaller:\n" + "".join(f"{CALL[arch]} {s}{plt}\n" for s in imports)
    text += "".join(f".globl {s}\n.type {s},%function\n{s}:\n.long 0\n.size {s},.-{s}\n" for s in own)
    # The loader fills both tables, and the program can write to the second one.
    for section in ('.section .data.rel.ro,"aw"', ".data"):
        text += f"{section}\n.balign 8\n" + "".join(f"{word} {s}\n" for s in imports)
    image = build / "image.so"
    run(clang, f"--target={target}", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,--no-as-needed", "-Wl,-z,lazy", "-Wl,--unresolved-symbols=ignore-all",
        assembled(clang, target, build / "image", text), *libraries, "-o", image)
    return image


def elf_cases(arch):
    """name, providers, own names, expected contract by imported name."""
    new = "_Znwm" if arch not in ("arm", "x86_32") else "_Znwj"
    other = "_Znwj" if new == "_Znwm" else "_Znwm"
    text = ["memcpy", "strlen", "malloc", "free"]
    bionic = {s: f"bionic.libc r2 {s}@LIBC" for s in text}
    none = {s: "-" for s in text}
    glibc = "GLIBC_2.27" if arch == "riscv64" else "GLIBC_2.17" if arch == "aarch64" else "GLIBC_2.4" if arch == "arm" else "GLIBC_2.2.5"
    cases = [
        ("reviewed", [("libc.so", {"LIBC": text})], (), bionic),
        ("later-function", [("libc.so", {"LIBC_N": ["strchrnul"]})], (), {"strchrnul": "bionic.libc r2 strchrnul@LIBC_N"}),
        ("later-function-early", [("libc.so", {"LIBC": ["strchrnul"]})], (), {"strchrnul": "-"}),
        ("math", [("libm.so", {"LIBC": ["cosf", "strlen"]})], (), {"cosf": "-" if arch == "x86_32" else "bionic.libm r2 cosf@LIBC", "strlen": "-"}),
        ("glibc", [("libc.so.6", {glibc: text})], (), {s: f"glibc.libc r2 {s}@{glibc}" for s in text}),
        ("glibc-new-symbol-version", [("libc.so.6", {"GLIBC_2.42": text})], (), {s: f"glibc.libc r2 {s}@GLIBC_2.42" for s in text}),
        # The same names, but not the reviewed function.
        ("glibc-after-the-review", [("libc.so.6", {"GLIBC_2.43": text})], (), none),
        ("glibc-private", [("libc.so.6", {"GLIBC_PRIVATE": text})], (), none),
        ("glibc-malformed", [("libc.so.6", {"GLIBC_2.": ["memcpy"], "GLIBC_2.4x": ["strlen"], "GLIBC_2.4.": ["malloc"], "GLIBC_20.4": ["free"]})], (), none),
        ("other-library", [("libhooks.so", {"LIBC": text})], (), none),
        ("similar-library", [("libc.so.7", {"LIBC": text}), ("mylibc.so", {"LIBC": ["memmove"]})], (), {**none, "memmove": "-"}),
        ("other-version", [("libc.so", {"HOOKS_1": text})], (), none),
        ("mixed-versions", [("libc.so", {"LIBC": ["memcpy", "strlen"], "LIBC_PLATFORM": ["malloc", "free"]})], (), {**bionic, "malloc": "-", "free": "-"}),
        ("no-version", [("libc.so", {"": text})], (), none),
        ("glibc-version-of-bionic", [("libc.so", {glibc: text})], (), none),
        ("bionic-version-of-glibc", [("libc.so.6", {"LIBC": text})], (), none),
        ("similar-names", [("libc.so", {"LIBC": ["memcpy_", "_memcpy", "xstrlen", "Malloc", "memcpy.old"]})], (), {s: "-" for s in ("memcpy_", "_memcpy", "xstrlen", "Malloc", "memcpy.old")}),
        # The image defines the name itself: its own function can be the one that is called.
        ("own-function", [("libc.so", {"LIBC": text})], ("strlen",), {**bionic, "strlen": "-"}),
        # A function that returns twice ends the model whoever provides it.
        ("returns-twice", [("libhooks.so", {"X": ["setjmp", "_setjmp", "sigsetjmp"]}), ("libc.so", {"LIBC": ["vfork"]})], (), {s: "returns-twice" for s in ("setjmp", "_setjmp", "sigsetjmp", "vfork")}),
        # Android's C++ runtime has no symbol versions. The first library that can provide the name has to be the reviewed one.
        ("runtime", [("libc.so", {"LIBC": ["strlen"]}), ("libc++_shared.so", {"": [new, "_ZdlPv"]})], (),
         {"strlen": "bionic.libc r2 strlen@LIBC", new: f"llvm.libc++ r2 {new}", "_ZdlPv": "llvm.libc++ r2 _ZdlPv"}),
        ("runtime-behind-a-stranger", [("libhooks.so", {"": ["hook"]}), ("libc++_shared.so", {"": [new, "_ZdlPv"]})], (), {new: "-", "_ZdlPv": "-"}),
        ("runtime-behind-a-versioned-one", [("libstdc++.so.6", {"GLIBCXX_3.4": ["other"]}), ("libc++_shared.so", {"": [new]})], (), {new: "-"}),
        ("runtime-elsewhere", [("libhooks.so", {"": [new, "_ZdlPv"]})], (), {new: "-", "_ZdlPv": "-"}),
        ("runtime-gnu", [("libstdc++.so.6", {"GLIBCXX_3.4": [new, "_ZdlPv"], "CXXABI_1.3": ["__cxa_begin_catch"]})], (),
         {new: f"gnu.libstdc++ r2 {new}@GLIBCXX_3.4", "_ZdlPv": "gnu.libstdc++ r2 _ZdlPv@GLIBCXX_3.4", "__cxa_begin_catch": "gnu.libstdc++ r2 __cxa_begin_catch@CXXABI_1.3"}),
        ("runtime-gnu-vendor", [("libstdc++.so.6", {"GLIBCXX_VENDOR": [new]})], (), {new: "-"}),
        # The mangled name holds the size of size_t.
        ("runtime-other-width", [("libc++_shared.so", {"": [other]})], (), {other: "-"}),
        ("log", [("liblog.so", {"": ["__android_log_print"]})], (), {"__android_log_print": "bionic.liblog r2 __android_log_print"}),
        ("log-elsewhere", [("libhooks.so", {"": ["__android_log_print"]})], (), {"__android_log_print": "-"}),
    ]
    if arch == "arm":
        cases.append(("run-time-abi", [("libc.so", {"LIBC_N": ["__aeabi_memcpy"], "LIBC": ["__aeabi_memset"]})], (), {"__aeabi_memcpy": "bionic.libc r2 __aeabi_memcpy@LIBC_N", "__aeabi_memset": "-"}))
    return cases


def compare(check, facts, expected, own=(), tables=True):
    slots, called = {}, {}
    for name, contract in facts.all("slot"):
        slots.setdefault(name, set()).add(contract)
    for name, contract in facts.all("stub"):
        called.setdefault(name, set()).add(contract)
    for name, contract in expected.items():
        # What the image defines itself is no import, although another library can replace it.
        check.same(f"contract of {name}", slots.get(name, {"no slot"}), {"no slot" if name in own else contract})
        check.same(f"contract of a call to {name}", called.get(name, {"no stub"}), {contract})
    # A variable can point somewhere else by the time of the call.
    check.same("variables", {tuple(row) for row in facts.all("variable")}, [(name, "-") for name in expected] if tables else [])
    known = {name for name, contract in expected.items() if contract not in ("-", "returns-twice")}
    edited = {name: contract for name, contract in facts.all("edited")}
    check.same("edited slot", {name for name, contract in edited.items() if contract == "-"}, known | {name for name, contract in expected.items() if contract == "returns-twice"})
    check.that("addresses of another kind", all(row[0] in ("slot", "variable", "stub", "edited") for row in facts.rows))
    check.that("the image defines the name", all(name in slots or name in called for name in own))


def elf(tool, clang, directory, arch):
    checks = []
    for name, providers, own, expected in elf_cases(arch):
        check = Check(f"elf-{arch}-{name}")
        compare(check, Facts(tool, elf_image(clang, directory, arch, name, providers, list(expected), own)), expected, own)
        checks.append(check)
    # Sections are for the linker; the version tables are found through the dynamic section.
    image = elf_image(clang, directory, arch, "stripped", *elf_cases(arch)[0][1:2], ["memcpy", "strlen"])
    bare = image.with_suffix(".bare")
    run(clang.parent / "llvm-objcopy", "--strip-sections", image, bare)
    check = Check(f"elf-{arch}-sectionless")
    compare(check, Facts(tool, bare), {s: f"bionic.libc r2 {s}@LIBC" for s in ("memcpy", "strlen")})
    return [*checks, check]


# ----------------------------------------------------------------------------------------------------- PE
def pe(tool, clang, directory, arch):
    checks, bin_dir = [], clang.parent
    machine = {"x86_64": "x64", "i686": "x86", "aarch64": "arm64"}[arch]
    underscore = "_" if arch == "i686" else ""
    ucrt = {s: f"windows.ucrt r2 {s}" for s in ("strlen", "malloc", "_errno")}
    cases = [
        ("reviewed", [("ucrtbase.dll", ["strlen", "malloc", "_errno"]), ("VCRUNTIME140.dll", ["memcpy", "strchr"])], {**ucrt, "memcpy": "windows.vcruntime140 r2 memcpy", "strchr": "windows.vcruntime140 r2 strchr"}),
        ("api-set", [("api-ms-win-crt-string-l1-1-0.dll", ["strlen"]), ("API-MS-WIN-CRT-HEAP-L1-1-0.DLL", ["malloc"])], {s: ucrt[s] for s in ("strlen", "malloc")}),
        ("other-library", [("hooks.dll", ["strlen", "malloc", "memcpy"])], {s: "-" for s in ("strlen", "malloc", "memcpy")}),
        ("other-runtime", [("msvcrt.dll", ["strlen", "malloc"]), ("VCRUNTIME141.dll", ["memcpy"])], {s: "-" for s in ("strlen", "malloc", "memcpy")}),
        # The compiler's helpers and the C library are two libraries.
        ("wrong-half", [("ucrtbase.dll", ["memcpy"]), ("VCRUNTIME140.dll", ["strlen"])], {"memcpy": "-", "strlen": "-"}),
        ("returns-twice", [("VCRUNTIME140.dll", ["_setjmp"]), ("hooks.dll", ["__intrinsic_setjmp"])], {"_setjmp": "returns-twice", "__intrinsic_setjmp": "returns-twice"}),
        ("similar-names", [("ucrtbase.dll", ["Strlen", "malloc_", "_strlen"])], {s: "-" for s in ("Strlen", "malloc_", "_strlen")}),
        ("ordinal", [("ucrtbase.dll", ["strlen @7 NONAME"])], {"ordinal_7": "-"}),
    ]
    for name, providers, expected in cases:
        build = directory / f"pe-{arch}-{name}"
        build.mkdir()
        libraries, imports = [], []
        for index, (library, names) in enumerate(providers):
            definition = build / f"provider{index}.def"
            definition.write_text(f"LIBRARY {library}\nEXPORTS\n" + "".join(f" {s}\n" for s in names))
            libraries.append(build / f"provider{index}.lib")
            run(bin_dir / "llvm-lib", f"/machine:{machine}", f"/def:{definition}", f"/out:{libraries[-1]}")
            imports += [s.split()[0] for s in names]
        call = "bl" if arch == "aarch64" else "call"
        text = f".text\n.globl {underscore}start\n{underscore}start:\n" + "".join(f"{call} {underscore}{s}\n" for s in imports)
        code = assembled(clang, f"{arch}-pc-windows-msvc", build / "image", text)
        image = build / "image.dll"
        run(bin_dir / "lld-link", "/dll", "/entry:start", "/nodefaultlib", "/safeseh:no" if arch == "i686" else "/dynamicbase", f"/out:{image}", code, *libraries)
        facts = Facts(tool, image)
        # Slots are listed as "library!name".
        facts.rows = [[row[0], row[1].split("!")[-1], *row[2:]] if len(row) > 2 else row for row in facts.rows]
        check = Check(f"pe-{arch}-{name}")
        compare(check, facts, expected, tables=False)
        checks.append(check)
    return checks


# ------------------------------------------------------------------------------------------------- Mach-O
def macho(tool, clang, directory, arch):
    checks, bin_dir = [], clang.parent
    system, runtime = "/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib"
    cases = [
        ("reviewed", [(system, ["strlen", "malloc", "__error"]), (runtime, ["_Znwm"])], [], {**{s: f"darwin.libSystem.B r2 {s}" for s in ("strlen", "malloc", "__error")}, "_Znwm": "darwin.libc++ r2 _Znwm"}),
        ("other-library", [("@rpath/libhooks.dylib", ["strlen", "malloc"])], [], {"strlen": "-", "malloc": "-"}),
        ("similar-path", [("@rpath/libSystem.B.dylib", ["strlen"]), ("/usr/lib/libSystem.C.dylib", ["malloc"])], [], {"strlen": "-", "malloc": "-"}),
        ("wrong-library", [(runtime, ["strlen"]), (system, ["_Znwm"])], [], {"strlen": "-", "_Znwm": "-"}),
        # One underscore belongs to the format, the next one to the name.
        ("similar-names", [(system, ["_strlen", "Malloc"])], [], {"_strlen": "-", "Malloc": "-"}),
        # A flat namespace takes the first library that has the name.
        ("flat", [(system, ["strlen", "malloc"])], ["-flat_namespace"], {"strlen": "-", "malloc": "-"}),
        ("returns-twice", [("@rpath/libhooks.dylib", ["setjmp"]), (system, ["_setjmp"])], [], {"setjmp": "returns-twice", "_setjmp": "returns-twice"}),
    ]
    for fixups in ("-fixup_chains", "-no_fixup_chains"):
        for name, providers, options, expected in cases:
            label = f"macho-{arch}-{name}{'' if fixups == '-fixup_chains' else '-classic'}"
            build = directory / label
            build.mkdir()
            common = ["-arch", arch, "-platform_version", "macos", "12", "12", "-dylib", "-undefined", "dynamic_lookup"]
            target, libraries, imports = f"{arch}-apple-macos12", [], []
            for index, (path, names) in enumerate(providers):
                code = assembled(clang, target, build / f"provider{index}", ".text\n" + "".join(f".globl _{s}\n_{s}:\n.long 0\n" for s in names))
                libraries.append(build / f"provider{index}.dylib")
                run(bin_dir / "ld64.lld", *common, "-install_name", path, "-o", libraries[-1], code)
                imports += names
            call = "bl" if arch == "arm64" else "callq"
            text = ".text\n.globl _caller\n_caller:\n" + "".join(f"{call} _{s}\n" for s in imports)
            for section in (".section __DATA,__const", ".data"):
                text += f"{section}\n.p2align 3\n" + "".join(f".quad _{s}\n" for s in imports)
            image = build / "image.dylib"
            run(bin_dir / "ld64.lld", *common, fixups, *options, "-install_name", "@rpath/image.dylib", "-o", image, assembled(clang, target, build / "image", text), *libraries)
            check = Check(label)
            compare(check, Facts(tool, image), expected)
            checks.append(check)
    return checks


# ------------------------------------------------------------------------------- The tables and the platforms
HEADERS = {
    "c": ["string.h", "strings.h", "stdlib.h", "stdio.h", "math.h", "unistd.h", "malloc.h", "pthread.h", "errno.h", "time.h", "ctype.h", "wchar.h", "setjmp.h",
          "signal.h", "fcntl.h", "assert.h", "sys/mman.h", "sys/time.h", "android/log.h", "android/set_abort_message.h"],
    "cpp": ["cxxabi.h", "new"],
}


def declared(clang, target, directory, language, options=()):
    """What the functions in the headers of the platform return, by the name in the symbol table."""
    source, kinds = directory / f"headers-{target}.{language}", {}
    source.write_text("".join(f"#if __has_include(<{name}>)\n#include <{name}>\n#endif\n" for name in HEADERS[language]))
    pending = [json.loads(run(clang, f"--target={target}", *options, "-D_GNU_SOURCE", "-w", "-fsyntax-only", "-Xclang", "-ast-dump=json", source))]
    while pending:
        node = pending.pop()
        if node.get("kind") == "FunctionDecl":
            returned = node["type"]["qualType"].split(" (")[0]
            kinds[node.get("mangledName", node["name"]) if language == "cpp" else node["name"]] = {
                "void": "nothing", "float": "float", "double": "double", "long double": "unknown", "long long": "eight bytes", "unsigned long long": "eight bytes"}.get(returned, "word")
        elif node.get("kind") in ("TranslationUnitDecl", "LinkageSpecDecl", "NamespaceDecl"):
            pending += node.get("inner", [])
    return kinds


def tables(tool, clang, directory):
    check, facts = Check("tables"), Facts(tool, "rows")
    rows, without = [row[:4] for row in facts.all("row")], [row[0] for row in facts.all("without")]
    returned = {(row[0], row[3]): row[4] for row in facts.all("row")}
    check.that("too few rows", len(rows) > 700 and len(without) > 20)
    check.same("row", {tuple(row) for row in rows}, [tuple(row) for row in rows])
    notes = []
    libraries = clang.parent.parent / "sysroot/usr/lib"
    triples = sorted(path for path in libraries.glob("*-linux-android*") if any(level.name.isdigit() for level in path.iterdir())) if libraries.is_dir() else []
    runtime = {row[3] for row in rows if row[0] in ("gnu.libstdc++", "llvm.libc++", "darwin.libc++", "bionic.liblog")}
    bionic, exported = [row for row in rows if row[0].startswith("bionic.")], {}
    for triple in triples:
        level = max((path for path in triple.iterdir() if path.name.isdigit()), key=lambda path: int(path.name))
        for library in sorted({row[1] for row in bionic} | set(without)):
            stub = level / library
            if not stub.exists():
                continue
            names = {}
            for section, name in re.findall(r"(?m)^\s+\d+:.*\s(\S+)\s(\S+)$", run(clang.parent / "llvm-readobj", "--elf-output-style=GNU", "--dyn-syms", stub)):
                if section.isdigit():
                    names[name.split("@")[0]] = name.split("@")[-1] if "@" in name else ""
            if library in without:
                check.same(f"runtime function of {library} for {triple.name}", {name for name in names if name in runtime and library != "liblog.so"}, [])
            for name, version in names.items():
                exported.setdefault((library, name), set()).add(version)
    for _, library, version, name in bionic if triples else []:
        check.same(f"version of {name} in {library}", exported.get((library, name), {"not exported"}), {version})
    notes.append(f"{len(triples)} NDK ABIs" if triples else "no NDK")

    def results(sets, kinds, least):
        both = [(group, name) for group, name in returned if group.startswith(sets) and name in kinds]
        check.that(f"the headers declare only {len(both)} functions of {sets}", len(both) >= least)
        for group, name in both:
            check.same(f"what {name} of {group} returns", [returned[group, name]], [kinds[name]])

    if triples:
        kinds = {**declared(clang, "aarch64-linux-android35", directory, "cpp"), **declared(clang, "aarch64-linux-android35", directory, "c")}
        results(("bionic", "glibc", "gnu", "llvm", "windows"), kinds, 600)
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=False).stdout.strip() if sys.platform == "darwin" else ""
    stubs = {"/usr/lib/libSystem.B.dylib": "libSystem.B.tbd", "/usr/lib/libc++.1.dylib": "libc++.1.tbd", "/usr/lib/libc++abi.dylib": "libc++abi.tbd"}
    if sdk and all((Path(sdk) / "usr/lib" / stub).exists() for stub in stubs.values()):
        text = {path: set(re.findall(r"[\w$.]+", (Path(sdk) / "usr/lib" / stub).read_text())) for path, stub in stubs.items()}
        for _, library, _, name in (row for row in rows if row[0].startswith("darwin.")):
            # libc++ re-exports libc++abi.
            check.that(f"{library} does not export {name}", f"_{name}" in (text[library] if "System" in library else text["/usr/lib/libc++.1.dylib"] | text["/usr/lib/libc++abi.dylib"]))
        results(("darwin",), declared(clang, "arm64-apple-macos13", directory, "c", ("-isysroot", sdk)), 150)
        notes.append("the macOS SDK")
    else:
        notes.append("no macOS SDK")
    return [check], notes


def main():
    tool, clang, wanted = Path(sys.argv[1]), Path(sys.argv[2]).resolve(), sys.argv[3] if len(sys.argv) > 3 else ""
    with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(3) as pool:
        directory = Path(directory)
        jobs = [(f"elf-{arch}", elf, arch) for arch in ELF_TARGETS] + [(f"pe-{arch}", pe, arch) for arch in ("x86_64", "i686", "aarch64")] + [(f"macho-{arch}", macho, arch) for arch in ("arm64", "x86_64")]
        results = [pool.submit(work, tool, clang, directory, arch) for name, work, arch in jobs if wanted in name]
        checks, notes = [check for result in results for check in result.result()], []
        if wanted in "tables":
            found, notes = tables(tool, clang, directory)
            checks += found
    errors = [error for check in checks for error in check.errors]
    print("\n".join(errors[:60]))
    print(f"library contracts: {len(checks)} parts, {sum(check.count for check in checks)} facts, {len(errors)} differences; tables compared with {', '.join(notes) or 'nothing'}")
    return 1 if errors or not checks else 0


if __name__ == "__main__":
    sys.exit(main())
