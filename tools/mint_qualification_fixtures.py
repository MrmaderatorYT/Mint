#!/usr/bin/env python3
"""Build two inert Android test inputs with the pinned Android NDK."""
import argparse
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "app/hosttest"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("llvm_bin", type=Path, help="NDK 28.2.13676358 host LLVM bin directory")
    args = parser.parse_args()
    clang = args.llvm_bin.resolve() / "clang"
    output = ROOT / "app/build/qualificationAssets"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        pages = Path(scratch) / "pages.c"
        pages.write_text(runpy.run_path(str(HOST / "long_functions_test.py"))["functions"](1400) + "\n")
        subprocess.run([clang, "--target=aarch64-linux-android28", "-O1", "-fPIC", "-shared", "-nostdlib",
                        "-fuse-ld=lld", "-Wl,-Bsymbolic", pages, "-o", output / "pages.elf"], check=True)
        switch = Path(scratch) / "dispatch.elf"
        subprocess.run([sys.executable, HOST / "fixtures/generate_x86_tail_switch.py",
                        clang, switch, "O2"], check=True)
        subprocess.run([clang.with_name("llvm-strip"), "--strip-all", "-o", output / "switch.elf", switch],
                       check=True)
    for name in ("pages.elf", "switch.elf"):
        print(hashlib.sha256((output / name).read_bytes()).hexdigest(), name)


if __name__ == "__main__":
    main()
