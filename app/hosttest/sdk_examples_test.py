"""Build standalone C projects against a staged two-header SDK and load only their installed modules."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ("command", "pass", "decoder", "lifter", "abi")


def run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, timeout=90)


def main(tool, cmake, compiler):
    compiler = os.environ.get("MINT_SDK_CC", compiler)
    with tempfile.TemporaryDirectory(prefix="mint external sdk ") as directory:
        work = Path(directory).resolve()
        include = work / "include"
        public = include / "mint/plugin"
        public.mkdir(parents=True)
        for header in ("sdk.h", "architecture_sdk.h"):
            shutil.copyfile(ROOT / "app/src/main/cpp/mint/plugin" / header, public / header)
        modules = []
        for name in EXAMPLES:
            # Each consumer gets its own tree and cache. No Mint sources,
            # libraries, CMake fragments or private headers are in this tree.
            project = work / name
            source, build, prefix = (project / part for part in ("source", "build", "install"))
            source.mkdir(parents=True)
            for filename in ("CMakeLists.txt", f"{name}.c"):
                shutil.copyfile(ROOT / "examples/sdk" / name / filename, source / filename)
            run(cmake, "-S", source, "-B", build, f"-DMINT_SDK_INCLUDE={include}",
                f"-DCMAKE_C_COMPILER={compiler}", "-DCMAKE_C_FLAGS=-Wall -Wextra -Werror",
                "-DCMAKE_BUILD_TYPE=Release", cwd=project)
            run(cmake, "--build", build, "--config", "Release", "--parallel", "2", cwd=project)
            run(cmake, "--install", build, "--config", "Release", "--prefix", prefix, cwd=project)
            files = list((prefix / "plugins").iterdir())
            if len(files) != 1 or not files[0].is_file():
                raise RuntimeError(f"{name}: expected one installed module, got {files}")
            modules.append(files[0])
            print(f"Standalone SDK project {name} built and installed", flush=True)
        run(Path(tool).resolve(), *modules, cwd=work)


if __name__ == "__main__":
    main(*sys.argv[1:])
