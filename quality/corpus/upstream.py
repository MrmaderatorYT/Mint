#!/usr/bin/env python3
"""Materialize and qualify upstream Android ELF64 inputs without running them."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from generate import CORPUS, ROOT, add_build_arguments, sha256
from verify import inspect_elf, require


def run(argv, *, cwd=None, timeout=60):
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=timeout)
    require(result.returncode == 0, f"{argv[0]} failed: {result.stderr.strip()}")
    return result.stdout


class Corpus:
    def __init__(self, args):
        self.args = args
        toolchain = args.clang.parent.parent
        self.roots = {"repo": ROOT, "ndk": args.ndk, "toolchain": toolchain,
                      "resource": Path(run([args.clang, "-print-resource-dir"]).strip())}
        self.spec = json.loads((CORPUS / "upstream_manifest.json").read_text(encoding="utf-8"))
        self.targets = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))["targets"]
        self.tools = {
            "ndk": next(line.split("=", 1)[1].strip()
                        for line in (args.ndk / "source.properties").read_text().splitlines()
                        if line.startswith("Pkg.Revision")),
            "clang": run([args.clang, "--version"]).splitlines()[0],
            "lld": run([args.linker, "--version"]).splitlines()[0],
            "strip": run([args.strip, "--version"]).splitlines(),
            "nm": run([args.nm, "--version"]).splitlines(),
        }

    def source(self, locator):
        root, relative = locator.split(":", 1)
        return self.roots[root] / relative

    def build(self, output, architectures):
        output.mkdir(parents=True, exist_ok=True)
        result = {"schema": self.spec["schema"], "toolchain": self.tools, "samples": []}
        for arch in architectures:
            for project in self.spec["projects"]:
                stem = f"{project['id']}-{arch}"
                target = self.targets[arch]
                license_path = project["license_file"]
                common = {
                    "project": project["id"], "origin": project["origin"],
                    "license": project["license"], "license_file": license_path,
                    "license_sha256": sha256(self.source(license_path)),
                    "architecture": arch, "abi": target["abi"], "mint_arch": target["mint_arch"],
                    "elf_machine": target["elf_machine"], "elf_type": 3,
                    "limits": self.spec["limits"], "exports": project["exports"],
                }
                if "artifact" in project:
                    locator = project["artifact"].format(arch=arch)
                    source = self.source(locator)
                    binary = output / f"{stem}-packaged.elf"
                    self.check_size(source)
                    shutil.copyfile(source, binary)
                    variants = [("packaged", binary)]
                    common.update(source=locator, source_sha256=sha256(source),
                                  compiler_flags=None, source_flags="as shipped by the NDK")
                else:
                    common, variants = self.build_executable(project, target, output, stem, common)
                for variant, binary in variants:
                    self.check_size(binary)
                    strip_flags = ["--strip-all"] if variant == "stripped" else []
                    result["samples"].append({**common, "variant": variant,
                                              "file": binary.name, "sha256": sha256(binary),
                                              "strip_flags": strip_flags,
                                              "stripped_from": f"{stem}-debug.elf" if strip_flags else None})
        manifest = output / "manifest.json"
        temporary = manifest.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        temporary.replace(manifest)
        return result

    def build_executable(self, project, target, output, stem, common):
        root = self.source(project["source_root"])
        exclude = set(project.get("exclude", []))
        files = {file.relative_to(root).as_posix() for pattern in project["compile"]
                 for file in root.glob(pattern) if file.is_file()} - exclude
        require(files, f"{project['id']} has no sources in {root}")
        inputs = files | {file.relative_to(root).as_posix() for pattern in project["source_inputs"]
                          for file in root.glob(pattern) if file.is_file()}
        debug = output / f"{stem}-debug.elf"
        stripped = output / f"{stem}-stripped.elf"
        flags = [f"--target={target['triple']}", "-O2", "-g", "-gdwarf-4", "-fPIE", "-pie",
                 "-fdebug-compilation-dir=.", "-fuse-ld=lld", "-Wl,--build-id=none",
                 "-Wl,--export-dynamic", *project["compiler_flags"]]
        flags += [f"-ffile-prefix-map=${{{name.upper()}}}={name}" for name in ("repo", "ndk")]
        expanded = [flag.replace("${REPO}", str(ROOT)).replace("${NDK}", str(self.args.ndk))
                    for flag in flags]
        driver = {"c": self.args.clang, "cxx": self.args.clang_cxx}[project.get("driver", "c")]
        run([driver, f"--ld-path={self.args.linker}", *expanded, *sorted(files),
             *project["link_flags"], "-o", debug], cwd=root, timeout=180)
        run([self.args.strip, "--strip-all", debug, "-o", stripped])
        common.update(source=project["source_root"], target=target["triple"],
                      source_inputs={name: sha256(root / name) for name in sorted(inputs)},
                      compiler_flags=flags, link_flags=project["link_flags"])
        return common, [("debug", debug), ("stripped", stripped)]

    def check_size(self, binary):
        require(binary.stat().st_size <= self.spec["limits"]["max_file_bytes"],
                f"{binary.name} exceeds upstream binary size budget")

    def check_exports(self, binary, sample):
        exports = {name: set() for name in sample["exports"]}
        for line in run([self.args.nm, "--format=posix", "--defined-only", "--dynamic", binary]).splitlines():
            fields = line.split()
            if len(fields) == 4 and fields[1] in ("T", "W"):
                name = fields[0].split("@", 1)[0]
                if name in exports:
                    exports[name].add(int(fields[2], 16))
        result = json.loads(run([self.args.headless, binary, "json"],
                                timeout=sample["limits"]["analysis_command_seconds"]))
        require((result["format"], result["arch"], result["data_byte_order"]) ==
                ("ELF64", sample["mint_arch"], "little"), "Mint reported wrong format or architecture")
        functions = result["functions"]
        by_entry = {fn["entry"]: fn for fn in functions}
        require(len(by_entry) == len(functions), "Mint published duplicate function addresses")
        for name, addresses in exports.items():
            require(len(addresses) == 1, f"missing or ambiguous reference export {name}")
            address = next(iter(addresses))
            body = by_entry.get(address)
            require(body and body["instructions"] > 0 and body["blocks"] > 0,
                    f"Mint failed to discover code for {name} at {address:#x}")

    def verify(self, directory, arch):
        original = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        selected = [sample for sample in original["samples"] if sample["architecture"] == arch]
        with TemporaryDirectory(prefix="mint-upstream-rebuild-") as temporary:
            rebuild_dir = Path(temporary)
            expected = self.build(rebuild_dir, [arch])
            require(original["schema"] == expected["schema"] and
                    original["toolchain"] == expected["toolchain"] and selected == expected["samples"],
                    "independent rebuild disagrees with upstream corpus manifest")
            originals = {}
            for sample in selected:
                binary = directory / sample["file"]
                try:
                    self.check_size(binary)
                    require(sha256(binary) == sample["sha256"], "sample changed after generation")
                    variant = sample["variant"]
                    layout = inspect_elf(binary, sample, check_variant=variant != "packaged")
                    if variant == "debug":
                        require(layout[0] != 0, "built executable has no entry point")
                        originals[sample["project"]] = layout
                    elif variant == "stripped":
                        require(originals[sample["project"]] == layout,
                                "stripping changed entry point or .text bytes")
                    self.check_exports(binary, sample)
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                    raise RuntimeError(f"{binary.name}: {error}") from error
                print(f"Verified {binary.name} ({sample['sha256']})", flush=True)
        print(f"Verified {len(selected)} upstream ELF64 samples for {arch}.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--ndk", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--clang-cxx", type=Path, required=True)
    parser.add_argument("--nm", type=Path, required=True)
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--verify", choices=("aarch64", "x86_64"))
    add_build_arguments(parser)
    args = parser.parse_args()
    if bool(args.verify) != bool(args.headless):
        parser.error("--verify and --headless must be supplied together")
    corpus = Corpus(args)
    if args.verify:
        corpus.verify(args.directory.resolve(), args.verify)
    else:
        corpus.build(args.directory.resolve(),
                     [arch for arch, target in corpus.targets.items() if target["toolchain"] == "android"])


if __name__ == "__main__":
    main()
