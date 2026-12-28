#!/usr/bin/env python3
"""Validate a corpus manifest: provenance, digests, limits and the public set.

A corpus entry is only useful if another person can tell where it came from,
under which licence it may travel, what it is, how it was produced, what it is
supposed to prove and which limits bound it. This checker turns those into
requirements instead of prose: a missing reason, an absent licence, an unhashed
file, a digest that no longer matches and a closed binary leaking into the
published artifact set are all failures with their own message.

Two document shapes are accepted:

- the committed specification (``programs`` + ``targets`` + ``raw``), which
  declares every field before a build and pins each source digest;
- a generated manifest (``samples`` + ``raw``), which must also carry a matching
  digest for every built file under ``--base``.

A generated entry inherits its declaration from the program it was built from,
so the specification and the build output are checked by the same rules.

Exit codes: 0 the manifest is complete, 1 a violation, 2 the document is not
readable JSON.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "quality/corpus/manifest.json"
SCHEMA = 2
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# Licences a corpus entry may declare. A closed or customer binary that cannot
# name one says so explicitly instead of leaving the field empty.
LICENSES = frozenset({
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-2.0-only",
    "LGPL-2.1-or-later",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Zlib",
    "public-domain",
    "proprietary-customer",
})
FORMATS = frozenset({"ELF64 little-endian", "raw .text mapping"})
ARCHES = frozenset({"arm64", "x86-64", "arm", "x86-32", "riscv32", "riscv64"})
VARIANTS = frozenset({"debug", "stripped", "release"})
# A reason shorter than this says nothing beyond the id itself.
REASON_MIN = 20


class ManifestError(ValueError):
    """The manifest violates the corpus contract; carries every message."""

    def __init__(self, errors):
        super().__init__("\n".join(errors))
        self.errors = list(errors)


def relative(path):
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


class Checker:
    def __init__(self, base, root):
        self.base = base
        self.root = root
        self.errors = []

    def error(self, where, message):
        self.errors.append(f"{where}: {message}")

    def text(self, where, entry, key, minimum=1):
        value = entry.get(key)
        if not isinstance(value, str) or len(value.strip()) < minimum:
            self.error(where, f"missing {key}")
            return None
        return value

    def choice(self, where, entry, key, allowed):
        value = self.text(where, entry, key)
        if value is not None and value not in allowed:
            self.error(where, f"unknown {key} {value!r}")
            return None
        return value

    def flags(self, where, entry, key, *, required=True):
        value = entry.get(key)
        if not required and (value is None or value == []):
            return None
        if not isinstance(value, list) or not value or not all(
                isinstance(flag, str) and flag for flag in value):
            self.error(where, f"missing {key}")
            return None
        return value

    def limits(self, where, entry):
        limits = entry.get("limits")
        if not isinstance(limits, dict):
            self.error(where, "missing limits")
            return
        for key in ("max_file_bytes", "analysis_command_seconds"):
            value = limits.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                self.error(where, f"missing limits.{key}")

    def expect(self, where, entry):
        expect = entry.get("expect")
        if not isinstance(expect, dict) or not expect:
            self.error(where, "missing expect")
            return
        functions = expect.get("functions")
        if not isinstance(functions, list) or not functions or not all(
                isinstance(name, str) and name for name in functions):
            self.error(where, "missing expect.functions")

    def provenance(self, where, entry):
        """The declaration every program and every built file must carry."""
        self.text(where, entry, "origin")
        license = self.text(where, entry, "license")
        if license is not None and license not in LICENSES:
            self.error(where, f"unknown license {license!r}")
        self.text(where, entry, "reason", REASON_MIN)
        if not isinstance(entry.get("public"), bool):
            self.error(where, "missing public flag")
        self.choice(where, entry, "format", FORMATS)

    def digest(self, where, label, recorded, path):
        """An entry without a digest fails, and so does a digest that moved."""
        if not isinstance(recorded, str) or not HEX64.fullmatch(recorded):
            self.error(where, f"missing {label}")
            return
        if path is None:
            return
        if not path.is_file():
            self.error(where, f"missing file {relative(path)}")
            return
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != recorded:
            self.error(where, f"{label} mismatch for {relative(path)}: "
                              f"manifest {recorded}, file {actual}")


def check_common(checker, document):
    schema = document.get("schema")
    if schema != SCHEMA:
        checker.error("schema", f"expected {SCHEMA}, found {schema!r}")


def check_flags(checker, document):
    """The declaration lists where the build options live before a build."""
    checker.flags("manifest", document, "compiler_flags")
    checker.flags("manifest", document, "strip_flags")
    checker.limits("manifest", document)


def check_distribution(checker, document, entries, label):
    """A non-public binary must not be reachable from the public artifact set."""
    distribution = document.get("distribution")
    if not isinstance(distribution, dict):
        checker.error("distribution", "missing distribution block")
        return
    lists = {}
    for key in ("public", "private"):
        value = distribution.get(key)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            checker.error(f"distribution.{key}", "missing id list")
            return
        lists[key] = value
    overlap = set(lists["public"]) & set(lists["private"])
    if overlap:
        checker.error("distribution", f"ids in both lists: {sorted(overlap)}")
    known = {entry.get("id") or entry.get("program") for entry in entries}
    unknown = (set(lists["public"]) | set(lists["private"])) - known
    if unknown:
        checker.error("distribution", f"unknown ids: {sorted(unknown)}")
    for entry in entries:
        entry_id = entry.get("id") or entry.get("program")
        if entry.get("public") is False and entry_id in lists["public"]:
            checker.error(f"{label} {entry_id}",
                          "non-public entry is reachable from the public artifact set")
        if entry.get("public") is True and entry_id not in lists["public"]:
            checker.error(f"{label} {entry_id}",
                          "public entry is missing from the public artifact set")
        if entry.get("public") is False and entry_id not in lists["private"]:
            checker.error(f"{label} {entry_id}",
                          "non-public entry is missing from the private artifact set")


def check_target(checker, where, target):
    checker.text(where, target, "triple")
    checker.text(where, target, "abi")
    checker.choice(where, target, "mint_arch", ARCHES)
    machine = target.get("elf_machine")
    if not isinstance(machine, int) or isinstance(machine, bool) or machine <= 0:
        checker.error(where, "missing elf_machine")
    checker.flags(where, target, "extra_flags", required=False)
    if target.get("toolchain") == "linux":
        flags = target.get("extra_flags")
        if not isinstance(flags, list) or "-ffreestanding" not in flags or "-fhosted" in flags:
            checker.error(where, "Linux corpus needs -ffreestanding to isolate host headers")


def check_spec(checker, document):
    """The committed declaration: fields and pinned source digests."""
    check_flags(checker, document)
    targets = document.get("targets")
    if not isinstance(targets, dict) or not targets:
        checker.error("targets", "missing targets")
        targets = {}
    for name, target in targets.items():
        if isinstance(target, dict):
            check_target(checker, f"targets.{name}", target)
        else:
            checker.error(f"targets.{name}", "not an object")
    programs = document.get("programs")
    if not isinstance(programs, list) or not programs:
        checker.error("programs", "missing programs")
        programs = []
    seen = set()
    for index, program in enumerate(programs):
        if not isinstance(program, dict):
            checker.error(f"programs[{index}]", "not an object")
            continue
        where = f"programs[{index}]"
        entry_id = checker.text(where, program, "id")
        if entry_id is not None:
            if entry_id in seen:
                checker.error(where, f"duplicate id {entry_id!r}")
            if not ID.fullmatch(entry_id):
                checker.error(where, f"id {entry_id!r} is not a slug")
            seen.add(entry_id)
            where = f"program {entry_id}"
        checker.provenance(where, program)
        checker.expect(where, program)
        checker.flags(where, program, "flags")
        if not isinstance(program.get("elf_type"), int) or isinstance(program.get("elf_type"), bool):
            checker.error(where, "missing elf_type")
        source = checker.text(where, program, "source")
        checker.digest(where, "source_sha256", program.get("source_sha256"),
                       checker.root / source if source else None)
        variants = program.get("variants")
        if not isinstance(variants, list) or {"debug", "stripped"} - set(variants):
            checker.error(where, "variants must declare debug and stripped")
        elif set(variants) - VARIANTS:
            checker.error(where, f"unknown variants {sorted(set(variants) - VARIANTS)}")
    raw = document.get("raw")
    if not isinstance(raw, dict):
        checker.error("raw", "missing raw declaration")
    else:
        checker.text("raw", raw, "program")
        checker.text("raw", raw, "toolchain")
        symbols = raw.get("symbols")
        if not isinstance(symbols, list) or not symbols:
            checker.error("raw", "missing symbols")
        elif raw.get("entry_symbol") not in symbols:
            checker.error("raw", "entry_symbol is not one of the declared symbols")
        checker.text("raw", raw, "limits")
    check_distribution(checker, document, programs, "program")


def check_generated(checker, document):
    """A build output: every file needs a digest, a variant and its toolchain."""
    samples = document.get("samples")
    if not isinstance(samples, list) or not samples:
        checker.error("samples", "missing samples")
        samples = []
    seen = set()
    for index, sample in enumerate(samples):
        if not isinstance(sample, dict):
            checker.error(f"samples[{index}]", "not an object")
            continue
        name = sample.get("file")
        where = f"samples[{index}]"
        path = None
        if not isinstance(name, str) or not name:
            checker.error(where, "missing file")
        else:
            where = f"sample {name}"
            if name in seen:
                checker.error(where, "duplicate file")
            seen.add(name)
            path = checker.base / name
        checker.provenance(where, sample)
        checker.expect(where, sample)
        checker.limits(where, sample)
        for key in ("program", "target", "toolchain", "abi"):
            checker.text(where, sample, key)
        checker.choice(where, sample, "mint_arch", ARCHES)
        if not isinstance(sample.get("elf_machine"), int):
            checker.error(where, "missing elf_machine")
        variant = checker.choice(where, sample, "variant", VARIANTS)
        if variant == "stripped":
            parent = checker.text(where, sample, "stripped_from")
            if parent is not None and not (checker.base / parent).is_file():
                checker.error(where, f"missing stripped_from parent {parent}")
            checker.flags(where, sample, "strip_flags")
        elif variant is not None and sample.get("stripped_from") is not None:
            checker.error(where, "only a stripped entry names stripped_from")
        checker.flags(where, sample, "compiler_flags")
        versions = sample.get("toolchain_versions")
        if not isinstance(versions, dict):
            checker.error(where, "missing toolchain_versions")
        else:
            for tool in ("clang", "lld"):
                if not isinstance(versions.get(tool), str) or not versions[tool].strip():
                    checker.error(where, f"missing toolchain_versions.{tool}")
        source = sample.get("source")
        checker.digest(where, "source_sha256", sample.get("source_sha256"),
                       checker.root / source if isinstance(source, str) and source else None)
        checker.digest(where, "sha256", sample.get("sha256"), path)

    raw = document.get("raw")
    if not isinstance(raw, list) or not raw:
        checker.error("raw", "missing raw entries")
        raw = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            checker.error(f"raw[{index}]", "not an object")
            continue
        name = entry.get("file")
        where = f"raw {name}" if isinstance(name, str) and name else f"raw[{index}]"
        checker.provenance(where, entry)
        checker.expect(where, entry)
        checker.limits(where, entry)
        for key in ("program", "target", "toolchain", "abi"):
            checker.text(where, entry, key)
        checker.choice(where, entry, "mint_arch", ARCHES)
        for key in ("base", "entry"):
            if not isinstance(entry.get(key), int):
                checker.error(where, f"missing {key}")
        checker.flags(where, entry, "compiler_flags")
        versions = entry.get("toolchain_versions")
        if not isinstance(versions, dict):
            checker.error(where, "missing toolchain_versions")
        elif not isinstance(versions.get("clang"), str) or not versions["clang"].strip():
            checker.error(where, "missing toolchain_versions.clang")
        checker.digest(where, "sha256", entry.get("sha256"),
                       checker.base / name if isinstance(name, str) and name else None)

    entries = [sample for sample in samples if isinstance(sample, dict)]
    entries.extend(entry for entry in raw if isinstance(entry, dict))
    check_distribution(checker, document, entries, "sample")


def validate(document, *, base=None, root=ROOT):
    """Return every violation of the corpus contract as a message list."""
    if not isinstance(document, dict):
        return ["manifest: not a JSON object"]
    checker = Checker(Path(base) if base else None, Path(root))
    if "samples" in document:
        check_common(checker, document)
        check_generated(checker, document)
    elif "programs" in document:
        check_common(checker, document)
        check_spec(checker, document)
    else:
        checker.error("manifest", "neither programs nor samples")
    return checker.errors


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def check(document, *, base=None, root=ROOT):
    """Validate and raise a ManifestError carrying every message."""
    errors = validate(document, base=base, root=root)
    if errors:
        raise ManifestError(errors)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="?", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--base", type=Path, help="directory holding the generated files")
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="repository root used to resolve sources")
    args = parser.parse_args(argv)
    try:
        document = load(args.manifest)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{args.manifest}: {error}\n")
    errors = validate(document, base=args.base, root=args.root)
    if errors:
        parser.exit(1, "".join(f"{message}\n" for message in errors))
    entries = document.get("samples") or document.get("programs") or []
    print(f"manifest {args.manifest} is complete: "
          f"{len(entries) + len(document.get('raw') or [])} entries")


if __name__ == "__main__":
    main()
