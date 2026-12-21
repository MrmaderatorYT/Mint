#!/usr/bin/env python3
"""Record the SCOPE-03 core qualification in the support-matrix cells."""
import json
from pathlib import Path

PATH = Path("docs/production/support-matrix.json")
matrix = json.loads(PATH.read_text(encoding="utf-8"))
RUN = "2026-12-14"

LINUX_LIMIT = (" The Linux half of the corpus is an LLVM aarch64/x86_64-linux-gnu "
               "freestanding build: no glibc headers and no dynamic glibc linkage.")
COVERAGE = ("16 ELF64 inputs (AArch64/AAPCS64 and x86-64/SysV64; Android NDK 28.2.13676358 "
            "and LLVM linux-gnu; stripped and DWARF; executable and shared library) plus two "
            "explicit raw mappings, repository-owned and digest-pinned")

observations = {
    "elf64_load": f"{RUN}: `production_elf64_corpus` compared ELF header type and machine, "
                  f"mapped entry and DWARF/symbol presence for {COVERAGE}. Corrupted magic and "
                  "an unmapped patch address are rejected explicitly.",
    "elf64_listing": f"{RUN}: every checked entry lists decoded byte/mnemonic rows starting at the "
                     f"entry address across {COVERAGE}; `elf64_scalar_assembler` re-encodes the "
                     "same rows.",
    "elf64_a64_cfg": f"{RUN}: `production_elf64_corpus` checked block bounds, dangling targets and the "
                     "source-shaped minimum block count over the AArch64 share of "
                     f"{COVERAGE}, with one raw mapping.",
    "cfg_x64": f"{RUN}: `production_elf64_corpus` checked block bounds, dangling targets and the "
               "source-shaped minimum block count over the x86-64 share of "
               f"{COVERAGE}, with one raw mapping.",
    "elf64_scalar_lift": f"{RUN}: IR stayed per-instruction, kept value definitions and named unmodelled "
                         f"operations over {COVERAGE}.",
    "elf64_scalar_decompile": f"{RUN}: every checked function carried a complete/partial status line, a "
                              "Pseudo-C body, and a named reason when partial, across "
                              f"{COVERAGE}.",
    "elf64_scalar_assembler": f"{RUN}: assembly previews re-encoded the decoded bytes of the checked "
                              f"instructions across {COVERAGE}; an unknown mnemonic is rejected.",
    "elf64_patch_export": f"{RUN}: a four-byte patch exported to a fresh copy changed exactly those "
                          "bytes with unchanged file size across the corpus; a patch outside the "
                          "image is rejected.",
    "elf64_aapcs64_storage": f"{RUN}: authoritative scalar/pointer declarations map argument 0 to "
                             "integer register 0 and further arguments to consecutive registers "
                             "across the AArch64 share of the corpus; windows64 is rejected on the "
                             "image.",
    "elf64_sysv64_storage": f"{RUN}: authoritative scalar/pointer declarations map argument 0 to the "
                            "SysV64 integer register file across the x86-64 share of the corpus; an "
                            "explicit windows64 prototype selects its own register/stack slots; "
                            "aapcs64 is rejected on the image.",
    "elf64_verified_dwarf": f"{RUN}: embedded DWARF types and source locations are read from every "
                            "debug sample and reported absent for its stripped sibling across the "
                            "corpus.",
    "raw_core_load": f"{RUN}: both raw mappings need an explicit base and entry; an entry outside the "
                     "mapping and an unaligned AArch64 entry are rejected.",
    "raw_core_listing": f"{RUN}: both raw mappings list decoded rows from the declared entry.",
    "raw_core_cfg": f"{RUN}: both raw mappings discover the declared entry, its helper call and the "
                    "helper loop under the declared mapping.",
    "raw_core_lift": f"{RUN}: both raw mappings lift per-instruction IR with explicit unmodelled "
                     "operations.",
    "raw_core_decompile": f"{RUN}: both raw mappings emit status-led Pseudo-C for the declared entry "
                          "and helper.",
}

linux_limits = {"elf64_load", "elf64_listing", "elf64_a64_cfg", "cfg_x64",
                "elf64_scalar_lift", "elf64_scalar_decompile", "elf64_verified_dwarf"}

for capability, observation in observations.items():
    cell = matrix["capabilities"][capability]
    assert cell["status"] == "production", capability
    if "production_elf64_corpus" not in cell["suites"]:
        cell["suites"].append("production_elf64_corpus")
    cell["release_observation"] = observation
    if capability in linux_limits and LINUX_LIMIT.strip() not in cell["limits"]:
        cell["limits"] += LINUX_LIMIT

group = matrix["production_contract"]["profile_groups"]["elf64_core"]
if LINUX_LIMIT.strip() not in group["limits"]:
    group["limits"] += LINUX_LIMIT
matrix["production_contract"]["profile_groups"]["raw_core"]["limits"] += (
    " The qualified raw mapping is the executable .text of a corpus program with a declared base and"
    " entry; it carries no sections, symbols or relocations.")

PATH.write_text(json.dumps(matrix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("updated", len(observations), "cells")
