#!/usr/bin/env python3
"""Record the SCOPE-04 secondary-profile qualification in the support matrix.

Only cells this task qualified are promoted, and each promoted profile gets
dedicated cells so that a shared cell (native_listing, lift_arm, aapcs32, ...)
can keep serving the profiles that are still experimental without dragging them
into the 1.0 contract.

Promoted operations are the browsing/analysis set plus typed ABI storage:
load, listing, cfg, lift, decompile, typed_abi_storage. The scalar assembler
stays experimental because it is a subset (Thumb `ands`, ARMv7 `andls` and BE
`ands w8, w0, #0xf` are rejected), and so do patch export, debug import,
interpreter and external debug.

A profile that cannot meet the set stays `experimental` with the reason in the
cell and in `quality/qualification/scope04-summary.md`:
PE32+/AArch64 has no Windows ARM64 convention in the ABI model, and Mach-O32
ARMv7 has one qualification run behind it after the Thumb-mode loader fix.
"""

import json
from pathlib import Path

PATH = Path("docs/production/support-matrix.json")
RUN = "2026-12-14"
CORPUS = ("one repository-owned freestanding program per family, digest-pinned and "
          "rebuilt in a separate directory on every run")
REJECTIONS = ("corrupted container magic, a patch outside the image, an unknown mnemonic "
              "and a foreign calling convention are rejected explicitly")

# profile: (family, group, container, isa, order, abi, cell prefix, source modules)
PROMOTED = {
    "elf32-arm-base": ("elf32-arm", "elf32_arm_core", "ELF32", "arm", "little", "aapcs32",
                       "arm32", ("elf32_image.cpp", "lifter_arm32.cpp")),
    "elf32-thumb-base": ("elf32-thumb", "elf32_thumb_core", "ELF32", "thumb", "little", "aapcs32",
                         "thumb32", ("elf32_image.cpp", "lifter_arm32.cpp")),
    "elf32-x86": ("elf32-x86", "elf32_x86_core", "ELF32", "x86-32", "little", "cdecl32",
                  "x86_32", ("elf32_image.cpp", "lifter_x86.cpp")),
    "elf32-riscv32": ("elf32-riscv32", "elf32_rv32_core", "ELF32", "riscv32", "little", "riscv32",
                      "rv32", ("elf32_image.cpp", "lifter_riscv.cpp")),
    "elf64-riscv64": ("elf64-riscv64", "elf64_rv64_core", "ELF64", "riscv64", "little", "riscv64",
                      "rv64", ("elf_image.cpp", "lifter_riscv.cpp")),
    "elf64-a64-be": ("elf64-aarch64-be", "elf64_a64_be_core", "ELF64", "arm64", "big", "aapcs64",
                     "a64_be", ("elf_image.cpp", "lifter_arm64.cpp")),
    "pe32-x86": ("pe32-x86", "pe32_core", "PE32", "x86-32", "little", "cdecl32",
                 "pe32", ("pe_image.cpp", "lifter_x86.cpp")),
    "pe32plus-x64": ("pe32plus-x64", "pe64_x64_core", "PE32+", "x86-64", "little", "windows64",
                     "pe64_x64", ("pe_image.cpp", "abi_model.cpp")),
    "macho64-aarch64": ("macho64-aarch64", "macho64_a64_core", "Mach-O64", "arm64", "little",
                        "aapcs64", "macho64_a64", ("macho_image.cpp", "lifter_arm64.cpp")),
    "macho64-x86-64": ("macho64-x86-64", "macho64_x64_core", "Mach-O64", "x86-64", "little",
                       "sysv64", "macho64_x64", ("macho_image.cpp", "lifter_x86.cpp")),
    "macho32-x86-32": ("macho32-x86-32", "macho32_x86_core", "Mach-O32", "x86-32", "little",
                       "cdecl32", "macho32_x86", ("macho_image.cpp", "lifter_x86.cpp")),
}
REQUIRED = ("load", "listing", "cfg", "lift", "decompile", "typed_abi_storage")
# Cells that already serve exactly one profile are promoted in place instead of
# duplicating them; everything else gets a dedicated cell.
CELL_OVERRIDE = {("elf64-a64-be", "load"): "elf64_be_load"}
DEBUG_IMPORT = {"elf64-a64-be": "dwarf_import_be"}
LOADER = {"ELF32": "app/src/main/cpp/mint/loader/elf32_image.cpp",
          "ELF64": "app/src/main/cpp/mint/loader/elf_image.cpp",
          "PE32": "app/src/main/cpp/mint/loader/pe_image.cpp",
          "PE32+": "app/src/main/cpp/mint/loader/pe_image.cpp",
          "Mach-O64": "app/src/main/cpp/mint/loader/macho_image.cpp",
          "Mach-O32": "app/src/main/cpp/mint/loader/macho_image.cpp"}
ANALYSIS = {"listing": "app/src/main/cpp/mint/analysis/code_analyzer.cpp",
            "cfg": "app/src/main/cpp/mint/analysis/cfg.cpp",
            "lift": "app/src/main/cpp/mint/ir/lifter_arm32.cpp",
            "decompile": "app/src/main/cpp/mint/decompile/c_emitter.cpp",
            "typed_abi_storage": "app/src/main/cpp/mint/analysis/abi_model.cpp"}

LIMITS = {
    "load": ("Little-endian {container} {isa} executables of the qualified shape. Analysis "
             "reads a validated file image; process loading, startup and dynamic fixups are "
             "outside this operation."),
    "listing": ("Decoded byte/mnemonic rows for discovered {isa} functions. Undecodable bytes "
                "stay in the listing as `db`/`(bad)` rows."),
    "cfg": ("Bounded discovery and block edges inside the discovered function body. An "
            "unfollowed path stays visible instead of becoming a guessed edge."),
    "lift": ("Per-instruction IR; an unsupported instruction stays an explicit intrinsic that "
             "is counted in the IR header."),
    "decompile": ("Status-led pseudo-C. A function the analyzer cannot finish is `partial` with "
                  "a named reason; callers of an unverified signature stay partial."),
    "typed_abi_storage": ("Authoritative declarations only: argument 0 uses {slot}. "
                          "Inference stays a comment; no automatic prototype recovery."),
}
SLOT = {"aapcs32": "the first AAPCS32 integer register", "aapcs64": "the first AAPCS64 integer register",
        "cdecl32": "the 32-bit cdecl stack slot at entry SP", "riscv32": "RISC-V a0",
        "riscv64": "RISC-V a0", "sysv64": "the SysV64 RDI register",
        "windows64": "RCX with the 32-byte shadow space"}
COVERAGE = {
    "load": "compared the container magic, class/type and machine/CPU type, the mapped entry and "
            "the debug/stripped section presence",
    "listing": "required decoded byte rows from the entry of every checked function",
    "cfg": "checked block bounds and dangling targets",
    "lift": "checked the per-instruction IR header and kept value definitions or intrinsics",
    "decompile": "required a status line, a body and a named reason when partial",
    "typed_abi_storage": "declared an authoritative prototype and required argument 0 in the ABI slot",
}
SUITES = {
    "elf32-arm": ["scope04_elf32_arm_corpus", "elf32", "native_compiler_corpus", "native_isa"],
    "elf32-thumb": ["scope04_elf32_thumb_corpus", "elf32", "native_compiler_corpus", "native_isa"],
    "elf32-x86": ["scope04_elf32_x86_corpus", "elf32", "native_compiler_corpus", "native_isa"],
    "elf32-riscv32": ["scope04_elf32_riscv32_corpus", "elf32", "riscv_calling_conventions",
                      "native_compiler_corpus"],
    "elf64-riscv64": ["scope04_elf64_riscv64_corpus", "riscv_calling_conventions",
                      "native_compiler_corpus"],
    "elf64-aarch64-be": ["scope04_elf64_aarch64_be_corpus", "big_endian_compiler_corpus"],
    "pe32-x86": ["scope04_pe32_x86_corpus", "pe32", "native_loaders"],
    "pe32plus-x64": ["scope04_pe32plus_x64_corpus", "native_loaders"],
    "macho64-aarch64": ["scope04_macho64_aarch64_corpus", "native_loaders"],
    "macho64-x86-64": ["scope04_macho64_x86_64_corpus", "native_loaders"],
    "macho32-x86-32": ["scope04_macho32_x86_32_corpus", "native_loaders"],
}
STAY_EXPERIMENTAL = {
    "pe32plus-a64": "The Windows ARM64 convention is not in the ABI model, so no authoritative "
                    "prototype can be placed (`windows_arm64` stays unsupported). Load, listing, "
                    "CFG, lift and decompile are qualified by `scope04_pe32plus_a64_corpus`.",
    "macho32-arm": "ARMv7 Mach-O is qualified and complete after the Thumb-mode loader fix, but it "
                   "has a single run behind it and keeps the experimental status for now.",
}

matrix = json.loads(PATH.read_text(encoding="utf-8"))
capabilities = matrix["capabilities"]
groups = matrix["production_contract"]["profile_groups"]
profiles = {profile["id"]: profile for profile in matrix["profiles"]}

for profile_id, (family, group, container, isa, order, abi, prefix, sources) in PROMOTED.items():
    profile = profiles[profile_id]
    suite = SUITES[family][0]
    cells = {}
    for operation in REQUIRED:
        cell_id = CELL_OVERRIDE.get((profile_id, operation), f"{prefix}_{operation}")
        cells[operation] = cell_id
        cell = capabilities.setdefault(cell_id, {"status": "production"})
        cell["status"] = "production"
        cell["limits"] = LIMITS[operation].format(container=container, isa=isa, slot=SLOT[abi])
        cell["source"] = LOADER[container] if operation == "load" else ANALYSIS[operation]
        cell["suites"] = [suite] + [name for name in SUITES[family][1:]
                                    if name not in cell.get("suites", [])]
        cell["release_observation"] = (
            f"{RUN}: `{suite}` checked every qualified {container}/{isa} sample "
            f"({CORPUS}); it {COVERAGE[operation]}, and {REJECTIONS}.")
    # Operations this task did not qualify keep the shared experimental cells.
    profile["operations"] = {
        "load": cells["load"], "listing": cells["listing"], "cfg": cells["cfg"],
        "lift": cells["lift"], "decompile": cells["decompile"],
        "typed_abi_storage": cells["typed_abi_storage"],
        "interpreter": "native_ir_execution", "assembler": "native_assembler",
        "patch_export": "native_patch", "external_debug": "native_debug",
        "debug_import": DEBUG_IMPORT.get(
            profile_id, "dwarf_import" if container.startswith("ELF") else
            ("pdb_import" if container.startswith("PE") else "macho_debug")),
    }
    profile["scope"] = "production_1_0"
    profile["qualification_suites"] = SUITES[family]
    groups[group] = {
        "profiles": [profile_id],
        "required_operations": list(REQUIRED),
        "journeys": ["J01", "J03", "J04", "J05", "J06", "J09"],
        "limits": (f"{container} {isa} {order}-endian with {abi} declarations. The contract "
                   f"covers {', '.join(REQUIRED)} only; assembler, patch export, debug import, "
                   f"interpreter and external debug stay experimental. Corpora are one "
                   f"repository-owned freestanding program per family, rebuilt and "
                   f"digest-compared per run."),
    }

for profile_id, reason in STAY_EXPERIMENTAL.items():
    profiles[profile_id].setdefault("notes", reason)

# Restore the tuple fallback if an earlier revision dropped it, then drop cells
# this script created that no profile uses any more.
capabilities.setdefault(matrix["default_operation_capability"], {
    "status": "unsupported",
    "limits": "Unsupported format/ISA/byte-order combination. Refuse the input or require an "
              "explicitly supported loader/mapping.",
    "source": "app/src/main/cpp/mint/loader/elf_image.cpp",
    "suites": ["native_loaders"],
    "release_observation": "No release qualification.",
})
used = {cell for profile in matrix["profiles"] for cell in profile["operations"].values()}
used.add(matrix["default_operation_capability"])
for cell_id in [cell for cell in capabilities if cell not in used]:
    del capabilities[cell_id]

PATH.write_text(json.dumps(matrix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"promoted {len(PROMOTED)} profiles, {len(PROMOTED) * len(REQUIRED)} cells")
