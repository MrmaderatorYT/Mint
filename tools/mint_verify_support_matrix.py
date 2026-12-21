#!/usr/bin/env python3
"""Check the support matrix, source links and test references."""

import itertools
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs/production"
HOST_TESTS = ROOT / "app/hosttest"
DEVICE_TESTS = ROOT / "app/src/androidTest/java"

STATUSES = {"production", "experimental", "unsupported"}
RAW_CORE = {"load", "listing", "cfg", "lift", "decompile"}
ELF64_CORE = RAW_CORE | {"typed_abi_storage", "assembler", "patch_export", "debug_import"}
OPERATIONS = ELF64_CORE | {"interpreter", "external_debug"}
# Secondary browsing/analysis contract: no assembler, patch export, debug import,
# interpreter or external debug, so those cells stay experimental there.
NATIVE_CORE = {"load", "listing", "cfg", "lift", "decompile", "typed_abi_storage"}
PRODUCTION_GROUPS = {
    "elf64_core": ("ELF64", ELF64_CORE, {"elf64-a64-le", "elf64-x64"}),
    "raw_core": ("raw", RAW_CORE, {"raw-a64-le", "raw-x64"}),
    "elf32_arm_core": ("ELF32", NATIVE_CORE, {"elf32-arm-base"}),
    "elf32_thumb_core": ("ELF32", NATIVE_CORE, {"elf32-thumb-base"}),
    "elf32_x86_core": ("ELF32", NATIVE_CORE, {"elf32-x86"}),
    "elf32_rv32_core": ("ELF32", NATIVE_CORE, {"elf32-riscv32"}),
    "elf64_rv64_core": ("ELF64", NATIVE_CORE, {"elf64-riscv64"}),
    "elf64_a64_be_core": ("ELF64", NATIVE_CORE, {"elf64-a64-be"}),
    "pe32_core": ("PE32", NATIVE_CORE, {"pe32-x86"}),
    "pe64_x64_core": ("PE32+", NATIVE_CORE, {"pe32plus-x64"}),
    "macho64_a64_core": ("Mach-O64", NATIVE_CORE, {"macho64-aarch64"}),
    "macho64_x64_core": ("Mach-O64", NATIVE_CORE, {"macho64-x86-64"}),
    "macho32_x86_core": ("Mach-O32", NATIVE_CORE, {"macho32-x86-32"}),
}
# profile: (ISA, ABI, byte order) - big-endian AArch64 is its own target.
PRODUCTION_TARGETS = {
    "elf64-a64-le": ("aarch64", "aapcs64", "little"),
    "elf64-x64": ("x86-64", "sysv64", "little"),
    "raw-a64-le": ("aarch64", "aapcs64", "little"),
    "raw-x64": ("x86-64", "sysv64", "little"),
    "elf32-arm-base": ("arm", "aapcs32", "little"),
    "elf32-thumb-base": ("thumb", "aapcs32", "little"),
    "elf32-x86": ("x86-32", "cdecl32", "little"),
    "elf32-riscv32": ("riscv32", "riscv32", "little"),
    "elf64-riscv64": ("riscv64", "riscv64", "little"),
    "elf64-a64-be": ("aarch64", "aapcs64", "big"),
    "pe32-x86": ("x86-32", "cdecl32", "little"),
    "pe32plus-x64": ("x86-64", "windows64", "little"),
    "macho64-aarch64": ("aarch64", "darwin-arm64", "little"),
    "macho64-x86-64": ("x86-64", "darwin-x86-64", "little"),
    "macho32-x86-32": ("x86-32", "darwin-x86-32", "little"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def require_path(reference):
    path = (ROOT / reference.partition("#")[0]).resolve()
    require(ROOT in path.parents and path.exists(), f"invalid repository path {reference!r}")
    return path


def declared_suites():
    """Resolve literal CTest names and names from CMake foreach item lists."""
    suites = {path.stem for path in DEVICE_TESTS.rglob("*.java")}
    for path in [HOST_TESTS / "CMakeLists.txt", *HOST_TESTS.glob("*.cmake")]:
        text = path.read_text(encoding="utf-8")
        choices = {}
        for variable, values in re.findall(r"^\s*foreach\(\s*(\w+)\s+IN\s+ITEMS\s+([^()]+)\)", text, re.M):
            choices.setdefault(variable, set()).update(values.split())
        for name in re.findall(r"^\s*add_test\(\s*NAME\s+([^\s)]+)", text, re.M):
            name = name.strip('"')
            variables = dict.fromkeys(re.findall(r"\$\{(\w+)\}", name))
            if variables.keys() <= choices.keys():
                template = name.replace("${", "{")
                suites.update(template.format(**dict(zip(variables, values)))
                              for values in itertools.product(*(choices[key] for key in variables)))
    return suites


def verify(matrix):
    require(matrix["schema_version"] == 1, "unknown support-matrix schema")
    require(set(matrix["status_contract"]) == STATUSES, "unexpected operation statuses")
    operations = set(matrix["operations"])
    require(operations == OPERATIONS, "unexpected operation definitions")
    contract = matrix["production_contract"]
    require(contract["version"] == "1.0", "unexpected contract version")
    require(contract["qualification"] in {"pending", "qualified"}, "unknown qualification state")
    if contract["qualification"] == "qualified":
        require(contract["release_evidence"] and require_path(contract["release_evidence"]).is_file(),
                "qualified contract requires a release report")
    else:
        require(contract["release_evidence"] is None, "pending contract cannot claim final release evidence")
    for link in [*matrix["sources"], *contract["gates"], matrix["android_host"]["source"]]:
        require_path(link)

    known_journeys = set(re.findall(r"^\| (J\d+)\b",
                                   (DOCS / "acceptance-journeys.md").read_text(encoding="utf-8"), re.M))
    groups = contract["profile_groups"]
    require(set(groups) == set(PRODUCTION_GROUPS), "unexpected production profile groups")
    production_profiles = {}
    for group_id, (container, required, profile_ids) in PRODUCTION_GROUPS.items():
        group = groups[group_id]
        require(set(group["profiles"]) == profile_ids, f"{group_id}: unexpected production profiles")
        require(set(group["required_operations"]) == required, f"{group_id}: unexpected required operations")
        require(group["limits"].strip(), f"{group_id}: missing limits")
        require(group["journeys"] and set(group["journeys"]) <= known_journeys,
                f"{group_id}: invalid acceptance journeys")
        production_profiles.update({profile_id: (container, required) for profile_id in profile_ids})

    suites = declared_suites()
    capabilities = matrix["capabilities"]
    default = matrix["default_operation_capability"]
    require(capabilities[default]["status"] == "unsupported", "missing tuple must resolve to unsupported")
    for capability_id, capability in capabilities.items():
        require(capability["status"] in STATUSES, f"{capability_id}: invalid status")
        require(capability["limits"].strip(), f"{capability_id}: missing limits")
        require(capability["release_observation"].strip(), f"{capability_id}: missing evidence status")
        require_path(capability["source"])
        unknown_suites = set(capability["suites"]) - suites
        require(not unknown_suites, f"{capability_id}: unknown suites {sorted(unknown_suites)}")
        if not capability["suites"]:
            require(capability["status"] != "production" and capability.get("coverage_gap", "").strip(),
                    f"{capability_id}: missing test suites or coverage gap")

    profile_ids, tuples, declared_production = set(), set(), set()
    used_capabilities = {default}
    for profile in matrix["profiles"]:
        profile_id = profile["id"]
        require(profile_id not in profile_ids, f"duplicate profile {profile_id!r}")
        profile_ids.add(profile_id)
        profile_operations = profile["operations"]
        require(set(profile_operations) == operations, f"{profile_id}: incomplete or unknown operation mapping")
        require(set(profile_operations.values()) <= capabilities.keys(), f"{profile_id}: unknown capabilities")
        used_capabilities.update(profile_operations.values())
        order = profile["byte_order"]
        arch = profile["target_isa"]
        require(order in {"little", "big"} and profile["target_abis"], f"{profile_id}: invalid byte order or ABI")
        for abi in profile["target_abis"]:
            target = (profile["format"], arch, order, abi)
            require(target not in tuples, f"{profile_id}: duplicate format/ISA/byte order/ABI tuple {target}")
            tuples.add(target)
        production_operations = {operation for operation, capability_id in profile_operations.items()
                                 if capabilities[capability_id]["status"] == "production"}
        if profile["scope"] == "production_1_0":
            declared_production.add(profile_id)
            require(profile_id in production_profiles, f"{profile_id}: unexpected production scope")
            container, required = production_profiles[profile_id]
            expected_arch, expected_abi, expected_order = PRODUCTION_TARGETS[profile_id]
            # A family may declare further ABI spellings (f/d width or
            # stdcall); the qualified one has to lead the list.
            require((profile["format"], arch, order) == (container, expected_arch, expected_order)
                    and profile["target_abis"][0] == expected_abi,
                    f"{profile_id}: unexpected production target tuple")
            require(production_operations == required, f"{profile_id}: production operations differ from contract")
            qualification = profile["qualification_suites"]
            require(qualification and set(qualification) <= suites, f"{profile_id}: invalid qualification suites")
            # Every required production cell must be backed by one of this
            # profile's qualification suites, so a promoted cell cannot lose
            # the evidence that qualifies it.
            for operation in required:
                capability_id = profile_operations[operation]
                require(set(capabilities[capability_id]["suites"]) & set(qualification),
                        f"{profile_id}/{operation}: {capability_id} cites no qualification suite")
        else:
            require(profile["scope"] in {"secondary", "outside_1_0"} and not production_operations,
                    f"{profile_id}: scope and cell statuses disagree")
    require(declared_production == production_profiles.keys(), "missing production profiles")
    require(used_capabilities == capabilities.keys(), f"unused capabilities {sorted(capabilities.keys() - used_capabilities)}")
    return len(tuples), len(tuples) * len(operations)


def main():
    try:
        with (DOCS / "support-matrix.json").open(encoding="utf-8") as source:
            matrix = json.load(source, object_pairs_hook=unique_object)
        tuples, cells = verify(matrix)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"Invalid support matrix: {error}", file=sys.stderr)
        return 1
    print(f"Support matrix: {tuples} target tuples, {cells} operation cells")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
