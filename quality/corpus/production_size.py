#!/usr/bin/env python3
"""QA-04. Audit the recorded production corpus or build it from a local archive."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

import programs
from generate import CORPUS, ROOT, sha256
from verify import require

sys.path.insert(0, str(ROOT / "tools"))
from mint_quality import ENGINE_ID_HEADER, engine_identity

EVIDENCE = ROOT / "quality/roadmap/evidence/QA-04/results.json"
SPECS = ("programs.json", "portable/manifest.json", "manifest.json", "scope04_manifest.json")
CORE = {"elf64-a64-le", "elf64-x64"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def hashes():
    return {path: sha256(CORPUS / path) for path in SPECS}


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def inventory():
    groups = read(ROOT / "docs/production/support-matrix.json")["production_contract"]["profile_groups"]
    require(set(groups["elf64_core"]["profiles"]) == CORE, "main ISA profiles changed")
    profiles = {name for group in groups.values() for name in group["profiles"]}
    external, portable = (read(CORPUS / path) for path in SPECS[:2])
    require(set(external["targets"]) == CORE and digest(external["archive_sha256"]) and
            digest(external["license_sha256"]) and re.fullmatch("[0-9a-f]{40}", external["revision"]),
            "unbound upstream manifest")
    expected = {}
    identities = set()
    for spec, members in ((external, CORE), (portable, profiles)):
        require(sorted(spec["profiles"]) == sorted(members), "profile membership drift")
        require(spec["origin"] and spec["license"] == "GPL-3.0-only" and spec["expect"]
                and spec["limits"] and spec["overlap"], "missing program metadata")
        for item in spec["programs"]:
            name, key = item["source"], item["source_sha256"]
            require(digest(key) and key not in identities, f"duplicate or invalid source digest: {name}")
            identities.add(key)
            if spec is portable:
                path = ROOT / name
                require(path.resolve().parent == CORPUS / "portable" and sha256(path) == key,
                        f"stale portable source: {name}")
            for profile in members:
                require((name, profile) not in expected, f"duplicate source: {name}")
                expected[name, profile] = key
    return expected, profiles


def quotas(expected, profiles, rows):
    by_profile = {name: set() for name in profiles}
    seen = set()
    binaries = set()
    for row in rows:
        key = row["source"], row["profile"]
        require(key in expected and row["source_sha256"] == expected[key], f"unexpected input: {key}")
        require(key not in seen, f"duplicate measurement: {key}")
        seen.add(key)
        require(row["status"] == "pass" and digest(row["binary_sha256"]) and
                row["instructions"] > 0 and row["blocks"] > 0, f"failed or absent analysis: {key}")
        require(row["binary_sha256"] not in binaries, f"reused image: {key}")
        binaries.add(row["binary_sha256"])
        if row["source"].startswith("quality/corpus/portable/"):
            require(row["decompile"] == "complete" and row["blocks"] >= 2 and
                    "unmodelled" not in row["ir"], f"incomplete portable helper: {key}")
        else:
            require(row["unmodelled"] == 0 and (row["decompile"] == "complete" or
                    (row["decompile"] == "partial" and row.get("reason", "").strip())),
                    f"unsupported or unexplained decompilation: {key}")
        by_profile[key[1]].add(expected[key])
    require(seen == set(expected), f"missing {len(expected) - len(seen)} measurements")
    sizes = {name: len(values) for name, values in sorted(by_profile.items())}
    for name, count in sizes.items():
        require(count >= (60 if name in CORE else 10), f"below quota: {name} ({count})")
    total = len(set.union(*by_profile.values()))
    require(total >= 200, f"only {total} distinct programs")
    return dict(programs=total, profiles=sizes, checks=len(rows),
                decompile=dict(Counter(row["decompile"] for row in rows)))


def audit(report):
    require(report["schema"] == 1 and report["status"] == "pass" and
            report["manifests"] == hashes(), "stale or incomplete qualification")
    require(all(digest(report["toolchains"][tool]) for tool in
                ("engine_id", "engine_sha256", "mint_sha256", "clang_sha256")), "missing tool identity")
    expected, profiles = inventory()
    require(set(report["external_targets"]) == CORE and set(report["portable_targets"]) == profiles,
            "missing build recipes")
    summary = quotas(expected, profiles, report["rows"])
    require(summary == report["summary"], "summary disagrees with measurements")
    return summary


def engine_id(mint):
    # There may be several unrelated build directories. Use this tool's header.
    header = mint.parent / "generated/mint_analysis_engine_id.h"
    built = ENGINE_ID_HEADER.search(header.read_bytes())
    current = engine_identity()
    require(built and built.group(1).decode("ascii") == current and
            built.group(1) in mint.with_name("libmint_engine.dylib").read_bytes(),
            "rebuild Mint for these sources")
    return current


def build(args):
    destination = args.output / "results.json"
    args.output.mkdir(parents=True, exist_ok=True)
    destination.write_text('{"status":"in_progress"}\n')
    manifests = hashes()
    expected, profiles = inventory()
    ndk = args.ndk.resolve()
    mint = args.mint.resolve()
    engine = mint.with_name("libmint_engine.dylib")
    source_id = engine_id(mint)
    clang = ndk / "toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
    identity = dict(engine_sha256=sha256(engine), mint_sha256=sha256(mint), clang_sha256=sha256(clang))
    external = programs.qualify(read(CORPUS / "programs.json"), args.archive,
                                args.output.resolve() / "programs", mint, clang, args.jobs)
    directory = args.output.resolve() / "portable"
    subprocess.run([sys.executable, CORPUS / "portable/qualify.py", "--output", directory,
                    "--mint", mint, "--ndk", ndk, "--jobs", str(args.jobs)], check=True, timeout=1200)
    portable = read(directory / "results.json")
    require(source_id == engine_id(mint), "engine sources changed during qualification")
    require(portable["status"] == "pass" and all(portable["toolchains"][key] == value
            for key, value in identity.items()), "toolchain changed during qualification")
    rows = external["rows"] + portable["rows"]
    report = dict(schema=1, status="pass", summary=quotas(expected, profiles, rows), manifests=manifests,
                  toolchains=dict(portable["toolchains"], engine_id=source_id), external_tools=external["toolchains"],
                  external_targets=external["targets"], portable_targets=portable["profiles"])
    audit(dict(report, rows=rows))
    # Keep each measurement on one line for diffs. No source, image or recovered body in evidence.
    header = json.dumps(report, indent=2)[:-2]
    body = ",\n".join("    " + json.dumps(row, separators=(",", ":")) for row in rows)
    destination.write_text(header + ',\n  "rows": [\n' + body + '\n  ]\n}\n', encoding="utf-8")
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", type=Path, nargs="?", const=EVIDENCE, help="audit saved measurements only")
    mode.add_argument("--archive", type=Path, help="rebuild both cohorts and run headless checks")
    parser.add_argument("--mint", type=Path)
    parser.add_argument("--ndk", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if args.archive and not (args.mint and args.ndk and args.output and args.jobs > 0):
        parser.error("a rebuild requires --mint, --ndk, --output and a positive job count")
    path = args.check if args.check else build(args)
    print(path, json.dumps(audit(read(path)), sort_keys=True))


if __name__ == "__main__":
    main()
