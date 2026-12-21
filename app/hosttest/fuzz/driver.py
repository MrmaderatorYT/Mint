#!/usr/bin/env python3
"""Campaign driver for the SEC-02 fuzz targets.

One command owns the declared limits for every target, so the numbers are
reviewed in a single place instead of being retyped per run:

  container  ELF64/ELF32/PE/Mach-O/DEX/APK loaders and ELF64 DWARF
  debug      DWARF unit/line/DIE data, MSF7/DBI/TPI PDB, C13 source lines
  archive    ZIP/APK directory, extraction, CRC and nested archives
  project    persistent MINTPR project file, with a write/read round-trip oracle
  protocol   RSP/DAP wire streams and the RSP library/target XML readers
  stateful   edit / undo / redo sequences against a live Program

Commands

  list                      print the declared limits
  smoke  [--target T]       short run of every (or one) target from its seed corpus
  campaign --target T --seconds N   long run, artifact directory per run
  minimize --target T FILE  shrink one reproducer into regression/<target>/
  regress [--target T]      replay every committed regression input

Every run gets a fixed `-seed`, a wall-clock budget and an RSS limit, and writes
`artifact_prefix` files under the build directory. A finding is only a finding
once it reproduces: run `minimize`, then `regress`.

The 24 CPU-hour-per-surface RC campaign is `campaign` repeated; this driver only
guarantees the mechanics (limits, seed, artefacts, minimization, replay).
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SEEDS = os.path.join(HERE, "corpus")
REGRESSION = os.path.join(HERE, "regression")

CRASH_MARKERS = (
    "AddressSanitizer", "UndefinedBehaviorSanitizer", "runtime error:",
    "FUZZ CHECK FAILED", "LeakSanitizer", "SUMMARY:",
)

TARGETS = {
    "container": {
        "binary": "mint_container_fuzz",
        "surface": "ELF64/ELF32/PE/Mach-O/DEX loaders, APK extraction, ELF64 DWARF",
        "seed": 0x53454302,
        "max_total_time": 90,
        "rss_limit_mb": 2048,
        "timeout": 15,
        "max_len": 1 << 20,
        "corpus": "container",
    },
    "debug": {
        "binary": "mint_debug_fuzz",
        "surface": "DWARF debug object: units, DIEs, ranges, line programs",
        "seed": 0x53454303,
        "max_total_time": 90,
        "rss_limit_mb": 2048,
        "timeout": 15,
        "max_len": 1 << 18,
        "corpus": "debug",
    },
    "pdb": {
        "binary": "mint_pdb_fuzz",
        "surface": "MSF7/DBI/TPI PDB and C13 CodeView source lines",
        "seed": 0x53454308,
        "max_total_time": 90,
        "rss_limit_mb": 2048,
        "timeout": 15,
        "max_len": 1 << 18,
        "corpus": "pdb",
    },
    "archive": {
        "binary": "mint_archive_fuzz",
        "surface": "ZIP central directory, extraction, CRC, nested archives",
        "seed": 0x53454304,
        "max_total_time": 60,
        "rss_limit_mb": 1024,
        "timeout": 15,
        "max_len": 1 << 18,
        "corpus": "archive",
    },
    "project": {
        "binary": "mint_project_fuzz",
        "surface": "MINTPR project parse and durability round trip",
        "seed": 0x53454305,
        "max_total_time": 60,
        "rss_limit_mb": 1024,
        "timeout": 15,
        "max_len": 1 << 16,
        "corpus": "project",
    },
    "protocol": {
        "binary": "mint_protocol_fuzz",
        "surface": "RSP/DAP packet streams, RSP library and target-description XML",
        "seed": 0x53454306,
        "max_total_time": 60,
        "rss_limit_mb": 1024,
        "timeout": 15,
        "max_len": 1 << 16,
        "corpus": "protocol",
    },
    "stateful": {
        "binary": "mint_stateful_fuzz",
        "surface": "edit / undo / redo sequences on a persistent Program",
        "seed": 0x53454307,
        "max_total_time": 60,
        "rss_limit_mb": 1024,
        "timeout": 20,
        "max_len": 4096,
        "corpus": "stateful",
    },
}

STATS = re.compile(r"cov: (\d+) ft: (\d+) corp: (\d+)/(\d+\w*).*?exec/s: (\d+)")


def target_names(requested):
    if requested is None:
        return list(TARGETS)
    if requested not in TARGETS:
        raise SystemExit(f"unknown target {requested!r}; known: {', '.join(TARGETS)}")
    return [requested]


def binary_path(build, name):
    path = os.path.join(build, TARGETS[name]["binary"])
    if not os.path.exists(path):
        raise SystemExit(f"missing fuzz binary {path}; build it with "
                         f"`cmake --build {build} --target {TARGETS[name]['binary']}`")
    return path


def seed_files(name):
    directory = os.path.join(SEEDS, TARGETS[name]["corpus"])
    return sorted(os.path.join(directory, entry) for entry in os.listdir(directory)) if os.path.isdir(directory) else []


def working_corpus(build, name):
    """A writable copy of the seed corpus inside the build directory.

    libFuzzer grows the first corpus it is given; keeping the growth out of the
    tree leaves the committed seeds reviewable and lets a later campaign resume
    from what an earlier one found.
    """
    directory = os.path.join(build, "fuzz-corpus", TARGETS[name]["corpus"])
    os.makedirs(directory, exist_ok=True)
    if not os.listdir(directory):
        for seed in seed_files(name):
            shutil.copyfile(seed, os.path.join(directory, os.path.basename(seed)))
    return directory


def regression_files(name):
    directory = os.path.join(REGRESSION, name)
    if not os.path.isdir(directory):
        return []
    return sorted(os.path.join(directory, entry) for entry in os.listdir(directory) if entry.endswith(".bin"))


def verdict(name, returncode, output):
    if any(marker in output for marker in CRASH_MARKERS):
        return "crash" if "FUZZ CHECK FAILED" not in output else "invariant"
    if returncode == 70:
        return "timeout"
    if returncode in (71, 77):
        return "out-of-memory" if returncode == 71 else "leak"
    if returncode != 0:
        return "failure"
    return "ok"


def run_target(build, name, seconds=None, runs=None, corpus=None, artifact_prefix=None, extra=()):
    spec = TARGETS[name]
    budget = spec["max_total_time"] if seconds is None else int(seconds)
    arguments = [binary_path(build, name),
                 f"-seed={spec['seed']}",
                 f"-max_total_time={budget}",
                 f"-rss_limit_mb={spec['rss_limit_mb']}",
                 f"-timeout={spec['timeout']}",
                 f"-max_len={spec['max_len']}",
                 "-print_final_stats=1"]
    if runs is not None:
        arguments.append(f"-runs={runs}")
    if artifact_prefix:
        os.makedirs(artifact_prefix, exist_ok=True)
        arguments.append(f"-artifact_prefix={artifact_prefix}{os.sep}")
    arguments.extend(extra)
    arguments.append(corpus or working_corpus(build, name))
    started = time.monotonic()
    completed = subprocess.run(arguments, capture_output=True, text=True, timeout=budget * 6 + 120)
    elapsed = time.monotonic() - started
    output = completed.stdout + completed.stderr
    match = None
    for match in STATS.finditer(output):
        pass
    stats = {"coverage": int(match.group(1)), "features": int(match.group(2)),
             "corpus": int(match.group(3)), "corpus_size": match.group(4),
             "exec_per_second": int(match.group(5))} if match else {}
    stats.update(target=name, surface=spec["surface"], seconds=round(elapsed, 1), requested_seconds=budget,
                 result=verdict(name, completed.returncode, output), returncode=completed.returncode)
    artefacts = sorted(os.listdir(artifact_prefix)) if artifact_prefix and os.path.isdir(artifact_prefix) else []
    stats["artifacts"] = [os.path.join(artifact_prefix, item) for item in artefacts if item != "fuzz.log"]
    failed = stats["result"] != "ok" or (match is None and runs is None)
    return stats, output, failed


def print_row(stats):
    print(f"{stats['target']:10s} {stats['result']:14s} cov={stats.get('coverage', '-'):>6} "
          f"ft={stats.get('features', '-'):>6} corp={stats.get('corpus', '-'):>3} "
          f"exec/s={stats.get('exec_per_second', '-'):>5} {stats['seconds']:>6}s")


def command_list(_arguments):
    for name, spec in TARGETS.items():
        print(f"{name:10s} seed=0x{spec['seed']:x} max_total_time={spec['max_total_time']}s "
              f"rss_limit_mb={spec['rss_limit_mb']} timeout={spec['timeout']}s max_len={spec['max_len']}")
        print(f"           {spec['surface']}")
    return 0


def command_smoke(arguments):
    build = arguments.build
    results = []
    for name in target_names(arguments.target):
        seeds = seed_files(name)
        if not seeds:
            print(f"{name}: no seed corpus under app/hosttest/fuzz/corpus/{TARGETS[name]['corpus']}", file=sys.stderr)
            return 1
        prefix = os.path.join(build, "fuzz-artifacts", f"smoke-{name}")
        shutil.rmtree(prefix, ignore_errors=True)
        stats, output, failed = run_target(build, name, artifact_prefix=prefix)
        print_row(stats)
        results.append(stats)
        if failed:
            print(output[-8000:], file=sys.stderr)
    if arguments.report:
        write_report(arguments.report, results, "smoke")
    return 1 if any(result["result"] != "ok" for result in results) else 0


def command_campaign(arguments):
    build = arguments.build
    stamp = time.strftime("%Y%m%d-%H%M%S")
    results = []
    for name in target_names(arguments.target):
        prefix = os.path.join(build, "fuzz-artifacts", f"{stamp}-{name}")
        shutil.rmtree(prefix, ignore_errors=True)
        stats, output, failed = run_target(build, name, seconds=arguments.seconds, artifact_prefix=prefix)
        stats["started"] = stamp
        print_row(stats)
        results.append(stats)
        if failed:
            print(output[-8000:], file=sys.stderr)
            print(f"{name}: crash artefacts in {prefix}, then `driver.py minimize --target {name} <file>`",
                  file=sys.stderr)
    if arguments.report:
        write_report(arguments.report, results, "campaign")
    return 1 if any(result["result"] != "ok" for result in results) else 0


def command_minimize(arguments):
    build = arguments.build
    if not arguments.name:
        base = os.path.basename(arguments.file).lstrip(".")
        arguments.name = base if base.startswith("crash-") else f"crash-{base}"
    if not arguments.name.endswith(".bin"):
        arguments.name += ".bin"
    source = os.path.abspath(arguments.file)
    if not os.path.exists(source):
        raise SystemExit(f"no such reproducer: {source}")
    directory = os.path.join(REGRESSION, arguments.target)
    os.makedirs(directory, exist_ok=True)
    temporary = os.path.join(directory, ".minimizing")
    shutil.rmtree(temporary, ignore_errors=True)
    os.makedirs(temporary)
    os.replace(source, os.path.join(temporary, "crash-input"))
    scratch = os.path.join(build, "fuzz-artifacts", f"minimize-{arguments.target}")
    shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(scratch)
    arguments_list = [binary_path(build, arguments.target), "-minimize_crash=1",
                      f"-max_total_time={arguments.seconds}", f"-rss_limit_mb={TARGETS[arguments.target]['rss_limit_mb']}",
                      f"-timeout={TARGETS[arguments.target]['timeout']}", f"-exact_artifact_path={scratch}/minimized",
                      "-print_final_stats=1", os.path.join(temporary, "crash-input")]
    completed = subprocess.run(arguments_list, capture_output=True, text=True, timeout=arguments.seconds * 6 + 120)
    result = os.path.join(scratch, "minimized")
    before = os.path.getsize(os.path.join(temporary, "crash-input"))
    if not os.path.exists(result):
        # Not every kept input still crashes (a fix landed, or it was kept as a
        # coverage unit). Keep the original bytes rather than losing it.
        print("minimizer produced no result; keeping the input unminimized", file=sys.stderr)
        result = os.path.join(temporary, "crash-input")
    after = os.path.getsize(result)
    shutil.copyfile(result, os.path.join(directory, arguments.name))
    if os.path.exists(os.path.join(directory, "index.txt")):
        with open(os.path.join(directory, "index.txt"), "a") as index:
            index.write(f"{arguments.name}\t{before} -> {after} bytes\t{arguments.target}\n")
    else:
        with open(os.path.join(directory, "index.txt"), "w") as index:
            index.write(f"{arguments.name}\t{before} -> {after} bytes\t{arguments.target}\n")
    print(f"kept {os.path.join(directory, arguments.name)} ({before} -> {after} bytes)")
    return 0


def command_regress(arguments):
    build = arguments.build
    failures = 0
    checked = 0
    for name in target_names(arguments.target):
        for path in regression_files(name):
            stats, output, failed = run_target(build, name, runs=1, corpus=path)
            checked += 1
            if failed:
                failures += 1
                print(f"{name}: regression input {os.path.relpath(path, HERE)} did not reproduce cleanly", file=sys.stderr)
                print(output[-4000:], file=sys.stderr)
    print(f"regression inputs replayed: {checked}, failures: {failures}")
    return 1 if failures else 0


def write_report(path, results, kind):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as handle:
        json.dump({"kind": kind, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "targets": results}, handle, indent=1, sort_keys=True)
        handle.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    listing = sub.add_parser("list")
    listing.set_defaults(handler=command_list)

    for name, handler in (("smoke", command_smoke), ("campaign", command_campaign), ("regress", command_regress)):
        command = sub.add_parser(name)
        command.add_argument("--build", required=True)
        command.add_argument("--target")
        if name == "campaign":
            command.add_argument("--seconds", type=int, default=None)
        command.set_defaults(handler=handler)
        if name != "regress":
            command.add_argument("--report")

    minimize = sub.add_parser("minimize")
    minimize.add_argument("--build", required=True)
    minimize.add_argument("--target", required=True)
    minimize.add_argument("--seconds", type=int, default=120)
    minimize.add_argument("--name", default=None)
    minimize.add_argument("file")
    minimize.set_defaults(handler=command_minimize)

    arguments = parser.parse_args()
    return arguments.handler(arguments)


if __name__ == "__main__":
    sys.exit(main())
