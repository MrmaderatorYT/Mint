#!/usr/bin/env python3
"""Single entry point for every Mint quality level, one report per revision.

The suites existed before this tool; what they lacked was a run that cannot
pretend a missing toolchain or a skipped level was a pass. This tool runs a
declared profile, records the identity it ran against, and writes one report
that a reviewer can read without re-deriving the environment.

Guarantees:

- one report per source revision and engine identity, so results from different
  trees cannot be mixed in one table;
- a skip caused by an unavailable tool or an unset input stays a skip, never a
  pass, and fails the run when the level is required;
- failure, timeout and skip are separate statuses in the report and the exit code;
- a level that outlives its wall-clock budget is a timeout, and the levels behind
  an exhausted profile budget are failures, never quiet omissions;
- every level names the scenario classes it covers; classes that nothing covers
  are listed explicitly instead of being implied by corpus size;
- every declared platform is either exercised by a passing level or listed as
  uncovered with the host or toolchain that was missing, so a platform without a
  toolchain cannot vanish from the report.

Work is split into three tiers — ``pr`` (merge gate), ``nightly`` (corpus,
sanitizers, fuzz) and ``release`` (full qualification). A tier is a property of a
level; a profile declares which tiers it may run, which levels it requires and how
long it may take. Nothing above ``pr`` can be required in the ``pr`` profile, so
the fast gate cannot silently grow into a nightly run.

Levels are data (``quality/levels.json``) so wiring is reviewable without reading
Python. ``--manifest`` swaps in another file, which is how the tests drive it.

Exit codes: 0 all required levels and gated platforms passed, 1 a failure,
timeout, required skip or uncovered gated platform, 2 usage or an invalid
manifest.
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = 1
DEFAULT_MANIFEST = ROOT / "quality/levels.json"
DEFAULT_REPORT_ROOT = ROOT / "quality/runs"
ENGINE_ROOT = ROOT / "app"
ENGINE_ID_INPUTS = (
    "src/main/cpp/mint/**/*.cpp",
    "src/main/cpp/mint/**/*.h",
    "third_party/capstone/**/*.h",
    "third_party/capstone/**/*.c",
    "third_party/capstone/**/*.inc",
)
ENGINE_ID_CONTEXT = "mint-derived-analysis-contract-1\n"
ENGINE_ID_HEADER = re.compile(rb'MINT_ANALYSIS_ENGINE_ID\s+"?([0-9a-f]{64})"?')
VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
LOG_LIMIT = 2000  # characters of a command output echoed into the report
STATUS_PASS, STATUS_FAIL, STATUS_SKIP = "pass", "fail", "skip"
TIERS = ("pr", "nightly", "release")
GATES = ("on-host", "always", "never")
PLATFORM_STATUS_COVERED = "covered"
RETENTION_DAYS = 30
RETENTION_KEEP = 5
PINNED_MARKER = "pinned"


class QualityError(Exception):
    pass


# --------------------------------------------------------------------------- inputs


def load_manifest(path):
    """Read and validate a level manifest. Structure errors are usage errors."""
    try:
        manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise QualityError(f"cannot read manifest {path}: {error}") from error
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise QualityError("unknown manifest schema_version")
    profiles = manifest.get("profiles")
    levels = manifest.get("levels")
    if not isinstance(profiles, dict) or not profiles:
        raise QualityError("manifest declares no profiles")
    if not isinstance(levels, list) or not levels:
        raise QualityError("manifest declares no levels")
    by_id = {}
    for level in levels:
        level_id = level.get("id")
        if not isinstance(level_id, str) or not level_id:
            raise QualityError("level without an id")
        if level_id in by_id:
            raise QualityError(f"duplicate level id {level_id!r}")
        if not level.get("summary"):
            raise QualityError(f"{level_id}: missing summary")
        commands = level.get("commands")
        if not isinstance(commands, list) or not commands:
            raise QualityError(f"{level_id}: no commands")
        for command in commands:
            if not isinstance(command, list) or not command or not all(
                    isinstance(word, str) and word for word in command):
                raise QualityError(f"{level_id}: malformed command {command!r}")
        if not isinstance(level.get("required"), bool):
            raise QualityError(f"{level_id}: required must be true or false")
        tier = level.get("tier")
        if tier not in TIERS:
            raise QualityError(f"{level_id}: tier must be one of {', '.join(TIERS)}")
        timeout = level.get("timeout", 900)
        if not isinstance(timeout, int) or timeout <= 0:
            raise QualityError(f"{level_id}: timeout must be a positive integer")
        level["timeout"] = timeout
        for name in ("tools", "covers", "artefacts", "platforms"):
            value = level.get(name, [])
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise QualityError(f"{level_id}: {name} must be a list of strings")
            level[name] = value
        env = level.get("env", {})
        if not isinstance(env, dict) or not all(
                isinstance(key, str) and isinstance(value, str) for key, value in env.items()):
            raise QualityError(f"{level_id}: env must map strings to strings")
        level["env"] = env
        level["sanitizers"] = bool(level.get("sanitizers", False))
        by_id[level_id] = level

    classes = manifest.get("scenario_classes", {})
    if not isinstance(classes, dict) or not classes:
        raise QualityError("manifest declares no scenario classes")
    # A class is covered by whichever levels list it; explicit covered_by exists
    # for classes that depend on attached evidence rather than a level.
    derived = {}
    for level in by_id.values():
        for class_id in level["covers"]:
            derived.setdefault(class_id, []).append(level["id"])
    for class_id, entry in classes.items():
        if not isinstance(entry, dict) or not entry.get("summary"):
            raise QualityError(f"scenario class {class_id!r} needs a summary")
        covered = entry.get("covered_by", derived.get(class_id, []))
        if not isinstance(covered, list) or not covered:
            raise QualityError(f"scenario class {class_id!r} names no covering level")
        for owner in covered:
            if owner != "performance" and owner not in by_id:
                raise QualityError(f"scenario class {class_id!r} names unknown level {owner!r}")
        entry["covered_by"] = covered
    unknown = sorted(set(derived) - set(classes))
    if unknown:
        raise QualityError("level covers undeclared classes: " + ", ".join(unknown))
    never = manifest.get("never_covered", {})
    if not isinstance(never, dict):
        raise QualityError("never_covered must be an object")
    for class_id, reason in never.items():
        if not isinstance(reason, str) or not reason:
            raise QualityError(f"never_covered {class_id!r} needs a reason")

    platforms = manifest.get("platforms")
    if not isinstance(platforms, dict) or not platforms:
        raise QualityError("manifest declares no platforms")
    for platform_id, entry in platforms.items():
        if not isinstance(entry, dict) or not entry.get("summary"):
            raise QualityError(f"platform {platform_id!r} needs a summary")
        for name in ("os", "arch", "tools"):
            value = entry.get(name, [])
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise QualityError(f"platform {platform_id!r}: {name} must be a list of strings")
            entry[name] = value
        entry["gate"] = entry.get("gate", "on-host")
        if entry["gate"] not in GATES:
            raise QualityError(f"platform {platform_id!r}: gate must be one of {', '.join(GATES)}")
    for level in by_id.values():
        for platform_id in level["platforms"]:
            if platform_id not in platforms:
                raise QualityError(f"{level['id']}: unknown platform {platform_id!r}")

    for name, profile in profiles.items():
        if not isinstance(profile, dict) or not isinstance(profile.get("levels"), list):
            raise QualityError(f"profile {name!r} needs a level list")
        tiers = profile.get("tiers")
        if (not isinstance(tiers, list) or not tiers or len(set(tiers)) != len(tiers)
                or set(tiers) - set(TIERS)):
            raise QualityError(f"profile {name!r} needs a tiers list drawn from {', '.join(TIERS)}")
        for level_id in profile["levels"]:
            if level_id not in by_id:
                raise QualityError(f"profile {name!r} names unknown level {level_id!r}")
            if by_id[level_id]["tier"] not in tiers:
                raise QualityError(
                    f"profile {name!r} runs {level_id!r} of tier {by_id[level_id]['tier']}, "
                    "which is not in its tiers")
        missing_tiers = set(tiers) - {by_id[level_id]["tier"] for level_id in profile["levels"]}
        if missing_tiers:
            raise QualityError(f"profile {name!r} declares tier(s) "
                               f"{', '.join(sorted(missing_tiers))} but runs no level of them")
        budget = profile.get("budget")
        if not isinstance(budget, int) or budget < 1:
            raise QualityError(f"profile {name!r} needs a wall-clock budget in seconds")
        worst_case = sum(by_id[level_id]["timeout"] for level_id in profile["levels"])
        longest = max(profile["levels"], key=lambda level_id: by_id[level_id]["timeout"])
        if budget < by_id[longest]["timeout"]:
            raise QualityError(f"profile {name!r}: budget of {budget} s is below the "
                               f"{by_id[longest]['timeout']} s timeout of level {longest!r}")
        required = profile.get("required", profile["levels"])
        if not isinstance(required, list):
            raise QualityError(f"profile {name!r} needs a required list")
        for level_id in required:
            if level_id not in profile["levels"]:
                raise QualityError(f"profile {name!r} requires {level_id!r} but does not run it")
            if name == "pr" and by_id[level_id]["tier"] != "pr":
                raise QualityError(
                    f"pr profile requires {level_id!r} of tier {by_id[level_id]['tier']}; "
                    "nightly and release levels are not merge-gating")
        if "nightly" in tiers and not any(by_id[level_id]["sanitizers"]
                                          for level_id in profile["levels"]):
            raise QualityError(f"profile {name!r} runs a nightly tier without one sanitized level")
        profile["required"] = required
        profile["tiers"] = tiers
        profile["budget"] = budget
    return {"profiles": profiles, "levels": by_id, "scenario_classes": classes,
            "never_covered": never, "platforms": platforms}


def expand(argv, environ):
    """Expand ${VAR}/$VAR. Return (words, missing variable names)."""
    words, missing = [], []
    for word in argv:
        def replace(match):
            name = match.group(1) or match.group(2)
            value = environ.get(name)
            if value is None:
                missing.append(name)
                return match.group(0)
            return value
        words.append(VARIABLE.sub(replace, word))
    return words, sorted(set(missing))


# ---------------------------------------------------------------------- identity


def git_output(*args):
    result = subprocess.run(("git", *args), cwd=ROOT, check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        return None
    return result.stdout


def engine_identity():
    """Same recipe as app/cmake/analysis_engine_id.cmake."""
    inputs = []
    for pattern in ENGINE_ID_INPUTS:
        inputs.extend(ENGINE_ROOT.glob(pattern))
    if not inputs:
        raise QualityError("no engine inputs found; refusing to report an empty engine identity")
    content = ENGINE_ID_CONTEXT
    for path in sorted(inputs, key=lambda item: item.relative_to(ENGINE_ROOT).as_posix()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        content += f"{path.relative_to(ENGINE_ROOT).as_posix()}:{digest}\n"
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def built_engine_identity(build=None):
    headers = ([build / "generated/mint_analysis_engine_id.h"] if build else
               sorted(ROOT.glob("build/*/generated/mint_analysis_engine_id.h")))
    for header in headers:
        if not header.is_file():
            continue
        match = ENGINE_ID_HEADER.search(header.read_bytes())
        if match:
            return match.group(1).decode("ascii"), display(header)
    return None, None


def collect_identity(build=None):
    revision = (git_output("rev-parse", "HEAD") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision):
        raise QualityError("cannot resolve HEAD; a report needs a source revision")
    branch = (git_output("rev-parse", "--abbrev-ref", "HEAD") or "").strip() or "unknown"
    status = git_output("status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none")
    dirty = [line for line in (status or "").splitlines() if line]
    built, built_path = built_engine_identity(build)
    identity = engine_identity()
    if build and built != identity:
        raise QualityError(f"missing or stale engine header in {display(build)}")
    notes = []
    if built is not None and built != identity:
        notes.append(f"engine identity differs from the built header in {built_path}; "
                     "the build tree predates the current sources")
    return {
        "revision": revision,
        "branch": branch,
        "dirty_files": len(dirty),
        "dirty_sample": dirty[:20],
        "engine_identity": identity,
        "engine_identity_source": "sha256 over app/src/main/cpp/mint and third_party/capstone",
        "built_engine_identity": built,
        "engine_build": display(build) if build else None,
        "notes": notes,
    }


def tool_version(name):
    """Return (version, path). Missing tool yields (None, None)."""
    path = shutil.which(name)
    if path is None:
        return None, None
    for flag in ("--version", "-version", "-v"):
        try:
            result = subprocess.run((path, flag), cwd=ROOT, check=False, timeout=20,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except (OSError, subprocess.TimeoutExpired):
            continue
        line = (result.stdout or "").strip().splitlines()
        if line:
            return line[0][:200], path
    return "unknown", path


# -------------------------------------------------------------------- execution


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def display(path):
    """Repository-relative when inside the checkout, absolute otherwise (tests)."""
    try:
        return str(Path(path).relative_to(ROOT))
    except ValueError:
        return str(path)


def resolve_artefacts(patterns):
    found = []
    for pattern in patterns:
        expanded = os.path.expanduser(pattern)
        absolute = Path(expanded) if Path(expanded).is_absolute() else ROOT / expanded
        if any(ch in pattern for ch in "*?["):
            # Glob the whole pattern from its anchor; `absolute.glob("*")` would
            # look inside a directory literally named by the last component.
            anchor = Path(absolute.anchor)
            matches = sorted(anchor.glob(str(absolute.relative_to(anchor))))
        else:
            matches = [absolute]
        for match in matches:
            if not match.exists():
                continue
            try:
                recorded = str(match.relative_to(ROOT))
            except ValueError:
                recorded = str(match)
            found.append({"path": recorded, "bytes": match.stat().st_size if match.is_file() else None,
                          "report_relative": None})
    return found


TEXT_ARTEFACT_SUFFIXES = frozenset({".log", ".xml", ".txt", ".json", ".md"})


def snapshot_artefacts(report_dir, level_id, artefacts):
    """Copy volatile build artefacts into the report so a rerun cannot erase them."""
    target = report_dir / "artefacts" / level_id
    for artefact in artefacts:
        source = Path(artefact["path"]) if Path(artefact["path"]).is_absolute() else ROOT / artefact["path"]
        if not source.is_file():
            continue
        target.mkdir(parents=True, exist_ok=True)
        destination = target / source.name
        if source.stat().st_size <= 8 * 1024 * 1024:
            if source.suffix in TEXT_ARTEFACT_SUFFIXES:
                # Copies are committed like logs, so they get the same path hygiene.
                text, count = redact(source.read_text(encoding="utf-8", errors="replace"), redaction_map())
                destination.write_text(text, encoding="utf-8")
                artefact["redactions"] = count
            else:
                shutil.copyfile(source, destination)  # fuzz inputs stay byte-exact
            artefact["report_relative"] = display(destination)


def run_command(argv, timeout, log, environ):
    with log.open("ab") as sink:
        sink.write(("$ " + " ".join(argv) + "\n").encode("utf-8"))
        sink.flush()
        try:
            result = subprocess.run(argv, cwd=ROOT, env=environ, check=False,
                                    timeout=timeout, stdout=sink,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return "timed out", timeout
        except OSError as error:
            return f"cannot execute: {error}", None
    return ("passed" if result.returncode == 0 else f"exit {result.returncode}", result.returncode)


def new_record(level, timeout=0):
    return {
        "id": level["id"],
        "summary": level["summary"],
        "tier": level["tier"],
        "required": level["required"],
        "status": STATUS_SKIP,
        "reason": None,
        "exit_code": None,
        "timeout_s": timeout,
        "duration_s": 0.0,
        "commands": [list(command) for command in level["commands"]],
        "covers": list(level["covers"]),
        "platforms": list(level["platforms"]),
        "artefacts": [],
        "sanitizers": {},
        "redactions": 0,
        "log": None,
        "output_tail": "",
    }


def record_log(record, report_dir):
    log = report_dir / "logs" / f"{record['id']}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    record["log"] = display(log)
    return log


def run_level(level, report_dir, base_env, performance_supplied, timeout):
    record = new_record(level, timeout)
    log = record_log(record, report_dir)

    def skipped(reason):
        log.write_text(reason + "\n", encoding="utf-8")
        record["reason"] = reason
        return record

    if "performance" in level["covers"] and not performance_supplied:
        return skipped("no performance evidence supplied (--performance)")

    missing_tools = [name for name in level["tools"] if shutil.which(name) is None]
    if missing_tools:
        return skipped("missing toolchain: " + ", ".join(missing_tools))

    environ = dict(base_env)
    environ.update({key: os.path.expandvars(value) for key, value in level["env"].items()})
    if level["sanitizers"]:
        record["sanitizers"] = {"ASAN_OPTIONS": environ.setdefault("ASAN_OPTIONS", "halt_on_error=1"),
                                "UBSAN_OPTIONS": environ.setdefault(
                                    "UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")}

    started = datetime.datetime.now(datetime.timezone.utc)
    log.write_text("", encoding="utf-8")
    status = STATUS_PASS
    for command in level["commands"]:
        argv, missing_vars = expand(command, environ)
        if missing_vars:
            level["_missing"] = missing_vars
            status = STATUS_SKIP
            record["reason"] = "unset input: " + ", ".join(missing_vars)
            break
        outcome, code = run_command(argv, timeout, log, environ)
        record["exit_code"] = code
        if outcome != "passed":
            status = STATUS_FAIL
            record["reason"] = outcome
            break
    record["duration_s"] = round(
        (datetime.datetime.now(datetime.timezone.utc) - started).total_seconds(), 2)
    record["status"] = status
    text, redactions = redact(log.read_text(encoding="utf-8", errors="replace"), redaction_map())
    if redactions:
        log.write_text(text, encoding="utf-8")
    record["redactions"] = redactions
    record["output_tail"] = text[-LOG_LIMIT:] if status != STATUS_PASS else ""
    return record


def expired_level(level, report_dir, reason):
    """A level that never started because the profile budget was already spent."""
    record = new_record(level)
    record["status"] = STATUS_FAIL
    record["reason"] = reason
    log = record_log(record, report_dir)
    log.write_text(reason + "\n", encoding="utf-8")
    return record


# ------------------------------------------------------------------ path hygiene


def redaction_map():
    """Absolute prefixes rewritten to stable markers before a log is committed."""
    pairs = [(str(ROOT), "<repo>"), (tempfile.gettempdir(), "<tmp>"), (str(Path.home()), "<home>")]
    seen, ordered = set(), []
    for prefix, marker in pairs:
        if prefix and prefix not in seen:
            seen.add(prefix)
            ordered.append((prefix, marker))
    return sorted(ordered, key=lambda pair: len(pair[0]), reverse=True)


def redact(text, replacements):
    count = 0
    for prefix, marker in replacements:
        occurrences = text.count(prefix)
        if occurrences:
            text = text.replace(prefix, marker)
            count += occurrences
    return text, count


# --------------------------------------------------------------------- evidence


def median(values):
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[middle] if len(ordered) % 2 else (ordered[middle - 1] + ordered[middle]) / 2


def read_samples(path):
    """Read mint_android_performance.py JSON lines into (fixture, mode) groups."""
    groups = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            sample = json.loads(line)
        except ValueError as error:
            raise QualityError(f"{path}:{number}: invalid JSON line") from error
        key = (str(sample.get("fixture")), str(sample.get("mode")))
        groups.setdefault(key, []).append(sample)
    if not groups:
        raise QualityError(f"{path}: no performance samples")
    return groups


METRICS = (("open_ready_ns", "open (s)", 1e9), ("peak_sampled_pss_kib", "peak PSS (MiB)", 1024),
           ("cancel_to_worker_idle_ns", "cancel to worker idle (ms)", 1e6))
THRESHOLD = 0.20


def compare_performance(current_path, baseline_path):
    current = read_samples(current_path)
    baseline = read_samples(baseline_path)
    rows = []
    for key in sorted(set(current) & set(baseline)):
        for field, label, scale in METRICS:
            now = [sample[field] for sample in current[key] if field in sample]
            before = [sample[field] for sample in baseline[key] if field in sample]
            if not now or not before:
                continue
            now_median, before_median = median(now), median(before)
            if before_median == 0:
                delta, verdict = None, "baseline is zero"
            else:
                delta = (now_median - before_median) / before_median
                verdict = ("regression" if delta > THRESHOLD
                           else "improvement" if delta < -THRESHOLD else "unchanged")
            rows.append({
                "fixture": key[0], "mode": key[1], "metric": label,
                "current": round(now_median / scale, 3), "baseline": round(before_median / scale, 3),
                "change": None if delta is None else round(delta * 100, 1),
                "verdict": verdict, "current_samples": len(now), "baseline_samples": len(before),
            })
    missing = sorted(set(baseline) - set(current))
    return {"rows": rows, "missing_groups": [f"{one}/{two}" for one, two in missing],
            "threshold_percent": int(THRESHOLD * 100),
            "current": str(current_path), "baseline": str(baseline_path)}


def uncovered_classes(manifest, records):
    passed = {record["id"] for record in records if record["status"] == STATUS_PASS}
    by_id = {record["id"]: record for record in records}
    open_classes = {}
    for class_id, entry in manifest["scenario_classes"].items():
        if passed & set(entry["covered_by"]):
            continue
        reasons = []
        for owner in entry["covered_by"]:
            if owner == "performance":
                reasons.append("no performance evidence supplied (--performance)")
                continue
            level = by_id.get(owner)
            reasons.append(f"{owner}: not in this profile" if level is None
                           else f"{owner}: {level['reason'] or level['status']}")
        open_classes[class_id] = {"summary": entry["summary"], "reason": "; ".join(reasons)}
    for class_id, reason in manifest["never_covered"].items():
        open_classes[class_id] = {"summary": "not exercised by this entry point", "reason": reason}
    return open_classes


def verdict_for(records, gated_platforms=()):
    required_skips = [r for r in records if r["required"] and r["status"] == STATUS_SKIP]
    failures = [r for r in records if r["status"] == STATUS_FAIL]
    gaps = [r for r in records if r["status"] == STATUS_SKIP and not r["required"]]
    if failures or required_skips or gated_platforms:
        return "fail"
    return "pass-with-gaps" if gaps else "pass"


# --------------------------------------------------------------------- platforms


def platform_states(manifest, records):
    """Classify every declared platform. Nothing is dropped from this table."""
    host_os, host_arch = sys.platform, os.uname().machine
    passed = [record for record in records if record["status"] == STATUS_PASS]
    states = {}
    for platform_id, entry in manifest["platforms"].items():
        state = {
            "summary": entry["summary"],
            "gate": entry["gate"],
            "os": entry["os"],
            "arch": entry["arch"],
            "status": "unexercised",
            "reason": None,
            "on_host": ((not entry["os"] or host_os in entry["os"])
                        and (not entry["arch"] or host_arch in entry["arch"])),
            "exercised_by": [record["id"] for record in passed
                             if platform_id in record["platforms"]],
        }
        missing = [name for name in entry["tools"] if shutil.which(name) is None]
        if state["exercised_by"] and state["on_host"]:
            state["status"] = PLATFORM_STATUS_COVERED
        elif not state["on_host"]:
            state["status"] = "off-host"
            wants = " ".join(entry["os"] or ["any"]) + " " + " ".join(entry["arch"] or ["any"])
            state["reason"] = f"needs {wants.strip()}; this run is {host_os} {host_arch}"
            if state["exercised_by"]:
                state["reason"] += (" (targeted by "
                                    + ", ".join(state["exercised_by"]) + ")")
        elif missing:
            state["status"] = "missing-toolchain"
            state["reason"] = "missing toolchain: " + ", ".join(missing)
        else:
            state["reason"] = "no passing level claimed this platform"
        states[platform_id] = state
    return states


def gated_platforms(states):
    """Uncovered platforms that can red a run.

    ``on-host`` gates only where the platform is the current host, so a macOS
    laptop does not fail because the Linux CI platform is absent, and vice versa.
    """
    return {platform_id: state for platform_id, state in states.items()
            if state["status"] != PLATFORM_STATUS_COVERED
            and (state["gate"] == "always" or (state["gate"] == "on-host" and state["on_host"]))}


# ----------------------------------------------------------------------- report


def render(report):
    identity = report["identity"]
    out = [
        f"# Mint quality report · {report['profile']} profile",
        "",
        f"- Verdict: **{report['verdict'].upper()}**",
        f"- Report: `{report['report_id']}`",
        f"- Captured: {report['generated_at']}",
        f"- Source revision: `{identity['revision']}` on `{identity['branch']}`"
        + (f", **dirty** ({identity['dirty_files']} changed paths)" if identity["dirty_files"] else ", clean"),
        f"- Engine identity: `{identity['engine_identity']}`",
        f"- Engine identity source: {identity['engine_identity_source']}",
        f"- Built engine identity: "
        + (f"`{identity['built_engine_identity']}`" if identity["built_engine_identity"] else "no build tree"),
        f"- Tiers: {', '.join(report['tiers'])}",
        f"- Budget: {report['budget_s']} s wall clock, {report['elapsed_s']} s used"
        + (" — **exhausted**" if report["budget_exhausted"] else ""),
        f"- Levels: {len(report['levels'])}, worst-case timeout sum {report['worst_case_s']} s"
        + (" — overbooked, a timeout can consume later levels" if report["overbooked"] else ""),
        "",
        "A revision alone does not identify behaviour: the engine identity covers the analysis sources, "
        "and every toolchain below is part of the run identity. Skipped, timed-out and missing-toolchain "
        "levels are not passes. Compare two rows only when revision and engine identity match.",
        "",
    ]
    if identity["notes"]:
        out += ["## Identity notes", ""] + [f"- {note}" for note in identity["notes"]] + [""]

    out += ["## Toolchains", "", "| Tool | Version | Path |", "| --- | --- | --- |"]
    for name, info in report["toolchains"].items():
        out.append(f"| {name} | {info['version'] or '**missing**'} | `{info['path'] or '-'}` |")
    out += ["", f"Platform: {report['platform']}", ""]

    out += ["## Platforms", "",
            "Declared run platforms. `on-host` gates only where the platform is the current host; "
            "`always` gates everywhere. An uncovered gated platform fails the run.", "",
            "| Platform | Host | Gate | Status | Exercised by |", "| --- | --- | --- | --- | --- |"]
    for platform_id, state in report["platforms"].items():
        host = " ".join(state["os"] or ["any"]) + " " + " ".join(state["arch"] or ["any"])
        out.append(f"| `{platform_id}` | {host.strip()} | {state['gate']} | "
                   f"**{state['status']}** | {', '.join(state['exercised_by']) or '-'} |")
    out.append("")

    out += ["## Levels", "",
            "| Level | Tier | Required | Status | Duration | Timeout | Covers | Log |",
            "| --- | --- | --- | --- | ---: | ---: | --- | --- |"]
    for record in report["levels"]:
        status = record["status"]
        if status == STATUS_SKIP:
            status = "skip"
        out.append(f"| `{record['id']}` | {record['tier']} | {'yes' if record['required'] else 'no'} | "
                   f"**{status}** | {record['duration_s']} s | {record['timeout_s']} s | "
                   f"{len(record['covers'])} classes | [log]({record['log']}) |")
    out.append("")
    for record in report["levels"]:
        if record["status"] == STATUS_PASS:
            continue
        out += [f"### `{record['id']}` — {record['status']}",
                "", f"{record['summary']}", "",
                f"- Reason: {record['reason']}", ""]
        if record["output_tail"]:
            out += ["```text", record["output_tail"].rstrip(), "```", ""]

    artefacts = [item for record in report["levels"] for item in record["artefacts"]]
    out += ["## Sanitizer and fuzz artefacts", ""]
    sanitized = [record for record in report["levels"] if record["sanitizers"]]
    if not sanitized:
        out += ["No level ran under a sanitizer in this profile.", ""]
    for record in sanitized:
        env = ", ".join(f"`{key}={value}`" for key, value in record["sanitizers"].items())
        out.append(f"- `{record['id']}`: {env}, log [here]({record['log']})")
    if sanitized:
        out.append("")
    out += ["| Artefact | Bytes | Copy |", "| --- | ---: | --- |"]
    if artefacts:
        for item in artefacts:
            out.append(f"| `{item['path']}` | {item['bytes']} | "
                       + (f"[copy]({item['report_relative']})" if item["report_relative"] else "not copied") + " |")
    else:
        out.append("| none recorded | | |")
    out.append("")

    out += ["## Device evidence", ""]
    if report["device_evidence"]:
        for item in report["device_evidence"]:
            out.append(f"- `{item['path']}` ({item['bytes']} bytes)")
        if not any("device" in record["id"] and record["status"] == STATUS_PASS
                   for record in report["levels"]):
            out += ["", "Files are attached, but no device level passed in this run: treat them as "
                        "historical evidence, not as this revision's result."]
    else:
        out.append("No device artifact supplied (`--device-evidence`). Device journeys are unproven "
                   "for this run.")
    out.append("")

    out += ["## Performance comparison", ""]
    comparison = report["performance"]
    if comparison is None:
        out.append("No probe samples supplied (`--performance`, optionally with `--performance-baseline`).")
    else:
        out += [f"Threshold: ±{comparison['threshold_percent']}% on medians. "
                f"Current `{comparison['current']}`, baseline `{comparison['baseline']}`.",
                "", "| Fixture | Mode | Metric | Baseline | Current | Change | Verdict |",
                "| --- | --- | --- | ---: | ---: | ---: | --- |"]
        for item in comparison["rows"]:
            change = "-" if item["change"] is None else f"{item['change']:+.1f}%"
            out.append(f"| {item['fixture']} | {item['mode']} | {item['metric']} | {item['baseline']} | "
                       f"{item['current']} | {change} | **{item['verdict']}** |")
        if not comparison["rows"]:
            out.append("| no comparable group | | | | | | |")
        if comparison["missing_groups"]:
            out.append("")
            out.append("Groups only present in the baseline: " + ", ".join(
                f"`{group}`" for group in comparison["missing_groups"]) + ".")
        regressed = sum(1 for item in comparison["rows"] if item["verdict"] == "regression")
        out += ["", f"{regressed} of {len(comparison['rows'])} comparisons exceed the threshold. "
                    "A threshold crossing needs an explanation; it does not fail the entry point."]
    out.append("")

    out += ["## Uncovered scenario classes", "",
            "Corpus size is not semantic coverage. These classes have no passing evidence in this run.", ""]
    if report["uncovered"]:
        out += ["| Class | Reason |", "| --- | --- |"]
        for class_id, entry in report["uncovered"].items():
            out.append(f"| `{class_id}` | {entry['reason']} |")
    else:
        out.append("Every declared class passed.")
    out.append("")

    out += ["## Uncovered platforms", "",
            "Every declared platform that no passing level exercised. A gated platform here fails the run; "
            "an off-host platform is a known limit of the machine, not of the tree.", ""]
    uncovered = {platform_id: state for platform_id, state in report["platforms"].items()
                 if state["status"] != PLATFORM_STATUS_COVERED}
    if uncovered:
        out += ["| Platform | Status | Gated | Reason |", "| --- | --- | --- | --- |"]
        for platform_id, state in uncovered.items():
            gated = platform_id in report["gated_platforms"]
            out.append(f"| `{platform_id}` | **{state['status']}** | {'yes' if gated else 'no'} | "
                       f"{state['reason']} |")
    else:
        out.append("Every declared platform was exercised by a passing level.")
    out.append("")

    out += ["## Path hygiene", "",
            "Logs are committed next to the report, so absolute host prefixes are rewritten: "
            + ", ".join(f"`{prefix}` → `{marker}`" for prefix, marker in report["redactions_map"]) + ".",
            ""]
    total = sum(record["redactions"] for record in report["levels"])
    out += [f"{total} path occurrence(s) were replaced across {len(report['levels'])} log file(s). "
            "Relative paths inside command output are left untouched.", ""]

    out += ["## Retention", "",
            f"This report is kept until a `prune` pass removes it: `--older-than {RETENTION_DAYS}` days, "
            f"never the newest {RETENTION_KEEP} reports"
            + (", and never a pinned report." if report.get("pinned") else ".")
            + (" This report is **pinned**." if report.get("pinned") else ""),
            "", "```sh", f"python3 tools/mint_quality.py prune --report-root {report['report_root']}",
            "```", ""]

    out += ["## Reproduce", "", "```sh",
            f"python3 tools/mint_quality.py run --profile {report['profile']}"
            + (f" --engine-build {shlex.quote(report['identity']['engine_build'])}"
               if report['identity'].get('engine_build') else "")
            + (f" --report-root {report['report_root']}" if report.get("report_root") else ""),
            "```", ""]
    return "\n".join(out)


def write_report(report, report_dir):
    (report_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    (report_dir / "report.md").write_text(render(report), encoding="utf-8")


# ------------------------------------------------------------------------- main


def prepare_report_dir(report_root, revision, override):
    name = override or f"{slug()}-{revision[:12]}"
    report_dir = Path(report_root) / name
    if report_dir.exists():
        raise QualityError(f"report directory already exists: {report_dir}")
    report_dir.mkdir(parents=True)
    return report_dir


def run(args):
    manifest = load_manifest(args.manifest)
    if args.profile not in manifest["profiles"]:
        raise QualityError(f"unknown profile {args.profile!r}")
    if args.fail_on_gaps:
        for level in manifest["levels"].values():
            level["required"] = True
    identity = collect_identity(args.engine_build.resolve() if args.engine_build else None)
    report_dir = prepare_report_dir(args.report_root, identity["revision"], args.report_name)

    tools = sorted({name for level_id in manifest["profiles"][args.profile]["levels"]
                    for name in manifest["levels"][level_id]["tools"]})
    toolchains = {}
    for name in tools:
        version, path = tool_version(name)
        toolchains[name] = {"version": version, "path": path}

    performance = None
    if args.performance:
        if not Path(args.performance).is_file():
            raise QualityError(f"missing performance file: {args.performance}")
        if not Path(args.performance_baseline).is_file():
            raise QualityError(f"missing performance baseline: {args.performance_baseline}")
        performance = compare_performance(args.performance, args.performance_baseline)
    elif args.performance_baseline:
        raise QualityError("--performance-baseline needs --performance")

    profile = manifest["profiles"][args.profile]
    level_ids = profile["levels"]
    budget = profile["budget"]
    started = datetime.datetime.now(datetime.timezone.utc)

    records = []
    budget_exhausted = False
    for level_id in level_ids:
        level = manifest["levels"][level_id]
        remaining = budget - (datetime.datetime.now(datetime.timezone.utc) - started).total_seconds()
        if remaining < 1:
            budget_exhausted = True
            records.append(expired_level(
                level, report_dir,
                f"profile budget of {budget} s exhausted before this level ran "
                f"(levels before it used the whole budget)"))
            continue
        records.append(run_level(level, report_dir, dict(os.environ), performance is not None,
                                 int(min(level["timeout"], remaining))))
    elapsed = round((datetime.datetime.now(datetime.timezone.utc) - started).total_seconds(), 2)
    if elapsed >= budget:
        budget_exhausted = True
    for record in records:
        record["artefacts"] = resolve_artefacts(manifest["levels"][record["id"]]["artefacts"])
        snapshot_artefacts(report_dir, record["id"], record["artefacts"])
    platforms = platform_states(manifest, records)
    gated = gated_platforms(platforms)
    verdict = verdict_for(records, gated)
    device_evidence = []
    for path in args.device_evidence:
        candidate = Path(path)
        if not candidate.is_file():
            raise QualityError(f"missing device evidence: {path}")
        device_evidence.append({"path": str(candidate.relative_to(ROOT))
                                if ROOT in candidate.resolve().parents else str(candidate),
                                "bytes": candidate.stat().st_size})

    report = {
        "schema_version": SCHEMA_VERSION,
        "report_id": report_dir.name,
        "generated_at": timestamp(),
        "profile": args.profile,
        "tiers": profile["tiers"],
        "budget_s": budget,
        "worst_case_s": sum(manifest["levels"][level_id]["timeout"] for level_id in level_ids),
        "overbooked": sum(manifest["levels"][level_id]["timeout"] for level_id in level_ids) > budget,
        "elapsed_s": elapsed,
        "budget_exhausted": budget_exhausted,
        "pinned": bool(args.pin),
        "report_root": display(Path(args.report_root).resolve()),
        "identity": identity,
        "platform": f"{sys.platform} {os.uname().machine}, Python {sys.version.split()[0]}",
        "toolchains": toolchains,
        "levels": records,
        "platforms": platforms,
        "gated_platforms": sorted(gated),
        "redactions_map": redaction_map(),
        "device_evidence": device_evidence,
        "performance": performance,
        "uncovered": uncovered_classes(manifest, records),
        "verdict": verdict,
        "exit_code": 0 if verdict == "pass" or (verdict == "pass-with-gaps" and not args.fail_on_gaps) else 1,
    }
    write_report(report, report_dir)
    if args.pin:
        (report_dir / PINNED_MARKER).write_text("pinned\n", encoding="utf-8")

    print(f"report {display(report_dir)}")
    for record in records:
        print(f"{record['status']:5} {record['tier']:8} {record['id']}"
              + (f" ({record['reason']})" if record["reason"] else ""))
    if report["uncovered"]:
        print(f"uncovered classes: {len(report['uncovered'])}")
    if gated:
        print("uncovered gated platforms: " + ", ".join(sorted(gated)))
    print(f"budget: {elapsed} s of {budget} s")
    print(f"verdict: {verdict}")
    return report["exit_code"]


def is_pinned(report_dir):
    if (report_dir / PINNED_MARKER).exists():
        return True
    try:
        return bool(json.loads((report_dir / "report.json").read_text(encoding="utf-8")).get("pinned"))
    except (OSError, ValueError):
        return False


def prune(args):
    """Retire old reports; never the newest N, never a pinned one."""
    root = Path(args.report_root)
    if not root.is_dir():
        raise QualityError(f"no report root: {root}")
    if args.older_than < 0 or args.keep < 0:
        raise QualityError("--older-than and --keep must not be negative")
    cutoff = (datetime.datetime.now(datetime.timezone.utc)
              - datetime.timedelta(days=args.older_than)).timestamp()
    candidates = sorted((entry for entry in root.iterdir() if entry.is_dir()),
                        key=lambda entry: entry.stat().st_mtime, reverse=True)
    kept, removed = [], []
    for position, entry in enumerate(candidates):
        if position < args.keep:
            kept.append((entry, f"newest {args.keep}"))
        elif entry.stat().st_mtime > cutoff:
            kept.append((entry, f"younger than {args.older_than} days"))
        elif is_pinned(entry):
            kept.append((entry, "pinned"))
        else:
            removed.append(entry)
    for entry in removed:
        if not args.dry_run:
            shutil.rmtree(entry)
    for entry, reason in kept:
        print(f"keep  {display(entry)} ({reason})")
    for entry in removed:
        print(f"{'would remove' if args.dry_run else 'remove'} {display(entry)}")
    print(f"{len(kept)} kept, {len(removed)} {'would be ' if args.dry_run else ''}removed "
          f"under {display(root)} (older than {args.older_than} days, newest {args.keep} kept)")
    return 0


def validate(args):
    manifest = load_manifest(args.manifest)
    tiers = {}
    for profile in manifest["profiles"].values():
        for tier in profile["tiers"]:
            tiers[tier] = tiers.get(tier, 0) + 1
    print(f"{args.manifest}: {len(manifest['levels'])} levels, "
          f"{len(manifest['profiles'])} profiles ({len(manifest['platforms'])} platforms, "
          f"gated {sum(1 for entry in manifest['platforms'].values() if entry['gate'] != 'never')}), "
          f"{len(manifest['scenario_classes'])} classes, "
          f"{len(manifest['never_covered'])} declared blind spots")
    print("tiers: " + ", ".join(f"{tier} in {profiles} profile(s)" for tier, profiles in sorted(tiers.items())))
    for name, profile in manifest["profiles"].items():
        worst_case = sum(manifest["levels"][level_id]["timeout"] for level_id in profile["levels"])
        if worst_case > profile["budget"]:
            print(f"note: profile {name!r} level timeouts add up to {worst_case} s, above its "
                  f"{profile['budget']} s budget; a timeout will consume later levels")
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="operation", required=True)
    runner = sub.add_parser("run", help="run one profile and write a report")
    runner.add_argument("--profile", required=True, help="profile from the manifest")
    runner.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="level manifest")
    runner.add_argument("--engine-build", type=Path, help="require this host build's generated engine ID to match")
    runner.add_argument("--report-root", default=str(DEFAULT_REPORT_ROOT), help="report parent directory")
    runner.add_argument("--report-name", help="override the generated report directory name")
    runner.add_argument("--performance", help="current mint_android_performance.py JSON lines")
    runner.add_argument("--performance-baseline", help="baseline JSON lines to compare against")
    runner.add_argument("--device-evidence", action="append", default=[], metavar="PATH",
                        help="device log or measurement file to attach (repeatable)")
    runner.add_argument("--fail-on-gaps", action="store_true",
                        help="treat an optional skip as a failure (release-candidate runs)")
    runner.add_argument("--pin", action="store_true",
                        help="protect this report from `prune` (release evidence)")
    validator = sub.add_parser("validate", help="check a manifest without running it")
    validator.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="level manifest")
    pruner = sub.add_parser("prune", help="retire old reports under a report root")
    pruner.add_argument("--report-root", default=str(DEFAULT_REPORT_ROOT), help="report parent directory")
    pruner.add_argument("--older-than", type=int, default=RETENTION_DAYS, metavar="DAYS",
                        help=f"remove reports older than this many days (default {RETENTION_DAYS})")
    pruner.add_argument("--keep", type=int, default=RETENTION_KEEP, metavar="N",
                        help=f"always keep the newest N reports (default {RETENTION_KEEP})")
    pruner.add_argument("--dry-run", action="store_true", help="print the plan, remove nothing")
    args = parser.parse_args(argv)
    if args.operation == "run" and args.performance_baseline and not args.performance:
        parser.error("--performance-baseline requires --performance")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.operation == "validate":
            return validate(args)
        return prune(args) if args.operation == "prune" else run(args)
    except QualityError as error:
        print(f"mint_quality: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
