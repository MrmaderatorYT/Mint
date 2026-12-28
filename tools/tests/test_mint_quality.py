"""Tests for the quality entry point.

The positive cases prove a passing run writes a report that carries the run
identity and never claims a skipped level. The negative cases prove the four ways
a level can be unavailable — missing toolchain, unset input, timeout, exhausted
profile budget — and a plain failure all reach the report and the exit code.

The tier cases pin the boundaries between the profiles: only a `pr` level may be
required in the merge gate, a nightly toolchain that is missing lands in the
uncovered-platform report instead of disappearing, and the release profile keeps
requiring the full set. Retention and log redaction are pinned too, because both
decide whether a committed report can still be read after the tree moved.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/mint_quality.py"
MANIFEST = ROOT / "quality/levels.json"
MISSING_TOOL = "mint-quality-absent-tool"
HOST_OS = sys.platform
HOST_ARCH = os.uname().machine


def python(code):
    return [sys.executable, "-c", code]


def level(level_id, *, commands=None, tools=("python3",), required=True, timeout=60,
          covers=None, artefacts=None, tier="pr", platforms=("test-host",)):
    return {
        "id": level_id,
        "summary": f"{level_id} summary",
        "tier": tier,
        "required": required,
        "timeout": timeout,
        "tools": list(tools),
        "commands": commands or [python("print('ok')")],
        "covers": covers or [f"class-{level_id}"],
        "artefacts": artefacts or [],
        "platforms": list(platforms),
    }


def platform(platform_id, *, tools=("python3",), gate="on-host", on_host=True):
    return {
        "summary": f"{platform_id} summary",
        "os": [HOST_OS] if on_host else ["mint-nonexistent-os"],
        "arch": [HOST_ARCH] if on_host else [],
        "tools": list(tools),
        "gate": gate,
    }


def manifest(levels, profile_levels=None, never=None, classes=None, *, profile="pr",
             tiers=("pr",), required=None, budget=600, platforms=None):
    ids = [entry["id"] for entry in levels]
    ran = profile_levels or ids
    profiles = {profile: {"description": "test", "tiers": list(tiers),
                          "levels": ran,
                          "required": ran if required is None else required,
                          "budget": budget}}
    return {
        "schema_version": 1,
        "profiles": profiles,
        "levels": levels,
        "platforms": platforms or {"test-host": platform("test-host")},
        "scenario_classes": classes or {
            f"class-{level_id}": {"summary": f"{level_id} class"} for level_id in ids
        },
        "never_covered": never or {},
    }

class QualityEntryPointTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reports = self.root / "reports"

    def write_manifest(self, data):
        path = self.root / "levels.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def invoke(self, data, *extra, name="run", profile="pr"):
        path = self.write_manifest(data)
        return subprocess.run(
            [sys.executable, str(TOOL), "run", "--profile", profile, "--manifest", str(path),
             "--report-root", str(self.reports), "--report-name", name, *extra],
            cwd=ROOT, capture_output=True, text=True,
        )

    def validate(self, data):
        return subprocess.run(
            [sys.executable, str(TOOL), "validate", "--manifest", str(self.write_manifest(data))],
            cwd=ROOT, capture_output=True, text=True,
        )

    def report(self):
        return json.loads((self.reports / "run" / "report.json").read_text(encoding="utf-8"))

    def report_text(self):
        return (self.reports / "run" / "report.md").read_text(encoding="utf-8")

    def level_record(self, level_id):
        return next(item for item in self.report()["levels"] if item["id"] == level_id)

    # ---------------------------------------------------------------- positive

    def test_passing_level_writes_report_with_run_identity(self):
        result = self.invoke(manifest([level("good")]))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = self.report()
        head = subprocess.run(("git", "rev-parse", "HEAD"), cwd=ROOT, capture_output=True, text=True).stdout.strip()
        self.assertEqual(report["identity"]["revision"], head)
        self.assertRegex(report["identity"]["engine_identity"], r"^[0-9a-f]{64}$")
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(self.level_record("good")["status"], "pass")
        text = self.report_text()
        for section in ("Engine identity", "Toolchains", "Platforms", "Uncovered platforms",
                        "Uncovered scenario classes", "Sanitizer and fuzz artefacts",
                        "Device evidence", "Performance comparison", "Path hygiene"):
            self.assertIn(section, text)

    def test_engine_identity_uses_the_cmake_recipe(self):
        result = self.invoke(manifest([level("good")]))
        self.assertEqual(result.returncode, 0, result.stderr)
        matches = []
        # Mirror GLOB_RECURSE independently. A flat glob misses whole engine subsystems.
        for directory, extensions in (("src/main/cpp/mint", {".cpp", ".h"}),
                                      ("third_party/capstone", {".h", ".c", ".inc"})):
            base = ROOT / "app" / directory
            files = [path for path in base.rglob("*") if path.is_file() and path.suffix in extensions]
            self.assertTrue(any(path.parent != base for path in files))
            matches.extend(files)
        content = "mint-derived-analysis-contract-1\n"
        for path in sorted(matches, key=lambda item: item.relative_to(ROOT / "app").as_posix()):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            content += f"{path.relative_to(ROOT / 'app').as_posix()}:{digest}\n"
        expected = hashlib.sha256(content.encode()).hexdigest()
        self.assertEqual(self.report()["identity"]["engine_identity"], expected)

    def test_explicit_engine_build_cannot_silently_fall_back_to_another_tree(self):
        build = self.root / "selected"
        header = build / "generated/mint_analysis_engine_id.h"
        header.parent.mkdir(parents=True)
        header.write_text('#define MINT_ANALYSIS_ENGINE_ID "' + ("0" * 64) + '"')
        result = self.invoke(manifest([level("good")]), "--engine-build", str(build))
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing or stale engine header", result.stderr)
        self.assertFalse((self.reports / "run" / "report.json").exists())

    def test_successful_artefact_is_recorded_with_copy(self):
        handle = self.root / "artifact.bin"
        command = python(f"open(r'{handle}', 'wb').write(b'x' * 7)")
        result = self.invoke(manifest([level("writes", commands=[command], artefacts=[str(handle)])]))
        self.assertEqual(result.returncode, 0, result.stderr)
        artefact = self.level_record("writes")["artefacts"][0]
        self.assertEqual(artefact["bytes"], 7)
        self.assertIsNotNone(artefact["report_relative"])
        copy = Path(artefact["report_relative"])
        self.assertTrue((copy if copy.is_absolute() else ROOT / copy).is_file())

    def test_glob_artefacts_are_recorded_with_copies(self):
        # QA-10: the manifest declares `build/ci-logs/*.log`; such a pattern used
        # to match nothing, so every report said "none recorded" and the next
        # run could overwrite the only sanitizer logs. Text copies are committed,
        # so they get the same prefix redaction as level logs.
        logs = self.root / "ci-logs"
        command = python(f"import pathlib; d = pathlib.Path(r'{logs}'); d.mkdir();"
                         f" (d / 'state.log').write_text(r'state at {ROOT}/build'); (d / 'headless.log').write_text('hl');"
                         " (d / 'notes.txt').write_text('no')")
        data = manifest([level("writes", commands=[command],
                               artefacts=[str(logs / "*.log"), str(logs / "*.xml")])])
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        artefacts = self.level_record("writes")["artefacts"]
        self.assertEqual(sorted(Path(item["path"]).name for item in artefacts), ["headless.log", "state.log"])
        for item in artefacts:
            copy = Path(item["report_relative"])
            self.assertEqual((copy if copy.is_absolute() else ROOT / copy).read_text(),
                             {"state.log": "state at <repo>/build", "headless.log": "hl"}[Path(item["path"]).name])
        self.assertNotIn("none recorded", self.report_text())

    # ---------------------------------------------------------------- negative

    def test_missing_toolchain_turns_a_required_skip_red(self):
        result = self.invoke(manifest([level("needs", tools=[MISSING_TOOL])]))
        self.assertEqual(result.returncode, 1, result.stderr)
        record = self.level_record("needs")
        self.assertEqual(record["status"], "skip")
        self.assertIn("missing toolchain", record["reason"])
        self.assertEqual(self.report()["verdict"], "fail")
        self.assertIn("class-needs", self.report()["uncovered"])
        self.assertIn("missing toolchain", self.report_text())

    def test_skipped_level_is_never_reported_as_passed(self):
        result = self.invoke(manifest([level("good"), level("needs", tools=[MISSING_TOOL])]))
        self.assertEqual(result.returncode, 1)
        statuses = {item["id"]: item["status"] for item in self.report()["levels"]}
        self.assertEqual(statuses, {"good": "pass", "needs": "skip"})
        self.assertIn("verdict: fail", result.stdout)

    def test_optional_skip_is_a_gap_but_fail_on_gaps_is_red(self):
        data = manifest([level("good"), level("device", tools=[MISSING_TOOL], required=False)])
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.report()["verdict"], "pass-with-gaps")
        self.assertIn("class-device", self.report()["uncovered"])
        strict = self.invoke(data, "--fail-on-gaps", name="strict")
        self.assertEqual(strict.returncode, 1)

    def test_unset_input_variable_is_a_skip_not_a_command_failure(self):
        command = [sys.executable, "-c", "print(1)", "${MINT_QUALITY_UNSET_INPUT}"]
        result = self.invoke(manifest([level("var", commands=[command])]))
        self.assertEqual(result.returncode, 1)
        record = self.level_record("var")
        self.assertEqual(record["status"], "skip")
        self.assertIn("unset input", record["reason"])
        self.assertIn("MINT_QUALITY_UNSET_INPUT", record["reason"])

    def test_command_failure_is_reported_with_log_tail(self):
        command = python("import sys; print('boom'); sys.exit(3)")
        result = self.invoke(manifest([level("broken", commands=[command])]))
        self.assertEqual(result.returncode, 1)
        record = self.level_record("broken")
        self.assertEqual(record["status"], "fail")
        self.assertEqual(record["reason"], "exit 3")
        self.assertIn("boom", record["output_tail"])
        self.assertTrue(Path(record["log"]).is_file() if Path(record["log"]).is_absolute()
                        else (ROOT / record["log"]).is_file())

    def test_timeout_is_a_failure(self):
        command = python("import time; time.sleep(20)")
        result = self.invoke(manifest([level("slow", commands=[command], timeout=1)]))
        self.assertEqual(result.returncode, 1)
        record = self.level_record("slow")
        self.assertEqual(record["status"], "fail")
        self.assertIn("timed out", record["reason"])

    def test_invalid_manifest_is_a_usage_error(self):
        data = manifest([level("dup"), level("dup")])
        result = self.invoke(data)
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate level id", result.stderr)

    def test_profile_naming_an_unknown_level_is_a_usage_error(self):
        result = self.invoke(manifest([level("good")], profile_levels=["good", "ghost"]))
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown level", result.stderr)

    def test_existing_report_directory_is_not_overwritten(self):
        self.assertEqual(self.invoke(manifest([level("good")])).returncode, 0)
        again = self.invoke(manifest([level("good")]))
        self.assertEqual(again.returncode, 2)
        self.assertIn("already exists", again.stderr)

    def test_class_covered_by_a_level_outside_the_profile_is_listed(self):
        data = manifest([level("good"), level("night", covers=["class-night"])],
                        profile_levels=["good"],
                        classes={"class-good": {"summary": "g"}, "class-night": {"summary": "n"}})
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not in this profile", self.report()["uncovered"]["class-night"]["reason"])

    def test_toolchains_are_limited_to_the_profile(self):
        data = manifest([level("good"), level("night", tools=["python3", MISSING_TOOL])],
                        profile_levels=["good"])
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.report()["toolchains"]), ["python3"])

    # ------------------------------------------------------------- performance

    def test_performance_regression_is_named(self):
        current = self.root / "current.jsonl"
        baseline = self.root / "baseline.jsonl"
        sample = {"fixture": "example.elf", "mode": "measure", "open_ready_ns": 1_000_000_000}
        baseline.write_text(json.dumps(sample) + "\n", encoding="utf-8")
        current.write_text(json.dumps({**sample, "open_ready_ns": 1_300_000_000}) + "\n",
                           encoding="utf-8")
        result = self.invoke(manifest([level("good")]), "--performance", str(current),
                             "--performance-baseline", str(baseline))
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.report()["performance"]["rows"][0]
        self.assertEqual(row["verdict"], "regression")
        self.assertIn("regression", self.report_text())

    def test_performance_class_is_uncovered_without_samples(self):
        result = self.invoke(manifest(
            [level("good", covers=["class-good", "performance-comparison"])],
            classes={"class-good": {"summary": "g"},
                     "performance-comparison": {"summary": "p", "covered_by": ["performance"]}},
        ))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("performance-comparison", self.report()["uncovered"])
        self.assertIn("no performance evidence", self.report_text())

    # --------------------------------------------------- declared blind spots

    def test_never_covered_classes_are_listed_even_on_a_green_run(self):
        data = manifest([level("good")], never={"soak": "no long run in this profile"})
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.report()["uncovered"]["soak"]["reason"], "no long run in this profile")
        self.assertIn("`soak`", self.report_text())

    # ------------------------------------------------------------------ tiers

    def test_pr_profile_cannot_require_a_nightly_level(self):
        data = manifest([level("fast"), level("night", tier="nightly")],
                        tiers=("pr", "nightly"), required=["fast", "night"])
        result = self.validate(data)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not merge-gating", result.stderr)

    def test_profile_may_not_run_a_level_from_a_tier_it_does_not_declare(self):
        data = manifest([level("fast"), level("night", tier="nightly")], tiers=("pr",))
        result = self.validate(data)
        self.assertEqual(result.returncode, 2)
        self.assertIn("which is not in its tiers", result.stderr)

    def test_a_nightly_level_is_not_run_or_required_by_pr(self):
        data = manifest([level("fast"), level("night", tier="nightly")],
                        profile_levels=["fast"], tiers=("pr",),
                        classes={"class-fast": {"summary": "f"}, "class-night": {"summary": "n"}})
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([record["id"] for record in self.report()["levels"]], ["fast"])
        self.assertEqual(self.report()["verdict"], "pass")
        self.assertIn("not in this profile", self.report()["uncovered"]["class-night"]["reason"])

    def test_nightly_profile_runs_its_levels_under_a_sanitizer(self):
        data = manifest([level("night", tier="nightly")], profile="nightly", tiers=("nightly",))
        data["levels"][0]["sanitizers"] = True
        result = self.invoke(data, profile="nightly")
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.level_record("night")
        self.assertEqual(record["tier"], "nightly")
        self.assertIn("ASAN_OPTIONS", record["sanitizers"])
        self.assertEqual(self.report()["tiers"], ["nightly"])

    def test_nightly_tier_without_a_sanitized_level_is_rejected(self):
        result = self.validate(manifest([level("night", tier="nightly")],
                                        profile="nightly", tiers=("nightly",)))
        self.assertEqual(result.returncode, 2)
        self.assertIn("without one sanitized level", result.stderr)

    def test_profile_budget_must_cover_the_longest_level(self):
        result = self.validate(manifest([level("long", timeout=300)], budget=60))
        self.assertEqual(result.returncode, 2)
        self.assertIn("below the 300 s timeout", result.stderr)

    def test_validate_notes_an_overbooked_profile(self):
        result = self.validate(manifest([level("one", timeout=60), level("two", timeout=60)],
                                        budget=60))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("above its 60 s budget", result.stdout)

    def test_profile_budget_is_recorded_in_the_report(self):
        result = self.invoke(manifest([level("good")], budget=120))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = self.report()
        self.assertEqual(report["budget_s"], 120)
        self.assertEqual(report["worst_case_s"], 60)
        self.assertFalse(report["budget_exhausted"])
        self.assertIn("Budget: 120 s", self.report_text())

    def test_exhausted_budget_fails_the_levels_behind_it(self):
        slow = python("import time; time.sleep(20)")
        data = manifest([level("first", commands=[slow], timeout=2),
                         level("second", timeout=2)], budget=2)
        result = self.invoke(data)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.level_record("first")["status"], "fail")
        self.assertEqual(self.level_record("first")["reason"], "timed out")
        second = self.level_record("second")
        self.assertEqual(second["status"], "fail")
        self.assertIn("profile budget of 2 s exhausted", second["reason"])
        self.assertTrue(self.report()["budget_exhausted"])
        self.assertIn("exhausted", self.report_text())

    def test_release_profile_still_requires_the_full_set(self):
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        release = data["profiles"]["release"]
        self.assertEqual(set(release["tiers"]), {"pr", "nightly", "release"})
        for profile in ("pr", "nightly"):
            for level_id in data["profiles"][profile]["required"]:
                self.assertIn(level_id, release["required"], f"{profile}:{level_id}")
        tiers = {entry["id"]: entry["tier"] for entry in data["levels"]}
        for level_id in data["profiles"]["pr"]["required"]:
            self.assertEqual(tiers[level_id], "pr")
        self.assertEqual(self.validate(data).returncode, 0)

    # -------------------------------------------------------------- platforms

    def test_platform_covered_by_a_passing_level(self):
        result = self.invoke(manifest([level("good")]))
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.report()["platforms"]["test-host"]
        self.assertEqual(state["status"], "covered")
        self.assertEqual(state["exercised_by"], ["good"])
        self.assertIn("Every declared platform was exercised", self.report_text())

    def test_missing_nightly_toolchain_lands_in_the_uncovered_platform_report(self):
        data = manifest([level("night", tier="nightly", tools=[MISSING_TOOL],
                               platforms=["nightly-host"])],
                        profile="nightly", tiers=("nightly",),
                        platforms={"nightly-host": platform("nightly-host", tools=[MISSING_TOOL])})
        data["levels"][0]["sanitizers"] = True
        result = self.invoke(data, profile="nightly")
        self.assertEqual(result.returncode, 1)
        state = self.report()["platforms"]["nightly-host"]
        self.assertEqual(state["status"], "missing-toolchain")
        self.assertIn(MISSING_TOOL, state["reason"])
        self.assertIn("nightly-host", self.report()["gated_platforms"])
        text = self.report_text()
        self.assertIn("## Uncovered platforms", text)
        self.assertIn(f"missing toolchain: {MISSING_TOOL}", text)
        self.assertIn("verdict: fail", result.stdout)

    def test_platform_is_uncovered_when_no_passing_level_claims_it(self):
        data = manifest([level("broken", commands=[python("raise SystemExit(1)")])])
        result = self.invoke(data)
        self.assertEqual(result.returncode, 1)
        state = self.report()["platforms"]["test-host"]
        self.assertEqual(state["status"], "unexercised")
        self.assertIn("no passing level claimed", state["reason"])

    def test_off_host_platform_is_listed_but_not_gated(self):
        data = manifest([level("good")],
                        platforms={"elsewhere": platform("elsewhere", on_host=False, gate="on-host"),
                                   "test-host": platform("test-host")})
        result = self.invoke(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.report()["platforms"]["elsewhere"]
        self.assertEqual(state["status"], "off-host")
        self.assertIn("this run is", state["reason"])
        self.assertNotIn("elsewhere", self.report()["gated_platforms"])

    def test_off_host_platform_is_not_counted_as_covered_by_a_targeting_level(self):
        data = manifest([level("good", platforms=["test-host", "elsewhere"])],
                        platforms={"test-host": platform("test-host")})
        data["platforms"]["elsewhere"] = platform("elsewhere", on_host=False, gate="always")
        result = self.invoke(data)
        self.assertEqual(result.returncode, 1)
        state = self.report()["platforms"]["elsewhere"]
        self.assertEqual(state["status"], "off-host")
        self.assertIn("targeted by good", state["reason"])
        self.assertEqual(self.report()["platforms"]["test-host"]["status"], "covered")

    def test_always_gated_platform_fails_an_off_host_run(self):
        data = manifest([level("good")],
                        platforms={"elsewhere": platform("elsewhere", on_host=False, gate="always"),
                                   "test-host": platform("test-host")})
        result = self.invoke(data)
        self.assertEqual(result.returncode, 1)
        self.assertIn("elsewhere", self.report()["gated_platforms"])
        self.assertEqual(self.report()["verdict"], "fail")

    def test_unknown_platform_reference_is_a_usage_error(self):
        result = self.validate(manifest([level("good", platforms=["ghost"])]))
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown platform", result.stderr)

    # ------------------------------------------------------------- log redaction

    def test_logs_redact_absolute_paths(self):
        result = self.invoke(manifest([level("paths", commands=[
            python("import os; print(os.getcwd())")])]))
        self.assertEqual(result.returncode, 0, result.stderr)
        log = ROOT / self.level_record("paths")["log"]
        text = log.read_text(encoding="utf-8")
        self.assertIn("<repo>", text)
        self.assertNotIn(str(ROOT), text)
        self.assertGreaterEqual(self.level_record("paths")["redactions"], 1)

    # ---------------------------------------------------------------- retention

    def make_report(self, name, age_days, pinned=False):
        directory = self.reports / name
        directory.mkdir(parents=True)
        (directory / "report.json").write_text(json.dumps({"pinned": pinned}), encoding="utf-8")
        stamp = time.time() - age_days * 86400
        os.utime(directory, (stamp, stamp))
        return directory

    def prune(self, *extra):
        return subprocess.run(
            [sys.executable, str(TOOL), "prune", "--report-root", str(self.reports), *extra],
            cwd=ROOT, capture_output=True, text=True,
        )

    def test_prune_keeps_the_newest_and_pinned_reports(self):
        self.make_report("old", 90)
        self.make_report("pinned", 90, pinned=True)
        self.make_report("fresh", 1)
        result = self.prune("--older-than", "30", "--keep", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.reports / "old").exists())
        self.assertTrue((self.reports / "pinned").exists())
        self.assertTrue((self.reports / "fresh").exists())
        self.assertIn("1 removed", result.stdout)

    def test_prune_dry_run_removes_nothing(self):
        self.make_report("old", 90)
        result = self.prune("--keep", "0", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.reports / "old").exists())
        self.assertIn("would remove", result.stdout)

    def test_prune_keep_only_removes_nothing(self):
        self.make_report("old", 900)
        result = self.prune("--older-than", "0", "--keep", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.reports / "old").exists())


if __name__ == "__main__":
    unittest.main()
