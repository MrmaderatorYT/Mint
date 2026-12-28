from contextlib import redirect_stderr, redirect_stdout
import fcntl
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "mint_roadmap.py"
spec = importlib.util.spec_from_file_location("mint_roadmap", TOOL)
roadmap_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(roadmap_tool)

SUPPORT_MATRIX = "docs/production/support-matrix.json"
CORPUS = "quality/corpus/README.md"
SECURITY = "docs/production/security-model.md"

FIXTURE = """# Fixture roadmap

## 1. Contract

- [x] **SCOPE-01:** fixed contract.

## 2. Correctness

### Criteria

- [ ] **CORE-01 / P0:** core correctness.

### Acceptance

- semantic fixture required.

## 3. Quality

- [ ] **STATE-01 / P0:** durable edits.
- [ ] **STATE-02 / P1:** migration.
- [ ] **QA-05 / P1:** compiler matrix.
- [ ] **QA-09 / P1:** reviewed baseline.

## 4. Product

- [ ] **UX-01 / P1:** clear import.
- [ ] **UX-02 / P2:** navigation polish.

## 5. Release

- [ ] **REL-01 / P0:** reproducible build.

## 16. Hard gate

1. [ ] Final contract frozen.
2. [ ] No open P0 or P1.
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.roadmap = self.root / "roadmap.md"
        self.roadmap.write_text(FIXTURE, encoding="utf-8")
        self.state = self.root / "state.json"
        self.cli("init")

    def cli(self, *argv, expected=0):
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = roadmap_tool.main(["--roadmap", str(self.roadmap), "--state",
                                          str(self.state), *argv])
        except SystemExit as exit_code:
            code = exit_code.code
        self.last_err = err.getvalue()
        self.assertEqual(code, expected, f"{argv}: {out.getvalue()}{err.getvalue()}")
        return out.getvalue()

    def ledger(self):
        return json.loads(self.state.read_text(encoding="utf-8"))

    def record(self, task_id):
        return self.ledger()["tasks"][task_id]

    def take(self, task_id, owner="agent"):
        self.cli("start", task_id, "--owner", owner)

    def close(self, task_id, evidence=(CORPUS,)):
        args = ["close", task_id, "--note", "verified"]
        for item in evidence:
            args += ["--evidence", item]
        self.cli(*args)


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.roadmap = roadmap_tool.load_roadmap()

    def test_real_roadmap_parses_every_task_and_gate(self):
        self.assertEqual(len(self.roadmap.order), 119)
        self.assertEqual(len(self.roadmap.gates), 10)
        self.assertEqual(len(set(self.roadmap.order)), 119)
        self.assertEqual(self.roadmap.tasks["SEC-01"].checked, True)

    def test_priorities_and_phases_are_derived(self):
        task = self.roadmap.tasks["SCOPE-03"]
        self.assertEqual(task.priority, "P0")
        self.assertEqual(task.phase, "A")
        self.assertEqual(self.roadmap.tasks["STATE-02"].phase, "B")
        self.assertEqual(self.roadmap.tasks["QA-08"].phase, "D")
        self.assertEqual(self.roadmap.tasks["PERF-07"].phase, "D")
        self.assertEqual(self.roadmap.tasks["PERF-07"].priority, "P1")
        self.assertEqual(self.roadmap.tasks["REL-01"].phase, "E")

    def test_acceptance_is_inherited_from_the_section(self):
        self.assertIn("Differential/property", self.roadmap.tasks["CORE-01"].acceptance)
        self.assertIn("Приймання", self.roadmap.tasks["SEC-02"].acceptance)
        self.assertIn("acceptance journeys", self.roadmap.tasks["UX-01"].acceptance)
        self.assertEqual(self.roadmap.tasks["REL-01"].acceptance, "")

    def test_gate_items_only_come_from_section_sixteen(self):
        self.assertEqual(sorted(self.roadmap.gates), [f"HARD-{n:02d}" for n in range(1, 11)])

    def test_unknown_prefix_and_duplicate_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.md"
            path.write_text("## 1. X\n\n- [ ] **NOPE-01 / P1:** x\n", encoding="utf-8")
            with self.assertRaises(roadmap_tool.RoadmapError):
                roadmap_tool.load_roadmap(path)
            path.write_text("## 16. G\n\n1. [ ] g\n\n## 2. X\n\n- [ ] **CORE-01 / P1:** x\n"
                            "- [ ] **CORE-01 / P1:** y\n", encoding="utf-8")
            with self.assertRaises(roadmap_tool.RoadmapError):
                roadmap_tool.load_roadmap(path)

    def test_evidence_adoption_keeps_only_existing_repository_paths(self):
        found = roadmap_tool.adopt_evidence(
            f"[matrix]({SUPPORT_MATRIX}) and `missing/file.json` and `https://example.com/x`")
        self.assertEqual(found, [SUPPORT_MATRIX])


class LifecycleTests(Fixture):
    def test_init_adopts_checked_items_and_creates_gates(self):
        ledger = self.ledger()
        self.assertEqual(ledger["tasks"]["SCOPE-01"]["status"], "done")
        self.assertEqual(sorted(ledger["gates"]), ["HARD-01", "HARD-02"])
        self.assertEqual(ledger["phases"]["A"]["status"], "open")

    def test_init_refuses_to_replace_a_ledger(self):
        self.cli("init", expected=2)
        self.cli("init", "--force")

    def test_close_requires_a_note_and_proving_evidence(self):
        self.take("CORE-01")
        self.cli("close", "CORE-01", expected=2)
        self.cli("close", "CORE-01", "--note", "done", expected=2)
        self.cli("close", "CORE-01", "--note", "done", "--evidence", "missing/path.json", expected=2)
        self.close("CORE-01")
        self.assertEqual(self.record("CORE-01")["status"], "done")

    def test_close_requires_start_and_clear_blockers(self):
        self.cli("close", "CORE-01", "--note", "x", "--evidence", CORPUS, expected=2)
        self.take("STATE-01")
        self.cli("block", "STATE-01", "--note", "waits on core", "--blocked-by", "CORE-01")
        self.cli("close", "STATE-01", "--note", "x", "--evidence", CORPUS, expected=2)
        self.take("CORE-01")
        self.close("CORE-01")
        self.cli("unblock", "STATE-01")
        self.take("STATE-01")
        self.close("STATE-01")

    def test_blocking_unknown_or_self_task_is_rejected(self):
        self.cli("block", "STATE-01", "--note", "x", "--blocked-by", "SOLAR-01", expected=2)
        self.cli("block", "STATE-01", "--note", "x", "--blocked-by", "STATE-01", expected=2)

    def test_p0_waiver_requires_hard_gate_impact(self):
        self.cli("waive", "CORE-01", "--note", "x", "--approved-by", "lead",
                 "--gate-impact", "core", expected=2)
        self.cli("waive", "CORE-01", "--note", "x", "--approved-by", "lead",
                 "--gate-impact", "core", "--hard-gate-impact", "HARD-02", "--sync")
        self.assertEqual(self.record("CORE-01")["status"], "waived")
        self.assertIn("- [x] **CORE-01", self.roadmap.read_text(encoding="utf-8"))

    def test_p1_waiver_does_not_need_hard_gate_impact(self):
        self.cli("waive", "STATE-02", "--note", "x", "--approved-by", "lead",
                 "--gate-impact", "scope")
        self.assertEqual(self.record("STATE-02")["status"], "waived")

    def test_reopen_clears_the_waiver(self):
        self.cli("waive", "STATE-02", "--note", "x", "--approved-by", "lead",
                 "--gate-impact", "scope")
        self.cli("reopen", "STATE-02", "--note", "reopened")
        self.assertNotIn("waiver", self.record("STATE-02"))
        self.assertEqual(self.record("STATE-02")["status"], "pending")

    def test_p2_closes_on_a_note_alone(self):
        self.take("UX-02")
        self.cli("close", "UX-02", "--note", "documented workaround")
        self.assertEqual(self.record("UX-02")["status"], "done")

    def test_history_is_bounded_and_recorded(self):
        self.take("CORE-01")
        self.close("CORE-01")
        history = self.record("CORE-01")["history"]
        self.assertEqual([item["status"] for item in history], ["pending", "in_progress"])


class OrderingTests(Fixture):
    def test_early_start_tasks_are_dispatchable_in_phase_a(self):
        output = self.cli("next", "--limit", "20")
        self.assertIn("QA-05 P1 phase-C", output)
        self.assertNotIn("QA-09", output)
        self.assertNotIn("CORE-01", output)
        self.assertNotIn("REL-01", output)

    def test_later_phase_tasks_wait_for_their_phase(self):
        for task_id in ("CORE-01", "STATE-01", "STATE-02"):
            self.take(task_id)
            self.close(task_id)
        self.cli("set-gate", "--phase", "A", "--status", "pass", "--evidence", CORPUS, "--note", "ok")
        self.cli("set-gate", "--phase", "B", "--status", "pass", "--evidence", CORPUS, "--note", "ok")
        output = self.cli("next", "--limit", "20")
        self.assertIn("QA-09", output)
        self.assertNotIn("UX-01", output)
        self.assertNotIn("REL-01", output)
        for task_id in ("QA-05", "QA-09"):
            self.take(task_id)
            self.close(task_id)
        self.cli("set-gate", "--phase", "C", "--status", "pass", "--evidence", CORPUS, "--note", "ok")
        output = self.cli("next", "--limit", "20")
        self.assertIn("UX-01", output)
        self.assertNotIn("REL-01", output)

    def test_next_is_deterministic(self):
        first = self.cli("next", "--limit", "10", "--json")
        second = self.cli("next", "--limit", "10", "--json")
        self.assertEqual(first, second)

    def test_plan_prompts_carry_acceptance_and_ledger_commands(self):
        self.cli("set-gate", "--phase", "A", "--status", "pass", "--evidence", CORPUS, "--note", "ok")
        prompts = self.cli("plan", "--width", "1", "--single-wave", "--prompts")
        self.assertIn("Definition of Done", prompts)
        payload = json.loads(self.cli("plan", "--width", "2", "--single-wave", "--json"))
        self.assertTrue(payload["waves"])
        first = payload["waves"][0][0]
        loaded = roadmap_tool.load_roadmap(self.roadmap)
        prompt = roadmap_tool.prompt_for(loaded, loaded.tasks[first])
        self.assertIn(f"start {first}", prompt)
        self.assertIn("Definition of Done", prompt)


class VerifyAndSyncTests(Fixture):
    def test_clean_ledger_verifies(self):
        output = self.cli("verify")
        self.assertIn("ok", output)

    def test_done_but_unchecked_roadmap_is_a_problem(self):
        self.take("CORE-01")
        self.close("CORE-01")
        self.assertIn("problem", self.cli("verify", expected=1))

    def test_sync_writes_the_checkbox_and_updates_the_digest(self):
        self.take("CORE-01")
        self.close("CORE-01")
        self.cli("sync", "--check", expected=1)
        self.cli("sync", "--write")
        self.assertIn("- [x] **CORE-01", self.roadmap.read_text(encoding="utf-8"))
        self.cli("verify")
        self.cli("sync", "--check")

    def test_sync_restores_manifest_drift_from_a_hand_edit(self):
        self.take("CORE-01")
        self.close("CORE-01")
        text = self.roadmap.read_text(encoding="utf-8").replace("- [x] **CORE-01", "- [ ] **CORE-01")
        self.roadmap.write_text(text, encoding="utf-8")
        self.cli("sync", "--write")
        self.assertIn("- [x] **CORE-01", self.roadmap.read_text(encoding="utf-8"))

    def test_dependency_cycle_is_reported(self):
        self.take("CORE-01")
        self.cli("block", "CORE-01", "--note", "x", "--blocked-by", "STATE-01")
        self.cli("block", "STATE-01", "--note", "x", "--blocked-by", "CORE-01")
        output = self.cli("verify", expected=1)
        self.assertIn("cycle", output)

    def test_waiver_needs_all_fields(self):
        self.cli("waive", "STATE-02", "--note", "x", "--approved-by", "lead",
                 "--gate-impact", "", expected=2)

    def test_corrupt_ledger_is_rejected(self):
        self.state.write_text("{not json", encoding="utf-8")
        self.cli("verify", expected=1)
        self.assertIn("invalid", self.last_err)

    def test_unknown_task_in_ledger_is_rejected(self):
        ledger = self.ledger()
        ledger["tasks"]["CORE-99"] = {"status": "pending", "note": "", "evidence": [],
                                      "blocked_by": []}
        self.state.write_text(json.dumps(ledger), encoding="utf-8")
        self.assertIn("removed from the roadmap", self.cli("verify", expected=1))

    def test_removed_task_is_pruned_by_adoption(self):
        ledger = self.ledger()
        ledger["tasks"]["CORE-99"] = {"status": "pending", "note": "", "evidence": [],
                                      "blocked_by": []}
        self.state.write_text(json.dumps(ledger), encoding="utf-8")
        self.cli("verify", "--adopt-roadmap")
        self.assertNotIn("CORE-99", self.ledger()["tasks"])

    def test_absolute_or_escaping_evidence_is_rejected(self):
        self.take("CORE-01")
        self.cli("close", "CORE-01", "--note", "x", "--evidence",
                 str(TOOL.resolve()), expected=2)
        self.cli("close", "CORE-01", "--note", "x", "--evidence", "docs/../README.md")

    def test_pass_gate_requires_evidence_and_blocks_phase(self):
        self.cli("set-gate", "--phase", "A", "--status", "pass", expected=2)
        self.cli("set-gate", "--phase", "A", "--status", "pass", "--evidence", CORPUS, "--note", "ok")
        output = self.cli("gate")
        self.assertIn("A baseline", output)

    def test_rash_phase_gate_claim_is_visible(self):
        self.cli("set-gate", "--phase", "B", "--status", "pass", "--evidence", CORPUS, "--note", "x")
        self.cli("gate", "--strict", expected=1)

    def test_status_reports_open_p0(self):
        self.assertIn("Open P0", self.cli("status"))

    def test_lock_contention_is_reported(self):
        roadmap_tool.LOCK = self.root / ".lock"
        self.addCleanup(setattr, roadmap_tool, "LOCK", roadmap_tool.STATE.parent / ".lock")
        with open(roadmap_tool.LOCK, "w") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            self.cli("set-gate", "--phase", "A", "--status", "pass",
                     "--evidence", CORPUS, expected=2)

    def test_missing_evidence_file_is_a_problem(self):
        probe = roadmap_tool.ROOT / "quality/roadmap/evidence-probe.txt"
        probe.write_text("x", encoding="utf-8")
        self.addCleanup(probe.unlink, missing_ok=True)
        self.take("CORE-01")
        self.close("CORE-01", evidence=("quality/roadmap/evidence-probe.txt",))
        probe.rename(probe.with_suffix(".bak"))
        self.addCleanup(probe.with_suffix(".bak").unlink, missing_ok=True)
        self.assertIn("evidence missing", self.cli("verify", expected=1))

    def test_adopted_checked_item_needs_no_evidence(self):
        self.assertIn("SCOPE-01", self.ledger()["tasks"])
        self.assertIn("ok", self.cli("verify"))

    def test_roadmap_digest_change_warns_and_can_be_adopted(self):
        self.roadmap.write_text(FIXTURE + "\n- [ ] **CORE-02 / P1:** new item.\n", encoding="utf-8")
        self.assertIn("changed", self.cli("verify"))
        self.cli("verify", "--adopt-roadmap")
        self.assertIn("CORE-02", self.ledger()["tasks"])
        self.assertIn("ok", self.cli("verify"))

    def test_state_write_is_atomic_and_leaves_no_temporary_file(self):
        self.take("CORE-01")
        leftovers = [p.name for p in self.state.parent.iterdir() if p.name.startswith(".state.json.")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
