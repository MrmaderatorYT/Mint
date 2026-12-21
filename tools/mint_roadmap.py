#!/usr/bin/env python3
"""Orchestrate now-to-production roadmap execution with a durable task ledger.

The roadmap document is the source of task definitions and checklist state. This
tool adds the execution part the document deliberately leaves out: dependency
order, ownership, evidence, waivers, phase gates and a dispatch plan for agents.
It never derives readiness from prose alone and never closes a task without
recording why the closure is defensible.
"""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ROADMAP = ROOT / "now-to-production-roadmap.md"
STATE = ROOT / "quality/roadmap/state.json"
LOCK = ROOT / "quality/roadmap/.lock"

SCHEMA = 1
PHASES = "ABCDEFG"
PHASE_TITLES = {
    "A": "baseline and contract",
    "B": "integrity and correctness",
    "C": "core analysis quality",
    "D": "product and scale",
    "E": "hardening",
    "F": "release candidate",
    "G": "1.0 and support",
}
PRIORITIES = ("P0", "P1", "P2")
OPEN_STATUSES = frozenset({"pending", "in_progress", "blocked"})
CLOSED_STATUSES = frozenset({"done", "waived"})
ALL_STATUSES = OPEN_STATUSES | CLOSED_STATUSES
GATE_STATUSES = frozenset({"open", "pass", "fail", "waived"})

# Where a task must land, derived from the roadmap sections. The roadmap orders
# work A -> B -> C -> D -> E -> F -> G; QA is split because CI, corpus and
# device qualification mature in different phases.
PREFIX_PHASE = {
    "SCOPE": "A", "CORE": "B", "STATE": "B", "SEC": "B",
    "ISA": "C", "ABI": "C", "FMT": "C", "CFG": "C", "TYPE": "C", "MEM": "C",
    "DBGDATA": "C",
    "UX": "D", "PERF": "D", "DYN": "D", "SDK": "D", "AUTO": "D", "DIFF": "D",
    "REL": "E",
}
QA_PHASE = {
    "QA-01": "B", "QA-02": "B", "QA-07": "B", "QA-10": "B",
    "QA-03": "C", "QA-04": "C", "QA-05": "C", "QA-06": "C", "QA-09": "C",
    "QA-08": "D",
}

# The roadmap states that corpus, CI, security tests and documentation start in
# phase A/B and then run in parallel, so these are dispatchable before their
# landing phase.
START_EARLY = frozenset({
    "QA-01", "QA-02", "QA-03", "QA-04", "QA-05", "SEC-02", "REL-06", "REL-08",
})

# SCOPE items predate the per-task priority column and inherit it from the
# contract role instead. A missing priority elsewhere defaults to P1.
PRIORITY_DEFAULT = {
    "SCOPE-01": "P0", "SCOPE-02": "P0", "SCOPE-05": "P0",
    "SCOPE-03": "P0", "SCOPE-04": "P1", "SCOPE-06": "P1",
}

PREFIX_GROUP = {
    "SCOPE": "support matrix and contract",
    "CORE": "analysis correctness",
    "ISA": "ISA semantics",
    "ABI": "ABI and calls",
    "FMT": "loaders and platform metadata",
    "CFG": "control flow",
    "TYPE": "variables and types",
    "MEM": "memory evidence",
    "DBGDATA": "debug and C++ metadata",
    "STATE": "projects, edits and caches",
    "UX": "daily workspace scenarios",
    "PERF": "scale and resources",
    "SEC": "untrusted input and extensions",
    "DYN": "debugger and interpreter",
    "SDK": "extensions and SDK",
    "AUTO": "headless and automation",
    "DIFF": "version tracking",
    "QA": "evidence and CI",
    "REL": "build and distribution",
}

TASK_HEAD = re.compile(r"^- \[([ xX])\] \*\*([A-Z]+-\d+)(?: / (P[0-2]))?:\*\*\s*(.*)$")
GATE_HEAD = re.compile(r"^(\d+)\.\s+\[([ xX])\]\s+(.*)$")
SECTION = re.compile(r"^(#{2,3})\s+(.*)$")
LINK = re.compile(r"\]\(([^)\s]+)\)")
BACKTICK_PATH = re.compile(r"`((?:docs|quality|app|tools|mint|\.github)/[^`\s]+)`")

LIMIT_NOTE = 4096
LIMIT_EVIDENCE = 32
LIMIT_LIST = 64


class RoadmapError(ValueError):
    """Invalid roadmap input, ledger state or request."""


def require(condition, message):
    if not condition:
        raise RoadmapError(message)


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def repo_path(value, what="path"):
    path = Path(value)
    require(not path.is_absolute(), f"{what} must be repository-relative: {value!r}")
    resolved = (ROOT / path).resolve()
    require(ROOT in resolved.parents, f"{what} escapes the repository: {value!r}")
    return path


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


@contextlib.contextmanager
def ledger_lock():
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(LOCK, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "r+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RoadmapError("another orchestrator is writing the ledger (.lock is held)")
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


class Task:
    __slots__ = ("id", "priority", "checked", "text", "line", "section", "phase", "acceptance")

    def __init__(self, task_id, priority, checked, text, line, section):
        self.id = task_id
        self.priority = priority
        self.checked = checked
        self.text = text
        self.line = line
        self.section = section
        prefix = task_id.split("-")[0]
        require(prefix in PREFIX_GROUP, f"unmapped task prefix in {task_id}")
        self.phase = QA_PHASE.get(task_id) or PREFIX_PHASE[prefix]
        self.acceptance = ""

    @property
    def group(self):
        return PREFIX_GROUP[self.id.split("-")[0]]

    def as_dict(self):
        return {
            "id": self.id, "priority": self.priority, "phase": self.phase,
            "section": self.section, "checked": self.checked, "text": self.text,
        }


class Roadmap:
    def __init__(self, path):
        self.path = path
        self.text = path.read_text(encoding="utf-8")
        self.sha256 = hashlib.sha256(self.text.encode("utf-8")).hexdigest()
        self.tasks = {}
        self.order = []
        self.sections = {}
        self.parent_tasks = {}
        self.gates = {}
        self.gate_order = []
        self._parse()

    def _parse(self):
        title, parent, lines = None, None, self.text.splitlines()
        block, block_state = [], None
        for number, line in enumerate(lines, 1):
            heading = SECTION.match(line)
            if heading:
                if block_state is not None and len(heading.group(1)) <= block_state:
                    self._store_acceptance(parent, block)
                    block, block_state = [], None
                title = heading.group(2).strip()
                if len(heading.group(1)) == 2:
                    parent = title
                self.sections.setdefault(title, [])
                continue
            task = TASK_HEAD.match(line)
            if task:
                task_id = task.group(2)
                require(task_id not in self.tasks, f"duplicate roadmap task {task_id}")
                require(title is not None, f"task {task_id} appears before any section")
                entry = Task(task_id, task.group(3) or PRIORITY_DEFAULT.get(task_id, "P1"),
                             task.group(1) in "xX",
                             task.group(4).strip(), number, title)
                self.tasks[task_id] = entry
                self.order.append(task_id)
                self.sections[title].append(task_id)
                self.parent_tasks.setdefault(parent, []).append(task_id)
                continue
            if title and title.startswith("16."):
                gate = GATE_HEAD.match(line)
                if gate:
                    gate_id = f"HARD-{int(gate.group(1)):02d}"
                    require(gate_id not in self.gates, f"duplicate gate {gate_id}")
                    self.gates[gate_id] = {
                        "id": gate_id, "checked": gate.group(2) in "xX",
                        "text": gate.group(3).strip(), "line": number,
                    }
                    self.gate_order.append(gate_id)
                continue
            if title and not title.startswith("16."):
                if block_state is not None:
                    if not line.strip():
                        continue
                    if line.startswith("```"):
                        continue
                    block.append(line.strip())
                    continue
                if title and ("приймання" in title.lower()):
                    block_state = 3
                elif line.startswith("**Приймання:**") or line.startswith("**Обов"):
                    block_state = 2
                    block.append(line.strip())
        if block_state is not None:
            self._store_acceptance(parent, block)
        require(self.tasks, "roadmap contains no tasks")
        require(self.gates, "roadmap section 16 contains no release gate items")
        prefixes = {task_id.split("-")[0] for task_id in self.tasks}
        unknown = prefixes - set(PREFIX_GROUP)
        require(not unknown, f"unmapped task prefixes {sorted(unknown)}")

    def _store_acceptance(self, title, block):
        if title is None or not block:
            return
        text = "\n".join(block).strip()
        for task_id in self.parent_tasks.get(title, []):
            self.tasks[task_id].acceptance = text

def load_roadmap(path=ROADMAP):
    require(path.is_file(), f"roadmap not found: {path}")
    return Roadmap(path)


def blank_state(roadmap):
    state = {
        "schema_version": SCHEMA,
        "roadmap_sha256": roadmap.sha256,
        "revision": 0,
        "updated": now(),
        "phases": {phase: {"status": "open"} for phase in PHASES},
        "gates": {gate_id: {"status": "open"} for gate_id in roadmap.gate_order},
        "tasks": {},
    }
    for task_id, task in roadmap.tasks.items():
        if task.checked:
            state["tasks"][task_id] = {
                "status": "done",
                "owner": "roadmap",
                "note": "adopted from the checked roadmap item",
                "evidence": adopt_evidence(task.text),
                "blocked_by": [],
            }
    return state


def adopt_evidence(text):
    found = []
    for match in (*LINK.findall(text), *BACKTICK_PATH.findall(text)):
        match = match.partition("#")[0]
        if not match or match.startswith(("http", "https")):
            continue
        if (ROOT / match).exists() and match not in found:
            found.append(match)
    return found[:LIMIT_EVIDENCE]


def normalize(state):
    for task_id, record in state["tasks"].items():
        record.setdefault("evidence", [])
        record.setdefault("blocked_by", [])
        record.setdefault("owner", None)
        record.setdefault("note", "")
    return state


def load_state(roadmap, path=STATE):
    if not path.is_file():
        raise RoadmapError(f"ledger not found: {path} (run `init` first)")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RoadmapError(f"invalid ledger: {error}")
    require(isinstance(state, dict), "ledger root must be an object")
    require(state.get("schema_version") == SCHEMA, "unsupported ledger schema")
    require(isinstance(state.get("tasks"), dict), "ledger has no task map")
    for key in ("phases", "gates"):
        require(isinstance(state.get(key), dict), f"ledger has no {key} map")
    for phase in state["phases"]:
        require(phase in PHASES, f"ledger holds unknown phase {phase}")
    for gate_id in state["gates"]:
        require(gate_id in roadmap.gates, f"ledger holds unknown gate {gate_id}")
    for task_id in roadmap.tasks:
        state["tasks"].setdefault(task_id, {
            "status": "pending", "owner": None, "note": "", "evidence": [], "blocked_by": [],
        })
    return normalize(state)


def save_state(state, path=STATE):
    state["revision"] = int(state.get("revision", 0)) + 1
    state["updated"] = now()
    ordered = {key: state["tasks"][key] for key in sorted(state["tasks"])}
    state["tasks"] = ordered
    state["phases"] = {key: state["phases"][key] for key in sorted(state["phases"])}
    state["gates"] = {key: state["gates"][key] for key in sorted(state["gates"])}
    atomic_write(path, (json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))


def current_phase(roadmap, state):
    """Return the first phase with unfinished work or an unmet gate."""
    for phase in PHASES:
        gate = state["phases"].get(phase, {"status": "open"})["status"]
        if gate not in {"pass", "waived"}:
            return phase
        unfinished = [t for t in roadmap.order
                      if roadmap.tasks[t].phase == phase
                      and state["tasks"][t]["status"] in OPEN_STATUSES]
        if unfinished:
            return phase
    return PHASES[-1]


def blockers(roadmap, state, task_id):
    return [other for other in state["tasks"][task_id].get("blocked_by", [])
            if other in roadmap.tasks
            and state["tasks"][other]["status"] not in CLOSED_STATUSES]


def ready(roadmap, state, task_id):
    record = state["tasks"][task_id]
    if record["status"] != "pending":
        return False
    if blockers(roadmap, state, task_id):
        return False
    return (roadmap.tasks[task_id].phase <= current_phase(roadmap, state)
            or task_id in START_EARLY)


def ranked(roadmap, state, ids):
    return sorted(ids, key=lambda task_id: (
        PRIORITIES.index(roadmap.tasks[task_id].priority),
        PHASES.index(roadmap.tasks[task_id].phase),
        roadmap.order.index(task_id),
    ))


def check_evidence(values):
    require(isinstance(values, list) and len(values) <= LIMIT_EVIDENCE,
            f"at most {LIMIT_EVIDENCE} evidence entries")
    for value in values:
        repo_path(value, "evidence")
        require((ROOT / value).exists(), f"evidence does not exist: {value}")
    return values


def mutate(state, task_id, status, owner=None, note=None, evidence=None, blocked_by=None, waiver=None):
    record = state["tasks"][task_id]
    history = record.setdefault("history", [])
    history.append({"at": now(), "status": record["status"], "owner": record.get("owner"),
                    "note": record.get("note", "")})
    del history[:-32]
    record["status"] = status
    if owner is not None:
        record["owner"] = owner
    if note is not None:
        record["note"] = note
    if evidence is not None:
        record["evidence"] = evidence
    if blocked_by is not None:
        record["blocked_by"] = blocked_by
    if waiver is not None:
        record["waiver"] = waiver
    return record


def verify(roadmap_path, state_path, adopt=False, allow_drift=False):
    roadmap = load_roadmap(roadmap_path)
    problems, warnings = [], []
    state = load_state(roadmap, state_path)
    if roadmap.sha256 != state["roadmap_sha256"]:
        warnings.append("roadmap changed since the ledger was written; run `verify --adopt-roadmap` "
                        "after confirming the new tasks are real")
    for task_id in sorted(set(state["tasks"]) - set(roadmap.tasks)):
        if adopt:
            state["tasks"].pop(task_id)
        else:
            problems.append(f"{task_id}: ledger holds a task removed from the roadmap")
    cycles = detect_cycles(state)
    problems.extend(f"dependency cycle: {' -> '.join(cycle)}" for cycle in cycles)
    for task_id in roadmap.order:
        task, record = roadmap.tasks[task_id], state["tasks"][task_id]
        status = record["status"]
        if status not in ALL_STATUSES:
            problems.append(f"{task_id}: unknown status {status!r}")
        require_limit(record)
        for other in record["blocked_by"]:
            if other not in roadmap.tasks:
                problems.append(f"{task_id}: unknown blocker {other}")
        if status in CLOSED_STATUSES:
            if not record.get("note"):
                warnings.append(f"{task_id}: closed without a completion note")
            if (task.priority in {"P0", "P1"} and not record.get("evidence")
                    and record.get("owner") != "roadmap"):
                problems.append(f"{task_id}: {task.priority} closed without evidence")
            if blockers(roadmap, state, task_id):
                problems.append(f"{task_id}: closed while blockers {blockers(roadmap, state, task_id)} are open")
            for value in record.get("evidence", []):
                if not (ROOT / value).exists():
                    problems.append(f"{task_id}: evidence missing on disk: {value}")
            if not allow_drift and not task.checked:
                problems.append(f"{task_id}: closed in the ledger but unchecked in the roadmap")
        if status == "waived":
            waiver = record.get("waiver") or {}
            for key in ("reason", "approved_by", "gate_impact"):
                if not str(waiver.get(key, "")).strip():
                    problems.append(f"{task_id}: waiver has no {key}")
            if task.priority == "P0" and not waiver.get("hard_gate_impact"):
                problems.append(f"{task_id}: P0 waiver must state the hard-gate impact")
        if status == "blocked" and not record.get("note"):
            problems.append(f"{task_id}: blocked without a reason")

        if task.checked and status == "pending" and not adopt:
            warnings.append(f"{task_id}: checked in the roadmap but pending in the ledger")
    for gate_id in roadmap.gate_order:
        gate = state["gates"][gate_id]
        if gate["status"] not in GATE_STATUSES:
            problems.append(f"{gate_id}: unknown gate status {gate['status']!r}")
        if gate["status"] == "pass":
            if not gate.get("evidence"):
                problems.append(f"{gate_id}: passed without evidence")
            if not gate.get("note"):
                warnings.append(f"{gate_id}: passed without a note")
            for value in gate.get("evidence", []):
                if not (ROOT / value).exists():
                    problems.append(f"{gate_id}: evidence missing on disk: {value}")
    for phase, gate in state["phases"].items():
        if gate["status"] not in GATE_STATUSES:
            problems.append(f"phase {phase}: unknown status {gate['status']!r}")
        if gate["status"] == "pass":
            for task_id in roadmap.order:
                if roadmap.tasks[task_id].phase == phase and state["tasks"][task_id]["status"] in OPEN_STATUSES:
                    problems.append(f"phase {phase}: marked pass with open task {task_id}")
    return roadmap, state, problems, warnings


def require_limit(record):
    require(isinstance(record.get("note", ""), str) and len(record["note"]) <= LIMIT_NOTE,
            "note too long")
    require(len(record.get("blocked_by", [])) <= LIMIT_LIST, "too many blockers")


def road_map_true(roadmap, task_id):
    return roadmap.tasks[task_id].checked


def detect_cycles(state):
    done, cycles = set(), []

    def walk(node, path):
        if node in path:
            cycles.append(path[path.index(node):] + [node])
            return
        if node in done or node not in state["tasks"]:
            return
        for other in state["tasks"][node].get("blocked_by", []):
            walk(other, path + [node])
        done.add(node)

    for node in sorted(state["tasks"]):
        walk(node, [])
    return cycles


def summary_lines(roadmap, state):
    phase = current_phase(roadmap, state)
    counts = {status: 0 for status in ALL_STATUSES}
    per_phase = {letter: {"open": 0, "closed": 0} for letter in PHASES}
    per_priority = {priority: {"open": 0, "closed": 0} for priority in PRIORITIES}
    for task_id in roadmap.order:
        task, status = roadmap.tasks[task_id], state["tasks"][task_id]["status"]
        counts[status] = counts.get(status, 0) + 1
        bucket = per_phase[task.phase]
        bucket["closed" if status in CLOSED_STATUSES else "open"] += 1
        bucket = per_priority[task.priority]
        bucket["closed" if status in CLOSED_STATUSES else "open"] += 1
    lines = [f"Current phase: {phase} — {PHASE_TITLES[phase]}"]
    if phase != PHASES[-1]:
        lines.append(f"Next phase: {PHASES[PHASES.index(phase) + 1]} — "
                     f"{PHASE_TITLES[PHASES[PHASES.index(phase) + 1]]}")
    lines.append("")
    lines.append("Phase  open  closed  gate")
    for letter in PHASES:
        gate = state["phases"].get(letter, {"status": "open"})["status"]
        lines.append(f"{letter:5}  {per_phase[letter]['open']:4}  {per_phase[letter]['closed']:6}  {gate}")
    lines.append("")
    lines.append("Priority  open  closed")
    for priority in PRIORITIES:
        lines.append(f"{priority:8}  {per_priority[priority]['open']:4}  {per_priority[priority]['closed']:6}")
    lines.append("")
    for status in sorted(ALL_STATUSES):
        lines.append(f"{status:12} {counts.get(status, 0)}")
    open_p0 = [t for t in roadmap.order
               if roadmap.tasks[t].priority == "P0" and state["tasks"][t]["status"] in OPEN_STATUSES]
    if open_p0:
        lines.append("")
        lines.append(f"Open P0: {len(open_p0)} (unconditional blockers): " + ", ".join(open_p0))
    return lines


def task_line(roadmap, state, task_id, wide=False):
    task, record = roadmap.tasks[task_id], state["tasks"][task_id]
    flags = []
    if task_id in START_EARLY:
        flags.append("early-start")
    if blockers(roadmap, state, task_id):
        flags.append("blocked-by:" + ",".join(blockers(roadmap, state, task_id)))
    suffix = f"  [{'; '.join(flags)}]" if flags else ""
    head = f"{task_id} {task.priority} phase-{task.phase} {record['status']:<11} {task.group}{suffix}"
    if wide:
        return head + f"\n    {task.text}"
    return head


def prompt_for(roadmap, task):
    acceptance = task.acceptance or "(section has no separate acceptance block; use the roadmap gate and §15)"
    lines = [
        f"You are executing Mint roadmap task {task.id} ({task.priority}, phase {task.phase}, "
        f"roadmap section \"{task.section}\").",
        "",
        "Task:",
        task.text,
        "",
        "Acceptance criteria for this section:",
        acceptance,
        "",
        "Definition of Done (roadmap section 15): code + integration + validity after edits/reopen "
        "+ adequate tests + evidence + documentation. A helper, a demo, a mock-only test or a "
        "successful compile does not close the task.",
        "",
        "Work rules:",
        "- Read the roadmap section, the support matrix cell and known-issues entries before editing.",
        "- Keep the change inside this task; open a separate blocked note for unrelated defects.",
        "- Add a semantically meaningful positive and negative test, not a text snapshot.",
        "- Never claim partial work as complete and never guess unsupported semantics.",
        "- Treat sanitizer findings as unconfirmed until reproduced and classified.",
        "- Preserve user evidence and minimization of failing inputs.",
        "",
        "Ledger commands (run from the repository root):",
        f"  python3 tools/mint_roadmap.py start {task.id} --owner {slug(task)}",
        f"  python3 tools/mint_roadmap.py block {task.id} --note \"...\" "
        f"--blocked-by TASK-ID   # when work cannot proceed",
        f"  python3 tools/mint_roadmap.py close {task.id} --note \"what changed and how it was "
        f"verified\" --evidence path/to/test --evidence path/to/report",
        "",
        f"Report back with: changed files, tests run, evidence paths, remaining limits of {task.id}.",
    ]
    return "\n".join(lines)


def slug(task):
    return f"roadmap_{task.phase.lower()}_{task.id.lower().replace('-', '_')}"


def cmd_init(args):
    roadmap = load_roadmap(args.roadmap)
    if args.state.is_file() and not args.force:
        raise RoadmapError(f"ledger already exists: {args.state} (use --force to recreate)")
    state = blank_state(roadmap)
    save_state(state, args.state)
    print(f"ledger: {args.state}")
    print(f"adopted {sum(1 for t in roadmap.tasks.values() if t.checked)} checked item(s), "
          f"{len(roadmap.tasks)} tasks, {len(roadmap.gates)} hard gates")
    return 0


def cmd_status(args):
    roadmap, state, problems, warnings = verify(args.roadmap, args.state, allow_drift=True)
    if args.json:
        counts = {}
        for task_id in roadmap.order:
            status = state["tasks"][task_id]["status"]
            counts[status] = counts.get(status, 0) + 1
        payload = {
            "schema_version": SCHEMA, "current_phase": current_phase(roadmap, state),
            "counts": counts,
            "open_p0": [t for t in roadmap.order if roadmap.tasks[t].priority == "P0"
                        and state["tasks"][t]["status"] in OPEN_STATUSES],
            "problems": problems, "warnings": warnings,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("\n".join(summary_lines(roadmap, state)))
        if problems:
            print("\nProblems:")
            print("\n".join(f"  - {item}" for item in problems))
        if warnings:
            print("\nWarnings:")
            print("\n".join(f"  - {item}" for item in warnings))
    return 1 if problems else 0


def cmd_next(args):
    roadmap, state, problems, _ = verify(args.roadmap, args.state, allow_drift=True, adopt=True)
    for problem in problems:
        print(f"warning: {problem}", file=sys.stderr)
    candidates = [t for t in roadmap.order if ready(roadmap, state, t)]
    if args.include_in_progress:
        candidates += [t for t in roadmap.order if state["tasks"][t]["status"] == "in_progress"]
    chosen = ranked(roadmap, state, set(candidates))[:args.limit]
    if args.json:
        print(json.dumps([roadmap.tasks[t].as_dict() for t in chosen], indent=2, sort_keys=True))
        return 0
    if not chosen:
        print(f"No dispatchable task. Current phase: {current_phase(roadmap, state)}.")
        blocked = [t for t in roadmap.order
                   if state["tasks"][t]["status"] == "pending" and blockers(roadmap, state, t)]
        if blocked:
            print("Pending but blocked: " + ", ".join(ranked(roadmap, state, set(blocked))[:10]))
        return 0
    for task_id in chosen:
        print(task_line(roadmap, state, task_id, wide=True))
    return 0


def require_task(roadmap, task_id):
    require(task_id in roadmap.tasks, f"unknown task {task_id}")
    return roadmap.tasks[task_id]


def cmd_start(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    record = state["tasks"][task.id]
    require(record["status"] in {"pending", "blocked"} or args.force,
            f"{task.id} is {record['status']}; use --force to restart")
    pending = blockers(roadmap, state, task.id)
    require(not pending or args.force, f"{task.id} is blocked by open {pending}")
    require(args.owner.strip(), "owner is required")
    mutate(state, task.id, "in_progress", owner=args.owner.strip(),
           note=args.note or record.get("note") or "")
    save_state(state, args.state)
    print(f"started {task.id} ({task.priority}, phase {task.phase}) owner={args.owner.strip()}")
    return 0


def cmd_close(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    record = state["tasks"][task.id]
    require(record["status"] == "in_progress" or args.force,
            f"{task.id} is {record['status']}; start it first or use --force")
    require(args.note.strip(), "completion note is required")
    evidence = (record.get("evidence") or []) + list(args.evidence or [])
    evidence = [item for index, item in enumerate(evidence) if item not in evidence[:index]]
    require(evidence or task.priority == "P2" or args.force,
            f"{task.priority} needs at least one --evidence entry")
    check_evidence(evidence)
    pending = blockers(roadmap, state, task.id)
    require(not pending or args.force, f"{task.id} still has open blockers {pending}")
    mutate(state, task.id, "done", note=args.note.strip(), evidence=evidence)
    save_state(state, args.state)
    if args.sync:
        changed = sync_roadmap(roadmap, state, args.state, write=True)
        print(f"closed {task.id}; roadmap synced ({changed} checkbox line(s))")
    else:
        print(f"closed {task.id}; run `sync --check` to confirm roadmap drift")
    return 0


def cmd_block(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    require(args.note.strip(), "block reason is required")
    for other in args.blocked_by or []:
        require(other in roadmap.tasks, f"unknown blocker {other}")
        require(other != task.id, f"{task.id} cannot block itself")
    mutate(state, task.id, "blocked", note=args.note.strip(), blocked_by=list(args.blocked_by or []))
    save_state(state, args.state)
    print(f"blocked {task.id}")
    return 0


def cmd_unblock(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    require(state["tasks"][task.id]["status"] == "blocked", f"{task.id} is not blocked")
    if args.clear_blockers:
        blocked_by = []
    else:
        blocked_by = [other for other in state["tasks"][task.id]["blocked_by"]
                      if state["tasks"][other]["status"] not in CLOSED_STATUSES]
    mutate(state, task.id, "pending", note=args.note or state["tasks"][task.id]["note"],
           blocked_by=blocked_by)
    save_state(state, args.state)
    print(f"unblocked {task.id}" + (f"; still blocked_by {blocked_by}" if blocked_by else ""))
    return 0


def cmd_reopen(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    require(state["tasks"][task.id]["status"] in CLOSED_STATUSES, f"{task.id} is not closed")
    require(args.note.strip(), "reopen reason is required")
    state["tasks"][task.id].pop("waiver", None)
    mutate(state, task.id, "pending", note=args.note.strip())
    save_state(state, args.state)
    if args.sync:
        sync_roadmap(roadmap, state, args.state, write=True)
    print(f"reopened {task.id}")
    return 0


def cmd_waive(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    task = require_task(roadmap, args.task)
    hard = (args.hard_gate_impact or "").strip()
    if task.priority == "P0":
        require(hard, "a P0 waiver must state the hard-gate impact")
    require(args.gate_impact.strip(), "gate impact is required")
    waiver = {"reason": args.note.strip(), "approved_by": args.approved_by.strip(),
              "gate_impact": args.gate_impact.strip()}
    if hard:
        waiver["hard_gate_impact"] = hard
    check_evidence(list(args.evidence or []))
    mutate(state, task.id, "waived", note=args.note.strip(), evidence=list(args.evidence or []),
           waiver=waiver)
    save_state(state, args.state)
    if args.sync:
        sync_roadmap(roadmap, state, args.state, write=True)
    print(f"waived {task.id} by {waiver['approved_by']}")
    return 0


def cmd_gate(args):
    roadmap, state, problems, _ = verify(args.roadmap, args.state, allow_drift=True, adopt=True)
    for warning in problems:
        print(f"warning: {warning}", file=sys.stderr)
    if args.json:
        print(json.dumps({"phases": state["phases"], "gates": state["gates"]}, indent=2, sort_keys=True))
        return 1 if problems and args.strict else 0
    print("Phase gates:")
    for phase in PHASES:
        gate = state["phases"][phase]
        print(f"  {phase} {PHASE_TITLES[phase]:32} {gate['status']}")
    print("\nHard 1.0 gate (roadmap section 16):")
    for gate_id in roadmap.gate_order:
        gate = state["gates"][gate_id]
        mark = roadmap.gates[gate_id]["checked"] or gate["status"] == "pass"
        print(f"  {'PASS' if mark else 'OPEN'} {gate_id} {roadmap.gates[gate_id]['text'][:90]}")
    return 1 if problems and args.strict else 0


def cmd_set_gate(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    require(bool(args.phase) != bool(args.gate), "pass exactly one of --phase or --gate")
    if args.phase:
        record = state["phases"][args.phase]
    else:
        require(args.gate in roadmap.gates, f"unknown gate {args.gate}")
        record = state["gates"][args.gate]
    require(args.status in GATE_STATUSES, f"status must be one of {sorted(GATE_STATUSES)}")
    if args.status == "pass":
        require(args.evidence, "a passed gate needs at least one --evidence entry")
        check_evidence(list(args.evidence))
    record["status"] = args.status
    record["note"] = args.note or record.get("note", "")
    record["evidence"] = list(args.evidence or record.get("evidence", []))
    record["updated"] = now()
    save_state(state, args.state)
    print(f"{args.phase or args.gate}: {args.status}")
    return 0


def cmd_verify(args):
    try:
        previous = json.loads(args.state.read_text(encoding="utf-8")).get("tasks", {})
        roadmap, state, problems, warnings = verify(args.roadmap, args.state, adopt=args.adopt_roadmap,
                                                    allow_drift=args.allow_drift)
    except (RoadmapError, json.JSONDecodeError, AttributeError) as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    if args.adopt_roadmap:
        digest_changed = roadmap.sha256 != state["roadmap_sha256"]
        if digest_changed:
            for task in roadmap.tasks.values():
                if task.checked and state["tasks"][task.id]["status"] == "pending":
                    state["tasks"][task.id].update(status="done", owner="roadmap",
                                                   note="adopted from the checked roadmap item",
                                                   evidence=adopt_evidence(task.text))
        pruned = len(set(previous) - set(roadmap.tasks))
        state["roadmap_sha256"] = roadmap.sha256
        save_state(state, args.state)
        print(f"ledger adopts roadmap {roadmap.sha256[:12]}: {pruned} removed task(s) pruned")
    if args.json:
        print(json.dumps({"problems": problems, "warnings": warnings,
                          "ok": not problems}, indent=2, sort_keys=True))
    else:
        for warning in warnings:
            print(f"warning: {warning}")
        for problem in problems:
            print(f"problem: {problem}")
        print(f"ledger: {len(roadmap.tasks)} tasks, {len(roadmap.gates)} hard gates, "
              f"{'ok' if not problems else 'invalid'}")
    return 1 if problems else 0


def cmd_plan(args):
    roadmap, state, problems, _ = verify(args.roadmap, args.state, allow_drift=True, adopt=True)
    for problem in problems:
        print(f"warning: {problem}", file=sys.stderr)
    phase = current_phase(roadmap, state)
    waves, remaining = [], [t for t in roadmap.order
                            if state["tasks"][t]["status"] in OPEN_STATUSES and t not in
                            [x for x in roadmap.order if state["tasks"][x]["status"] == "in_progress"]]
    width = max(1, args.width)
    while remaining and width > 0:
        wave = [t for t in ranked(roadmap, state, set(remaining))
                if road_map_true(roadmap, t) or ready(roadmap, state, t)][:width]
        if not wave:
            break
        waves.append(wave)
        remaining = [t for t in remaining if t not in wave]
        if args.single_wave:
            break
    if args.json:
        print(json.dumps({"phase": phase, "waves": waves}, indent=2))
        return 0
    print(f"Dispatch plan from phase {phase}; in-progress work excluded.")
    for index, wave in enumerate(waves, 1):
        print(f"\nWave {index}:")
        for task_id in wave:
            print("  " + task_line(roadmap, state, task_id))
    if args.prompts:
        out = []
        for wave in waves:
            for task_id in wave:
                out.append(f"===== {task_id} =====\n{prompt_for(roadmap, roadmap.tasks[task_id])}\n")
        document = "\n".join(out)
        if args.output:
            atomic_write(Path(args.output), document.encode("utf-8"))
            print(f"\nPrompt bundle: {args.output}")
        else:
            print("\n" + document)
    return 0


def sync_lines(roadmap, state):
    """Return roadmap lines with checkbox state matching the ledger."""
    lines = roadmap.text.splitlines()
    for task_id, task in roadmap.tasks.items():
        done = state["tasks"][task_id]["status"] in CLOSED_STATUSES
        if done != task.checked:
            lines[task.line - 1] = re.sub(r"^- \[[ xX]\]", "- [x]" if done else "- [ ]",
                                          lines[task.line - 1])
    for gate_id, gate in roadmap.gates.items():
        done = state["gates"][gate_id]["status"] in {"pass", "waived"}
        if done != gate["checked"]:
            lines[gate["line"] - 1] = re.sub(r"^(\d+\.\s+)\[[ xX]\]",
                                             lambda m: m.group(1) + ("[x]" if done else "[ ]"),
                                             lines[gate["line"] - 1])
    return lines


def sync_roadmap(roadmap, state, path=STATE, write=False):
    lines = sync_lines(roadmap, state)
    changed = sum(1 for old, new in zip(roadmap.text.splitlines(), lines) if old != new)
    if write and changed:
        data = "\n".join(lines) + ("\n" if roadmap.text.endswith("\n") else "")
        atomic_write(roadmap.path, data.encode("utf-8"))
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        state["roadmap_sha256"] = digest
        save_state(state, path)
    return changed


def cmd_sync(args):
    roadmap = load_roadmap(args.roadmap)
    state = load_state(roadmap, args.state)
    changed = sync_roadmap(roadmap, state, args.state, write=args.write)
    if args.write:
        print(f"roadmap synced: {changed} checkbox line(s) updated")
        return 0
    print(f"roadmap drift: {changed} checkbox line(s) differ")
    return 0 if changed == 0 or not args.check else 1


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--roadmap", type=Path, default=ROADMAP, help="roadmap document")
    parser.add_argument("--state", type=Path, default=STATE, help="ledger file")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a ledger from the roadmap")
    init.add_argument("--force", action="store_true", help="recreate an existing ledger")
    init.set_defaults(func=cmd_init)

    status = sub.add_parser("status", help="coverage, phase and problem report")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    nxt = sub.add_parser("next", help="highest-priority dispatchable tasks")
    nxt.add_argument("--limit", type=int, default=5)
    nxt.add_argument("--json", action="store_true")
    nxt.add_argument("--include-in-progress", action="store_true")
    nxt.set_defaults(func=cmd_next)

    start = sub.add_parser("start", help="take a task")
    start.add_argument("task")
    start.add_argument("--owner", required=True)
    start.add_argument("--note")
    start.add_argument("--force", action="store_true")
    start.set_defaults(func=cmd_start)

    close = sub.add_parser("close", help="close a task with evidence")
    close.add_argument("task")
    close.add_argument("--note", required=True)
    close.add_argument("--evidence", action="append")
    close.add_argument("--force", action="store_true")
    close.add_argument("--sync", action="store_true", help="update the roadmap checkbox")
    close.set_defaults(func=cmd_close)

    block = sub.add_parser("block", help="record a blocker")
    block.add_argument("task")
    block.add_argument("--note", required=True)
    block.add_argument("--blocked-by", action="append")
    block.set_defaults(func=cmd_block)

    unblock = sub.add_parser("unblock", help="clear a blocker")
    unblock.add_argument("task")
    unblock.add_argument("--note")
    unblock.add_argument("--clear-blockers", action="store_true")
    unblock.set_defaults(func=cmd_unblock)

    reopen = sub.add_parser("reopen", help="reopen a closed task")
    reopen.add_argument("task")
    reopen.add_argument("--note", required=True)
    reopen.add_argument("--sync", action="store_true")
    reopen.set_defaults(func=cmd_reopen)

    waive = sub.add_parser("waive", help="waive a task with approval")
    waive.add_argument("task")
    waive.add_argument("--note", required=True)
    waive.add_argument("--approved-by", required=True)
    waive.add_argument("--gate-impact", required=True)
    waive.add_argument("--hard-gate-impact")
    waive.add_argument("--evidence", action="append")
    waive.add_argument("--sync", action="store_true")
    waive.set_defaults(func=cmd_waive)

    gate = sub.add_parser("gate", help="show phase and hard gates")
    gate.add_argument("--json", action="store_true")
    gate.add_argument("--strict", action="store_true", help="exit 1 on ledger problems")
    gate.set_defaults(func=cmd_gate)

    set_gate = sub.add_parser("set-gate", help="record gate evidence or status")
    set_gate.add_argument("--phase", choices=list(PHASES))
    set_gate.add_argument("--gate")
    set_gate.add_argument("--status", required=True)
    set_gate.add_argument("--note")
    set_gate.add_argument("--evidence", action="append")
    set_gate.set_defaults(func=cmd_set_gate)

    verify_cmd = sub.add_parser("verify", help="check ledger against the roadmap")
    verify_cmd.add_argument("--json", action="store_true")
    verify_cmd.add_argument("--allow-drift", action="store_true")
    verify_cmd.add_argument("--adopt-roadmap", action="store_true")
    verify_cmd.set_defaults(func=cmd_verify)

    plan = sub.add_parser("plan", help="dependency-ordered dispatch waves and prompts")
    plan.add_argument("--width", type=int, default=4)
    plan.add_argument("--single-wave", action="store_true")
    plan.add_argument("--prompts", action="store_true")
    plan.add_argument("--json", action="store_true")
    plan.add_argument("--output", type=Path)
    plan.set_defaults(func=cmd_plan)

    sync = sub.add_parser("sync", help="compare or write roadmap checkbox state")
    sync.add_argument("--write", action="store_true")
    sync.add_argument("--check", action="store_true", help="exit 1 on drift")
    sync.set_defaults(func=cmd_sync)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "limit", 1) < 1:
        parser.error("--limit must be positive")
    if getattr(args, "width", 1) < 1:
        parser.error("--width must be positive")
    try:
        with contextlib.ExitStack() as stack:
            if args.command not in {"status", "next", "gate", "plan"}:
                stack.enter_context(ledger_lock())
            return args.func(args)
    except RoadmapError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
