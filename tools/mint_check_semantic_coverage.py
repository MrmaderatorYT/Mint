#!/usr/bin/env python3
"""Check quality/semantic-coverage.json (QA-06).

Every governed source file is either a pass with a test that executes its result, or is
listed as not being a pass with a reason. Every semantic class names such a test, and
every name refers to a test, a file or a fixture function that exists.
"""

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MAP = "quality/semantic-coverage.json"
KINDS = {"recovered-c", "executed-ir", "model"}
EXECUTING = KINDS - {"model"}
REQUIRED = {"branch", "switch", "widths", "abi", "alias", "recursion", "unknown-call", "floating", "fallback", "patch", "limits"}


def registered_tests(root):
    names = set()
    for path in [root / "app/hosttest/CMakeLists.txt", *sorted((root / "app/hosttest").glob("*.cmake"))]:
        text = path.read_text(encoding="utf-8")
        loops = {name: values.split() for name, values in
                 re.findall(r"foreach\((\w+) IN ITEMS ([^)]*)\)", text)}
        for name in re.findall(r"add_test\(NAME\s+(\S+)", text):
            variable = re.search(r"\$\{(\w+)\}", name)
            for value in loops.get(variable[1], []) if variable else [""]:
                names.add(name.replace(variable[0], value) if variable else name)
    return names


def problems(root, document):
    found = []
    registered = registered_tests(root)
    tests = document["tests"]
    for name, entry in tests.items():
        if name not in registered:
            found.append(f"test {name} is not registered in CMake")
        if entry.get("kind") not in KINDS or not entry.get("proof", "").strip():
            found.append(f"test {name} needs a kind from {sorted(KINDS)} and a proof")
    fixtures = "\n".join(path.read_text(encoding="utf-8") for path in
                         sorted((root / "app/hosttest/fixtures").glob("semantic_differential*.c")))

    def executed(owner, names):
        for name in names:
            if name not in tests:
                found.append(f"{owner} names an undescribed test {name}")
        if not any(tests.get(name, {}).get("kind") in EXECUTING for name in names):
            found.append(f"{owner} has no test that executes its result")

    identifiers = [entry["id"] for entry in document["classes"]]
    if len(identifiers) != len(set(identifiers)) or set(identifiers) != REQUIRED:
        found.append(f"classes must be exactly {sorted(REQUIRED)}")
    for entry in document["classes"]:
        executed(f"class {entry['id']}", entry["tests"])
        for function in entry["functions"]:
            if not re.search(rf"(?m)^EXPORT [^;{{]*\b{re.escape(function)}\(", fixtures):
                found.append(f"class {entry['id']} names a missing fixture function {function}")
    passes, exempt = document["passes"], document["not_passes"]
    for path, names in passes.items():
        executed(f"pass {path}", names)
    for path, reason in exempt.items():
        if not reason.strip():
            found.append(f"{path} is exempt without a reason")
    governed = {path.relative_to(root).as_posix() for pattern in document["governed"] for path in root.glob(pattern)}
    for path in sorted(governed - passes.keys() - exempt.keys()):
        found.append(f"{path} is not mapped to a semantic test")
    for path in sorted((passes.keys() | exempt.keys()) - governed):
        found.append(f"{path} is mapped but does not exist")
    for path in sorted(passes.keys() & exempt.keys()):
        found.append(f"{path} is both a pass and exempt")
    return found


def main():
    document = json.loads((ROOT / MAP).read_text(encoding="utf-8"))
    found = problems(ROOT, document)
    for line in found:
        print(f"{MAP}: {line}", file=sys.stderr)
    if not found:
        print(f"{len(document['classes'])} classes and {len(document['passes'])} passes have an executing test")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
