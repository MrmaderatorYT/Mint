#!/usr/bin/env python3
"""Fail a native build whose inputs changed while it was running.

Make and CMake decide what to recompile from modification times. When a source
or header changes while a build is running, objects compiled before the change
and objects compiled after it are linked together. If the change touched a type
layout, the binary violates the one-definition rule: inline members such as a
constructor are taken from one revision and run on objects sized by the other.
The next build repairs the tree silently, so the failure looks flaky and the
binary is gone before anyone inspects it.

That is how the historical CORE-01 ``fieldBase`` SIGSEGV happened (QA-10): a
``git stash push`` of ``memory_analysis.{h,cpp}`` landed twelve seconds into a
running ``mintcore`` build, and the probe then ran on a library whose objects
disagreed on ``sizeof(MemoryAnalysis)``.

This guard snapshots ``(mtime_ns, size, inode)`` of every build input under the
given roots before the command, runs it, and snapshots again. A change is a
failure when the changed path is a dependency recorded by any compiler depfile
in the build tree, when it is a CMake file, or when a source file appeared or
disappeared (globs re-run). Without any depfile every change counts. Writing the
same bytes back (stash push, then pop) still counts: objects compiled in between
saw the other content.

It never retries. A failure means "these binaries are not evidence for this
tree"; the caller rebuilds once the tree is quiet.

Exit codes: 0 stable, the command's own code when the command failed,
3 build inputs changed during the command, 2 usage error.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

CHANGED_EXIT = 3
SOURCE_SUFFIXES = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm",
    ".h", ".hh", ".hpp", ".hxx", ".h++", ".inc", ".inl", ".ipp", ".tcc", ".def",
    ".s", ".S", ".asm",
})
CMAKE_SUFFIXES = frozenset({".cmake"})
CMAKE_NAMES = frozenset({"CMakeLists.txt"})
REPO = Path(__file__).resolve().parents[1]
DEFAULT_ROOTS = ("app/src/main/cpp", "app/hosttest", "app/third_party")  # relative to REPO
REPORT_LIMIT = 20


def is_input(path: Path) -> bool:
    return path.suffix in SOURCE_SUFFIXES or path.suffix in CMAKE_SUFFIXES or path.name in CMAKE_NAMES


def is_cmake(path: Path) -> bool:
    return path.suffix in CMAKE_SUFFIXES or path.name in CMAKE_NAMES


def snapshot(roots):
    """Map every build input under ``roots`` to its stat identity."""
    files = {}
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        for directory, subdirectories, names in os.walk(root):
            subdirectories[:] = sorted(d for d in subdirectories if not d.startswith("."))
            for name in names:
                path = Path(directory, name)
                if not is_input(path):
                    continue
                try:
                    info = path.stat()
                except FileNotFoundError:
                    continue  # deleted while walking; the second snapshot reports it
                files[os.path.realpath(path)] = [info.st_mtime_ns, info.st_size, info.st_ino]
    return files


def depfile_dependencies(build_dir: Path):
    """Return every path named by a compiler depfile below ``build_dir``, or None."""
    if not build_dir.is_dir():
        return None
    found = False
    dependencies = set()
    for depfile in build_dir.rglob("*.d"):
        try:
            text = depfile.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = True
        _, _, body = text.partition(":")
        for token in body.replace("\\\n", " ").split():
            if token != "\\":
                # Makefile-generator compiles run in the build tree.
                dependencies.add(os.path.realpath(os.path.join(build_dir, token)))
    return dependencies if found else None


def compare(before, after, dependencies):
    """List build inputs that changed in a way that can mix revisions."""
    changes = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if old == new:
            continue
        candidate = Path(path)
        if old is None or new is None:
            kind = "added" if old is None else "removed"
            changes.append((kind, path))
        elif dependencies is None or path in dependencies or is_cmake(candidate):
            changes.append(("modified", path))
    return changes


def relative(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:
        return path


def report(changes, command_failed: bool) -> None:
    label = "warning" if command_failed else "error"
    print(f"build guard {label}: {len(changes)} build input(s) changed while the build was running;"
          " objects may mix source revisions and the binaries are not evidence for this tree.",
          file=sys.stderr)
    for kind, path in changes[:REPORT_LIMIT]:
        print(f"  {kind}: {relative(path)}", file=sys.stderr)
    if len(changes) > REPORT_LIMIT:
        print(f"  ... and {len(changes) - REPORT_LIMIT} more", file=sys.stderr)
    print("build guard: rebuild once the tree is quiet; this guard does not retry.", file=sys.stderr)


def run(command, roots, build_dir: Path) -> int:
    before = snapshot(roots)
    status = subprocess.run(command).returncode
    after = snapshot(roots)
    changes = compare(before, after, depfile_dependencies(build_dir))
    if changes:
        report(changes, status != 0)
    if status != 0:
        return status
    if changes:
        return CHANGED_EXIT
    print(f"build guard: {len(after)} build inputs stable during the build", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    runner = sub.add_parser("run", help="run a build command and check its inputs stayed stable")
    runner.add_argument("--build-dir", required=True, type=Path,
                        help="build tree whose compiler depfiles name the inputs")
    runner.add_argument("--root", action="append", dest="roots",
                        help=f"source root to watch (repeatable; default: {', '.join(DEFAULT_ROOTS)} in the repository)")
    runner.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("run needs a command after --")
    roots = args.roots or [str(REPO / root) for root in DEFAULT_ROOTS]
    return run(command, roots, args.build_dir)


if __name__ == "__main__":
    sys.exit(main())
