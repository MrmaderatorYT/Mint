#!/usr/bin/env python3
"""Check that every relative link and anchor in docs/user resolves.

Scope is deliberately narrow: repository-owned user documentation only. Links
inside fenced code blocks are ignored, external schemes are counted and
skipped, and absolute links are resolved against the repository root.

Exit status is 0 when every link resolves, 1 when at least one does not, and 2
for a CLI error. The tool reads files only; it never rewrites them.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LINK = re.compile(r"\[[^\]]*\]\(\s*(<[^>]+>|[^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")
HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")
FENCE = re.compile(r"^\s*(```|~~~)")
UNSLUGGABLE = re.compile(r"[^\w\- ]")
EXTERNAL = ("http://", "https://", "mailto:", "tel:")


def slug(title: str) -> str:
    """GitHub-style anchor for a heading, matching how the docs are written."""
    text = title.strip().lower().replace("`", "")
    text = UNSLUGGABLE.sub("", text)
    return text.strip().replace(" ", "-")


def anchors(path: Path) -> set[str]:
    found = set()
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        match = HEADING.match(line)
        if match:
            value = slug(match.group(1))
            if value:
                found.add(value)
    return found


def links(path: Path):
    """Yield (line number, raw target) outside fenced code blocks."""
    fenced = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        for match in LINK.finditer(line):
            yield number, match.group(1).strip()


def display(path: Path, root: Path) -> str:
    """Repository-relative name, tolerating an unresolved root such as /var on macOS."""
    for candidate, base in ((path, root), (path.resolve(), root.resolve())):
        try:
            return str(candidate.relative_to(base))
        except ValueError:
            continue
    return str(path)


def check(docs: Path, root: Path) -> tuple[int, int, list[str]]:
    docs, root = docs.resolve(), root.resolve()
    checked = external = 0
    problems: list[str] = []
    files = sorted(docs.rglob("*.md"))
    for path in files:
        cache: dict[Path, set[str]] = {}
        for number, target in links(path):
            where = f"{display(path, root)}:{number}"
            if target.startswith(("<",)) and target.endswith(">"):
                target = target[1:-1]
            if target.startswith(EXTERNAL):
                external += 1
                continue
            if not target or target == "#":
                problems.append(f"{where}: empty link target")
                continue
            if target.startswith("#"):
                destination, fragment = path, target[1:]
            else:
                raw, _, fragment = target.partition("#")
                destination = (root / raw.lstrip("/")) if raw.startswith("/") else (path.parent / raw)
                destination = destination.resolve()
                if not destination.exists():
                    problems.append(f"{where}: missing {raw}")
                    continue
                if destination.is_dir():
                    destination = destination / "index.md"
                    if not destination.exists():
                        problems.append(f"{where}: directory without index.md: {raw}")
                        continue
            checked += 1
            if fragment:
                if destination.suffix != ".md":
                    continue
                if destination not in cache:
                    cache[destination] = anchors(destination)
                if fragment not in cache[destination]:
                    problems.append(f"{where}: missing anchor #{fragment} in {display(destination, root)}")
    return checked, external, problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--docs", type=Path, default=HERE, help="documentation directory to scan")
    parser.add_argument("--root", type=Path, default=REPO, help="repository root used for absolute links")
    parser.add_argument("--quiet", action="store_true", help="only print problems and the summary")
    args = parser.parse_args(argv)
    docs, root = args.docs.resolve(), args.root.resolve()
    if not docs.is_dir() or not root.is_dir():
        print(f"not a directory: {docs if not docs.is_dir() else root}", file=sys.stderr)
        return 2
    checked, external, problems = check(docs, root)
    if not args.quiet:
        for path in sorted(docs.rglob("*.md")):
            print(f"scanned {display(path, root)}")
    for problem in problems:
        print(f"BROKEN {problem}")
    print(f"checked {checked} relative links, {external} external skipped, {len(problems)} broken")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
