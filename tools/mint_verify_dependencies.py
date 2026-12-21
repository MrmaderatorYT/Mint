#!/usr/bin/env python3
"""Verify the pinned inventory of Mint's bundled build inputs."""

import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "quality/dependencies.json"


def fingerprint(path):
    if path.is_file() and not path.is_symlink():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    if not path.is_dir() or path.is_symlink():
        raise ValueError(f"missing or unsupported dependency input: {path.relative_to(ROOT)}")
    digest = hashlib.sha256()
    for member in sorted(path.rglob("*")):
        relative = member.relative_to(path)
        if any(part.startswith(".") for part in relative.parts):
            continue
        if member.is_symlink():
            raise ValueError(f"unexpected symlink in pinned tree: {member.relative_to(ROOT)}")
        if member.is_file():
            digest.update(relative.as_posix().encode("utf-8") + b"\0")
            digest.update(hashlib.sha256(member.read_bytes()).digest())
    return digest.hexdigest()


def main():
    inventory = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for record in inventory["inputs"]:
        if fingerprint(ROOT / record["path"]) != record["sha256"]:
            raise ValueError(f"checksum mismatch: {record['path']}")
    properties = (ROOT / "gradle/wrapper/gradle-wrapper.properties").read_text(encoding="utf-8")
    wrapper = inventory["gradle_distribution"]
    if not re.search(rf"^distributionSha256Sum={wrapper['sha256']}$", properties, re.MULTILINE):
        raise ValueError("Gradle distribution checksum is not pinned in wrapper properties")
    if not re.search(rf"^distributionUrl=.*{re.escape(wrapper['archive'])}$", properties, re.MULTILINE):
        raise ValueError("Gradle distribution archive differs from inventory")
    print(f"Verified {len(inventory['inputs'])} dependency inputs and the Gradle distribution pin.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
