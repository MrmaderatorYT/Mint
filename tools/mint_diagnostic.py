#!/usr/bin/env python3
"""Collect a bug report bundle that is safe by construction.

A user must be able to report a defect without handing over the analysed binary.
That is only true when the bundle carries everything a triager needs to reproduce
the *environment* while carrying none of the private content: version, engine
identity, host and device facts, toolchain versions, settings, sanitizer
environment, and the tail of the log. Bytes of the input are never copied, only
its name, size and digest.

Safety is an allowlist, not a filter. Every field below is named in the code and
in ``docs/production/bug-reports.md``; nothing is scraped from arbitrary files.
The default bundle is *structural only*: version, engine digest, host shape,
toolchain versions, revision and the input's name/size/digest. Anything a user
wrote — notes, settings, environment, a wide log window — leaves the machine only
when its own flag asked for it, and the flag writes its own artifact. Which fields
are always present, which need an opt-in and which can never appear is fixed in
``FIELDS`` and mirrored into ``export-manifest.json`` and
``docs/production/security-model.md``.

``trim`` caps a local log file, because an unbounded log makes a bounded window
pointless: the oldest whole lines go, the newest stay, and the file never grows
past the cap.

Two further steps run before anything is written:

- absolute paths are rewritten to ``<repo>``, ``<home>``, ``<tmp>``, and any
  other absolute path to ``<abs>/<last component>``, so a private directory name
  outside the checkout does not leak;
- credential-shaped tokens and e-mail addresses in the log window are replaced.

The engine identity is not re-implemented here: it is ``mint_quality.engine_identity``
imported from the quality entry point, so the bundle and a quality report for the
same tree cannot disagree. ``tools/tests/test_mint_diagnostic.py`` pins the
equality.

Writes stay inside ``--output``: a target outside ``--root`` or a file that
resolves out of the bundle directory is refused instead of written.

Exit codes: 0 bundle written, 2 usage or an unreadable input, 3 a refused
destination.
"""

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

MODULE_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = 2
BUNDLE_JSON = "bundle.json"
BUNDLE_MD = "bundle.md"
LOG_WINDOW = "log-window.txt"
MANIFEST_JSON = "export-manifest.json"
NOTES_MD = "notes.md"
DEFAULT_WINDOW = 200
DEFAULT_MAX_BYTES = 64 * 1024
MAX_VALUE = 400
NOTES_KEEP_BYTES = 16 * 1024
ENGINE_ID_RECIPE = "sha256 over app/src/main/cpp/mint and third_party/capstone"

TOOLS = ("python3", "git", "cmake", "ninja", "clang", "clang++", "java", "adb", "llvm-symbolizer")
ENV_ALLOWLIST = (
    "ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS", "TSAN_OPTIONS",
    "MINT_STATE_CORPUS", "MINT_CORPUS_NDK", "MINT_TEST_PACKAGE", "MINT_STATE_DEVICE",
    "ANDROID_SERIAL", "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_NDK_HOME",
    "JAVA_HOME", "CC", "CXX", "CMAKE_GENERATOR",
)
DEVICE_KEYS = (
    "serial", "model", "product", "device", "android_release", "sdk", "abi",
    "abi_list", "build_fingerprint", "ram_mib", "app_version_name", "app_version_code",
    "install_source",
)
SETTINGS_SCALARS = (str, int, float, bool)

# Parked while paths are rewritten, so a public repository URL does not turn into
# "<abs>/Mint", and a path already carrying a marker is not shortened twice.
URL = re.compile(r"(?:https?|git|ssh)://[^\s\"'<>]+")
MARKED = re.compile(r"<(?:repo|home|tmp)>[^\s\"'()\[\],]*")
ABSOLUTE_PATH = re.compile(r"(?<![:/\w])/(?:[^\s/\"'()\[\],:]+/)+[^\s/\"'()\[\],:]+")
TOKEN = (
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{8,}=*"), r"\1 <token>"),
    (re.compile(r"\b(?:sk|pk|ghp|gho|ghs|ghr|xox[abp])[-_][A-Za-z0-9_-]{12,}"), "<token>"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<email>"),
)
MAGIC = (
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"PK\x03\x04", "zip"),
    (b"\xcf\xfa\xed\xfe", "macho64-le"),
    (b"\xce\xfa\xed\xfe", "macho32-le"),
    (b"\xfe\xed\xfa\xcf", "macho64-be"),
    (b"\xfe\xed\xfa\xce", "macho32-be"),
    (b"\xca\xfe\xba\xbe", "macho-fat"),
)
REVISION = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
DEVICE_KEY = re.compile(r"[a-z][a-z0-9_]{0,30}")
GRADLE_VERSION_NAME = re.compile(r"versionName\s+[\"']([^\"']+)[\"']")
GRADLE_VERSION_CODE = re.compile(r"versionCode\s+(\d+)")
GRADLE_APPLICATION_ID = re.compile(r"applicationId\s+[\"']([^\"']+)[\"']")

NEVER_INCLUDED = (
    "the analysed file's bytes or any other binary content",
    "project contents, Program files, derived caches, annotations and comments",
    "user notes, unless --notes was given (then notes.md is a separate file)",
    "absolute paths outside the <repo>, <home> and <tmp> markers",
    "environment variables, unless --environment or --env asked for them",
    "tokens and e-mail addresses found in the log, notes or settings",
)

# Every field the tool can write, classified once and rendered into
# ``export-manifest.json``. "always" is structural, "opt-in:<flag>" needs a flag and
# writes its own artifact where one exists, "never" is the promise below.
FIELDS = (
    ("schema_version", "always", "bundle format version"),
    ("generated_at", "always", "UTC collection time"),
    ("tool", "always", "the collector that wrote the bundle"),
    ("root_marker", "always", "fixed marker name for the checkout"),
    ("revision.revision", "always", "git HEAD; a 40 or 64 hex digest"),
    ("revision.branch", "always", "branch name, not a path"),
    ("revision.dirty_files", "always", "count of changed paths"),
    ("revision.dirty_sample", "opt-in:--dirty-sample", "up to 20 changed path names, markers only"),
    ("app.version_name", "always", "build version name"),
    ("app.version_code", "always", "build version code"),
    ("app.application_id", "always", "package id"),
    ("engine.sha256", "always", "engine identity digest"),
    ("engine.recipe", "always", "identity recipe text"),
    ("engine.inputs", "always", "source glob list, repository relative"),
    ("engine.built", "always", "identity compiled into a build tree"),
    ("engine.built_header", "always", "generated header path, repository relative"),
    ("host.system", "always", "OS family"),
    ("host.release", "always", "kernel release"),
    ("host.machine", "always", "CPU architecture"),
    ("host.python", "always", "collector Python version"),
    ("host.cpu_count", "always", "core count"),
    ("host.cwd", "always", "working directory, markers only"),
    ("device.*", "opt-in:--device", "typed KEY=VALUE facts the reporter supplied"),
    ("toolchains.*.version", "always", "tool version banner"),
    ("toolchains.*.path", "always", "whether the tool was found, never where"),
    ("input.name", "opt-in:--input", "basename of the analysed file"),
    ("input.bytes", "opt-in:--input", "input size"),
    ("input.sha256", "opt-in:--input", "input digest"),
    ("input.container", "opt-in:--input", "container label from 16 magic bytes"),
    ("settings", "opt-in:--settings", "scalar settings values, redacted"),
    ("environment.*", "opt-in:--environment/--env", "named variables, redacted"),
    ("log.kept_lines", "opt-in:--log", "window length"),
    ("log.dropped_lines", "opt-in:--log", "lines cut by the window"),
    ("log.total_lines", "opt-in:--log", "lines the source log had"),
    ("log.kept_bytes", "opt-in:--log", "window size after the byte cap"),
    ("log.dropped_bytes", "opt-in:--log", "bytes cut by the byte cap"),
    ("log.redactions", "opt-in:--log", "redaction counts by kind"),
    ("log_text", "opt-in:--log", "window text in log-window.txt"),
    ("notes.file", "opt-in:--notes", "notes file basename"),
    ("notes.kept_bytes", "opt-in:--notes", "kept note size after the cap"),
    ("notes.dropped_bytes", "opt-in:--notes", "note text cut by the cap"),
    ("notes.redactions", "opt-in:--notes", "redaction counts in the note"),
    ("notes_text", "opt-in:--notes", "note text in notes.md"),
    ("redaction_rules", "always", "applied rules, written in markers"),
    ("never_included", "always", "the promise list repeated for the reader"),
)


class DiagnosticError(Exception):
    """Unreadable input: a usage-side problem, exit 2."""


class Refused(Exception):
    """Destination is not the one we promised to write: exit 3."""


# What each opt-in flag lets leave the machine, verbatim in --help, the manifest
# and the documentation. A flag is the whole consent; nothing else moves.
OPT_IN_FLAGS = {
    "--input": "the analysed file's basename, size, SHA-256 and container label — never its bytes",
    "--log": "the redacted tail of one log, at most --window lines and --max-bytes bytes",
    "--notes": "your notes/comments text, redacted and capped, in notes.md",
    "--settings": "scalar workspace settings, redacted",
    "--environment": "allowlisted environment variables, redacted",
    "--env": "one further named environment variable, redacted",
    "--device": "one device fact you type as KEY=VALUE",
    "--dirty-sample": "names of up to 20 changed files",
}

NEVER_FIELDS = (
    ("input bytes", "the digest identifies the file; a copy is requested per item"),
    ("project / Program / cache files", "structure only, never the analysed project"),
    ("annotations and comments in the Program", "they can quote the customer's binary"),
    ("raw absolute paths", "reduced to <repo>, <home>, <tmp> or <abs>/<basename>"),
    ("environment dump", "only named variables, and only when asked"),
    ("credentials and tokens", "replaced by <token> when a rule recognises the shape"),
)


def manifest_facts(rules, given):
    """The machine-readable form of the classification the docs state."""
    fields = [{"path": path, "class": klass, "description": note}
              for path, klass, note in FIELDS]
    fields += [{"path": name, "class": "never", "description": note}
               for name, note in NEVER_FIELDS]
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "tools/mint_diagnostic.py",
        "default": "structural only",
        "opt_in_contract": "a flag writes its own artifact; nothing on by default",
        "opt_ins": {flag: {"given": flag in given, "leaves": leaves}
                    for flag, leaves in OPT_IN_FLAGS.items()},
        "never": [name for name, _ in NEVER_FIELDS],
        "redaction_rules": list(rules),
        "fields": fields,
    }


def load_quality(root):
    """Import the quality entry point so the engine identity cannot drift."""
    spec = importlib.util.spec_from_file_location("mint_quality", root / "tools/mint_quality.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def quality_engine_identity(quality, root):
    """Call the quality recipe, pointed at ``root`` rather than this checkout."""
    relative = quality.ENGINE_ROOT.relative_to(quality.ROOT)
    saved = quality.ROOT, quality.ENGINE_ROOT
    quality.ROOT, quality.ENGINE_ROOT = root, root / relative
    try:
        return quality.engine_identity()
    finally:
        quality.ROOT, quality.ENGINE_ROOT = saved


def quality_built_identity(quality, root):
    """The identity compiled into a build tree, read under ``root``."""
    saved = quality.ROOT
    quality.ROOT = root
    try:
        return quality.built_engine_identity()
    finally:
        quality.ROOT = saved


# ------------------------------------------------------------------- redaction


def redaction_rules(*roots):
    """Longest prefix first, so ``<repo>`` wins over ``<home>``.

    Each root is accepted in both the given and the resolved spelling: a log may
    carry either, and on macOS the temp directory is a symlink.
    """
    pairs = [
        (str(Path(home)), "<home>") for home in (Path.home(),)
    ]
    for root in roots:
        pairs.append((str(root), "<repo>"))
        pairs.append((os.path.realpath(str(root)), "<repo>"))
    pairs.append((tempfile.gettempdir(), "<tmp>"))
    pairs.append((os.path.realpath(tempfile.gettempdir()), "<tmp>"))
    seen, ordered = set(), []
    for prefix, marker in pairs:
        if prefix and prefix != "/" and prefix not in seen:
            seen.add(prefix)
            ordered.append((prefix, marker))
    return sorted(ordered, key=lambda pair: len(pair[0]), reverse=True)


def redact(text, rules):
    """Return (text, {kind: count})."""
    parked = []

    def park(match):
        parked.append(match.group(0))
        return f"\x00{len(parked) - 1}\x00"

    def restore(match):
        return parked[int(match.group(0).strip("\x00"))]

    text = URL.sub(park, text)
    counts = {"path": 0, "token": 0}
    for prefix, marker in rules:
        occurrences = text.count(prefix)
        if occurrences:
            text = text.replace(prefix, marker)
            counts["path"] += occurrences
    text = MARKED.sub(park, text)
    text, shortened = ABSOLUTE_PATH.subn(
        lambda match: "<abs>/" + match.group(0).rsplit("/", 1)[-1], text)
    counts["path"] += shortened

    for pattern, replacement in TOKEN:
        text, replaced = pattern.subn(replacement, text)
        counts["token"] += replaced
    return re.sub(r"\x00(\d+)\x00", restore, text), counts


def describe_prefix(prefix, rules, roots, home):
    """A rule prefix in its own markers: ``<home>/Documents/…``, never the user name."""
    resolved = os.path.realpath(prefix)
    if resolved == home:
        return "<home>"
    if any(resolved in (os.path.realpath(str(root)), str(root)) for root in roots):
        return "<repo>"
    if resolved == os.path.realpath(tempfile.gettempdir()) or resolved == tempfile.gettempdir():
        return "<tmp>"
    for other, other_marker in rules:
        base = os.path.realpath(other)
        if base != resolved and (resolved == base or resolved.startswith(base + "/")):
            return other_marker + resolved[len(base):]
    return "<abs>/" + prefix.rsplit("/", 1)[-1]


def clip(value):
    text = str(value)
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + "…"


# ----------------------------------------------------------------------- facts


def git(root, *args):
    result = subprocess.run((("git", *args)), cwd=root, check=False, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.stdout if result.returncode == 0 else ""


def revision_facts(root, rules, sample):
    revision = git(root, "rev-parse", "HEAD").strip()
    if not REVISION.fullmatch(revision):
        raise DiagnosticError("cannot resolve HEAD; a report needs a source revision")
    branch = git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() or "unknown"
    status = git(root, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none")
    dirty = [line for line in status.splitlines() if line]
    return {
        "revision": revision,
        "branch": redact(branch, rules)[0],
        "dirty_files": len(dirty),
        # Path names are repository relative, but they are still the user's file
        # layout, so the sample is a choice of its own.
        "dirty_sample": [redact(line, rules)[0] for line in dirty[:20]] if sample else [],
    }


def app_facts(root):
    build = root / "app/build.gradle"
    if not build.is_file():
        return {"version_name": None, "version_code": None, "application_id": None}
    text = build.read_text(encoding="utf-8", errors="replace")

    def first(pattern, cast=str):
        match = pattern.search(text)
        return cast(match.group(1)) if match else None

    return {
        "version_name": first(GRADLE_VERSION_NAME),
        "version_code": first(GRADLE_VERSION_CODE, int),
        "application_id": first(GRADLE_APPLICATION_ID),
    }


def tool_facts(quality):
    facts = {}
    for name in TOOLS:
        version, path = quality.tool_version(name)
        facts[name] = {"version": clip(version) if version else None,
                       "path": "<path>" if path else None}
    return facts


def host_facts(rules):
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "cwd": redact(str(Path.cwd()), rules)[0],
    }


def env_facts(rules, extra, allowlist):
    """``--env`` names one variable; ``--environment`` also takes the allowlist."""
    names = ([name for name in ENV_ALLOWLIST] if allowlist else []) + list(extra)
    facts = {}
    for name in names:
        value = os.environ.get(name)
        if value:
            facts[name] = clip(redact(value, rules)[0])
    return facts


def device_facts(pairs, rules):
    facts, seen = {}, set()
    for pair in pairs:
        key, separator, value = pair.partition("=")
        key = key.strip().lower().replace("-", "_")
        if not separator or not DEVICE_KEY.fullmatch(key):
            raise DiagnosticError(f"device fact {pair!r} is not KEY=VALUE")
        if key not in DEVICE_KEYS:
            raise DiagnosticError(f"unknown device fact {key!r}; allowed: {', '.join(DEVICE_KEYS)}")
        if key in seen:
            raise DiagnosticError(f"device fact {key!r} was given twice")
        seen.add(key)
        facts[key] = clip(redact(value.strip(), rules)[0])
    return facts


def input_facts(path, rules):
    """Name, size and digest only — never the bytes."""
    candidate = Path(path)
    if not candidate.is_file():
        raise DiagnosticError(f"missing input file: {path}")
    digest = hashlib.sha256()
    head = b""
    with candidate.open("rb") as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            if not head:
                head = chunk[:16]
            digest.update(chunk)
    shape = next((label for magic, label in MAGIC if head.startswith(magic)), "unknown")
    return {
        "name": redact(candidate.name, rules)[0],
        "bytes": candidate.stat().st_size,
        "sha256": digest.hexdigest(),
        "container": shape,
    }


def settings_facts(path, rules, depth=1):
    if depth > 3:
        raise DiagnosticError("--settings nests deeper than three levels")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise DiagnosticError(f"cannot read settings {path}: {error}") from error
    if not isinstance(data, dict):
        raise DiagnosticError("--settings must contain a JSON object")

    def convert(value):
        if isinstance(value, dict):
            return {str(key): convert(item) for key, item in value.items()}
        if isinstance(value, list):
            return [convert(item) for item in value[:32]]
        if isinstance(value, bool) or isinstance(value, (int, float)):
            return value
        if isinstance(value, str):
            return clip(redact(value, rules)[0])
        return f"<{type(value).__name__}>"

    return {str(key): convert(value) for key, value in data.items()}


def tail_bytes(text, cap):
    """Keep the newest ``cap`` bytes of ``text`` on a line boundary."""
    raw = text.encode("utf-8")
    if len(raw) <= cap:
        return text, 0
    kept = raw[-cap:]
    # Start at the first whole line, but never return nothing for one huge line.
    newline = kept.find(b"\n")
    if newline != -1 and newline + 1 < len(kept):
        kept = kept[newline + 1:]
    dropped = len(raw) - len(kept)
    return kept.decode("utf-8", errors="replace"), dropped


def head_bytes(text, cap):
    """Keep the first ``cap`` bytes of ``text`` on a line boundary."""
    raw = text.encode("utf-8")
    if len(raw) <= cap:
        return text, 0
    kept = raw[:cap]
    newline = kept.rfind(b"\n")
    if newline > 0:
        kept = kept[:newline + 1]
    return kept.decode("utf-8", errors="replace"), len(raw) - len(kept)


def log_window(path, window, rules, max_bytes):
    """Last ``window`` lines *and* last ``max_bytes`` of a log, redacted."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        raise DiagnosticError(f"cannot read log {path}: {error}") from error
    kept = [redact(line, rules) for line in lines[-window:]]
    counts = {"path": sum(entry[1]["path"] for entry in kept),
              "token": sum(entry[1]["token"] for entry in kept)}
    text, dropped_bytes = tail_bytes("\n".join(entry[0] for entry in kept), max_bytes)
    kept_lines = len(text.splitlines()) if text else 0
    return text, {
        "kept_lines": kept_lines,
        "dropped_lines": max(0, len(lines) - kept_lines),
        "total_lines": len(lines),
        "kept_bytes": len(text.encode("utf-8")),
        "dropped_bytes": dropped_bytes,
        "redactions": counts,
    }


def notes_facts(path, rules):
    """User notes/comments text, redacted and capped by ``NOTES_KEEP_BYTES``."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise DiagnosticError(f"cannot read notes {path}: {error}") from error
    text, dropped = head_bytes(text, NOTES_KEEP_BYTES)
    text, counts = redact(text, rules)
    return text, {
        "file": redact(Path(path).name, rules)[0],
        "kept_bytes": len(text.encode("utf-8")),
        "dropped_bytes": dropped,
        "redactions": counts,
    }


def trim_log(path, cap):
    """Cap a local log in place: newest whole lines survive, older bytes go."""
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as error:
        raise DiagnosticError(f"cannot read log {path}: {error}") from error
    text = raw.decode("utf-8", errors="replace")
    kept, dropped = tail_bytes(text, cap)
    if not dropped:
        return 0, len(raw), len(raw)
    marker = (f"[mint_diagnostic] trimmed {dropped} older byte(s), "
              f"cap {cap} byte(s)\n")
    payload = (marker + kept).encode("utf-8")
    handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return dropped, len(raw), len(payload)


# -------------------------------------------------------------------- writing


def resolve_output(root, output):
    """The bundle directory, refused when it is not inside the root."""
    candidate = Path(output)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    if resolved != root.resolve() and root.resolve() not in resolved.parents:
        raise Refused(f"output {resolved} is outside the root {root.resolve()}")
    return resolved


def guarded_path(directory, name):
    """A file path that cannot leave the bundle directory."""
    candidate = (directory / name).resolve()
    if candidate.parent != directory.resolve():
        raise Refused(f"{candidate} resolves out of {directory}")
    return candidate


def write_bundle(directory, name, payload, force):
    path = guarded_path(directory, name)
    if path.exists() and not force:
        raise Refused(f"{path} exists; pass --force to replace the bundle")
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return path


def render_markdown(bundle):
    app = bundle["app"]
    identity = bundle["engine"]
    log = bundle["log"]
    version = app["version_name"] or "unknown build"
    lines = [
        f"# Mint bug report · {version} ({app['version_code'] or '?'})",
        "",
        "Every field below comes from the bundle. Fill the *Narrative* block; nothing else has",
        "to be typed from memory and the analysed file does not need to be attached.",
        "",
        "## Identity",
        "",
        f"- App version: `{version}` (`versionCode {app['version_code'] or '?'}`), "
        f"package `{app['application_id'] or 'unknown'}`",
        f"- Engine identity: `{identity['sha256']}`",
        f"- Engine identity recipe: {identity['recipe']}",
        f"- Source revision: `{bundle['revision']['revision']}` "
        f"(`{bundle['revision']['branch']}`, {bundle['revision']['dirty_files']} changed path(s))",
        "- Built engine header: "
        + (f"`{identity['built']}`" if identity["built"] else "no build tree"),
        "",
        "## Device and host",
        "",
        "| Fact | Value |",
        "| --- | --- |",
    ]
    if bundle["device"]:
        lines += [f"| device.{key} | `{value}` |" for key, value in bundle["device"].items()]
    else:
        lines.append("| device | none supplied |")
    lines += [f"| host.{name} | `{value}` |" for name, value in bundle["host"].items()]
    lines += ["", "## Toolchains", "", "| Tool | Version |", "| --- | --- |"]
    lines += [f"| {name} | {info['version'] or '**absent**'} |"
              for name, info in bundle["toolchains"].items()]
    lines += ["", "## Input under test", ""]
    if bundle["input"]:
        recorded = bundle["input"]
        lines.append(f"- `{recorded['name']}` · {recorded['bytes']} bytes · "
                     f"`{recorded['container']}` · sha256 `{recorded['sha256']}`")
        lines.append("- The bytes are not in this bundle; the digest identifies them.")
    else:
        lines.append("No input recorded (`--input` was not used).")
    lines += ["", "## What was opted in", "",
              "The default bundle is structural only. Each line below is a flag that was",
              "given; anything not listed left nothing behind.", ""]
    given = [flag for flag, info in bundle["opt_ins"].items() if info["given"]]
    if given:
        lines += [f"- `{flag}` — {bundle['opt_ins'][flag]['leaves']}" for flag in given]
    else:
        lines.append("- nothing; this is the minimal structural bundle.")
    lines += ["", "## Settings" + ("" if bundle["opt_ins"]["--settings"]["given"]
                                   else " (not asked for: --settings)"), "",
              "```json", json.dumps(bundle["settings"], indent=2, sort_keys=True), "```"]
    lines += ["", "## Environment" + (
        "" if (bundle["opt_ins"]["--environment"]["given"]
               or bundle["opt_ins"]["--env"]["given"]) else " (not asked for: --environment)"), ""]
    if bundle["environment"]:
        lines += [f"- `{key}={value}`" for key, value in bundle["environment"].items()]
    else:
        lines.append("No variable was recorded.")
    if bundle["notes"] is not None:
        lines += ["", "## Notes (opt-in: --notes)", "",
                  f"{bundle['notes']['dropped_bytes']} byte(s) cut by the cap; "
                  f"{bundle['notes']['redactions']['path']} path and "
                  f"{bundle['notes']['redactions']['token']} token redaction(s) applied.", "",
                  "```text", bundle["notes_text"].rstrip() or "(empty)", "```"]
    lines += ["", "## Narrative (fill in)", "",
              "- **Expected:**", "- **Observed:**", "- **Steps:** 1.", "- **Address / function:**",
              "- **Repeatable:** always / sometimes / once", ""]
    if bundle["opt_ins"]["--log"]["given"]:
        lines += [f"## Last {log['kept_lines']} log line(s)", "",
                  f"{log['dropped_lines']} earlier line(s) and {log['dropped_bytes']} byte(s) "
                  f"over the cap dropped; {log['kept_bytes']} byte(s) kept; "
                  f"{log['redactions']['path']} path and {log['redactions']['token']} token "
                  "redaction(s) applied.", "",
                  "```text", bundle["log_text"].rstrip() or "(empty)", "```", ""]
    else:
        lines += ["## Log (not asked for: --log)", ""]
    lines += ["## Not in this bundle", ""]
    lines += [f"- {item}" for item in bundle["never_included"]]
    lines += ["", f"Schema {SCHEMA_VERSION}, generated {bundle['generated_at']}.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------- collect


def collect(args):
    root = Path(args.root).resolve()
    if not (root / "tools/mint_quality.py").is_file():
        raise DiagnosticError(f"{root} has no tools/mint_quality.py")
    directory = resolve_output(root, args.output)
    if directory.exists():
        if not directory.is_dir():
            raise Refused(f"{directory} exists and is not a directory")
        if any(directory.iterdir()) and not args.force:
            raise Refused(f"{directory} is not empty; pass --force to replace the bundle")
    rules = redaction_rules(root, Path(args.root))
    quality = load_quality(root)

    engine = quality_engine_identity(quality, root)
    built, built_path = quality_built_identity(quality, root)
    log_text, log_facts = "", {"kept_lines": 0, "dropped_lines": 0, "total_lines": 0,
                               "kept_bytes": 0, "dropped_bytes": 0,
                               "redactions": {"path": 0, "token": 0}}
    if args.log:
        log_text, log_facts = log_window(args.log, args.window, rules, args.max_bytes)
    notes_text, notes = "", None
    if args.notes:
        notes_text, notes = notes_facts(args.notes, rules)
    # The environment is a choice: nothing is read unless a flag asked for it.
    environment = env_facts(rules, args.env, args.environment) if (
        args.environment or args.env) else {}

    given = {flag for flag, on in (("--input", args.input), ("--log", args.log),
                                  ("--notes", args.notes), ("--settings", args.settings),
                                  ("--environment", args.environment), ("--env", args.env),
                                  ("--device", args.device), ("--dirty-sample", args.dirty_sample))
             if on}

    rules_note = []
    home = os.path.realpath(Path.home())
    for prefix, marker in rules:
        described = describe_prefix(prefix, rules, (root,), home)
        entry = marker if described == marker else f"{described} -> {marker}"
        if entry not in rules_note:
            rules_note.append(entry)

    bundle = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/mint_diagnostic.py",
        "root_marker": "<repo>",
        "revision": revision_facts(root, rules, args.dirty_sample),
        "app": app_facts(root),
        "engine": {
            "sha256": engine,
            "recipe": ENGINE_ID_RECIPE,
            "inputs": list(quality.ENGINE_ID_INPUTS),
            "built": built,
            "built_header": built_path,
        },
        "host": host_facts(rules),
        "device": device_facts(args.device, rules),
        "toolchains": tool_facts(quality),
        "input": input_facts(args.input, rules) if args.input else None,
        "settings": settings_facts(args.settings, rules) if args.settings else {},
        "environment": environment,
        "log": log_facts,
        "log_text": log_text,
        "notes": notes,
        "notes_text": notes_text,
        "opt_ins": manifest_facts(rules_note, given)["opt_ins"],
        "redaction_rules": rules_note + ["<abs>/<last component> for any other absolute path",
                                        "<token>", "<email>"],
        "never_included": list(NEVER_INCLUDED),
    }
    manifest = manifest_facts(rules_note + ["<abs>/<last component> for any other absolute path",
                                           "<token>", "<email>"], given)
    manifest["artifacts"] = [BUNDLE_JSON, BUNDLE_MD, MANIFEST_JSON] + (
        [LOG_WINDOW] if args.log else []) + ([NOTES_MD] if args.notes else [])

    directory.mkdir(parents=True, exist_ok=True)
    inline_text = ("log_text", "notes_text")
    without_text = {key: value for key, value in bundle.items() if key not in inline_text}
    written = [write_bundle(directory, BUNDLE_JSON,
                            json.dumps(without_text, indent=2, sort_keys=True) + "\n",
                            args.force)]
    if args.log:
        written.append(write_bundle(directory, LOG_WINDOW, log_text.rstrip() + "\n", args.force))
    if args.notes:
        written.append(write_bundle(directory, NOTES_MD, notes_text.rstrip() + "\n", args.force))
    written.append(write_bundle(directory, BUNDLE_MD, render_markdown(bundle), args.force))
    written.append(write_bundle(directory, MANIFEST_JSON,
                                json.dumps(manifest, indent=2, sort_keys=True) + "\n", args.force))

    print(f"bundle {directory}")
    for path in written:
        print(f"  {path.name} {path.stat().st_size} bytes")
    if not log_facts["total_lines"]:
        print("note: --log was not given; the bundle has no failing window")
    print(f"engine identity {engine}")
    if built and built != engine:
        print(f"warning: {built_path or 'the built header'} carries {built}; "
              "the build tree predates these sources")
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="operation", required=True)
    run = sub.add_parser(
        "collect", help="collect a safe bundle into an output directory",
        description="The default bundle is structural only. Each flag below is a separate, "
                    "visible choice; the help text is what leaves the machine with it.")
    run.add_argument("--output", required=True, help="bundle directory, inside --root")
    run.add_argument("--root", default=str(MODULE_ROOT), help="checkout the facts describe")
    run.add_argument("--log", metavar="FILE",
                     help="opt-in: " + OPT_IN_FLAGS["--log"])
    run.add_argument("--window", type=int, default=DEFAULT_WINDOW, metavar="LINES",
                     help=f"log tail length (default {DEFAULT_WINDOW})")
    run.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="BYTES",
                     help=f"cap on the log window, newest bytes kept "
                          f"(default {DEFAULT_MAX_BYTES})")
    run.add_argument("--notes", metavar="FILE",
                     help="opt-in: " + OPT_IN_FLAGS["--notes"])
    run.add_argument("--device", action="append", default=[], metavar="KEY=VALUE",
                     help="opt-in: " + OPT_IN_FLAGS["--device"]
                          + "; allowed keys: " + ", ".join(DEVICE_KEYS))
    run.add_argument("--input", metavar="FILE",
                     help="opt-in: " + OPT_IN_FLAGS["--input"])
    run.add_argument("--settings", metavar="FILE",
                     help="opt-in: " + OPT_IN_FLAGS["--settings"])
    run.add_argument("--environment", action="store_true",
                     help="opt-in: " + OPT_IN_FLAGS["--environment"])
    run.add_argument("--env", action="append", default=[], metavar="NAME",
                     help="opt-in: " + OPT_IN_FLAGS["--env"])
    run.add_argument("--dirty-sample", action="store_true",
                     help="opt-in: " + OPT_IN_FLAGS["--dirty-sample"])
    run.add_argument("--force", action="store_true", help="replace an existing bundle")
    cap = sub.add_parser(
        "trim", help="cap a local log file, newest whole lines kept",
        description="Drops the oldest bytes of a log until it fits BYTES, keeping the newest "
                    "whole lines. The file is replaced through a temporary name.")
    cap.add_argument("--log", required=True, metavar="FILE", help="log file to cap in place")
    cap.add_argument("--cap", type=int, default=DEFAULT_MAX_BYTES, metavar="BYTES",
                     help=f"maximum file size (default {DEFAULT_MAX_BYTES})")
    args = parser.parse_args(argv)
    if getattr(args, "window", 1) < 1:
        parser.error("--window must be positive")
    if getattr(args, "max_bytes", 1) < 1:
        parser.error("--max-bytes must be positive")
    if getattr(args, "cap", 1) < 1:
        parser.error("--cap must be positive")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.operation == "trim":
            dropped, before, after = trim_log(args.log, args.cap)
            print(f"trimmed {dropped} byte(s): {before} -> {after} byte(s), cap {args.cap}")
            return 0
        return collect(args)
    except Refused as error:
        print(f"mint_diagnostic: {error}", file=sys.stderr)
        return 3
    except DiagnosticError as error:
        print(f"mint_diagnostic: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
