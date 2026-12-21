"""Process death, cold start and the recovery policy around a confirmed project.

STATE-03 asks for recovery after process death: saved edits must not be lost and
an unfinished operation needs an explicit policy instead of silence. Only the
native half of the Android lifecycle is reproducible on a host (no device), so
this driver proves exactly that half with a real killed process:

* a child ``mint_headless`` is SIGSTOPped on a save boundary by
  ``MINT_TEST_STOP_AT`` and then SIGKILLed there, which is deterministic rather
  than timer-dependent;
* the three boundaries are a partial temporary file, a complete temporary file
  and a revision that is already published;
* after every death a *fresh* process cold-starts on the same project and must
  keep every confirmed edit, report the unfinished file as ignored, and produce
  views identical to an independent full analysis of a cacheless copy.

The negative half is as important as the positive: the value of the killed
operation must not appear, the leftover file must be reported and never
consumed, a stale or torn derived cache must lose to full discovery, and undo
must not pretend history survived the process.

Lifecycle events this cannot reach without a device: background/foreground,
rotation, activity recreation and a real low-memory kill. They share the same
on-disk policy, which is what is asserted here.
"""

import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

# One small raw AArch64 blob: two seeded functions, and one instruction whose
# immediate tells the committed revision from the killed one.
SOURCE = bytes.fromhex(
    "200080d2"  # 0x1000 mov x0, #1
    "00080091"  # 0x1004 add x0, x0, #2   (committed: 000c0091 add #3, killed: 00100091 add #4)
    "c0035fd6"  # 0x1008 ret
    "610080d2"  # 0x100c mov x1, #5
    "c0035fd6"  # 0x1010 ret
)
SECOND_FUNCTION = "0x100c"
COMMITTED_PATCH = "00 0c 00 91"
KILLED_PATCH = "00 10 00 91"
VIEWS = ("functions", "listing 0x1000", "ir 0x1000", "cfg 0x1000", "refs 0x1000",
         "decompile 0x1000", "types", "json")
BOUNDARIES = ("write", "before-rename")
HISTORY_POLICY = "undo/redo history is session-only and is not restored"


def fail(message):
    raise RuntimeError(message)


def run(tool, source, project, *arguments, expect=0, script=None):
    command = [tool, str(source), "--raw", "aarch64", "0x1000", "0x1000", "--project", str(project)]
    if script is not None:
        command += ["--script", str(script)]
    command += list(arguments)
    result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    if result.returncode != expect:
        fail(f"{' '.join(arguments)} exited {result.returncode}, wanted {expect}\n"
             f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result


def script(directory, name, lines):
    path = directory / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def leftovers(directory):
    # `program.mint.tmp.*` and `program.mint.analysis.tmp.*` are the two
    # temporary patterns a save can leave behind.
    return sorted(path.name for path in directory.iterdir() if ".tmp." in path.name)


def seed(directory, tool):
    """A project with confirmed edits of every durable kind."""
    source = directory / "source.bin"
    source.write_bytes(SOURCE)
    project = directory / "program.mint"
    run(tool, source, project, f"edit {SECOND_FUNCTION} function code")
    run(tool, source, project, f"edit 0x1004 patch {COMMITTED_PATCH}")
    run(tool, source, project, "edit 0x1000 comment confirmed comment")
    run(tool, source, project, "edit 0x1000 name confirmed_entry")
    run(tool, source, project, "edit 0x1000 bookmark confirmed bookmark")
    run(tool, source, project, "type ConfirmedRecord=struct{value:u64}")
    return source, project


def spawn_and_kill(tool, source, project, boundary, command):
    """Run `command` in a child and SIGKILL it on `boundary`."""
    before = project.read_bytes()
    env = dict(os.environ, MINT_TEST_STOP_AT=boundary)
    child = subprocess.Popen(
        [tool, str(source), "--raw", "aarch64", "0x1000", "0x1000",
         "--project", str(project), command],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    pid, status = os.waitpid(child.pid, os.WUNTRACED)
    if not os.WIFSTOPPED(status):
        out, err = child.communicate(timeout=60)
        fail(f"the child did not stop at {boundary}: exit {child.returncode}\n{out}\n{err}")
    try:
        os.kill(child.pid, signal.SIGKILL)
    finally:
        child.wait(timeout=60)
    if child.returncode != -signal.SIGKILL:
        fail(f"the child survived SIGKILL at {boundary}: {child.returncode}")
    return before, leftovers(project.parent)


def views(directory, tool, source, project, script_name):
    command = script(directory, script_name, VIEWS)
    return run(tool, source, project, script=command).stdout


def clean_views(directory, tool, source, project, tag):
    """The same views from an independent full analysis: a copy of the project
    with no derived cache beside it, so nothing can be restored."""
    oracle = directory / f"oracle-{tag}"
    oracle.mkdir()
    copy = oracle / "program.mint"
    copy.write_bytes(project.read_bytes())
    return views(oracle, tool, source, copy, "views.mint")


def assert_equal_clean(directory, tool, source, project, stage):
    actual = views(directory, tool, source, project, "views-cold.mint")
    expected = clean_views(directory, tool, source, project, stage)
    if actual != expected:
        fail(f"{stage}: the cold start differs from a clean full analysis\n"
             f"--- cold start ---\n{actual}\n--- clean ---\n{expected}")


def status(tool, source, project, directory):
    # `summary` already ends with the recovery line; a second `recovery` command
    # in the same script would duplicate it.
    return run(tool, source, project, script=script(directory, "status.mint", ["summary"])).stdout


def check_recovery(text, directory, expected, stage):
    """The recovery line must state the policy, the count and every name."""
    lines = [line for line in text.splitlines() if line.startswith("recovery:")]
    if len(lines) != 1:
        fail(f"{stage}: expected one recovery line, got {lines}\n{text}")
    line = lines[0]
    count = 0 if "no unfinished" in line else int(line.split()[1])
    if count != expected:
        fail(f"{stage}: recovery reports {count} unfinished files, wanted {expected}: {line}")
    if HISTORY_POLICY not in line:
        fail(f"{stage}: the recovery line does not state the history policy: {line}")
    for name in leftovers(directory):
        if name not in line:
            fail(f"{stage}: the recovery line does not name {name}: {line}")
    return line


def unpublished(tool, workspace, boundary):
    """Death before the rename: the confirmed revision stays the published one,
    the unfinished value never appears, and the cold start ignores its file."""
    directory = workspace / boundary
    directory.mkdir()
    source, project = seed(directory, tool)
    confirmed = project.read_bytes()
    before, found = spawn_and_kill(tool, source, project, boundary, f"edit 0x1004 patch {KILLED_PATCH}")

    if project.read_bytes() != confirmed or before != confirmed:
        fail(f"{boundary}: the death changed the published project")
    if len(found) != 1 or ".analysis.tmp." in found[0]:
        fail(f"{boundary}: expected exactly one unpublished temporary, got {found}")
    temporary = directory / found[0]
    if boundary == "write" and temporary.stat().st_size >= len(confirmed):
        fail(f"{boundary}: the interrupted temporary is not partial ({temporary.stat().st_size} bytes)")

    text = status(tool, source, project, directory)
    line = check_recovery(text, directory, 1, boundary)
    if "mode=restored" not in text:
        fail(f"{boundary}: the cache of the unchanged confirmed revision must still restore\n{text}")
    instruction = run(tool, source, project, "ir 0x1000").stdout
    if "add x0, 4:8" in instruction:
        fail(f"{boundary}: the killed value reached the effective instruction\n{instruction}")
    if "add x0, 3:8" not in instruction:
        fail(f"{boundary}: the confirmed patch is gone\n{instruction}")
    assert_equal_clean(directory, tool, source, project, boundary)
    after = leftovers(directory)
    if after != found:
        fail(f"{boundary}: the cold start consumed the leftover ({found} -> {after})")
    if found[0] not in line:
        fail(f"{boundary}: the recovery line does not name the leftover")


def published(tool, workspace):
    """Death after the rename: the new revision is already published, so the cold
    start must show it, and the cache left by the previous overlay must lose to
    discovery instead of remembering the old instruction."""
    directory = workspace / "published"
    directory.mkdir()
    source, project = seed(directory, tool)
    before, found = spawn_and_kill(tool, source, project, "after-rename",
                                   f"edit 0x1004 patch {KILLED_PATCH}")
    if project.read_bytes() == before:
        fail("after-rename: the death left the previous project published")
    if found:
        fail(f"after-rename: a published revision leaves no temporary, got {found}")

    text = status(tool, source, project, directory)
    check_recovery(text, directory, 0, "after-rename")
    if "mode=full" not in text:
        fail(f"after-rename: the stale cache must be refused and rediscovered\n{text}")
    instruction = run(tool, source, project, "ir 0x1000").stdout
    if "add x0, 4:8" not in instruction:
        fail(f"after-rename: the published revision was lost\n{instruction}")
    if "confirmed bookmark" not in run(tool, source, project, "json").stdout:
        fail("after-rename: the older confirmed bookmark was lost")
    assert_equal_clean(directory, tool, source, project, "after")


def damaged_cache(tool, workspace):
    """A cache torn by the death is a miss, never authoritative state."""
    directory = workspace / "damaged"
    directory.mkdir()
    source, project = seed(directory, tool)
    cache = Path(str(project) + ".analysis")
    cache.write_bytes(cache.read_bytes()[:8])
    text = status(tool, source, project, directory)
    check_recovery(text, directory, 0, "damaged cache")
    if "mode=full" not in text or "cache not used" not in text:
        fail(f"damaged cache: the torn cache must be refused with its own diagnostic\n{text}")
    if "confirmed bookmark" not in run(tool, source, project, "json").stdout:
        fail("damaged cache: confirmed state was lost")
    assert_equal_clean(directory, tool, source, project, "damaged")


def history_is_session_only(tool, workspace):
    """With no leftover, recovery is quiet; history that belonged to the dead
    process is gone instead of half-restored."""
    directory = workspace / "history"
    directory.mkdir()
    source, project = seed(directory, tool)
    text = status(tool, source, project, directory)
    check_recovery(text, directory, 0, "no leftover")
    result = run(tool, source, project, "undo", expect=1)
    if "undo" not in (result.stderr + result.stdout).lower():
        fail(f"no leftover: an undo after death must say there is nothing to undo\n{result.stderr}")
    if "confirmed_entry" not in run(tool, source, project, "json").stdout:
        fail("no leftover: the confirmed name is gone")


def main():
    parser = argparse.ArgumentParser(description="process death and cold start")
    parser.add_argument("tool")
    arguments = parser.parse_args()
    if os.environ.get("MINT_TEST_STOP_AT"):
        fail("the driver must run with MINT_TEST_STOP_AT unset for the cold starts")
    with TemporaryDirectory(prefix="mint-process-death-") as workspace:
        root = Path(workspace)
        history_is_session_only(arguments.tool, root)
        damaged_cache(arguments.tool, root)
        for boundary in BOUNDARIES:
            unpublished(arguments.tool, root, boundary)
        published(arguments.tool, root)
    print("process death: partial temporary, complete temporary and published revision "
          "survive cold start with confirmed edits, reported ignored leftovers, a refused "
          "stale cache and a clean-analysis oracle")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # the driver reports, CTest fails on the exit code
        print(f"project_process_death: {error}", file=sys.stderr)
        sys.exit(1)
