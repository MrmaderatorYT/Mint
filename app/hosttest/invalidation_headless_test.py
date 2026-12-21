#!/usr/bin/env python3
"""The headless proof that a stale rendering cannot reach the user.

One AArch64 fixture, three runs: a baseline, a run that patches a call into a
branch and decompiles again, and the same run with the invalidation table off.
The enabled run has to print two *different* results; the disabled run has to
print the stale first result twice, byte for byte. `derived-status` is the
external status surface and may report `STALE` only in the enabled run.

The tool keeps one process per run on purpose: the cache lives in the Session, so
one process must do the read, the edit and the read again for the stale value to
be servable at all.
"""
import os
import subprocess
import sys
import tempfile

ENTRY = "0x1000"
# bl ENTRY+0x10 becomes b ENTRY+0x10: the call disappears and the CFG shape
# changes, so every rendered artifact has a real difference to show.
PATCH = "04 00 00 14"


def fail(message, *outputs):
    print("invalidation headless: " + message, file=sys.stderr)
    for label, text in outputs:
        print(f"--- {label} ---\n{text}", file=sys.stderr)
    sys.exit(1)


def fixture(directory):
    data = bytearray(0x100)
    data[0x00:0x08] = bytes.fromhex("04000094c0035fd6")  # bl 0x1010; ret
    data[0x10:0x18] = bytes.fromhex("400080d2c0035fd6")  # mov x0,#2; ret
    path = os.path.join(directory, "binary.bin")
    with open(path, "wb") as stream:
        stream.write(data)
    return path


def run(tool, binary, project, script, disabled=False):
    env = os.environ.copy()
    env.pop("MINT_DISABLE_INVALIDATION", None)
    if disabled:
        env["MINT_DISABLE_INVALIDATION"] = "1"
    script_path = os.path.join(os.path.dirname(project), "script.mint")
    with open(script_path, "w", encoding="utf-8") as stream:
        stream.write(script)
    result = subprocess.run(
        [tool, binary, "--raw", "aarch64", ENTRY, ENTRY, "--project", project,
         "--script", script_path],
        capture_output=True, text=True, env=env)
    if result.returncode != 0:
        fail(f"tool exited {result.returncode}", ("stdout", result.stdout), ("stderr", result.stderr))
    return result.stdout


def main():
    if len(sys.argv) != 2:
        print("usage: invalidation_headless_test.py <mint_headless>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    before_script = f"decompile {ENTRY}\nir {ENTRY}\n"
    after_script = before_script + f"edit {ENTRY} patch {PATCH}\n" + before_script
    with tempfile.TemporaryDirectory(prefix="mint-invalidation-") as directory:
        binary = fixture(directory)
        before = run(tool, binary, os.path.join(directory, "before.mint"), before_script)
        enabled = run(tool, binary, os.path.join(directory, "enabled.mint"), after_script)
        disabled = run(tool, binary, os.path.join(directory, "disabled.mint"), after_script,
                       disabled=True)
        if len(before) == 0:
            fail("the baseline printed nothing")
        if not enabled.startswith(before):
            fail("the enabled run does not start from the baseline text",
                 ("baseline", before), ("enabled", enabled))
        if enabled[len(before):] == before:
            fail("the enabled run serves the pre-patch rendering after the patch",
                 ("enabled", enabled))
        if disabled != before + before:
            fail("the disabled run does not serve the stale rendering twice",
                 ("baseline", before), ("disabled", disabled))
        status = run(tool, binary, os.path.join(directory, "status.mint"),
                     f"decompile {ENTRY}\nir {ENTRY}\nedit {ENTRY} patch {PATCH}\nderived-status\n")
        stale = run(tool, binary, os.path.join(directory, "stale.mint"),
                    f"decompile {ENTRY}\nir {ENTRY}\nedit {ENTRY} patch {PATCH}\nderived-status\n",
                    disabled=True)
        if "pseudo-c STALE by code-patch" not in status or "ir STALE by code-patch" not in status:
            fail("the enabled status does not name the invalidated artifacts and the row",
                 ("status", status))
        # `cfg STALE by import` is the attach/import entry point, which is not
        # table-driven: with the table off only the edit rows may go quiet.
        if "STALE by code-patch" in stale:
            fail("the disabled status still claims the patch invalidated an artifact", ("status", stale))
        if "invalidation=disabled" not in stale:
            fail("the disabled status does not say the table is off", ("status", stale))
    print("invalidation headless: enabled rebuild differs, disabled run serves stale text, status names the row")


if __name__ == "__main__":
    main()
