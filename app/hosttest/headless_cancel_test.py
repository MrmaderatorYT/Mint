"""Interrupt Mint's initial project transaction at deterministic host test hooks."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def check(tool, source, point):
    with tempfile.TemporaryDirectory(prefix="mint-cancel-") as directory:
        project = Path(directory) / "program.mint"
        args = [tool, source, "--project", project, "summary"]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              env=dict(os.environ, MINT_TEST_STOP_AT=point)) as child:
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    pid, status = os.waitpid(child.pid, os.WUNTRACED | os.WNOHANG)
                    if pid:
                        if not os.WIFSTOPPED(status):
                            child.returncode = os.waitstatus_to_exitcode(status)
                            raise AssertionError(f"{point}: worker exited before checkpoint")
                        break
                    time.sleep(0.01)
                else:
                    raise AssertionError(f"{point}: checkpoint not reached")
                start = time.monotonic()
                child.send_signal(signal.SIGINT)
                child.send_signal(signal.SIGCONT)
                out, err = child.communicate(timeout=5)
                elapsed = time.monotonic() - start
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        if child.returncode != 130 or "cancel" not in err.lower() or out or elapsed > 5:
            raise AssertionError(f"{point}: exit {child.returncode}, {elapsed}s, {out!r}, {err!r}")
        if project.exists() != (point == "after-rename") or list(Path(directory).glob("*.tmp.*")):
            raise AssertionError(f"{point}: unexpected files after stop")
        retry = subprocess.run(args, capture_output=True, text=True, timeout=10, check=True)
        if "mode=full" not in retry.stdout or not project.is_file():
            raise AssertionError(f"{point}: fresh open failed")
        print(f"{point}: cancelled with exit 130, clean retry")


if __name__ == "__main__":
    for stage in ("write", "before-rename", "after-rename"):
        check(sys.argv[1], sys.argv[2], stage)
