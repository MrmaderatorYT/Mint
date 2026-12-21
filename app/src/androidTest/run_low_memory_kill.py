#!/usr/bin/env python3
"""STATE-03 device journey: a real Android low-memory kill of Mint with saved edits.

Emulator only. The run stresses memory until lmkd kills cached apps, so it
refuses a device whose ro.kernel.qemu is not 1. Select the emulator with
ANDROID_SERIAL; nothing runs without it.

Journey, all through the installed debug build:

1. Seed a raw AArch64 saved project in Mint's private storage (run-as).
2. Launch Mint from the launcher intent, tap "Continue", confirm a comment in
   the address dialog and wait for the listing and Pseudo-C to show it. The
   project file must contain it before anything is killed.
3. Open the same Comment dialog again, replace the text and leave it
   unconfirmed. Press Home, open Settings, press Home: Mint becomes a
   background process (previous or cached; the summary records its adj).
4. Run mint_memory_pressure (lowmemory/mint_memory_pressure.c) from adb shell.
   It grows incompressible memory until the Mint pid disappears. lmkd chooses
   the victims. Nothing here kills Mint.
5. Require lmkd's "Kill 'com.ccs.mint' (<pid>)" line and an ApplicationExitInfo
   record with reason LOW_MEMORY for that exact pid.
6. Cold start through the same launcher intent. Android restores the
   workspace task in a new process. Require the project title, the selected
   Pseudo-C pane and the confirmed comment, with no dialog and no unconfirmed
   text.
7. Unless --no-instrumented-verify, run LowMemoryKillDeviceTest#
   verifyAfterLowMemoryKill. It checks the exit reasons through
   ActivityManager, the recovery policy line, that undo does not cross
   processes, and equivalence with a clean full analysis.

Evidence goes to --evidence (repository-relative paths are fine). Every
change to Mint's storage is undone at the end.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

PACKAGE = "com.ccs.mint"
WELCOME = f"{PACKAGE}/.ui.WelcomeActivity"
RUNNER = "com.ccs.mint.test/androidx.test.runner.AndroidJUnitRunner"
VERIFY_TEST = "com.ccs.mint.ui.LowMemoryKillDeviceTest#verifyAfterLowMemoryKill"
HELPER_REMOTE = "/data/local/tmp/mint_memory_pressure"
UI_DUMP = "/data/local/tmp/mint-low-memory-ui.xml"
SOURCE = bytes([0xE0, 0x00, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6])  # mov x0, #7; ret
PROJECT_NAME = "Low-memory fixture"
SUFFIX = "-raw-aarch64-1000-1000"
PANE_DISASM = 1
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


class JourneyFailure(Exception):
    pass


class Device:
    def __init__(self, serial: str):
        self.serial = serial

    def adb(self, *args: str, data: bytes | None = None, check: bool = True,
            timeout: float = 120) -> str:
        command = ["adb", "-s", self.serial, *args]
        result = subprocess.run(command, input=data, capture_output=True, timeout=timeout)
        out = result.stdout.decode("utf-8", "replace")
        if check and result.returncode != 0:
            raise JourneyFailure(f"{' '.join(command)} failed ({result.returncode}): "
                                 f"{out}{result.stderr.decode('utf-8', 'replace')}")
        return out

    def shell(self, command: str, check: bool = True, timeout: float = 120) -> str:
        return self.adb("shell", command, check=check, timeout=timeout)

    def run_as(self, command: str, check: bool = True) -> str:
        return self.shell(f"run-as {PACKAGE} sh -c {shlex.quote('umask 077; ' + command)}", check=check)

    def run_as_read(self, path: str) -> bytes | None:
        probe = self.run_as(f"test -f {shlex.quote(path)} && echo present || echo absent").strip()
        if probe != "present":
            return None
        result = subprocess.run(["adb", "-s", self.serial, "exec-out",
                                 f"run-as {PACKAGE} cat {shlex.quote(path)}"],
                                capture_output=True, timeout=60)
        if result.returncode != 0:
            raise JourneyFailure(f"cannot read {path}: {result.stderr!r}")
        return result.stdout

    def run_as_write(self, path: str, data: bytes) -> None:
        command = f"run-as {PACKAGE} sh -c {shlex.quote('umask 077; cat > ' + shlex.quote(path))}"
        self.adb("exec-in", command, data=data)
        # exec-in can return before the remote cat has flushed; read back until it has.
        deadline = time.monotonic() + 10
        while self.run_as_read(path) != data:
            if time.monotonic() >= deadline:
                raise JourneyFailure(f"write to {path} did not persist")
            time.sleep(0.2)

    def pids(self) -> list[int]:
        out = self.shell(f"pidof {PACKAGE}", check=False).split()
        return [int(value) for value in out if value.isdigit()]

    def oom_adj(self, pid: int) -> str:
        return self.shell(f"cat /proc/{pid}/oom_score_adj", check=False).strip()


# --- UI automation -----------------------------------------------------------

class Node:
    def __init__(self, element: ET.Element):
        self.text = element.get("text") or ""
        self.desc = element.get("content-desc") or ""
        self.rid = element.get("resource-id") or ""
        self.cls = element.get("class") or ""
        self.selected = element.get("selected") == "true"
        numbers = [int(v) for v in re.findall(r"-?\d+", element.get("bounds") or "")]
        self.bounds = tuple(numbers) if len(numbers) == 4 else (0, 0, 0, 0)

    @property
    def center(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return (x1 + x2) // 2, (y1 + y2) // 2

    def describe(self) -> str:
        return (f"{self.cls.rsplit('.', 1)[-1]} id={self.rid or '-'} desc={self.desc!r} "
                f"selected={self.selected} text={self.text!r}")


class Ui:
    def __init__(self, device: Device):
        self.device = device

    def dump(self) -> list[Node]:
        for _ in range(8):
            out = self.device.shell(f"uiautomator dump {UI_DUMP}", check=False)
            if "dumped to" in out:
                raw = subprocess.run(["adb", "-s", self.device.serial, "exec-out", "cat", UI_DUMP],
                                     capture_output=True, timeout=60).stdout
                try:
                    return [Node(element) for element in ET.fromstring(raw).iter("node")]
                except ET.ParseError:
                    pass
            time.sleep(0.5)
        raise JourneyFailure("uiautomator could not dump the window")

    def wait(self, what: str, predicate, timeout: float = 30.0) -> list[Node]:
        deadline = time.monotonic() + timeout
        last: list[Node] = []
        while time.monotonic() < deadline:
            last = self.dump()
            if predicate(last):
                return last
            time.sleep(0.4)
        shown = "\n".join("  " + node.describe() for node in last if node.text or node.desc)
        raise JourneyFailure(f"timed out waiting for {what}; screen:\n{shown}")

    @staticmethod
    def find(nodes: list[Node], **conditions) -> Node | None:
        for node in nodes:
            if all(test(getattr(node, key)) if callable(test) else getattr(node, key) == test
                   for key, test in conditions.items()):
                return node
        return None

    def tap(self, node: Node) -> None:
        x, y = node.center
        self.device.shell(f"input tap {x} {y}")

    def long_press(self, node: Node) -> None:
        x, y = node.center
        self.device.shell(f"input swipe {x} {y} {x} {y} 1200")

    def replace_text(self, field: Node, text: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_]+", text):
            raise JourneyFailure("adb input text needs a plain token")
        self.tap(field)
        self.device.shell("input keyevent KEYCODE_MOVE_END")
        self.device.shell("input keyevent " + " ".join(["KEYCODE_DEL"] * (len(field.text) + 8)))
        self.device.shell(f"input text {text}")


EVIDENCE_FILES = ("summary.txt", "lmkd-kills.txt", "exit-info.txt", "process-lifecycle.txt",
                  "ui-after-cold-start.txt", "instrumented-verify.txt", "failure-logcat.txt")


def exit_reason(device: Device, pid: int, wait: float = 0.0) -> str | None:
    """The ApplicationExitInfo reason Android recorded for one pid, as dumpsys prints it."""
    deadline = time.monotonic() + wait
    while True:
        dump = device.shell(f"dumpsys activity exit-info {PACKAGE}")
        record = re.search(rf"\bpid={pid} .*?\n\s+process={re.escape(PACKAGE)} (reason=\d+ \([\w ]+\))",
                           dump)
        if record is not None or time.monotonic() >= deadline:
            return record.group(1) if record else None
        time.sleep(0.5)


def listing_row(nodes: list[Node]) -> Node | None:
    return Ui.find(nodes, rid=f"{PACKAGE}:id/line", text=lambda t: t.startswith("00001000 "))


def tab(nodes: list[Node], name: str) -> Node | None:
    return Ui.find(nodes, desc=name, cls="android.widget.LinearLayout")


def pseudo_c(nodes: list[Node]) -> Node | None:
    return Ui.find(nodes, rid=f"{PACKAGE}:id/text")


def dialog_field(nodes: list[Node]) -> Node | None:
    return Ui.find(nodes, cls="android.widget.EditText")


def open_comment_dialog(ui: Ui, nodes: list[Node], expected_initial: str, via_actions: bool) -> Node:
    if via_actions:
        ui.tap(Ui.find(nodes, rid=f"{PACKAGE}:id/project_actions"))
        nodes = ui.wait("the Edit group", lambda n: Ui.find(n, desc="Edit") is not None)
        ui.tap(Ui.find(nodes, desc="Edit"))
        nodes = ui.wait("Edit current address",
                        lambda n: Ui.find(n, text="Edit current address") is not None)
        ui.tap(Ui.find(nodes, text="Edit current address"))
    else:
        ui.long_press(listing_row(nodes))
    nodes = ui.wait("the 0x1000 address dialog",
                    lambda n: Ui.find(n, rid=f"{PACKAGE}:id/alertTitle", text="0x1000") is not None
                    and Ui.find(n, rid="android:id/text1", text="Comment") is not None)
    ui.tap(Ui.find(nodes, rid="android:id/text1", text="Comment"))
    nodes = ui.wait("the Comment field",
                    lambda n: Ui.find(n, rid=f"{PACKAGE}:id/alertTitle", text="Comment") is not None
                    and dialog_field(n) is not None)
    field = dialog_field(nodes)
    shown = "" if field.text == "Empty value removes the override" else field.text
    if shown != expected_initial:
        raise JourneyFailure(f"Comment dialog opened with {field.text!r}, expected {expected_initial!r}")
    return field


# --- shared preferences ------------------------------------------------------

def preference_xml(entries: list[tuple[str, str, object]]) -> bytes:
    lines = ["<?xml version='1.0' encoding='utf-8' standalone='yes' ?>", "<map>"]
    for kind, name, value in entries:
        if kind == "string":
            lines.append(f'    <string name="{escape(name)}">{escape(str(value))}</string>')
        else:
            lines.append(f'    <{kind} name="{escape(name)}" value="{value}" />')
    lines.append("</map>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def with_string(original: bytes | None, name: str, value: str) -> bytes:
    if original is None:
        return preference_xml([("string", name, value)])
    root = ET.fromstring(original)
    for child in list(root):
        if child.get("name") == name:
            root.remove(child)
    element = ET.SubElement(root, "string", {"name": name})
    element.text = value
    return b"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n" + ET.tostring(root)


# --- helper build ------------------------------------------------------------

def find_clang(device_abi: str) -> Path:
    triple = {"arm64-v8a": "aarch64-linux-android30-clang",
              "x86_64": "x86_64-linux-android30-clang"}.get(device_abi)
    if triple is None:
        raise JourneyFailure(f"unsupported emulator ABI {device_abi}")
    roots = [os.environ.get("ANDROID_NDK_HOME"), os.environ.get("ANDROID_NDK_ROOT")]
    versions = (REPO / "gradle" / "libs.versions.toml").read_text(encoding="utf-8")
    match = re.search(r'^ndk\s*=\s*"([^"]+)"', versions, re.M)
    for sdk in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                str(Path.home() / "Library/Android/sdk"), str(Path.home() / "Android/Sdk")):
        if sdk and match:
            roots.append(str(Path(sdk) / "ndk" / match.group(1)))
    for root in filter(None, roots):
        for prebuilt in sorted((Path(root) / "toolchains/llvm/prebuilt").glob("*")):
            clang = prebuilt / "bin" / triple
            if clang.exists():
                return clang
    raise JourneyFailure("no NDK clang found; set ANDROID_NDK_HOME")


# --- journey -----------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--max-mib", type=int, default=4096)
    parser.add_argument("--step-mib", type=int, default=32)
    parser.add_argument("--pressure-timeout", type=float, default=300.0)
    parser.add_argument("--no-instrumented-verify", action="store_true",
                        help="skip LowMemoryKillDeviceTest (for an installed test APK without it)")
    args = parser.parse_args()

    serial = os.environ.get("ANDROID_SERIAL")
    if not serial:
        print("ANDROID_SERIAL must name the emulator", file=sys.stderr)
        return 2
    evidence = args.evidence
    evidence.mkdir(parents=True, exist_ok=True)
    for name in EVIDENCE_FILES:
        (evidence / name).unlink(missing_ok=True)
    summary: list[str] = []

    def log(line: str) -> None:
        print(line, flush=True)
        summary.append(line)

    device = Device(serial)
    ui = Ui(device)
    work = Path(tempfile.mkdtemp(prefix="mint-low-memory-"))
    token = uuid.uuid4().hex
    project = f"lmk{token[:12]}{SUFFIX}"
    confirmed = f"lmk_saved_{token[:8]}"
    unconfirmed = f"lmk_unsaved_{token[:8]}"
    project_dir = f"files/projects/{project}"
    prefs = {"projects": "shared_prefs/projects.xml", "mint": "shared_prefs/mint.xml"}
    originals: dict[str, bytes | None] = {}
    seeded = False
    had_projects = True
    hog = None
    logcat = None
    logcat_path = work / "logcat.txt"
    result = 1

    try:
        if device.shell("getprop ro.kernel.qemu").strip() != "1":
            raise JourneyFailure(f"{serial} is not an emulator; this journey only runs on one")
        api = int(device.shell("getprop ro.build.version.sdk").strip())
        if api < 30:
            raise JourneyFailure("ApplicationExitInfo needs API 30")
        abi = device.shell("getprop ro.product.cpu.abi").strip()
        package_info = device.shell(f"dumpsys package {PACKAGE}")
        version = re.search(r"versionName=(.+)", package_info)
        updated = re.search(r"lastUpdateTime=(.+)", package_info)
        if version is None:
            raise JourneyFailure(f"{PACKAGE} is not installed")
        version_name = version.group(1).strip()
        apk = device.shell(f"pm path {PACKAGE}").strip().removeprefix("package:")
        apk_digest = device.shell(f"sha256sum {shlex.quote(apk)}", check=False).split()[:1]
        meminfo = device.shell("cat /proc/meminfo")
        log(f"date: {_dt.datetime.now().astimezone().isoformat(timespec='seconds')}")
        avd = (device.adb("emu", "avd", "name", check=False).split() or ["?"])[0]
        log(f"device: {serial} avd={avd} api={api} abi={abi}")
        log(f"fingerprint: {device.shell('getprop ro.build.fingerprint').strip()}")
        log("memory: " + " ".join(line.split(":")[0] + "=" + line.split(":")[1].strip()
                                  for line in meminfo.splitlines()
                                  if line.startswith(("MemTotal", "SwapTotal"))))
        log(f"app: {PACKAGE} versionName={version_name!r} lastUpdateTime="
            f"{updated.group(1).strip() if updated else '?'} base.apk sha256={apk_digest[0] if apk_digest else '?'}")
        log(f"project: {project} confirmed={confirmed} unconfirmed={unconfirmed}")

        # Memory pressure helper, built for this emulator.
        clang = find_clang(abi)
        helper = work / "mint_memory_pressure"
        subprocess.run([str(clang), "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(helper),
                        str(HERE / "lowmemory" / "mint_memory_pressure.c")], check=True)
        device.shell("pkill -f mint_memory_pressure", check=False)
        device.adb("push", str(helper), HELPER_REMOTE)
        device.shell(f"chmod 755 {HELPER_REMOTE}")

        # Seed a saved project. Nothing of Mint may run while its files change.
        device.shell(f"am force-stop {PACKAGE}")
        if device.run_as(f"test -e {project_dir} && echo exists || echo free").strip() != "free":
            raise JourneyFailure(f"{project_dir} already exists")
        for key, path in prefs.items():
            originals[key] = device.run_as_read(path)
        had_projects = device.run_as("test -d files/projects && echo yes || echo no").strip() == "yes"
        seeded = True
        device.run_as(f"mkdir -p {project_dir}")
        device.run_as_write(f"{project_dir}/input.bin", SOURCE)
        device.run_as_write(f"shared_prefs/project-{project}.xml", preference_xml([
            ("string", "name", PROJECT_NAME), ("string", "raw_arch", "aarch64"),
            ("long", "raw_base", 0x1000), ("long", "raw_entry", 0x1000),
            ("long", "selected", 0x1000), ("long", "listing", 0x1000), ("int", "pane", PANE_DISASM)]))
        data_dir = device.run_as("pwd").strip()
        device.run_as_write(prefs["projects"], with_string(originals["projects"], "last",
                                                           f"{data_dir}/{project_dir}/input.bin"))
        # The one-time beta notice would cover the workspace this journey operates.
        device.run_as_write(prefs["mint"], with_string(originals["mint"], "beta_notice_seen", version_name))

        device.shell("logcat -b all -c", check=False)
        logcat = subprocess.Popen(["adb", "-s", serial, "logcat", "-b", "main,system,events",
                                   "-v", "threadtime"], stdout=open(logcat_path, "wb"),
                                  stderr=subprocess.STDOUT)

        # Open the project through the launcher and confirm a comment.
        device.shell(f"am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n {WELCOME}")
        nodes = ui.wait("Continue on Welcome", lambda n: Ui.find(
            n, rid=f"{PACKAGE}:id/welcome_resume", text=f"Continue {PROJECT_NAME}") is not None)
        ui.tap(Ui.find(nodes, rid=f"{PACKAGE}:id/welcome_resume"))
        nodes = ui.wait("the workspace listing", lambda n: Ui.find(
            n, rid=f"{PACKAGE}:id/title", text=PROJECT_NAME) is not None and listing_row(n) is not None)
        pids = device.pids()
        if len(pids) != 1:
            raise JourneyFailure(f"expected one Mint process, found {pids}")
        killed_pid = pids[0]
        log(f"workspace process: pid={killed_pid}")

        field = open_comment_dialog(ui, nodes, "", via_actions=False)
        ui.replace_text(field, confirmed)
        nodes = ui.wait("the typed comment", lambda n: dialog_field(n) is not None
                        and dialog_field(n).text == confirmed)
        ui.tap(Ui.find(nodes, rid="android:id/button1", text="Save"))
        nodes = ui.wait("the saved comment in the listing", lambda n: listing_row(n) is not None
                        and listing_row(n).text.endswith(f"; {confirmed}"))
        program = device.run_as_read(f"{project_dir}/program.mint") or b""
        if confirmed.encode() not in program:
            raise JourneyFailure("the confirmed comment is not in the published project file")
        log(f"confirmed edit: listing shows {listing_row(nodes).text!r}; program.mint holds it "
            f"({len(program)} bytes)")

        ui.tap(tab(nodes, "Pseudo-C"))
        nodes = ui.wait("the comment in Pseudo-C", lambda n: pseudo_c(n) is not None
                        and f"User comment: {confirmed}" in pseudo_c(n).text
                        and tab(n, "Pseudo-C") is not None and tab(n, "Pseudo-C").selected)
        before = pseudo_c(nodes).text

        field = open_comment_dialog(ui, nodes, confirmed, via_actions=True)
        ui.replace_text(field, unconfirmed)
        ui.wait("the unconfirmed comment", lambda n: dialog_field(n) is not None
                and dialog_field(n).text == unconfirmed)
        log("unconfirmed edit: Comment dialog left open holding the replacement text")

        # Background Mint behind another app.
        device.shell("input keyevent KEYCODE_HOME")
        time.sleep(1)
        device.shell("am start -W -a android.settings.SETTINGS")
        time.sleep(2)
        device.shell("input keyevent KEYCODE_HOME")
        adj = ""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            adj = device.oom_adj(killed_pid)
            if adj.lstrip("-").isdigit() and int(adj) >= 900:
                break
            time.sleep(1)
        lru = [line.strip() for line in device.shell("dumpsys activity lru").splitlines()
               if f"{killed_pid}:{PACKAGE}" in line]
        log(f"backgrounded: pid={killed_pid} oom_score_adj={adj} lru={lru}")
        if killed_pid not in device.pids():
            raise JourneyFailure("Mint died before any memory pressure")

        # Memory pressure until lmkd takes Mint.
        hog_log = work / "pressure.txt"
        hog = subprocess.Popen(["adb", "-s", serial, "shell",
                                f"{HELPER_REMOTE} {args.step_mib} {args.max_mib} 250"],
                               stdout=open(hog_log, "wb"), stderr=subprocess.STDOUT)
        started = time.monotonic()
        hog_adj = ""
        while killed_pid in device.pids():
            if not hog_adj:
                hog_pid = device.shell("pidof mint_memory_pressure", check=False).split()
                if hog_pid:
                    hog_adj = device.shell(f"cat /proc/{hog_pid[0]}/oom_score_adj", check=False).strip()
            if hog.poll() is not None:
                raise JourneyFailure("the pressure helper exited before Mint was killed: "
                                     + hog_log.read_text(errors="replace"))
            if time.monotonic() - started > args.pressure_timeout:
                raise JourneyFailure("lmkd did not kill Mint within the pressure timeout")
            time.sleep(0.5)
        elapsed = time.monotonic() - started
        held = [line for line in hog_log.read_text(errors="replace").splitlines() if line.startswith("held")]
        device.shell("pkill -TERM -f mint_memory_pressure", check=False)
        hog.wait(timeout=30)
        hog = None
        log(f"pressure: Mint pid {killed_pid} gone after {elapsed:.1f}s; helper oom_score_adj={hog_adj} "
            f"at {held[-1] if held else 'held 0 MiB'}")
        time.sleep(3)

        # The kill must be lmkd's, recorded by Android as LOW_MEMORY.
        log_text = logcat_path.read_text(errors="replace")
        lmkd = [line for line in log_text.splitlines() if "lowmemorykiller" in line and "Kill '" in line]
        mint_kill = [line for line in lmkd if f"Kill '{PACKAGE}' ({killed_pid})" in line]
        (evidence / "lmkd-kills.txt").write_text("\n".join(lmkd) + "\n", encoding="utf-8")
        if not mint_kill:
            raise JourneyFailure(f"no lmkd kill line for pid {killed_pid}")
        log(f"lmkd: {len(lmkd)} kills during pressure; Mint: {mint_kill[0].split('lowmemorykiller: ', 1)[-1]}")
        reason = exit_reason(device, killed_pid, wait=10)
        log(f"exit-info: pid={killed_pid} {reason}")
        if reason != "reason=3 (LOW_MEMORY)":
            raise JourneyFailure(f"pid {killed_pid} did not exit for low memory: {reason}")

        # Cold start through the launcher; Android restores the workspace task.
        launch = device.shell(f"am start -W -a android.intent.action.MAIN "
                              f"-c android.intent.category.LAUNCHER -n {WELCOME}")
        log("cold start: " + "; ".join(line.strip() for line in launch.splitlines()
                                        if line.startswith(("Warning", "LaunchState", "Activity"))))
        nodes = ui.wait("the restored workspace", lambda n: Ui.find(
            n, rid=f"{PACKAGE}:id/title", text=PROJECT_NAME) is not None and pseudo_c(n) is not None
            and f"User comment: {confirmed}" in pseudo_c(n).text, timeout=60)
        restored = device.pids()
        if len(restored) != 1 or restored[0] == killed_pid:
            raise JourneyFailure(f"expected a new Mint process, found {restored}")
        restored_pid = restored[0]
        problems = []
        if not (tab(nodes, "Pseudo-C") and tab(nodes, "Pseudo-C").selected):
            problems.append("Pseudo-C is not the selected pane")
        if any(unconfirmed in node.text for node in nodes):
            problems.append("the unconfirmed text is on screen")
        if dialog_field(nodes) is not None or Ui.find(nodes, rid=f"{PACKAGE}:id/alertTitle") is not None:
            problems.append("a dialog was restored")
        if pseudo_c(nodes).text != before:
            problems.append("Pseudo-C differs from the text rendered before the kill")
        with open(evidence / "ui-after-cold-start.txt", "w", encoding="utf-8") as out:
            for node in nodes:
                if node.rid.endswith((":id/title", ":id/text", ":id/subtitle")) or (
                        node.desc and node.cls.endswith("LinearLayout")):
                    out.write(node.describe() + "\n")
        if problems:
            raise JourneyFailure("restored workspace: " + "; ".join(problems))
        log(f"restored: pid={restored_pid} title={PROJECT_NAME!r} pane=Pseudo-C, comment shown, "
            f"Pseudo-C identical to before the kill, no dialog, unconfirmed text absent")

        program = device.run_as_read(f"{project_dir}/program.mint") or b""
        leftovers = device.run_as(f"ls -a {project_dir}").split()
        temporaries = [name for name in leftovers if ".tmp." in name]
        if confirmed.encode() not in program or unconfirmed.encode() in program or temporaries:
            raise JourneyFailure(f"project after cold start: files={leftovers}")
        log(f"on disk: program.mint holds the confirmed comment only; files={sorted(leftovers)}")

        if args.no_instrumented_verify:
            log("instrumented verification: NOT RUN (--no-instrumented-verify)")
        else:
            output = device.shell(
                "am instrument -w -r -e mintLowMemoryPhase verify "
                f"-e mintLowMemoryToken {token} -e mintLowMemoryProject {project} "
                f"-e mintLowMemoryKilledPid {killed_pid} -e mintLowMemoryRestoredPid {restored_pid} "
                f"-e mintLowMemoryConfirmed {confirmed} -e mintLowMemoryUnconfirmed {unconfirmed} "
                f"-e class {VERIFY_TEST} {RUNNER}", check=False, timeout=600)
            (evidence / "instrumented-verify.txt").write_text(output, encoding="utf-8")
            status = re.search(r"INSTRUMENTATION_STATUS: mintLowMemory=(.*)", output)
            if status is None or "OK (1 test)" not in output:
                raise JourneyFailure("LowMemoryKillDeviceTest did not pass:\n" + output[-3000:])
            log(f"instrumented verification: {status.group(1).strip()}; OK (1 test)")

        # Negative control: a death that is not lmkd's must not classify as one.
        # The instrumentation above already replaced the restored process.
        device.shell(f"am force-stop {PACKAGE}")
        control = exit_reason(device, restored_pid, wait=10)
        if control is None or control == "reason=3 (LOW_MEMORY)":
            raise JourneyFailure(f"restored pid {restored_pid} exit classified as {control}")
        log(f"negative control: restored pid={restored_pid} {control} after its replacement, "
            f"not LOW_MEMORY")
        (evidence / "exit-info.txt").write_text(
            device.shell(f"dumpsys activity exit-info {PACKAGE}"), encoding="utf-8")

        lifecycle = [line for line in logcat_path.read_text(errors="replace").splitlines()
                     if PACKAGE in line and re.search(r"am_proc_start|am_proc_died|has died|Start proc|"
                                                      r"am_kill|lowmemorykiller", line)]
        (evidence / "process-lifecycle.txt").write_text("\n".join(lifecycle) + "\n", encoding="utf-8")
        log("result: PASSED" + ("" if not args.no_instrumented_verify
                                else " WITHOUT INSTRUMENTED VERIFICATION"))
        result = 0
    except (JourneyFailure, subprocess.SubprocessError, OSError, ValueError) as failure:
        log(f"result: FAILED: {failure}")
        if logcat_path.exists():
            shutil.copy(logcat_path, evidence / "failure-logcat.txt")
    finally:
        if hog is not None:
            device.shell("pkill -TERM -f mint_memory_pressure", check=False)
            hog.terminate()
        device.shell(f"rm -f {HELPER_REMOTE} {UI_DUMP}", check=False)
        if logcat is not None:
            logcat.terminate()
        if seeded:
            device.shell(f"am force-stop {PACKAGE}", check=False)
            device.run_as(f"rm -rf {project_dir} shared_prefs/project-{project}.xml", check=False)
            if not had_projects:
                device.run_as("rmdir files/projects", check=False)
            for key, path in prefs.items():
                if originals.get(key) is None:
                    device.run_as(f"rm -f {path}", check=False)
                else:
                    device.run_as_write(path, originals[key])
        (evidence / "summary.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return result


if __name__ == "__main__":
    sys.exit(main())
