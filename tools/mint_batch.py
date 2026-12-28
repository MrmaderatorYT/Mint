#!/usr/bin/env python3
"""Run independent, read-only Mint analyses with bounded concurrency."""
import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import re
from pathlib import Path
import selectors
import signal
import subprocess
import sqlite3
import sys
import threading
import time
import fcntl
from mint_batch_checkpoint import (Checkpoint, attempt_id, attempt_prefix, engine_snapshot,
                                   fingerprint, input_snapshot, unchanged)

READ_COMMANDS = ("json", "summary", "functions", "types", "types-c", "prototypes", "signatures", "cxx", "dwarf")
ADDRESS_COMMANDS = ("listing", "decompile", "ir", "cfg", "refs", "provenance", "abi", "locals", "source")
DECOMPILE_USABLE = frozenset({"complete", "partial"})
DECOMPILE_FAILED = frozenset({"error", "unsupported", "budget-exhausted"})
DECOMPILE_STATUSES = DECOMPILE_USABLE | DECOMPILE_FAILED | {"cancelled"}
DECOMPILE_HEADER = re.compile(rb"/\* Decompilation status: ([a-z-]+) \*/\r?\n")
SUPERVISOR = Path(__file__).resolve().with_name("mint_batch_supervisor.py")
DEFAULT_MEMORY = 1024 ** 3 if sys.platform == "darwin" or sys.platform.startswith("linux") else None


def address(value):
    if len(value) > 128 or not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", value):
        raise argparse.ArgumentTypeError("address must be unsigned decimal or 0x-prefixed hexadecimal")
    number = int(value, 16 if value.lower().startswith("0x") else 10)
    if number > 0xffffffffffffffff:
        raise argparse.ArgumentTypeError("address exceeds 64 bits")
    return f"0x{number:x}"


def positive_int(value):
    number = int(value)
    if not 1 <= number <= 64:
        raise argparse.ArgumentTypeError("must be between 1 and 64")
    return number


def timeout_seconds(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be finite and greater than zero")
    return number


def collect_output(process, stdout, stderr, deadline, limit, cancelled, hashes):
    with process.stdout, process.stderr, selectors.DefaultSelector() as selector:
        remaining = {}
        for pipe, output, digest in ((process.stdout, stdout, hashes[0]), (process.stderr, stderr, hashes[1])):
            selector.register(pipe, selectors.EVENT_READ, (output, digest))
            remaining[pipe] = limit
        while True:
            if cancelled.is_set():
                return "cancelled"
            if process.poll() is not None and not selector.get_map():
                return "ok" if process.returncode == 0 else "failed"
            left = deadline - time.monotonic()
            if left <= 0:
                return "timeout"
            interval = min(0.1, left)
            if not selector.get_map():
                cancelled.wait(interval)
                continue
            # Continue enforcing the deadline while draining output after the
            # leader exits. An inherited pipe might stay open independently.
            for key, _ in selector.select(interval):
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                available = remaining[key.fileobj]
                output, digest = key.data
                output.write(data[:available])
                output.flush()
                digest.update(data[:available])
                if len(data) > available:
                    return "output_limit"
                remaining[key.fileobj] = available - len(data)


def run_tool(command, result, stdout, stderr, deadline, args, cancelled, hashes, cwd, environment):
    # The supervisor owns the tool's process group. Its stdin is a lifeline,
    # closed by cancellation, normal cleanup or the OS when this runner dies.
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb") as feedback:
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-S", str(SUPERVISOR), str(write_fd),
                 str(args.max_memory_bytes or 0), *command],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=cwd, env=environment, start_new_session=True, pass_fds=(write_fd,))
        finally:
            os.close(write_fd)
        with process:
            try:
                result["status"] = collect_output(process, stdout, stderr, deadline,
                                                  args.max_output_bytes, cancelled, hashes)
            finally:
                process.stdin.close()
        message = feedback.read(4096)
        if process.returncode or not message:
            raise OSError("batch supervisor failed")
        details = json.loads(message)
        result["exit_code"] = details["exit_code"]
        if result["status"] == "ok":
            if details.get("error") or result["exit_code"] != 0:
                result.update(details, status="failed")


def classify_decompilation(result, output):
    """Return whether a non-usable but complete diagnostic can be published."""
    with output.open("rb") as stream:
        match = DECOMPILE_HEADER.fullmatch(stream.readline(96))
        status = match[1].decode("ascii") if match and stream.read(1) else None
    if status not in DECOMPILE_STATUSES:
        if result["exit_code"] == 0:
            result.update(status="failed", error="missing or invalid decompilation report")
        return False

    result["analysis_status"] = status
    code = result["exit_code"]
    if status in DECOMPILE_USABLE and code == 0:
        return False
    # Older Mint executables exit zero even when the report declares failure.
    if status in DECOMPILE_FAILED and code in (0, 1):
        result["status"] = "failed"
        return True
    if status == "cancelled" and code == 130:
        result["status"] = "cancelled"
        return True
    result.update(status="failed", error=f"inconsistent decompilation status {status!r} and exit code {code}")
    return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="*", type=Path)
    parser.add_argument("--input-list", type=Path, help="UTF-8 file: one input path per line, relative to the list")
    parser.add_argument("--tool", required=True, type=Path, help="mint_headless executable")
    parser.add_argument("--output", required=True, type=Path, help="new output directory")
    parser.add_argument("--resume", action="store_true", help="resume an existing checkpoint and retry incomplete jobs")
    parser.add_argument("--jobs", type=positive_int, default=1)
    parser.add_argument("--timeout", type=timeout_seconds, default=300.0)
    parser.add_argument("--max-output-bytes", type=int, default=64 * 1024 * 1024, help="maximum bytes per output stream")
    parser.add_argument("--max-memory-bytes", type=int, default=DEFAULT_MEMORY,
                        help="monitored resident memory per tool on macOS/Linux (default 1 GiB)")
    parser.add_argument("--command", choices=READ_COMMANDS + ADDRESS_COMMANDS, default="json")
    parser.add_argument("--address", type=address, help="address for address-based commands (same for every input)")
    mapping = parser.add_mutually_exclusive_group()
    mapping.add_argument("--raw", nargs=3, metavar=("ARCH", "BASE", "ENTRY"))
    mapping.add_argument("--macho", metavar="ARCH")
    parser.add_argument("--raw-endian", choices=("little", "big"))
    args = parser.parse_args(argv)
    if (args.command in ADDRESS_COMMANDS) != (args.address is not None):
        parser.error("--address is required for address-based commands and invalid for other commands")
    if args.raw_endian and not args.raw:
        parser.error("--raw-endian requires --raw")
    if args.max_output_bytes < 1:
        parser.error("--max-output-bytes must be positive")
    if args.max_memory_bytes is not None:
        if DEFAULT_MEMORY is None:
            parser.error("--max-memory-bytes requires macOS or Linux")
        if not 1 <= args.max_memory_bytes <= sys.maxsize:
            parser.error("--max-memory-bytes must be a positive host-sized integer")
    if args.input_list:
        try:
            with args.input_list.open("rb") as stream:
                contents = stream.read(32 * 1024 * 1024 + 1)
            if len(contents) > 32 * 1024 * 1024:
                parser.error("input list exceeds 32 MiB")
            parent = args.input_list.resolve().parent
            args.inputs.extend(parent / line for line in contents.decode("utf-8").splitlines() if line)
        except (OSError, UnicodeError) as error:
            parser.error(f"cannot read input list: {error}")
    if not args.inputs:
        parser.error("at least one input or --input-list is required")
    tool = args.tool.resolve()
    if not tool.is_file() or not os.access(tool, os.X_OK):
        parser.error("--tool must be an executable file")
    if len(args.inputs) > 100000:
        parser.error("at most 100000 inputs are supported")
    try:
        inputs = [str(source.resolve()) for source in args.inputs]
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(f"cannot resolve input paths: {error}")
    config = dict(command=args.command, raw=args.raw, macho=args.macho,
                  timeout=args.timeout, max_output_bytes=args.max_output_bytes,
                  tool=str(tool))
    if args.max_memory_bytes != DEFAULT_MEMORY:
        config["max_memory_bytes"] = args.max_memory_bytes
    if args.raw_endian:
        config["raw_endian"] = args.raw_endian
    if args.address is not None:
        config["address"] = args.address
    try:
        engine = engine_snapshot(tool, Path(__file__).resolve())
        if args.resume:
            if not args.output.is_dir() or args.output.is_symlink():
                raise ValueError("resume requires an existing output directory")
        else:
            args.output.mkdir(parents=True, exist_ok=False)
        lock_path = args.output / '.batch.lock'
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        lock = os.fdopen(lock_fd, 'r+')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        checkpoint = Checkpoint(args.output, config, inputs, args.resume)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(f"cannot open batch checkpoint: {error}")
    # Bind reuse to the process inputs as well as the shipped engine. Store only
    # the combined hash in the checkpoint, never the environment values.
    environment = dict(os.environ)
    cwd = os.getcwd()
    engine_hash = fingerprint([config, args.max_memory_bytes, cwd, environment, engine])

    def engine_unchanged():
        return all(unchanged(path, snapshot, follow=True) for path, snapshot in engine.items())

    cancelled = threading.Event()
    previous_handlers = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[sig] = signal.signal(sig, lambda *_: cancelled.set())

    def analyze(item):
        index, source, snapshot = item
        result = dict(input=source, output=None, stderr=None, status="failed", exit_code=None)
        if args.command == "decompile":
            result["analysis_status"] = None
        if cancelled.is_set():
            result.update(status="cancelled", elapsed_seconds=0)
            return result, (None, None)
        if snapshot is None:
            result.update(elapsed_seconds=0, error="input unavailable, non-regular, or changed while hashing")
            return result, (None, None)
        if not unchanged(source, snapshot):
            result.update(elapsed_seconds=0, error="input changed while queued")
            return result, (None, None)
        if not engine_unchanged():
            result.update(elapsed_seconds=0, error="tool or engine changed during batch")
            return result, (None, None)
        identity = attempt_prefix(index, source) + attempt_id()
        output_name = identity + (".json" if args.command == "json" else ".txt")
        error_name = identity + ".stderr.txt"
        result.update(input=source, output=output_name, stderr=error_name, status="cancelled")
        command = [str(tool), source]
        if args.raw:
            command += ["--raw", *args.raw]
        if args.macho:
            command += ["--macho", args.macho]
        if args.raw_endian:
            command += ["--raw-endian", args.raw_endian]
        command.append(args.command)
        if args.address is not None:
            command.append(args.address)
        start = time.monotonic()
        temporary = args.output / (output_name + ".partial")
        hashes = (hashlib.sha256(), hashlib.sha256())
        try:
            # Stream directly to disk; large JSON never accumulates in Python.
            with temporary.open("xb") as stdout, (args.output / error_name).open("xb") as stderr:
                run_tool(command, result, stdout, stderr, start + args.timeout, args, cancelled,
                         hashes, cwd, environment)
            diagnostic = (args.command == "decompile"
                          and result["status"] in ("ok", "failed")
                          and not result.get("error")
                          and result["exit_code"] >= 0 and classify_decompilation(result, temporary))
            if (result["status"] == "ok" or diagnostic) and snapshot != input_snapshot(source):
                result.update(status="failed", error="input changed during analysis")
                if args.command == "decompile":
                    result["analysis_status"] = None
                diagnostic = False
            if diagnostic:
                result["output"] = identity + ".diagnostic.txt"
            if result["status"] == "ok" or diagnostic:
                temporary.replace(args.output / result["output"])
            else:
                # Failed/truncated output must never look like a complete JSON.
                result["output"] = temporary.name
        except OSError as error:
            result.update(status="failed", error=str(error), output=temporary.name)
        result["elapsed_seconds"] = round(time.monotonic() - start, 6)
        return result, tuple(h.hexdigest() for h in hashes)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
            # Keep only jobs futures live even for a very large input list.
            results = [None] * len(args.inputs)
            input_hashes = [None] * len(inputs)
            snapshots = [None] * len(inputs)
            reused = set()
            todo = []
            for index, source in enumerate(inputs):
                snapshot = input_snapshot(source) if not cancelled.is_set() else None
                snapshots[index] = snapshot
                input_hashes[index] = fingerprint(snapshot) if snapshot else None
                old = checkpoint.reusable(index, source, input_hashes[index], engine_hash) if args.resume else None
                if old is not None:
                    reused.add(index)
                    results[index] = old
                else:
                    todo.append((index, source, snapshot))
            remaining = iter(todo)
            pending = {}
            for item in remaining:
                pending[executor.submit(analyze, item)] = item[0]
                if len(pending) == args.jobs:
                    break
            while pending:
                done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                for future in done:
                    index = pending.pop(future)
                    result, hashes = future.result()
                    results[index] = result
                    checkpoint.save(index, input_hashes[index], engine_hash, result, hashes)
                    item = next(remaining, None)
                    if item is not None:
                        pending[executor.submit(analyze, item)] = item[0]
        # Earlier jobs (including reused successes) can go stale while later
        # jobs run. Never relabel a changed file with a fresh hash at publish.
        stable_engine = engine_unchanged()
        for index, result in enumerate(results):
            if result["status"] != "ok" and not (result["output"] or "").endswith(".diagnostic.txt"):
                continue
            if not stable_engine:
                reason = "tool or engine changed during batch"
            elif not unchanged(inputs[index], snapshots[index]):
                reason = "input changed during batch"
            elif not checkpoint.artifacts_unchanged(index):
                reason = "artifact changed during batch"
            else:
                continue
            # Previous reports may still reference reused files. Only quarantine
            # artifacts created by this invocation.
            if index not in reused:
                try:
                    (args.output / result["output"]).rename(args.output / (result["output"] + ".partial"))
                except FileNotFoundError:
                    pass
            result.update(status="failed", error=reason, output=None, stderr=None)
            if args.command == "decompile":
                result["analysis_status"] = None
            checkpoint.save(index, input_hashes[index], engine_hash, result)
        report = dict(schema_version=1, command=args.command, jobs=args.jobs,
                      timeout_seconds=args.timeout, max_memory_bytes=args.max_memory_bytes, results=results)
        if args.address is not None:
            report["address"] = args.address
        temporary_report = args.output / "report.json.partial"
        temporary_report.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
        temporary_report.replace(args.output / "report.json")
    finally:
        checkpoint.close()
        lock.close()
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
    print(str(args.output / "report.json"))
    return 130 if cancelled.is_set() else int(any(item["status"] != "ok" for item in results))


if __name__ == "__main__":
    sys.exit(main())
