#!/usr/bin/env python3
"""Wiring and feedback tests for the SEC-02 fuzz targets.

Not a coverage snapshot: each test states a property the harness must keep.

  limits      every target declares a seed, a time budget, an RSS limit, a
              timeout, a max input length and a non-empty seed corpus, and the
              build really instantiates it
  determinism regenerating the seeds is byte identical, so a committed corpus
              matches the generator that explains it
  feedback    the seed corpus reaches strictly more coverage than one byte of
              garbage, so coverage feedback is wired and the seeds are useful
  garbage     garbage input exits cleanly on every target
  triage      a sanitizer report is not counted as success, and an invariant
              abort is classified separately

Usage: wiring_test.py --build <fuzz build dir>
"""

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import driver  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
LIMIT_KEYS = ("seed", "max_total_time", "rss_limit_mb", "timeout", "max_len")
BUILD = None


def digests(root=None):
    root = root or driver.SEEDS
    result = {}
    for base, _, files in os.walk(root):
        for name in files:
            path = os.path.join(base, name)
            with open(path, "rb") as handle:
                result[os.path.relpath(path, root)] = hashlib.sha256(handle.read()).hexdigest()
    return result


def coverage(name, corpus):
    stats, output, failed = driver.run_target(BUILD, name, runs=len(driver.seed_files(name)) or 1, corpus=corpus)
    if failed:
        raise AssertionError(f"{name} failed on {corpus}:\n{output[-2000:]}")
    return stats.get("coverage", 0)


class Wiring(unittest.TestCase):
    def test_limits_declared(self):
        cmake = open(os.path.join(HERE, "..", "CMakeLists.txt")).read()
        seeds = [spec["seed"] for spec in driver.TARGETS.values()]
        self.assertEqual(len(seeds), len(set(seeds)), "each target needs its own deterministic seed")
        for name, spec in driver.TARGETS.items():
            for key in LIMIT_KEYS:
                self.assertIsInstance(spec[key], int, f"{name} declares {key}")
                self.assertGreater(spec[key], 0, f"{name} {key} is positive")
            self.assertTrue(spec["max_len"] >= 1024, f"{name} max_len leaves room for a header")
            self.assertIn(f"mint_fuzz_target({spec['binary']}", cmake, f"{name} is built")
            self.assertTrue(os.path.exists(driver.binary_path(BUILD, name)), f"{name} binary exists")
            self.assertTrue(driver.seed_files(name), f"{name} has a seed corpus")
            for seed in driver.seed_files(name):
                self.assertLessEqual(os.path.getsize(seed), spec["max_len"], f"{seed} fits max_len")

    def test_seeds_are_deterministic(self):
        before = digests()
        regressions = digests(driver.REGRESSION)
        completed = subprocess.run([sys.executable, os.path.join(HERE, "make_seeds.py")],
                                   capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(digests(), before, "make_seeds.py reproduces the committed corpus")
        self.assertEqual(digests(driver.REGRESSION), regressions, "regeneration never drops a kept regression input")

    def test_garbage_does_not_crash(self):
        with tempfile.TemporaryDirectory() as garbage:
            path = os.path.join(garbage, "garbage")
            with open(path, "wb") as handle:
                handle.write(b"\xff\x00\x9e" * 64)
            for name in driver.TARGETS:
                with self.subTest(target=name):
                    stats, output, failed = driver.run_target(BUILD, name, runs=8, corpus=path)
                    self.assertFalse(failed, output[-2000:])
                    self.assertEqual(stats["result"], "ok")

    def test_feedback_beats_garbage(self):
        with tempfile.TemporaryDirectory() as garbage:
            path = os.path.join(garbage, "garbage")
            with open(path, "wb") as handle:
                handle.write(b"\xff")
            for name in driver.TARGETS:
                with self.subTest(target=name):
                    seeds = driver.working_corpus(BUILD, name)
                    self.assertGreater(coverage(name, seeds), coverage(name, path),
                                       f"{name} seeds reach code that garbage does not")

    def test_regression_set_is_live(self):
        files = [path for name in driver.TARGETS for path in driver.regression_files(name)]
        self.assertTrue(files, "the regression replay has inputs to replay")
        self.assertEqual(subprocess.run([sys.executable, os.path.join(HERE, "driver.py"), "regress",
                                         "--build", BUILD], capture_output=True).returncode, 0,
                         "every regression input still replays clean")
        before = digests()
        subprocess.run([sys.executable, os.path.join(HERE, "make_seeds.py")], capture_output=True)
        self.assertEqual(digests(), before, "regeneration prunes growth but keeps the seeds")

    def test_verdict_classification(self):
        self.assertEqual(driver.verdict("container", 0, "Done 10 runs"), "ok")
        self.assertEqual(driver.verdict("container", 1, "==1==ERROR: AddressSanitizer: heap-buffer-overflow"), "crash")
        self.assertEqual(driver.verdict("stateful", 0, "FUZZ CHECK FAILED: undo is durable"), "invariant")
        self.assertEqual(driver.verdict("container", 70, ""), "timeout")
        self.assertEqual(driver.verdict("container", 71, ""), "out-of-memory")

    def test_missing_binary_is_reported(self):
        with tempfile.TemporaryDirectory() as empty:
            with self.assertRaises(SystemExit) as raised:
                driver.binary_path(empty, "container")
            self.assertIn("mint_container_fuzz", str(raised.exception))


def main():
    global BUILD
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    arguments = parser.parse_args()
    BUILD = arguments.build
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Wiring)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
