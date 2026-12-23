"""Handlers in Mint's pseudo-C see the values of the call that threw (DBGDATA-05).

The pseudo-C marks an exception edge with a comment, because C has no statement for it. Here that comment
becomes a jump after the marked call, and the result runs beside the C++ source with a throw at every step.
"""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import semantic_differential_test as base

TOOL, COMPILER, CLANG, FIXTURE = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
KEEP = Path(sys.argv[5]) if len(sys.argv) > 5 else None
FUNCTIONS = ("staged", "forked", "looped", "mixed", "nested", "stacked", "cleaned", "rethrown", "typed")
# Without a frame pointer, a handler finds everything on the stack through the stack pointer it was given.
JOBS = [(arch, level) for arch in ("aarch64", "x86_64", "riscv64") for level in ("O0", "O1", "O2", "Os", "O2 -fomit-frame-pointer")]
# Everything the bodies call. Bionic and libc++abi declare the runtime functions like this.
TEN = "abcdefghij"
CALLEES = {"step": "int32_t(int32_t value)", "quiet": "int32_t(int32_t value)", "wide": f"int32_t({', '.join('int32_t ' + name for name in TEN)})", "__cxa_begin_catch": "uint64_t(uint64_t object)",
           "__cxa_end_catch": "void()", "__cxa_rethrow": "void()", "_Unwind_Resume": "void(uint64_t object)",
           "__clang_call_terminate": "void(uint64_t object)"}
CALL = re.compile(r"\(\w+\(\*\)\([^()]*\)\)(\w+)\)\(")
EDGE = re.compile(r"/\* may unwind to (block_\d+) ")
RUNTIME = """
uint64_t op_exception_object(void); uint64_t op_exception_selector(void); uint64_t op_undefined();
extern int unwound; void leave(uint64_t);
uint64_t rec_begin_catch(uint64_t); void rec_end_catch(void); void rec_rethrow(void); void rec_resume(uint64_t);
void rec_terminate(uint64_t);
int32_t rec_step(int32_t); int32_t rec_quiet(int32_t);
int32_t rec_wide(int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t);
"""
HARNESS = """
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>
#define EXPORT extern "C" __attribute__((noinline))
RENAMES
#define step orig_step
#define quiet orig_quiet
#define wide orig_wide
SOURCE
#undef step
#undef quiet
#undef wide
UNNAMES
static std::vector<long> events; static int countdown; static int selector;
static int thrown[4]; extern "C" { int unwound; }
static int reply(int value) { return static_cast<int>(static_cast<unsigned>(value) * 31u + 7u); }
extern "C" int orig_step(int value) { events.push_back(value); if (--countdown == 0) throw 9; return reply(value); }
extern "C" int orig_quiet(int value) noexcept { events.push_back(value + (1L << 40)); return reply(value ^ 3); }
extern "C" int32_t rec_quiet(int32_t value) { return orig_quiet(value); }
extern "C" int32_t rec_step(int32_t value) {
  events.push_back(value); if (--countdown == 0) { unwound = 1; thrown[0] = 9; return 0x5bad5bad; } return reply(value); }
static int mix(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
  unsigned sum = 0; for (int v : {a, b, c, d, e, f, g, h, i, j}) sum = sum * 33u + static_cast<unsigned>(v); return static_cast<int>(sum); }
extern "C" int orig_wide(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) { return orig_step(mix(a, b, c, d, e, f, g, h, i, j)); }
extern "C" int32_t rec_wide(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f, int32_t g, int32_t h, int32_t i, int32_t j) {
  return rec_step(mix(a, b, c, d, e, f, g, h, i, j)); }
static void same_object(uint64_t object) { if (object != reinterpret_cast<uint64_t>(thrown)) { events.push_back(-77); } }
extern "C" uint64_t op_exception_object() { return reinterpret_cast<uint64_t>(thrown); }
extern "C" uint64_t op_exception_selector() { return selector; }
extern "C" uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }
extern "C" uint64_t rec_begin_catch(uint64_t object) { same_object(object); return reinterpret_cast<uint64_t>(thrown); }
extern "C" void rec_end_catch() {}
extern "C" void rec_rethrow() { unwound = 1; }
extern "C" void rec_resume(uint64_t object) { same_object(object); unwound = 1; }
extern "C" void rec_terminate(uint64_t) { std::puts("reached a terminate handler"); std::exit(3); }
DECLARATIONS
template <class A, class B> static bool same(A original, B recovered, bool report, const char* name) {
  static const int values[] = {0, 1, 2, 3, 5, 6, 7, 100, -4, 0x7fffffff};
  for (int n : values) for (int m : values) for (int k = 0; k < 16; ++k) {
    long x = 0, y = 0; bool left = false, right = false;
    events.clear(); countdown = k; try { x = original(n, m); } catch (int) { left = true; }
    const auto expected = events;
    events.clear(); countdown = k; unwound = 0; y = static_cast<int32_t>(recovered(n, m)); right = unwound != 0;
    if (left == right && (left || x == y) && events == expected) continue;
    if (report) { std::printf("MISMATCH %s(%d, %d) throw %d: %ld/%d, got %ld/%d; events", name, n, m, k, x, left, y, right);
      for (long e : expected) std::printf(" %ld", e); std::printf(" |"); for (long e : events) std::printf(" %ld", e); std::printf("\\n"); }
    return false; }
  return true;
}
int main() {
  bool good = true;
CHECKS
  return good ? 0 : 1; }
"""


def executable(text):
    """The report with its exception edges as jumps, and a return where an exception leaves the function."""
    lines, edge = [], None
    for line in text.splitlines():
        marked = EDGE.search(line)
        if marked:
            edge = marked.group(1)
        call = CALL.search(line)
        if call and not line.lstrip().startswith("/*"):
            line += f" if (unwound) {{ unwound = 0; goto {edge}; }}" if edge else " if (unwound) return 0;"
            edge = None
        lines.append(line)
    if edge:
        raise RuntimeError(f"an exception edge without a call:\n{text}")
    return "\n".join(lines) + "\n"


def one(job, directory):
    arch, level = job
    stem = f"{arch}-{level}".replace(" ", "")
    binary = directory / f"{stem}.so"
    api = 35 if arch == "riscv64" else 28
    base.run(CLANG, f"--target={arch}-linux-android{api}", *f"-{level}".split(), "-x", "c++", "-std=c++17", "-fexceptions", "-fcxx-exceptions", "-fPIC", "-shared",
             "-nostdlib", "-fuse-ld=lld", "-Wl,--unresolved-symbols=ignore-all", FIXTURE, "-o", binary)
    entries = dict(line.split("\t")[1::-1] for line in base.run(TOOL, binary, "functions").splitlines() if line.startswith("0x"))
    script = [f"edit {at} prototype {CALLEES[name.removesuffix('_plt').removesuffix('@plt')]}" for name, at in entries.items()
              if name.removesuffix("_plt").removesuffix("@plt") in CALLEES]
    script += [f"edit {entries[name]} prototype int32_t(int32_t a, int32_t b)" for name in FUNCTIONS]
    script += [f"decompile {entries[name]}" for name in FUNCTIONS]
    (directory / f"{stem}.mint").unlink(missing_ok=True)
    commands = directory / f"{stem}.txt"
    commands.write_text("\n".join(script) + "\n", encoding="utf-8")
    output = base.run(TOOL, binary, "--project", directory / f"{stem}.mint", "--script", commands)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    if len(reports) != len(FUNCTIONS):
        raise RuntimeError(f"{stem}: {len(reports)} reports")
    objects = []
    for name, report in zip(FUNCTIONS, reports):
        text = re.sub(r"(?m)^    (uint64_t|uintptr_t) (in_r?sp);$",
                      r"    _Alignas(16) uint64_t entry_stack[512] = {0};\n    \1 \2 = (\1)(uintptr_t)&entry_stack[384];", executable(report))
        source = directory / f"{stem}-{name}.c"
        renames = {name: f"rec_{name}", "step": "rec_step", "quiet": "rec_quiet", "wide": "rec_wide", "__cxa_begin_catch": "rec_begin_catch", "__cxa_end_catch": "rec_end_catch",
                   "__cxa_rethrow": "rec_rethrow", "_Unwind_Resume": "rec_resume", "__clang_call_terminate": "rec_terminate"}
        source.write_text(base.PRELUDE + "".join(f"#define {a} {b}\n#define {a}_plt {b}\n" for a, b in renames.items()) + RUNTIME + text, encoding="utf-8")
        objects.append(source.with_suffix(".o"))
        base.run(COMPILER, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", objects[-1])
    checks = "".join(f'  selector = 1; if (!same(orig_{n}, rec_{n}, false, "{n}")) {{ selector = 2; good = same(orig_{n}, rec_{n}, true, "{n}") && good; }}\n'
                     for n in FUNCTIONS)
    harness = directory / f"{stem}-main.cpp"
    harness.write_text(HARNESS.replace("RENAMES", "".join(f"#define {n} orig_{n}\n" for n in FUNCTIONS)).replace("UNNAMES", "".join(f"#undef {n}\n" for n in FUNCTIONS))
                       .replace("SOURCE", FIXTURE.read_text(encoding="utf-8")).replace("DECLARATIONS", "".join(f'extern "C" int32_t rec_{n}(int32_t, int32_t);\n' for n in FUNCTIONS))
                       .replace("CHECKS", checks), encoding="utf-8")
    program = directory / f"{stem}.out"
    base.run(COMPILER, "-x", "c++", "-std=c++17", "-O1", "-w", "-c", harness, "-o", harness.with_suffix(".o"))
    base.run(COMPILER, harness.with_suffix(".o"), *objects, "-lc++", "-o", program)
    result = subprocess.run([program], capture_output=True, text=True, timeout=60)
    edges = sum(len(EDGE.findall(report)) for report in reports)
    return (stem, result.stdout.strip() or f"exit {result.returncode}", edges) if result.returncode else (stem, "", edges)


def attempt(job, directory):
    try:
        return one(job, directory)
    except RuntimeError as error:
        return "-".join(job), str(error), 0


def main():
    with tempfile.TemporaryDirectory(prefix="mint-unwind-") as temporary:
        directory = KEEP or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(lambda job: attempt(job, directory), JOBS))
    bad = [f"{stem}: {text}" for stem, text, _ in outcomes if text]
    print(f"{len(outcomes)} builds, {len(FUNCTIONS)} functions each, {sum(edges for *_, edges in outcomes)} exception edges, {len(bad)} builds differ from the source")
    print("\n".join(bad))
    return 1 if bad else 0


raise SystemExit(main())
