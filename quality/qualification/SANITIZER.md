# SCOPE-04 sanitizer report

Report: `AddressSanitizer: stack-buffer-overflow`, a one-byte READ, in
`std::__1::basic_string::clear()` reached from `mint::Session::beginOpen()`.

## Reproduction

```sh
cmake --build build/hosttest --target mint_headless      # binary compiled first
cmake --build build/hosttest --target mint_engine        # engine relinked after it
./build/hosttest/mint_headless \
  build/hosttest/corpus/scope04/scope-program-pe32plus-a64-release.exe json
```

The crash is not tied to the input: it is a stack frame of `main`
(`headless_main.cpp:136`) that ASan attributes the read to at offset 4039, while
the accessing code is `analysis_session.cpp:32`. It hits the first `json` call,
so every family fails with the same trace, and the verifier dies without a
diagnostic of its own.

Stack (first frames):

```
#0 basic_string::__is_long() const            string:1881
#1 basic_string::size() const                 string:1285
#2 basic_string::clear()                      string:3288
#3 mint::Session::beginOpen()                 analysis_session.cpp:32
#4 mint::Session::openPath(std::string const&) analysis_session.cpp:40
#5 main                                        headless_main.cpp:169
```

## Classification: harness (stale client against a changed engine layout)

The host tests build `mint_headless` and `libmint_engine.dylib` from the same
tree, but the `Session` layout lives in the engine's headers. In a tree that
several workers rebuild concurrently, the dylib can be relinked after the client
was compiled; the client then allocates a `Session` of the old size and the
engine's `beginOpen()` writes/reads a member past the end of the caller's frame,
exactly as ASan reports. Read of size 1 at a string header 7 bytes past the
recorded frame end is the expected shape of that mismatch, not of a bad input.

Reproduced on 2026-12-14 at 03:59 and 04:04 in `build/hosttest` (engine relinked
at 03:59/04:03, client compiled at 03:38). Rebuilding both together removes it.

Consequences for the suite, not the product:

- It is not a defect in the analyzed input path: loader, decoder, IR and
  emitter are reached later and analysed the identical bytes correctly after the
  rebuild.
- `scope04_verify.py` retries a failed exec with an exponential backoff
  (6 attempts, 0.25-1.5 s) because the sibling symptom is a dyld
  `Library not loaded` abort while the dylib is being replaced. The CTest entry
  builds `mint_headless` (and through it the corpus), so a normal `ctest` run
  starts from a matched pair.
- Uncertain window: if a *header* changes while several suites run at once, a
  retry alone cannot repair a stale binary. Rebuilding the target is the fix;
  there is no link-time guard on the `Session` layout today.

## Wider evidence for the classification

The same pattern hit unrelated host suites in the same window, always with the
test binary older than the engine dylib, and with the fault reported in a member
whose offset moved:

| Suite | Fault site |
| --- | --- |
| `scope04_*` | `Session::beginOpen()` clearing a string member |
| `elf32` | `CodeAnalyzer::prepareState()` building analysis state |
| `big_endian`, `native_isa` | `prepareState()` again, different offset |

Rebuilding only the failing test binary removed every one of them
(`mint_elf32_test`, `mint_native_loader_test`, `mint_big_endian_test`,
`mint_native_isa_test`), and the four suites then pass together. A fault that
follows the *binary age* rather than the input is a link/layout problem, not a
parser or analyzer defect.

## Still open

`sizeof(Session)` is not asserted across translation units. A `static_assert` or
an ABI-stamp in a base header would turn this window into a link/compile error
instead of a sanitizer report; it belongs to whoever owns `analysis_session.h`.
