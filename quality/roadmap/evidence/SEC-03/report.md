# SEC-03 — opening untrusted input decides nothing but the bytes

Owner `roadmap_b_sec_03`. Task: untrusted input must not run code, load plugins, open the network, or
read arbitrary external paths on its own; source/debug paths are suggestions for an explicit choice.

## Change

`Session::debugPathSuggestions()` (`app/src/main/cpp/mint/session.h`, `session.cpp`) turns every
embedded path into a suggestion instead of a read:

- sources: `.gnu_debuglink`, `.note.gnu.build-id`, PE `RSDS` PDB path, `DT_NEEDED`, and the
  `DW_AT_comp_dir` already folded into the parsed DWARF source rows;
- resolution is lexical (`normalizeLexical`): `.`/empty collapse, `..` pops, the result is anchored
  to the chosen input's directory only when it is neither absolute nor escaped; absolute,
  escaped, over-long and empty names get a `reason` and no anchor;
- `exists` is a single `stat` of the normalised text — never an `open`, never a parse;
- cap: 8 suggestions, 512-byte usable names, deduplicated, stable order.

Related, unchanged behaviour the suite pins: `finishOpen` reads only the file's own sections,
`attachProject` reads only `<project>.debug` (Mint's own convention, identity-checked), and
`importExternalDebug` requires explicit selection with CRC/build-ID/split-ID identity.

Supporting accessor: `Session::debuggerSnapshot()` (assert the transport stayed disconnected).

## Tests

`app/hosttest/security_open_main.cpp` → target `mint_security_open_test`, CTest `security_open_contract`.
96 checks, all fixtures built from bytes in the test (no compiler, no corpus, no device). The oracle
is the DWARF report's own unit counter: the primary holds one unit, the linked object two, so
"the sibling was read" is a number rather than a log line.

Claims, each with its negative pair:

| Claim | Positive | Negative pair |
| --- | --- | --- |
| Open never runs the image | `analyze()` still works afterwards | `analyzed()` false and no discovered function right after open and after attach |
| Open never loads a plugin | listing keeps working on the built-in decoder | no tab command line and no `arch=` decoder line in `pluginCommandsText()` |
| Open never opens a socket | debugger commands work after an explicit connect | `debuggerSnapshot().state == kDisconnected` |
| Embedded path is not auto-read | the suggestion resolves, exists, and imports when taken (2 units appear) | the same valid, readable, existing sibling stays unread across open and attach (1 unit); an unreadable sibling does not fail either |
| `../../` must not escape the project root | normalised candidate lands on the real file and imports from there | the raw spelling is not inside the input directory; the suggestion is flagged escaped with a diagnostic |
| Lexical noise is not a different path | `./sub//./noisy.debug` collapses onto the real file | — |
| Bounded fallback | over-long (606 B) and empty names are reported | unresolved, with a diagnostic, instead of a truncated guess |
| Compile directory and `DT_NEEDED` are suggestions | both are reported from the parsed data | the absent paths are not invented as readable |

```
$ cmake -S app/hosttest -B build/sec-03 -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
$ cmake --build build/sec-03 --target mint_security_open_test -j8      # ASan+UBSan, no warnings
$ ctest --test-dir build/sec-03 -R '^security_open_contract$' --output-on-failure
1/1 Test #54: security_open_contract ...........   Passed    0.10 sec
100% tests passed out of 1
```

## Neighbouring suites (the 402-line `session.cpp` change did not disturb them)

```
$ ctest --test-dir build/sec-03 -R '^(program_platform|elf32|dwarf|pe32|external_debug|debug_identity_contract|loader_depth)$'
100% tests passed out of 7      (7 passed, 0 failed)
$ ctest --test-dir build/sec-03 -R '^(program_cache|program_recovery)$'
100% tests passed out of 2
$ ./build/sec-03/mint_native_loader_test <ndk>/aarch64-linux-android/libc++_shared.so
native loader contracts: 2232 checks, 0 failures; truncated-prefix sweeps completed
$ ./build/sec-03/mint_feature_test <ndk>/aarch64-linux-android/libc++_shared.so
feature tests passed
```

## Documentation

`docs/production/security-model.md` gains "What opening a file decides, and what it does not": the
four guarantees, the suggestion resolution rule, and the explicit non-promises (no `PATH`/`RUNPATH`/
debug-dir search, no symlink resolution, no sandbox claim, no correlation promise). The parser row of
the table now names the suite.

## Limits

- `exists` is a `stat`, so the open path does touch the filesystem for the suggestion text. "Never
  reads" means never reads *content*; there is no inotify/cache layer and no promise that a
  suggestion reported as existing still exists when it is taken.
- Symlinks are not resolved. A candidate can still point elsewhere through a link, and the identity
  checks at import time — not the suggestion text — are what binds a debug object to the input.
- `openFd` (SAF) imports have no directory; their relative suggestions are marked process-relative
  and cannot be anchored without caller help.
- The build-ID suggestion is one canonical `stat` (`/usr/lib/debug/.build-id/...` on host,
  `/system/lib64/debug/...` on Android). No search path, no `.sym` file association.
- Mach-O `LC_UUID` and PE `RSDS` are only surfaced as text; no UUID→path derivation exists.
- UI wiring (`MintSession`/JNI) is not part of this task: the suggestions are a C++ surface only,
  so nothing in the Android UI offers them yet.
- Unrelated tree facts seen while building: `build/quality` was deleted to free disk (ENOSPC during
  link); `app/src/main/cpp/mint/ir/ir_function.h` needed `exception_metadata.h` and briefly failed to
  compile from a concurrent edit — it is included now and the tree builds.
