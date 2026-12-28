# PERF-05 — Cancelling an open or analysis

The stop request reaches document acquisition, the first native parse, project loading, discovery,
finalization and cache I/O. A cancelled candidate stays private. A later open can use the workspace
after the serial worker releases that candidate. The user authorized this work while phase C remained open.

## Device result

Samsung SM-T720 with Android 15, arm64-v8a. The isolated instrumentation package used the working tree's
debug build with native optimization enabled (`-PmintOptimizeDebug=true`, `-O2`). The test package had its own
application ID and private data directory. Both temporary packages were removed after testing.

[All 80 samples](cancel-to-idle.csv) measure from the stop request to the next task starting on the same
serial executor. This includes candidate cleanup. The nearest-rank p95 is the 19th of 20 sorted measurements.
The target is at most 2,000 ms at p95 and 5,000 ms for the slowest trial in each scenario.

| Operation in progress | Samples | p95 (ms) | Maximum (ms) |
| --- | ---: | ---: | ---: |
| Read from a provider pipe with its writer deliberately held open | 20 | 44.228 | 44.369 |
| Open an APK containing a compressed DEX with 24 MiB of padding | 20 | 4.587 | 5.361 |
| Attach a project to a 24 MiB raw mapping | 20 | 2.718 | 2.737 |
| Discover code in 128 KiB of generated AArch64 instructions | 20 | 1.029 | 1.160 |

The native tests wait for the JNI frame or discovery phase before requesting cancellation. They check
`CancellationException`, the exact saved project bytes, a saved comment and successful retry. The provider
test keeps the pipe writer open until the next workspace task starts. The UI tests separately cover Stop
on the first open and on replacement, including the active project, pane, selection and saved edits.
The test inputs were generated locally and were never executed.

| APK | SHA-256 |
| --- | --- |
| Application | `af564989d90b9b085d5d8c61824f3d3e4156499f57a4693da3a3ece0707d19b8` |
| Instrumentation | `6d6e9ce5e9ab391276dcd277fce6db2800d6cdda965e005716dcce225a61542d` |

## Mechanism and limits

- The document reader owns two reusable 64 KiB blocks. The workspace checks for Stop at 50 ms intervals
  even if a provider is stuck in a metadata query, open, read or close. Provider cancellation and closing
  run off the workspace thread. A provider ignoring all requests may retain one of eight reader slots.
  Saturation rejects a new request without queueing it indefinitely.
- An Android stop token stays observable during JNI open and archive validation, before there is a published
  session handle. Native work also observes the session's atomic stop flag. The callback and flag are borrowed
  only by the scoped operation on its own thread. Checkpoints unwind to a cancelled status.
- ZIP, DWARF and Mach-O inflation bound input and output to 64 KiB per zlib call. Parser tables, checksums,
  type import, CFG, SSA, discovery, detector scans and cache processing poll during their work.
- Staged project and cache writes check for a stop before rename and clean up on failure. A completed rename
  stays committed. A failed replacement restores the original debug information and source folder mappings.
  Headless SIGINT during initial open, attach or analysis returns 130.
- These measurements cover responsive local storage on one device. An already executing system call such
  as a filesystem sync cannot be preempted by an in-process token. There is no absolute deadline for
  a stalled kernel, third-party code or external provider shutdown. Full release and device qualification
  remain separate from this implementation check.

## Reproduction

The final run passed 33 selected host tests, 156 JVM tests and 16 Android tests. The host cancellation
test covers DEX checksum, fingerprinting, replacement rollback, cross-thread discovery, ELF finalization,
cache staging, cache restore and retry. The CLI test interrupts a write and both sides of the rename.
The inflation tests include truncated streams, unexpected trailing data, zero-length output and
empty DEFLATE blocks. The JVM cases include providers that ignore interrupts and late archive cancellation.

Build the Mint host tools in a corpus-enabled tree as described in the repository README.
Run the following focused subset with the repository-owned fixtures.

```sh
ctest --test-dir build/host --output-on-failure --no-tests=error -j 3 -R '^(headless_cancel|types|headless_batch|ssa_opaque_join|ssa_depth|program_migration|program_state|stack_analysis|dwarf|analysis_memory|exception_metadata|external_debug|debug_identity_contract|analysis_depth|type_recovery_semantics|optional_metadata|loader_depth|determinism|invalidation_headless|analysis_cancellation|bounded_inflate|program_platform|program_cache|program_recovery|invalidation|native_loaders|dalvik_methods|pdb_omap_mapping|pdb_matrix|dwarf_matrix|container_matrix|headless_summary|headless_script)$'
./gradlew -PmintCompactDebug=true -PmintOptimizeDebug=true -Pandroid.injected.build.abi=arm64-v8a \
  :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest
```

Use a dedicated test package or a clean test device. The measured build used application ID suffix
`.perfcheck`. Run these classes with AndroidJUnitRunner under `com.ccs.mint.ui`.

- `NativeOpenCancellationDeviceTest` and `ProjectImportCancellationDeviceTest`
- `WorkspaceOpenCancellationTest`, `ProjectArchiveDeviceTest` and `ProjectArchiveProviderFaultTest`
- `WorkspaceOpeningUiTest#stopKeepsThePreviouslyRenderedPseudoCAndSelectedPane` and
  `WorkspaceOpeningUiTest#stopOnFirstOpenReturnsToWelcome`

The tags `MintNativeCancel` and `MintImportCancel` report elapsed microseconds. Raw values are specific to
the listed build and trial conditions. The [compiler matrix](../QA-05/report.md) and
[PDB comparison](../DBGDATA-03/report.md) also passed on the resulting host engine.
