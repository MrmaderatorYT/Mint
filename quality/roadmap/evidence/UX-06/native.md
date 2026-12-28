# UX-06 · Manual refresh of a ready workspace

A user-requested refresh runs full discovery against the image, debug information and edits already in memory. It skips cache restore and legacy name migration. The worker retains the previous discovery result until publication. On cancellation or a resource refusal it restores that result and its diagnostics. References and rendered views can then be rebuilt from the unchanged revision. A model replacement such as importing debug metadata still uses the separate rebuild path because its prior discoveries may no longer describe the current image.

The Session exposes at most 99 percent until the native phase is ready. A stopped manual refresh returns the cancellation error to the caller and leaves the previous result ready. The UI needs the worker outcome to distinguish a successful refresh from a return to the old revision.

## Reproduction and results

All nine selected tests passed on the Release macOS arm64 host with Apple Clang 17. They read only repository-owned test data.

```sh
cmake --build build/fast -j 2 --target mint_headless mint_analysis_cancellation_test mint_analysis_budget_test \
  mint_program_platform_test mint_program_cache_test mint_program_recovery_test mint_invalidation_test mint_program_state_test
ctest --test-dir build/fast -V -R '^(analysis_budget|program_platform|program_cache|program_recovery|invalidation|program_state|analysis_cancellation|edit_fallback|invalidation_headless)$'
```

The [manualRefresh test](../../../../app/hosttest/analysis_cancellation_main.cpp) uses a conditional and two exits. A comment and an undone rename leave both history directions available.

- A stop pending before entry, or requested during discovery, finalization or staged cache writing, returned `kCancelled`. The progress probe saw no premature 100 percent. The previous analysis, disk bytes, revision and both history depths survived.
- A test-local zero edge budget returned `kTooLarge` with a CFG edge diagnostic. The old analysis remained usable.
- After cache discard, stopping a replacement left the file absent. A retry used full discovery, rebuilt the cache and agreed with an independent project analyzed without restoration. A second Session restored the new cache and agreed with the original. Redo still applied the rename.

The [JVM probe](../../../../app/hosttest/jni/ReanalysisProbe.java) linked the repository's real JNI sources against the same host engine and called the public Java façade on an eight-byte AArch64 fixture. An early stop surfaced as `CancellationException`, with the old pseudo-C and history available. Retry and undo passed. Run on macOS after the host build with JDK 17 installed.

```sh
set -eu
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
export SDKROOT="$(xcrun --show-sdk-path)"
out=build/phase-d/ux06-jni
mkdir -p "$out"
"$JAVA_HOME/bin/javac" -d "$out" app/hosttest/jni/androidx/annotation/*.java \
  app/src/main/java/com/ccs/mint/core/*.java app/hosttest/jni/ReanalysisProbe.java
clang++ -std=c++17 -dynamiclib -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
  -Iapp/src/main/cpp -Iapp/hosttest/shim -Iapp/third_party/capstone/include \
  app/src/main/cpp/jni/*.cpp -Lbuild/fast -lmint_engine -Wl,-rpath,"$PWD/build/fast" \
  -o "$out/libmintcore.dylib"
"$JAVA_HOME/bin/java" -Djava.library.path="$out" -cp "$out" ReanalysisProbe
```

These checks cover the native worker and JVM exception boundary. Android views, process death and release-device acceptance journeys require separate observations.
