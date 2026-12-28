#!/usr/bin/env bash
# Host verification loop for the analysis engine.
#
# Three layers, because each catches what the others cannot:
#   engine  — runs the loaders and disassembler under ASan/UBSan, and validates
#             recovered function extents against the symbol table, which is the
#             only oracle available at scale.
#   jni     — drives the shipped JNI layer from a real JVM. The engine probe never
#             crosses JNI, and the marshalling is where the sharp edges are.
#   fuzz    — mutates a real library's headers and code to confirm that malformed
#             input fails an analysis rather than the process.
#
# Usage:
#   app/hosttest/run.sh                 # all layers, against a bundled NDK library
#   app/hosttest/run.sh engine [file]
#   app/hosttest/run.sh feature [file]
#   app/hosttest/run.sh jni    [file]
#   app/hosttest/run.sh platform [file]
#   app/hosttest/run.sh archive        # generated DWARF/PDB + real archive/JNI
#   app/hosttest/run.sh state [build-dir]  # PROD-003, with compiler fixtures by default
#   app/hosttest/run.sh ci [build-dir]     # required host PR gates
#   app/hosttest/run.sh fuzz   [iterations]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

NDK_SYSROOT="$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/sysroot"
# The runner names its own NDK: this path exists on macOS only.
DEFAULT_LIB="${MINT_QUALITY_NDK_LIB:-$NDK_SYSROOT/usr/lib/aarch64-linux-android/libc++_shared.so}"

if [[ -z "${JAVA_HOME:-}" && -x /usr/libexec/java_home ]]; then
    export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
fi

# Every build goes through tools/mint_build_guard.py. A source or header edit
# that lands while a build runs links objects compiled from two revisions; that
# produced the CORE-01 fieldBase SIGSEGV (QA-10). The guard fails such a build
# with exit 3 before any test runs on it, and never retries.
guarded_build() {
    local dir="$1"
    shift
    python3 tools/mint_build_guard.py run --build-dir "$dir" -- cmake --build "$dir" "$@"
}

run_engine() {
    local lib="${1:-$DEFAULT_LIB}"
    echo "=== engine (ASan + UBSan) : $(basename "$lib") ==="
    cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug >/dev/null
    guarded_build build/hosttest --target mint_probe -j8 >/dev/null
    ./build/hosttest/mint_probe "$lib"
}

run_feature() {
    local lib="${1:-$DEFAULT_LIB}"
    echo "=== feature contracts + real-library pass : $(basename "$lib") ==="
    cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug >/dev/null
    guarded_build build/hosttest --target mint_feature_test -j8 >/dev/null
    ./build/hosttest/mint_feature_test "$lib"
}

run_jni() {
    local lib="${1:-$DEFAULT_LIB}"
    echo "=== jni (real JVM) : $(basename "$lib") ==="
    cmake -S app/hosttest -B build/hostjni -DCMAKE_BUILD_TYPE=Debug \
          -DMINT_HOST_SANITIZE=OFF >/dev/null
    guarded_build build/hostjni --target mintcore -j8 >/dev/null

    local out=build/hostjni/classes
    mkdir -p "$out"
    "${JAVA_HOME:+$JAVA_HOME/bin/}javac" -nowarn -d "$out" \
        app/hosttest/jni/androidx/annotation/*.java \
        app/src/main/java/com/ccs/mint/core/*.java \
        app/hosttest/jni/JniProbe.java app/hosttest/jni/PlatformJniProbe.java
    "${JAVA_HOME:+$JAVA_HOME/bin/}java" -Djava.library.path=build/hostjni -cp "$out" JniProbe "$lib"
    "${JAVA_HOME:+$JAVA_HOME/bin/}java" -Djava.library.path=build/hostjni -cp "$out" PlatformJniProbe
}

run_platform() {
    local lib="${1:-$DEFAULT_LIB}"
    cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug >/dev/null
    guarded_build build/hosttest --target mint_host_tools -j4 >/dev/null
    ctest --test-dir build/hosttest --output-on-failure
    ./build/hosttest/mint_cxx_metadata_test --inventory "$lib"
}

run_corpus() {
    cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_CORPUS=ON >/dev/null
    guarded_build build/hosttest --target mint_corpus_test -j4 >/dev/null
    ctest --test-dir build/hosttest --output-on-failure -R '^native_compiler_corpus$'
}

run_archive() {
    local archive_build=build/hostarchive
    local archive_classes="$archive_build/classes"
    local archive_fixtures="$archive_build/corpus/debug-loader"
    echo "=== archive (real JVM + generated external DWARF/PDB fixtures) ==="
    cmake -S app/hosttest -B "$archive_build" -DCMAKE_BUILD_TYPE=Debug \
          -DMINT_HOST_CORPUS=ON -DMINT_HOST_SANITIZE=OFF >/dev/null
    guarded_build "$archive_build" --target mint_debug_loader_corpus_files mintcore -j4 >/dev/null
    mkdir -p "$archive_classes"
    "${JAVA_HOME:+$JAVA_HOME/bin/}javac" -nowarn -d "$archive_classes" \
        app/hosttest/jni/androidx/annotation/*.java \
        app/src/main/java/com/ccs/mint/core/*.java \
        app/src/main/java/com/ccs/mint/ui/RawImportConfig.java \
        app/src/main/java/com/ccs/mint/ui/ProjectArchive.java \
        app/src/main/java/com/ccs/mint/ui/ProjectFiles.java \
        app/hosttest/jni/ArchiveJniProbe.java
    "${JAVA_HOME:+$JAVA_HOME/bin/}java" -Djava.library.path="$archive_build" -cp "$archive_classes" \
        ArchiveJniProbe "$archive_fixtures/stripped.so" "$archive_fixtures/external.debug" \
        "$archive_fixtures/windows-types.exe" "$archive_fixtures/windows-types.pdb"
}

run_fuzz() {
    local iterations="${1:-300}"
    echo "=== fuzz ($iterations mutations, ASan + UBSan) ==="
    cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug >/dev/null
    guarded_build build/hosttest --target mint_probe -j8 >/dev/null
    python3 app/hosttest/fuzz.py "$DEFAULT_LIB" "$iterations"
}

run_state() {
    local state_build="${1:-build/prod-003}"
    local corpus="${MINT_STATE_CORPUS:-ON}"
    local jobs="${MINT_STATE_JOBS:-4}"
    local configure=(-S app/hosttest -B "$state_build" -DCMAKE_BUILD_TYPE=Debug
        -DMINT_HOST_SANITIZE=ON -DMINT_HOST_CORPUS="$corpus")
    if [[ -n "${MINT_CORPUS_NDK:-}" ]]; then configure+=("-DMINT_CORPUS_NDK=$MINT_CORPUS_NDK"); fi
    cmake "${configure[@]}"
    guarded_build "$state_build" --target mint_state_tests --parallel "$jobs"
    ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}" UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1}" \
        ctest --test-dir "$state_build" --label-regex '^prod003$' --no-tests=error --output-on-failure --parallel "$jobs"
    if [[ "${MINT_STATE_DEVICE:-0}" == 1 ]]; then
        app/src/androidTest/run_process_death.sh
        local runner="${MINT_TEST_PACKAGE:-com.ccs.mint.test}/androidx.test.runner.AndroidJUnitRunner"
        local recovery_result
        recovery_result=$(adb shell am instrument -w -r \
            -e class com.ccs.mint.ui.WorkspaceViewModelRecoveryTest "$runner")
        printf '%s\n' "$recovery_result"
        grep -Fq 'OK (1 test)' <<< "$recovery_result"
    fi
}

run_ci() {
    local build="${1:-build/ci-native}"
    local logs="${MINT_CI_LOG_DIR:-build/ci-logs}"
    mkdir -p "$logs"
    logs="$(cd "$logs" && pwd)"
    export ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1}"
    export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
    # The seeded stateful schedule has a long default; the merge gate keeps its
    # shortest run, which still carries every mandatory step.
    export MINT_STATE_STEPS="${MINT_STATE_STEPS:-12}"

    MINT_STATE_CORPUS=ON MINT_STATE_DEVICE=0 run_state "$build" 2>&1 | tee "$logs/state.log"
    guarded_build "$build" --parallel "${MINT_STATE_JOBS:-4}" \
        --target mint_elf64_semantics_fixtures mint_control_flow_ast_test mint_feature_test mint_ssa_test mint_platform_extensions_test mint_lua_test \
        mint_floating_atomic_tests mint_machine_execution_test mint_headless \
        2>&1 | tee "$logs/headless-build.log"
    ctest --test-dir "$build" --output-on-failure --no-tests=error \
        -R '^(control_flow_ast|ssa_opaque_join|platform_extensions|lua|headless_script|headless_batch|project_process_death|invalidation_headless|production_support_matrix|production_elf64_corpus|elf64_(production_semantics|reproducibility|semantics)_(aarch64|x86_64)|feature_demo|floating_atomic_semantics)$' \
        --output-junit "$logs/headless.xml" 2>&1 | tee "$logs/headless.log"
    # BLK-31. Every host checks the IR above. The x86-64 runner must also
    # compare it and the recovered C with the processor, with no skipped cases.
    local require_native=0
    if [[ "$(uname -m)" == x86_64 || "${RUNNER_ARCH:-}" == X64 ]]; then require_native=1; fi
    MINT_X86_REQUIRE_NATIVE="$require_native" ctest --test-dir "$build" --verbose --no-tests=error \
        -R '^x86_cmpxchg$' --output-junit "$logs/x86-cmpxchg.xml" 2>&1 | tee "$logs/x86-cmpxchg.log"
    PATH="${JAVA_HOME:+$JAVA_HOME/bin:}$PATH" \
        python3 -m unittest discover -v -s tools/tests -p test_mint_release.py \
        2>&1 | tee "$logs/release-guard.log"
    python3 -m unittest -v tools.tests.test_mint_verify_support_matrix \
        2>&1 | tee "$logs/support-matrix.log"
}

case "${1:-all}" in
    engine) run_engine "${2:-}" ;;
    feature) run_feature "${2:-}" ;;
    jni)    run_jni "${2:-}" ;;
    platform) run_platform "${2:-}" ;;
    corpus) run_corpus ;;
    archive) run_archive ;;
    state)   run_state "${2:-}" ;;
    ci)      run_ci "${2:-}" ;;
    fuzz)   run_fuzz "${2:-}" ;;
    all)
        run_platform
        run_engine
        echo
        run_feature
        echo
        run_jni
        echo
        run_fuzz 200
        ;;
    *)
        echo "usage: $0 [all|engine|feature|platform|corpus|archive|jni|fuzz|state|ci] [arg]" >&2
        exit 2
        ;;
esac
