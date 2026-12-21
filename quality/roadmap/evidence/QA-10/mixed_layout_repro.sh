#!/usr/bin/env bash
# QA-10: reproduce the historical CORE-01 `fieldBase` SIGSEGV as a mixed-revision
# build, without touching the source tree.
#
#   quality/roadmap/evidence/QA-10/mixed_layout_repro.sh ENGINE_BUILD OUT_DIR
#
# ENGINE_BUILD is an existing app/hosttest build tree (sanitized or not) whose
# mint_engine objects are up to date with the working tree. It is only read.
# OUT_DIR receives the old header, the re-compiled object, the binaries and
# their logs.
#
# consistent: driver + every current engine object                    -> must pass
# mixed:      the same objects, but type_recovery.cpp compiled against the
#             memory_analysis.h of 4dcfdf3, the revision that a `git stash
#             push` restored in the middle of the 2026-12-14 build       -> must fail
#
# Both driver modes run (prepared sidecar, supplied sidecar). When the build
# tree also has mint_headless, a consistent and a mixed headless binary decompile
# the raw x86-64 bytes `b8 07 00 00 00 c3` that PlatformJniProbe decompiled when
# the original crash happened. On an unsanitized tree each mixed run is repeated
# under lldb to log the faulting frame and instruction.
#
# Exit 0 only if every consistent run passes and every mixed run fails.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
ENGINE_BUILD="$(cd "$1" && pwd)"
OUT="$2"
mkdir -p "$OUT/old-header/mint/ir"
OUT="$(cd "$OUT" && pwd)"
OLD_REVISION=4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0

flags="$ENGINE_BUILD/CMakeFiles/mint_engine.dir/flags.make"
[[ -f "$flags" ]] || { echo "no mint_engine flags in $ENGINE_BUILD" >&2; exit 2; }
CXX="$(sed -n 's/^# compile CXX with //p' "$flags")"
CXX_FLAGS="$(sed -n 's/^CXX_FLAGS = //p' "$flags")"
CXX_INCLUDES="$(sed -n 's/^CXX_INCLUDES = //p' "$flags")"
SANITIZE=()
[[ "$CXX_FLAGS" == *-fsanitize=* ]] && SANITIZE=(-fsanitize=address,undefined)

git -C "$ROOT" show "$OLD_REVISION:app/src/main/cpp/mint/ir/memory_analysis.h" \
    > "$OUT/old-header/mint/ir/memory_analysis.h"

source="$ROOT/app/src/main/cpp/mint/ir/type_recovery.cpp"
current_object="$(find "$ENGINE_BUILD/CMakeFiles/mint_engine.dir" -name type_recovery.cpp.o | head -1)"
[[ -f "$current_object" ]] || { echo "engine build has no type_recovery object" >&2; exit 2; }

# shellcheck disable=SC2086 # flag strings are word lists by construction
"$CXX" $CXX_FLAGS -I"$OUT/old-header" $CXX_INCLUDES -c "$source" -o "$OUT/type_recovery.old-layout.o" || exit 2
# shellcheck disable=SC2086
"$CXX" $CXX_FLAGS $CXX_INCLUDES -c "$ROOT/quality/roadmap/evidence/QA-10/mixed_layout_driver.cpp" \
    -o "$OUT/driver.o" || exit 2

# Link order matters: engine objects keep the sorted CMake glob order of
# libmintcore, with the chosen type_recovery object in its own slot. The
# linker keeps the first definition of each inline MemoryAnalysis member, which
# in that order comes from an earlier, current-layout object.
engine_objects() { # replacement-for-type_recovery
    find "$ENGINE_BUILD/CMakeFiles/mint_engine.dir" -name '*.o' | sort | while IFS= read -r object; do
        if [[ "$object" == "$current_object" ]]; then echo "$1"; else echo "$object"; fi
    done
}
libs=("$ENGINE_BUILD/libcapstone.a" "$ENGINE_BUILD/libmint_lua.a" -lz)
link() { # main-object type_recovery-object output
    local objects=()
    while IFS= read -r object; do objects+=("$object"); done < <(engine_objects "$2")
    "$CXX" ${SANITIZE[@]+"${SANITIZE[@]}"} "$1" "${objects[@]}" "${libs[@]}" -o "$3"
}
link "$OUT/driver.o" "$current_object" "$OUT/driver-consistent" || exit 2
link "$OUT/driver.o" "$OUT/type_recovery.old-layout.o" "$OUT/driver-mixed" || exit 2
headless_main="$ENGINE_BUILD/CMakeFiles/mint_headless.dir/headless_main.cpp.o"
if [[ -f "$headless_main" ]]; then
    link "$headless_main" "$current_object" "$OUT/headless-consistent" || exit 2
    link "$headless_main" "$OUT/type_recovery.old-layout.o" "$OUT/headless-mixed" || exit 2
    printf '\xb8\x07\x00\x00\x00\xc3' > "$OUT/raw-x86-64.bin"
fi

# Layout facts the classification relies on, from the objects' own debug info.
for object in "$current_object" "$OUT/type_recovery.old-layout.o"; do
    echo "== $(basename "$object")"
    xcrun dwarfdump --debug-info "$object" 2>/dev/null |
        awk '/DW_AT_linkage_name.*recoverTypes.*MemoryAnalysis/{f=1} f&&/DW_AT_name\t\("(loadSources|preparedMemory)"\)/{print prev" "$0} {prev=$0} f&&/DW_AT_name\t\("structAccesses"\)/{exit}' |
        sed 's/[[:space:]]\+/ /g'
done > "$OUT/frame-layout.txt"

export ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1:detect_stack_use_after_return=0}"
verdict=0
summary="$OUT/summary.txt"
: > "$summary"
# bounded SECONDS OUTPUT COMMAND...: a mixed binary may loop instead of
# faulting, and lldb can wait on a stopped process; neither may hang the run.
bounded() {
    local seconds="$1" output="$2" child waited=0
    shift 2
    "$@" > "$output" 2>&1 &
    child=$!
    while kill -0 "$child" 2>/dev/null && [[ $waited -lt $seconds ]]; do sleep 1; waited=$((waited + 1)); done
    if kill -0 "$child" 2>/dev/null; then kill -9 "$child" 2>/dev/null; wait "$child" 2>/dev/null; return 124; fi
    wait "$child"
}
check() { # name expectation(pass|fail) command...
    local name="$1" expectation="$2" status
    shift 2
    bounded 60 "$OUT/$name.log" "$@"
    status=$?
    echo "$name: exit $status (expected $expectation)" | tee -a "$summary"
    if [[ "$expectation" == pass && $status -ne 0 ]] || [[ "$expectation" == fail && $status -eq 0 ]]; then
        verdict=1
    fi
    if [[ "$expectation" == fail && ${#SANITIZE[@]} -eq 0 ]] && command -v lldb >/dev/null; then
        bounded 60 "$OUT/$name.lldb.log" lldb --batch -o run -k "bt 4" -k "register read x8" \
            -k "disassemble --pc --count 1" -k "process kill" -k quit -- "$@"
    fi
}
check driver-consistent-prepared pass "$OUT/driver-consistent"
check driver-consistent-supplied pass "$OUT/driver-consistent" supplied
check driver-mixed-prepared fail "$OUT/driver-mixed"
check driver-mixed-supplied fail "$OUT/driver-mixed" supplied
if [[ -x "$OUT/headless-mixed" ]]; then
    raw=("$OUT/raw-x86-64.bin" --raw x86-64 0x3000 0x3000 decompile 0x3000)
    check headless-consistent pass "$OUT/headless-consistent" "${raw[@]}"
    check headless-mixed fail "$OUT/headless-mixed" "${raw[@]}"
fi
echo "verdict: $([[ $verdict -eq 0 ]] && echo reproduced || echo not-reproduced)" | tee -a "$summary"
exit "$verdict"
