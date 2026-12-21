#!/usr/bin/env sh
# STATE-02 device matrix: real process death at every backup, restore and
# patched-export boundary, then the document-provider fault suites.
#
# Run against an already installed Mint debug and instrumentation APK.
# ANDROID_SERIAL selects the device (required: this never guesses one) and
# MINT_TEST_PACKAGE selects the test APK. MINT_ARCHIVE_POINTS narrows the
# matrix; MINT_ARCHIVE_LOGS keeps every instrumentation log in that directory.
#
# For each point the first launch SIGKILLs its own process at the boundary
# (ProjectArchiveProcessDeathTest#dieAtBoundary) and must end in
# "Process crashed"; the second launch runs in a new process and checks the
# committed project, the destination or archive held by the fault provider
# in its own process, the hidden stage, journal and settings, the sweep and
# a retry (#verifyInNewProcess). The provider-death points kill the provider
# process mid-transfer instead; Android kills Mint with it while Mint holds
# the provider's descriptor, and the verification checks the recorded exit
# reason. The export points die while the workspace's patched export writes a
# new document, or replaces one that already held data.
set -eu

: "${ANDROID_SERIAL:?Set ANDROID_SERIAL to the emulator to use}"
export ANDROID_SERIAL
runner="${MINT_TEST_PACKAGE:-com.ccs.mint.test}/androidx.test.runner.AndroidJUnitRunner"
death=com.ccs.mint.ui.ProjectArchiveProcessDeathTest
faults=com.ccs.mint.ui.ProjectArchiveProviderFaultTest,com.ccs.mint.ui.PatchedExportProviderFaultTest
points="${MINT_ARCHIVE_POINTS:-backup:staging backup:staged backup:opened backup:partial backup:closed backup:verified backup:provider-death restore:manifest restore:input restore:validated restore:prepared restore:published restore:provider-death export:staged export:opened export:partial export:overwrite}"
logs="${MINT_ARCHIVE_LOGS:-}"
dir=$(mktemp -d "${TMPDIR:-/tmp}/mint-archive-death-XXXXXX")
trap 'rm -rf -- "$dir"' EXIT
failed=0

for point in $points; do
    token=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
    name=$(printf '%s' "$point" | tr ':' '-')
    adb shell am instrument -w -r -e mintRecoveryToken "$token" -e mintArchivePhase die \
        -e mintArchivePoint "$point" -e class "$death#dieAtBoundary" "$runner" >"$dir/$name-die.log" 2>&1 || true
    adb logcat -c || true
    adb shell am instrument -w -r -e mintRecoveryToken "$token" -e mintArchivePhase verify \
        -e mintArchivePoint "$point" -e class "$death#verifyInNewProcess" "$runner" >"$dir/$name-verify.log" 2>&1 || true
    adb logcat -d -s MintArchiveDeath:I >>"$dir/$name-verify.log" 2>&1 || true
    if [ -n "$logs" ]; then cp "$dir/$name-die.log" "$dir/$name-verify.log" "$logs/"; fi
    if ! grep -Fqi 'Process crashed' "$dir/$name-die.log"; then
        printf 'FAIL %s: the first launch did not die at its boundary\n' "$point"
        cat "$dir/$name-die.log"
        failed=1
    elif ! grep -Fq 'OK (1 test)' "$dir/$name-verify.log"; then
        printf 'FAIL %s: verification in the new process failed\n' "$point"
        cat "$dir/$name-verify.log"
        failed=1
    else
        printf 'PASS %s: died at the boundary, verified in a new process; %s\n' "$point" \
            "$(grep -o 'exit reason .*' "$dir/$name-verify.log" | tail -n 1)"
    fi
done

adb shell am instrument -w -r -e class "$faults" "$runner" >"$dir/provider-faults.log" 2>&1 || true
if [ -n "$logs" ]; then cp "$dir/provider-faults.log" "$logs/"; fi
if grep -Eq '^OK \([0-9]+ tests\)' "$dir/provider-faults.log"; then
    printf 'PASS provider faults: %s\n' "$(grep -E '^OK \(' "$dir/provider-faults.log")"
else
    printf '%s\n' 'FAIL provider faults'
    cat "$dir/provider-faults.log"
    failed=1
fi
exit "$failed"
