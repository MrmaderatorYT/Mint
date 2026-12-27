# Exercise real CLI parsing/scripts, persistent reopen, and safe export. Only
# this test's freshly created temporary directory is ever removed.
string(RANDOM LENGTH 20 ALPHABET 0123456789abcdef test_id)
set(test_directory "${TEMP_ROOT}/mint-headless-test-${test_id}")
if(EXISTS "${test_directory}")
    message(FATAL_ERROR "temporary test directory collision")
endif()
file(MAKE_DIRECTORY "${test_directory}")
file(SHA256 "${INPUT}" original_hash)
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" --script "${SCRIPT}" export-patched "${test_directory}/patched binary.so" RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
    # A comparison Program is independent, and the flag that takes a preview-named
# manual candidate must reach the plan. The same input on both sides makes the
# pair proven, so this covers the flag plumbing and the apply path.
string(JSON confirmed GET "${json}" functions 0 entry)
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/compare.mint" --allow-edits --accept-candidates
    compare-open "${INPUT}" edit "${confirmed}" comment transfer-me compare-confirm "${confirmed}"
    compare-preview compare-apply
    RESULT_VARIABLE compare_exit OUTPUT_VARIABLE compare_output ERROR_VARIABLE compare_error)
if(NOT compare_exit EQUAL 0)
    file(REMOVE_RECURSE "${test_directory}")
    message(FATAL_ERROR "headless comparison transfer failed: ${compare_output}\n${compare_error}")
endif()
string(FIND "${compare_output}" "Manual candidates are accepted" accepted_offer)
string(FIND "${compare_output}" "Applied: 1" applied_transfer)
string(FIND "${compare_output}" "transfer-me" named_transfer)
if(accepted_offer EQUAL -1 OR applied_transfer EQUAL -1 OR named_transfer EQUAL -1)
    file(REMOVE_RECURSE "${test_directory}")
    message(FATAL_ERROR "comparison acceptance contract failed: ${compare_output}")
endif()
file(REMOVE_RECURSE "${test_directory}")
    message(FATAL_ERROR "headless script/export failed: ${output}\n${errors}")
endif()
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" json RESULT_VARIABLE result OUTPUT_VARIABLE json ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
    file(REMOVE_RECURSE "${test_directory}")
    message(FATAL_ERROR "headless reopen failed: ${errors}")
endif()
string(JSON name GET "${json}" functions 0 name)
string(JSON origin GET "${json}" functions 0 origin)
file(SHA256 "${INPUT}" after_hash)
file(SHA256 "${test_directory}/patched binary.so" patched_hash)
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" export-patched "${INPUT}" RESULT_VARIABLE overwrite OUTPUT_QUIET ERROR_QUIET)
file(SHA256 "${INPUT}" final_hash)
execute_process(COMMAND "${TOOL}" "${INPUT}" unsupported-command RESULT_VARIABLE invalid OUTPUT_QUIET ERROR_QUIET)
get_filename_component(assets "${INPUT}" DIRECTORY)
set(complete_input "${assets}/learn/arithmetic.elf")
execute_process(COMMAND "${TOOL}" "${complete_input}" decompile 0x4234
    RESULT_VARIABLE complete_exit OUTPUT_VARIABLE complete_report ERROR_VARIABLE complete_error)
execute_process(COMMAND "${TOOL}" "${assets}/learn/calls.elf" decompile 0x4230
    RESULT_VARIABLE partial_exit OUTPUT_VARIABLE partial_report ERROR_VARIABLE partial_error)
execute_process(COMMAND "${TOOL}" "${complete_input}" decompile 0xffffffffffffffff
    RESULT_VARIABLE error_exit OUTPUT_VARIABLE error_report ERROR_VARIABLE error_error)
file(WRITE "${test_directory}/bad-decompile.mint" "decompile 0xffffffffffffffff\nsummary\n")
execute_process(COMMAND "${TOOL}" "${complete_input}" --script "${test_directory}/bad-decompile.mint"
    RESULT_VARIABLE script_exit OUTPUT_VARIABLE script_report ERROR_VARIABLE script_error)
if(NOT name STREQUAL "headless_entry" OR NOT origin STREQUAL "user" OR NOT original_hash STREQUAL after_hash OR NOT original_hash STREQUAL final_hash OR original_hash STREQUAL patched_hash OR overwrite EQUAL 0 OR invalid EQUAL 0)
    message(FATAL_ERROR "headless persist/export/fail-fast contract failed")
endif()
if(NOT complete_exit STREQUAL "0" OR NOT complete_report MATCHES "^/\\* Decompilation status: complete \\*/")
    message(FATAL_ERROR "Complete decompile contract failed: ${complete_report}\n${complete_error}")
endif()
if(NOT partial_exit STREQUAL "0" OR NOT partial_report MATCHES "^/\\* Decompilation status: partial \\*/")
    message(FATAL_ERROR "Partial report must stay usable: ${partial_report}\n${partial_error}")
endif()
if(NOT error_exit STREQUAL "1" OR NOT error_report MATCHES "^/\\* Decompilation status: error \\*/" OR
   NOT error_report MATCHES "not-found" OR NOT script_exit STREQUAL "1" OR
   NOT script_report STREQUAL error_report OR NOT script_error MATCHES "script line 1: decompilation: error")
    message(FATAL_ERROR "Decompile errors must fail fast and keep diagnostics: ${error_report}\n${error_error}\n${script_report}\n${script_error}")
endif()
message(STATUS "Headless scripts, cold reopen, JSON, spaced export path and source/overwrite guards passed")

# A jump to a computed address has no proven static destination: xor rax, rcx; jmp rax.
string(ASCII 72 49 200 255 224 computed_jump)
set(computed_input "${test_directory}/computed-jump.bin")
file(WRITE "${computed_input}" "${computed_jump}")
execute_process(COMMAND "${TOOL}" "${computed_input}" --raw x86-64 0x4000 0x4000 decompile 0x4000
    RESULT_VARIABLE computed_exit OUTPUT_VARIABLE computed_report ERROR_VARIABLE computed_error)
if(NOT computed_exit STREQUAL "0" OR NOT computed_report MATCHES
   "Unresolved indirect transfer \\(0x4003\\) \\[analysis=cfg [^]]*action=inspect-cfg\\]")
    message(FATAL_ERROR "Headless fallback reason, address, stage or action is missing: ${computed_report}\n${computed_error}")
endif()
# One through a pointer that the caller has passed is a call that ends the function: jmp rdx.
string(ASCII 255 226 pointer_jump)
file(WRITE "${computed_input}" "${pointer_jump}")
execute_process(COMMAND "${TOOL}" "${computed_input}" --raw x86-64 0x4000 0x4000 decompile 0x4000
    RESULT_VARIABLE pointer_exit OUTPUT_VARIABLE pointer_report ERROR_VARIABLE pointer_error)
if(NOT pointer_exit STREQUAL "0" OR NOT pointer_report MATCHES "Indirect call target unproven: [^\n]*\\(0x4000\\)" OR
   NOT pointer_report MATCHES "call\\)\\(a_rdx\\)" OR pointer_report MATCHES "Unresolved indirect transfer")
    message(FATAL_ERROR "A call through a pointer at the end of a function is missing: ${pointer_report}\n${pointer_error}")
endif()

# Derived-cache recovery. argv dispatches exactly one command per invocation, so a
# chain that must run in order is a script: one command per line, which is the
# documented DSL. The discard is repeated to prove it is idempotent and that its
# diagnostic reaches the analysis log both times, and the next process must
# rebuild from scratch with the persisted project byte-identical throughout.
file(SHA256 "${test_directory}/program.mint" project_before_discard)
file(WRITE "${test_directory}/discard.mint" "discard-cache\ndiscard-cache\nsummary\nsearch headless_entry\n")
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" --script "${test_directory}/discard.mint"
    RESULT_VARIABLE discard_exit OUTPUT_VARIABLE discard_output ERROR_VARIABLE discard_errors)
if(NOT discard_exit EQUAL 0)
    file(REMOVE_RECURSE "${test_directory}")
    message(FATAL_ERROR "headless cache discard failed: ${discard_output}\n${discard_errors}")
endif()
file(SHA256 "${test_directory}/program.mint" project_after_discard)
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" summary
    RESULT_VARIABLE rebuild_exit OUTPUT_VARIABLE rebuild_output ERROR_VARIABLE rebuild_errors)
file(SHA256 "${test_directory}/program.mint" project_after_rebuild)
execute_process(COMMAND "${TOOL}" "${INPUT}" --project "${test_directory}/program.mint" json
    RESULT_VARIABLE kept_exit OUTPUT_VARIABLE kept_output ERROR_VARIABLE kept_error)
string(FIND "${discard_output}" "derived cache discarded" discard_note)
string(FIND "${discard_output}" "headless_entry" discard_kept)
string(FIND "${rebuild_output}" "analysis cache not found" discard_reason)
string(FIND "${rebuild_output}" "mode=full" discard_rebuild)
string(FIND "${kept_output}" "\"headless_entry\"" discard_persisted)
file(REMOVE_RECURSE "${test_directory}")
if(NOT rebuild_exit EQUAL 0 OR NOT kept_exit EQUAL 0 OR discard_note EQUAL -1 OR discard_kept EQUAL -1
   OR discard_reason EQUAL -1 OR discard_rebuild EQUAL -1 OR discard_persisted EQUAL -1
   OR NOT project_before_discard STREQUAL project_after_discard
   OR NOT project_before_discard STREQUAL project_after_rebuild)
    message(FATAL_ERROR "headless cache discard contract failed: ${discard_output}\n${rebuild_output}")
endif()
message(STATUS "Headless derived-cache discard, rebuild and kept user state passed")
