# The stripped demo includes unwind roots, which have an enum value beyond
# the original six origin buckets. ASan/UBSan must be able to run the probe.
execute_process(
    COMMAND "${TOOL}" "${INPUT}"
    RESULT_VARIABLE result OUTPUT_VARIABLE report ERROR_VARIABLE errors)
if(NOT result STREQUAL "0")
    message(FATAL_ERROR "Function origin probe failed (${result}): ${errors}")
endif()
if(NOT report MATCHES "\n  unwind +[1-9][0-9]*\n")
    message(FATAL_ERROR "Function origin probe did not count unwind roots: ${report}")
endif()

# Entry evidence is reported as five buckets, not one boolean. All five lines must
# be present so an unproven root is visibly separated from a proved one, and the
# authoritative roots of this fixture must still land in "proven".
foreach(state proven candidate shared tail-exit "data?")
    string(REPLACE "?" "\\?" escaped "${state}")
    if(NOT report MATCHES "\n  ${escaped} +[0-9]+")
        message(FATAL_ERROR "Entry evidence bucket '${state}' missing from probe: ${report}")
    endif()
endforeach()
if(NOT report MATCHES "\n  proven +[1-9][0-9]* ")
    message(FATAL_ERROR "Probe reported no proved entry for an authoritative fixture: ${report}")
endif()
