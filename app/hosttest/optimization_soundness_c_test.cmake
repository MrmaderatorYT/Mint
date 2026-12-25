# Compile the pseudo-C that the optimization audit emitted and execute it under
# UBSan. The point is that no folding, normalization or emission step makes the
# generated C depend on host undefined behaviour, and that what runs returns the
# value the independent oracle expects.
if(NOT DEFINED CASES)
    set(CASES optimization-soundness-cases)
endif()
execute_process(COMMAND "${TOOL}" "${TEMP_ROOT}/${CASES}.c"
    RESULT_VARIABLE generated OUTPUT_VARIABLE generation_out ERROR_VARIABLE generation_error)
if(NOT generated EQUAL 0)
    message(FATAL_ERROR "Optimization audit failed before emission:\n${generation_out}\n${generation_error}")
endif()

# Operations of the target that C has no operator for come from the published header.
if(DEFINED SUPPORT)
    set(SUPPORT "-I${SUPPORT}")
endif()

# -Wunused-label is off on purpose: every emitted body opens with the label the
# structured control flow needs on unsupported shapes, and a straight-line body
# never branches to it. Every other warning is still an error here.
execute_process(COMMAND "${COMPILER}" -std=c11 -O1
    -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
    -Wall -Wextra -Wno-unused-label ${ALLOWED_WARNINGS} ${SUPPORT} "${TEMP_ROOT}/${CASES}.c"
    -o "${TEMP_ROOT}/${CASES}"
    RESULT_VARIABLE compiled OUTPUT_VARIABLE compile_out ERROR_VARIABLE compile_error)
if(NOT compiled EQUAL 0)
    message(FATAL_ERROR "Generated pseudo-C did not compile:\n${compile_out}\n${compile_error}")
endif()
if(NOT compile_error STREQUAL "")
    message(FATAL_ERROR "Generated pseudo-C compiled with warnings:\n${compile_error}")
endif()

execute_process(COMMAND "${TEMP_ROOT}/${CASES}"
    RESULT_VARIABLE executed OUTPUT_VARIABLE runtime_out ERROR_VARIABLE runtime_error)
if(NOT executed EQUAL 0)
    message(FATAL_ERROR "Generated pseudo-C disagreed with the oracle or hit UBSan:\n${runtime_out}\n${runtime_error}")
endif()
if(NOT runtime_error STREQUAL "")
    message(FATAL_ERROR "Generated pseudo-C raised a UBSan diagnostic:\n${runtime_error}")
endif()
message(STATUS "${runtime_out}")
