# Runs the recovered C of long chains of computed jumps. Every step adds one, so a step that
# is lost, or one that is taken twice, changes the result.
execute_process(COMMAND "${TOOL}" --emit-c "${TEMP_ROOT}/computed-chain-cases.c"
    RESULT_VARIABLE generated OUTPUT_VARIABLE generation_out ERROR_VARIABLE generation_error)
if(NOT generated EQUAL 0)
    message(FATAL_ERROR "Computed chain C generation failed: ${generation_out}\n${generation_error}")
endif()
foreach(_level IN ITEMS -O0 -O2)
    execute_process(COMMAND "${COMPILER}" -std=c11 ${_level} "${TEMP_ROOT}/computed-chain-cases.c"
        -o "${TEMP_ROOT}/computed-chain-cases${_level}"
        RESULT_VARIABLE compiled OUTPUT_VARIABLE compile_out ERROR_VARIABLE compile_error)
    if(NOT compiled EQUAL 0)
        message(FATAL_ERROR "Computed chain C compilation failed: ${compile_out}\n${compile_error}")
    endif()
    execute_process(COMMAND "${TEMP_ROOT}/computed-chain-cases${_level}"
        RESULT_VARIABLE executed OUTPUT_VARIABLE runtime_out ERROR_VARIABLE runtime_error)
    if(NOT executed EQUAL 0)
        message(FATAL_ERROR "Computed chain C semantics failed at ${_level}: ${runtime_out}\n${runtime_error}")
    endif()
endforeach()
