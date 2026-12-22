# Random control-flow graphs, irreducible ones included, are structured, written as C
# and compiled. Each function must produce the event trace of a direct graph walk.
execute_process(COMMAND "${TOOL}" --random-c "${TEMP_ROOT}/control-flow-random.c"
    RESULT_VARIABLE generated OUTPUT_VARIABLE generation_out ERROR_VARIABLE generation_error)
if(NOT generated EQUAL 0)
    message(FATAL_ERROR "Random control-flow generation failed: ${generation_out}\n${generation_error}")
endif()
execute_process(COMMAND "${COMPILER}" -std=c11 -w -O0 "${TEMP_ROOT}/control-flow-random.c" -o "${TEMP_ROOT}/control-flow-random"
    RESULT_VARIABLE compiled OUTPUT_VARIABLE compile_out ERROR_VARIABLE compile_error)
if(NOT compiled EQUAL 0)
    message(FATAL_ERROR "Random control-flow compilation failed: ${compile_out}\n${compile_error}")
endif()
execute_process(COMMAND "${TEMP_ROOT}/control-flow-random"
    RESULT_VARIABLE executed OUTPUT_VARIABLE runtime_out ERROR_VARIABLE runtime_error)
if(NOT executed EQUAL 0)
    message(FATAL_ERROR "Random control-flow traces differ (${executed}): ${runtime_out}\n${runtime_error}")
endif()
message(STATUS "${generation_out}")
