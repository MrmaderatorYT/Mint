# The stage-boundary discussion is only half a proof inside the test binary: the
# accepted output has to execute to the hand-computed fixture results, and it has
# to do so under UBSan so a host-undefined construct cannot pass by luck.
execute_process(COMMAND "${TOOL}" --emit-c "${TEMP_ROOT}/stage-boundary.c"
    RESULT_VARIABLE generated OUTPUT_VARIABLE generation_out ERROR_VARIABLE generation_error)
if(NOT generated EQUAL 0)
    message(FATAL_ERROR "Stage boundary C generation failed: ${generation_out}\n${generation_error}")
endif()
execute_process(COMMAND "${COMPILER}" -std=c11 -DMINT_AST_GENERATED_MAIN
    -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
    "${TEMP_ROOT}/stage-boundary.c" -o "${TEMP_ROOT}/stage-boundary"
    RESULT_VARIABLE compiled OUTPUT_VARIABLE compile_out ERROR_VARIABLE compile_error)
if(NOT compiled EQUAL 0)
    message(FATAL_ERROR "Stage boundary C compilation failed: ${compile_out}\n${compile_error}")
endif()
execute_process(COMMAND "${TEMP_ROOT}/stage-boundary"
    RESULT_VARIABLE executed OUTPUT_VARIABLE runtime_out ERROR_VARIABLE runtime_error)
if(NOT executed EQUAL 0)
    message(FATAL_ERROR "Stage boundary C semantics failed (${executed}): ${runtime_out}\n${runtime_error}")
endif()
