# Execute the typed pseudo-C with the optimizer on: only an optimizing compiler
# turns a type-based noalias claim into a wrong value. -fno-inline keeps the
# callee from seeing that both pointers name one object.
execute_process(COMMAND "${TOOL}" --emit-c "${TEMP_ROOT}/type-memory-cases.c"
    RESULT_VARIABLE generated OUTPUT_VARIABLE generation_out ERROR_VARIABLE generation_error)
if(NOT generated EQUAL 0)
    message(FATAL_ERROR "Type/memory C generation failed: ${generation_out}\n${generation_error}")
endif()
foreach(_level IN ITEMS -O0 -O2)
    execute_process(COMMAND "${COMPILER}" -std=c11 ${_level} -fno-inline "${TEMP_ROOT}/type-memory-cases.c"
        -o "${TEMP_ROOT}/type-memory-cases${_level}"
        RESULT_VARIABLE compiled OUTPUT_VARIABLE compile_out ERROR_VARIABLE compile_error)
    if(NOT compiled EQUAL 0)
        message(FATAL_ERROR "Type/memory C compilation failed: ${compile_out}\n${compile_error}")
    endif()
    execute_process(COMMAND "${TEMP_ROOT}/type-memory-cases${_level}"
        RESULT_VARIABLE executed OUTPUT_VARIABLE runtime_out ERROR_VARIABLE runtime_error)
    if(NOT executed EQUAL 0)
        message(FATAL_ERROR "Type/memory C semantics failed at ${_level}: ${runtime_out}\n${runtime_error}")
    endif()
endforeach()
