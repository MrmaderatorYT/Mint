# Secondary container/ISA qualification corpus (roadmap SCOPE-04): 32-bit ARM,
# Thumb, x86-32, RV32, RV64, big-endian AArch64, PE32, PE32+ and 64-bit Mach-O.
# The 32-bit Mach-O slices need the host `ld`, which only Apple's linker
# supports, so those two families are registered on Darwin only.
#
# Every test name is literal: the support-matrix verifier resolves
# `add_test(NAME ...)` in this file and cannot expand a variable in the name.
set(_scope04_spec "${CMAKE_CURRENT_LIST_DIR}/../../quality/corpus")
set(_scope04_output "${CMAKE_CURRENT_BINARY_DIR}/corpus/scope04")
set(_scope04_toolchain_bin "${_mint_corpus_toolchain}/bin")
set(_scope04_tools
    --clang "${_mint_corpus_clang}"
    --linker "${_scope04_toolchain_bin}/ld.lld${CMAKE_EXECUTABLE_SUFFIX}"
    --strip "${_scope04_toolchain_bin}/llvm-strip${CMAKE_EXECUTABLE_SUFFIX}"
    --lld-link "${_scope04_toolchain_bin}/lld-link${CMAKE_EXECUTABLE_SUFFIX}"
    --ld64 "${_scope04_toolchain_bin}/ld64.lld${CMAKE_EXECUTABLE_SUFFIX}")

# 32-bit Mach-O needs Apple's ld; resolve it before the command that uses it.
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin")
    find_program(MINT_SCOPE04_HOST_LD ld)
    if(MINT_SCOPE04_HOST_LD)
        list(APPEND _scope04_tools --host-ld "${MINT_SCOPE04_HOST_LD}")
    endif()
endif()

add_custom_command(OUTPUT "${_scope04_output}/manifest.json"
    COMMAND ${CMAKE_COMMAND} -E remove_directory "${_scope04_output}"
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04.py" "${_scope04_output}" ${_scope04_tools}
    DEPENDS "${_scope04_spec}/scope04.py" "${_scope04_spec}/scope04_manifest.json"
            "${_scope04_spec}/scope04/scope_program.c"
    VERBATIM COMMENT "Generate the secondary-profile qualification corpus")
add_custom_target(mint_scope04_corpus_files DEPENDS "${_scope04_output}/manifest.json")
add_dependencies(mint_headless mint_scope04_corpus_files)

add_test(NAME scope04_elf32_arm_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf32-arm ${_scope04_tools})
set_tests_properties(scope04_elf32_arm_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_elf32_thumb_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf32-thumb ${_scope04_tools})
set_tests_properties(scope04_elf32_thumb_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_elf32_x86_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf32-x86 ${_scope04_tools})
set_tests_properties(scope04_elf32_x86_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_elf32_riscv32_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf32-riscv32 ${_scope04_tools})
set_tests_properties(scope04_elf32_riscv32_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_elf64_riscv64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf64-riscv64 ${_scope04_tools})
set_tests_properties(scope04_elf64_riscv64_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_elf64_aarch64_be_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family elf64-aarch64-be ${_scope04_tools})
set_tests_properties(scope04_elf64_aarch64_be_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_pe32_x86_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family pe32-x86 ${_scope04_tools})
set_tests_properties(scope04_pe32_x86_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_pe32plus_x64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family pe32plus-x64 ${_scope04_tools})
set_tests_properties(scope04_pe32plus_x64_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_pe32plus_a64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family pe32plus-a64 ${_scope04_tools})
set_tests_properties(scope04_pe32plus_a64_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_macho64_aarch64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family macho64-aarch64 ${_scope04_tools})
set_tests_properties(scope04_macho64_aarch64_corpus PROPERTIES TIMEOUT 600)

add_test(NAME scope04_macho64_x86_64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family macho64-x86-64 ${_scope04_tools})
set_tests_properties(scope04_macho64_x86_64_corpus PROPERTIES TIMEOUT 600)

if(MINT_SCOPE04_HOST_LD)
add_test(NAME scope04_macho32_arm_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family macho32-arm ${_scope04_tools})
set_tests_properties(scope04_macho32_arm_corpus PROPERTIES TIMEOUT 600)
endif()

if(MINT_SCOPE04_HOST_LD)
add_test(NAME scope04_macho32_x86_32_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_scope04_spec}/scope04_verify.py" "${_scope04_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_scope04_output}/qualification"
        --family macho32-x86-32 ${_scope04_tools})
set_tests_properties(scope04_macho32_x86_32_corpus PROPERTIES TIMEOUT 600)
endif()
