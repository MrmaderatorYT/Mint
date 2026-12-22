# Real compiler-produced AArch64 jump tables; the target ELF is never executed.
set(MINT_ARM64_SWITCH_BINARIES)
foreach(_optimization IN ITEMS O1 O2 O3 Os)
    set(_binary "${CMAKE_CURRENT_BINARY_DIR}/corpus/arm64-guarded-switch-${_optimization}.elf")
    add_custom_command(OUTPUT "${_binary}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/corpus"
        COMMAND "${_mint_corpus_clang}" --target=aarch64-linux-gnu -fuse-ld=lld -${_optimization} -fPIC
            -fno-optimize-sibling-calls -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables
            -nostdlib -shared -Wl,--build-id=none -Wl,--unresolved-symbols=ignore-all
            "${CMAKE_CURRENT_LIST_DIR}/fixtures/arm64_guarded_switch.c" -o "${_binary}"
        DEPENDS "${CMAKE_CURRENT_LIST_DIR}/fixtures/arm64_guarded_switch.c" "${CMAKE_CURRENT_LIST_FILE}"
        VERBATIM COMMENT "AArch64 guarded switch fixture/${_optimization}")
    list(APPEND MINT_ARM64_SWITCH_BINARIES "${_binary}")
endforeach()
add_custom_target(mint_arm64_switch_corpus_files DEPENDS ${MINT_ARM64_SWITCH_BINARIES})
