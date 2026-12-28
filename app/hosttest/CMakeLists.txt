cmake_minimum_required(VERSION 3.22.1)
project(mint_hosttest C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 99)
set(CORE_DIR ${CMAKE_CURRENT_LIST_DIR}/..)
include(${CORE_DIR}/third_party/capstone.cmake)
set_target_properties(capstone PROPERTIES POSITION_INDEPENDENT_CODE ON)
include(${CORE_DIR}/third_party/lua.cmake)
find_library(MINT_ZLIB_LIBRARY NAMES z REQUIRED)
file(GLOB_RECURSE ENGINE_SOURCES CONFIGURE_DEPENDS ${CORE_DIR}/src/main/cpp/mint/*.cpp)
# Same sources relative to the engine root, for the fuzz targets below that
# prepend their own prefix.
file(GLOB_RECURSE ENGINE_SOURCES_RELATIVE CONFIGURE_DEPENDS RELATIVE ${CORE_DIR}/src/main/cpp/mint ${CORE_DIR}/src/main/cpp/mint/*.cpp)
set(MINT_ENGINE_ID_ROOT ${CORE_DIR})
include(${CORE_DIR}/cmake/analysis_engine_id.cmake)

# Compile the engine once for all host tools instead of once per test.
add_library(mint_engine SHARED ${ENGINE_SOURCES})
target_include_directories(mint_engine PUBLIC ${CORE_DIR}/src/main/cpp ${CMAKE_CURRENT_LIST_DIR}/shim)
target_include_directories(mint_engine PRIVATE ${MINT_ENGINE_GENERATED_DIR})
target_link_libraries(mint_engine PUBLIC capstone mint_lua ${MINT_ZLIB_LIBRARY} ${CMAKE_DL_LIBS})
target_compile_options(mint_engine PRIVATE -Wall -Wextra -Wno-unused-parameter)
option(MINT_HOST_SANITIZE "Build host tools with ASan and UBSan" ON)
if(MINT_HOST_SANITIZE)
    target_compile_options(mint_engine PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(mint_engine PUBLIC -fsanitize=address,undefined)
endif()
option(MINT_HOST_FUZZ_CONTAINERS "Build every coverage-guided parser and stateful fuzz target" OFF)
option(MINT_HOST_FUZZ_PARSERS "Build every coverage-guided parser and stateful fuzz target" OFF)
# The older name predates the other targets, so a cached fuzz build keeps working.
if(MINT_HOST_FUZZ_CONTAINERS)
    set(MINT_HOST_FUZZ_PARSERS ON)
endif()
if(MINT_HOST_FUZZ_PARSERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR NOT MINT_HOST_SANITIZE)
        message(FATAL_ERROR "Parser fuzzing requires Clang with ASan and UBSan")
    endif()
    # Each target links only the parser sources it reaches. A single engine-wide
    # archive trips an Apple-linker relocation bug on the sanitizer coverage
    # records ("invalid r_symbolnum"), so the sources stay per target, exactly as
    # the original container target did.
    set(_fuzz_base base/status.cpp base/analysis_budget.cpp)
    find_program(MINT_FUZZ_LLD ld64.lld)
    set(_fuzz_loader loader/elf32_image.cpp loader/elf_image.cpp loader/macho_image.cpp loader/memory_map.cpp loader/pe_image.cpp)
    set(_fuzz_debug_parse debug/dwarf_reader.cpp)
    set(_fuzz_types types/data_type_manager.cpp types/type_provenance.cpp)
    # The Program edit path validates every candidate state through the type and
    # ABI model plus stack/type recovery, and the loader it validates against is
    # the whole native one. Both stateful targets therefore take the engine
    # source list rather than a hand-kept subset that drifts.
    set(_fuzz_program ${ENGINE_SOURCES_RELATIVE})
    function(mint_fuzz_target name source)
        set(_extra ${ARGN})
        list(TRANSFORM _extra PREPEND "${CORE_DIR}/src/main/cpp/mint/")
        add_executable(${name} ${source} ${_extra})
        target_include_directories(${name} PRIVATE ${CORE_DIR}/src/main/cpp ${CMAKE_CURRENT_LIST_DIR}/shim
            ${CMAKE_CURRENT_LIST_DIR}/fuzz ${MINT_ENGINE_GENERATED_DIR})
        target_link_libraries(${name} PRIVATE capstone mint_lua ${MINT_ZLIB_LIBRARY} ${CMAKE_DL_LIBS})
        # -O1 is not a taste: it keeps fuzz throughput reasonable and the object
        # shapes small enough to link.
        target_compile_options(${name} PRIVATE -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -Wno-unused-parameter)
        target_link_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
        # Apple ld 1167 mis-reports sanitizer-handler relocations as invalid
        # r_symbolnum on these objects, and ld_classic asserts on the larger
        # links. lld accepts them; fall back to the system linker when absent.
        if(MINT_FUZZ_LLD)
            target_link_options(${name} PRIVATE -fuse-ld=lld)
        endif()
        set_property(GLOBAL APPEND PROPERTY MINT_FUZZ_TARGETS ${name})
    endfunction()
    # One target per parser family the security section names, plus the stateful
    # edit sequence run. See docs/production/fuzzing.md for the input contracts
    # and fuzz/driver.py for the declared time and memory limits.
    mint_fuzz_target(mint_container_fuzz ${CMAKE_CURRENT_LIST_DIR}/container_fuzz.cpp
        ${_fuzz_base} analysis/user_prototype.cpp ${_fuzz_debug_parse} disasm/disassembler.cpp
        loader/dex_image.cpp ${_fuzz_loader} loader/zip_reader.cpp ${_fuzz_types})
    mint_fuzz_target(mint_debug_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/debug_fuzz.cpp
        ${_fuzz_base} analysis/user_prototype.cpp ${_fuzz_debug_parse} disasm/disassembler.cpp
        ${_fuzz_loader} ${_fuzz_types})
    mint_fuzz_target(mint_pdb_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/pdb_fuzz.cpp
        ${_fuzz_base} analysis/user_prototype.cpp debug/codeview_lines.cpp debug/pdb_omap.cpp
        debug/pdb_reader.cpp disasm/disassembler.cpp ${_fuzz_loader} ${_fuzz_types})
    mint_fuzz_target(mint_archive_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/archive_fuzz.cpp
        ${_fuzz_base} loader/dex_image.cpp loader/zip_reader.cpp)
    mint_fuzz_target(mint_project_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/project_fuzz.cpp
        ${_fuzz_base} ${_fuzz_program})
    mint_fuzz_target(mint_protocol_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/protocol_fuzz.cpp
        ${_fuzz_base} debug/debugger.cpp debug/rsp_modules.cpp debug/rsp_target_description.cpp)
    mint_fuzz_target(mint_stateful_fuzz ${CMAKE_CURRENT_LIST_DIR}/fuzz/stateful_fuzz.cpp
        ${_fuzz_base} ${_fuzz_program})
endif()
function(mint_tool target source)
    add_executable(${target} ${CMAKE_CURRENT_LIST_DIR}/${source})
    target_link_libraries(${target} PRIVATE mint_engine)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wno-unused-parameter)
    set_property(GLOBAL APPEND PROPERTY MINT_HOST_TOOLS ${target})
endfunction()
mint_tool(mint_probe probe_main.cpp)
mint_tool(mint_function_origin_test function_origin_main.cpp)
mint_tool(mint_isa_inventory isa_inventory_main.cpp)
mint_tool(mint_machine_execution_test machine_execution_main.cpp)
mint_tool(mint_float80_test float80_main.cpp)
mint_tool(mint_abi_matrix_test abi_matrix_main.cpp)
mint_tool(mint_switch_matrix_test switch_matrix_main.cpp)
mint_tool(mint_decided_branches_test decided_branches_main.cpp)
mint_tool(mint_analysis_memory_test analysis_memory_main.cpp)
mint_tool(mint_no_return_test no_return_main.cpp)
mint_tool(mint_leaving_jumps_test leaving_jumps_main.cpp)
mint_tool(mint_conditional_code_test conditional_code_main.cpp)
mint_tool(mint_signature_inference_test signature_inference_main.cpp)
mint_tool(mint_ssa_test ssa_main.cpp)
mint_tool(mint_ssa_depth_test ssa_depth_main.cpp)
mint_tool(mint_expression_depth_test expression_depth_main.cpp)
mint_tool(mint_perf_test perf_main.cpp)
mint_tool(mint_analysis_budget_test analysis_budget_main.cpp)
mint_tool(mint_feature_test feature_main.cpp)
mint_tool(mint_types_test types_main.cpp)
mint_tool(mint_unwind_test unwind_main.cpp)
mint_tool(mint_native_loader_test native_loader_main.cpp)
mint_tool(mint_cxx_metadata_test cxx_metadata_main.cpp)
mint_tool(mint_program_platform_test program_platform_main.cpp)
mint_tool(mint_program_outline_test program_outline_main.cpp)
mint_tool(mint_program_cache_test program_cache_main.cpp)
mint_tool(mint_program_recovery_test program_recovery_main.cpp)
mint_tool(mint_invalidation_test invalidation_main.cpp)
mint_tool(mint_program_migration_test program_migration_main.cpp)
mint_tool(mint_program_state_test program_state_main.cpp)
set_property(SOURCE ${CORE_DIR}/src/main/cpp/mint/analysis/program.cpp APPEND PROPERTY
    COMPILE_DEFINITIONS MINT_HOST_TEST_PROGRAM_SAVE)
# The edit transaction's second half (derived publication) only has an injection
# point in host tests; the Android build compiles the same source without it.
set_property(SOURCE ${CORE_DIR}/src/main/cpp/mint/program_session.cpp APPEND PROPERTY
    COMPILE_DEFINITIONS MINT_HOST_TEST_SESSION_EDIT MINT_HOST_TEST_PROJECT_IO)
set_property(SOURCE ${CORE_DIR}/src/main/cpp/mint/analysis_session.cpp APPEND PROPERTY
    COMPILE_DEFINITIONS MINT_HOST_TEST_SESSION_EDIT)
# The process-death driver stops the headless child on a save boundary by
# signal, so that tool needs the same injection points the engine is built with.
set_property(SOURCE ${CMAKE_CURRENT_LIST_DIR}/headless_main.cpp APPEND PROPERTY
    COMPILE_DEFINITIONS MINT_HOST_TEST_PROGRAM_SAVE)
mint_tool(mint_stack_analysis_test stack_analysis_main.cpp)
mint_tool(mint_elf32_test elf32_main.cpp)
mint_tool(mint_dwarf_test dwarf_main.cpp)
mint_tool(mint_big_endian_test big_endian_main.cpp)
mint_tool(mint_lua_test lua_main.cpp)
mint_tool(mint_assembler_test assembler_main.cpp)
mint_tool(mint_native_isa_test native_isa_main.cpp)
mint_tool(mint_plugin_test plugin_main.cpp)
mint_tool(mint_debugger_test debugger_main.cpp)
mint_tool(mint_version_tracking_test version_tracking_main.cpp)
mint_tool(mint_indirect_flow_test indirect_flow_main.cpp)
mint_tool(mint_interprocedural_test interprocedural_prototypes_main.cpp)
mint_tool(mint_call_signature_test call_signature_main.cpp)
mint_tool(mint_exception_metadata_test exception_metadata_main.cpp)
mint_tool(mint_control_flow_ast_test control_flow_ast_main.cpp)
mint_tool(mint_signature_library_test signature_library_main.cpp)
mint_tool(mint_platform_extensions_test platform_extensions_main.cpp)
mint_tool(mint_pe32_test pe32_main.cpp)
mint_tool(mint_external_debug_test external_debug_main.cpp)
mint_tool(mint_analysis_depth_tests analysis_depth_main.cpp)
mint_tool(mint_pdb_test pdb_main.cpp)
mint_tool(mint_debug_identity_test debug_identity_main.cpp)
mint_tool(mint_floating_atomic_tests floating_atomic_main.cpp)
mint_tool(mint_type_recovery_tests type_recovery_main.cpp)
mint_tool(mint_codeview_lines_tests codeview_lines_main.cpp)
mint_tool(mint_riscv_abi_tests riscv_abi_main.cpp)
mint_tool(mint_aapcs_aggregate_tests aapcs_aggregate_main.cpp)
mint_tool(mint_memory_phi_tests memory_phi_main.cpp)
mint_tool(mint_optimization_soundness_test optimization_soundness_main.cpp)
mint_tool(mint_expression_reduction_test expression_reduction_main.cpp)
mint_tool(mint_source_navigation_test source_navigation_main.cpp)
mint_tool(mint_pdb_omap_test pdb_omap_main.cpp)
mint_tool(mint_bounded_inflate_test bounded_inflate_main.cpp)
mint_tool(mint_analysis_cancellation_test analysis_cancellation_main.cpp)
mint_tool(mint_arm_vfp_tests arm_vfp_main.cpp)
mint_tool(mint_debugger_portability_tests debugger_portability_main.cpp)
mint_tool(mint_msvc_rtti_test msvc_rtti_main.cpp)
mint_tool(mint_arm_neon_tests arm_neon_main.cpp)
mint_tool(mint_interprocedural_session_test interprocedural_session_main.cpp)
mint_tool(mint_interprocedural_memory_tests interprocedural_memory_main.cpp)
mint_tool(mint_interprocedural_types_test interprocedural_types_main.cpp)
mint_tool(mint_layout_propagation_test layout_propagation_main.cpp)
mint_tool(mint_layout_propagation_oracle layout_propagation_oracle_main.cpp)
mint_tool(mint_x86_switch_test x86_switch_main.cpp)
mint_tool(mint_arm64_switch_test arm64_switch_main.cpp)
mint_tool(mint_computed_transfer_test computed_transfer_main.cpp)
mint_tool(mint_computed_chain_test computed_chain_main.cpp)
mint_tool(mint_x86_tail_call_test x86_tail_call_main.cpp)
mint_tool(mint_tail_call_state_test tail_call_state_main.cpp)
mint_tool(mint_tail_call_ir_test tail_call_ir_main.cpp)
mint_tool(mint_interpreter_test interpreter_main.cpp)
mint_tool(mint_interprocedural_type_session_test interprocedural_type_session_main.cpp)
mint_tool(mint_prototype_edit_test prototype_edit_main.cpp)
mint_tool(mint_type_memory_test type_memory_main.cpp)
mint_tool(mint_memory_dependency_test memory_dependency_main.cpp)
mint_tool(mint_memory_effects_test memory_effects_main.cpp)
mint_tool(mint_memory_effects_oracle memory_effects_oracle_main.cpp)
mint_tool(mint_callee_cache_test callee_cache_main.cpp)
mint_tool(mint_library_contracts library_contracts_main.cpp)
mint_tool(mint_memory_trace memory_trace_main.cpp)
mint_tool(mint_compiled_layouts compiled_layouts_main.cpp)
mint_tool(mint_callee_cleanup_test callee_cleanup_main.cpp)
mint_tool(mint_dalvik_test dalvik_main.cpp)
mint_tool(mint_release09_forms_test release09_forms_main.cpp)
mint_tool(mint_loader_depth_test loader_depth_main.cpp)
mint_tool(mint_container_facts container_facts_main.cpp)
mint_tool(mint_optional_metadata_test optional_metadata_main.cpp)
mint_tool(mint_security_open_test security_open_main.cpp)
mint_tool(mint_determinism_test determinism_main.cpp)
option(MINT_HOST_CORPUS "Generate a reproducible seven-mode native compiler corpus" OFF)
if(MINT_HOST_CORPUS)
    include(${CMAKE_CURRENT_LIST_DIR}/corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/big_endian_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/debug_loader_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/dwarf_endian_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/riscv_abi_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/aapcs_aggregate_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/msvc_rtti_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/x86_switch_corpus.cmake)
    add_dependencies(mint_x86_switch_test mint_x86_switch_corpus_files)
    include(${CMAKE_CURRENT_LIST_DIR}/arm64_switch_corpus.cmake)
    add_dependencies(mint_arm64_switch_test mint_arm64_switch_corpus_files)
    add_dependencies(mint_x86_tail_call_test mint_x86_tail_corpus_files)
    add_dependencies(mint_determinism_test mint_native_corpus_files)
    add_dependencies(mint_msvc_rtti_test mint_msvc_rtti_corpus_files)
    add_dependencies(mint_aapcs_aggregate_tests mint_aapcs_aggregate_corpus_files)
    add_dependencies(mint_riscv_abi_tests mint_riscv_abi_corpus_files)
    mint_tool(mint_corpus_test corpus_main.cpp)
    add_dependencies(mint_corpus_test mint_native_corpus_files)
    add_dependencies(mint_platform_extensions_test mint_dwarf_corpus_files)
    add_dependencies(mint_exception_metadata_test mint_exception_corpus_files)
    add_dependencies(mint_external_debug_test mint_debug_loader_corpus_files)
    add_dependencies(mint_cxx_metadata_test mint_debug_loader_corpus_files)
    add_dependencies(mint_pdb_test mint_debug_loader_corpus_files)
endif()
add_library(mint_sample_plugin MODULE ${CMAKE_CURRENT_LIST_DIR}/fixtures/sample_plugin.c)
target_include_directories(mint_sample_plugin PRIVATE ${CORE_DIR}/src/main/cpp)
add_dependencies(mint_plugin_test mint_sample_plugin)
mint_tool(mint_architecture_sdk_test architecture_sdk_main.cpp)
add_library(mint_sample_architecture MODULE ${CMAKE_CURRENT_LIST_DIR}/fixtures/sample_architecture.c)
add_library(mint_sample_semantics MODULE ${CMAKE_CURRENT_LIST_DIR}/fixtures/architecture_semantics_sample.c)
target_include_directories(mint_sample_semantics PRIVATE ${CORE_DIR}/src/main/cpp)
add_library(mint_sample_extension MODULE ${CMAKE_CURRENT_LIST_DIR}/fixtures/plugin_extension_sample.c)
target_include_directories(mint_sample_extension PRIVATE ${CORE_DIR}/src/main/cpp)
target_include_directories(mint_sample_architecture PRIVATE ${CORE_DIR}/src/main/cpp)
add_dependencies(mint_architecture_sdk_test mint_sample_architecture mint_sample_plugin mint_sample_semantics)
add_dependencies(mint_plugin_test mint_sample_extension)
mint_tool(mint_sdk_contract_test sdk_contract_main.cpp)
add_library(mint_sdk_contract MODULE fixtures/sdk_contract.c)
target_include_directories(mint_sdk_contract PRIVATE ${CORE_DIR}/src/main/cpp)
add_library(mint_sdk_bad_arch MODULE fixtures/sdk_contract.c)
target_include_directories(mint_sdk_bad_arch PRIVATE ${CORE_DIR}/src/main/cpp)
target_compile_definitions(mint_sdk_bad_arch PRIVATE MINT_TEST_BAD_ARCH=1)
add_dependencies(mint_sdk_contract_test mint_sdk_contract mint_sdk_bad_arch)
mint_tool(mint_sdk_examples_test sdk_examples_main.cpp)
mint_tool(mint_headless headless_main.cpp)
if(MINT_HOST_CORPUS)
    include(${CMAKE_CURRENT_LIST_DIR}/elf64_semantics.cmake)
endif()
get_property(MINT_HOST_TOOL_TARGETS GLOBAL PROPERTY MINT_HOST_TOOLS)
add_custom_target(mint_host_tools DEPENDS ${MINT_HOST_TOOL_TARGETS})
if(MINT_HOST_CORPUS)
    add_dependencies(mint_host_tools mint_elf64_semantics_fixtures)
endif()
enable_testing()
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    if(UNIX)
        add_test(NAME headless_cancel COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/headless_cancel_test.py" $<TARGET_FILE:mint_headless>
            "${CORE_DIR}/src/main/assets/libmintdemo.so")
        set_tests_properties(headless_cancel PROPERTIES TIMEOUT 60)
    endif()
    add_test(NAME production_support_matrix COMMAND "${Python3_EXECUTABLE}"
        "${CORE_DIR}/../tools/mint_verify_support_matrix.py")
    add_test(NAME annotation_merge COMMAND ${CMAKE_COMMAND} -E env
        MINT_MERGE_TOOL=$<TARGET_FILE:mint_headless>
        ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/merge_test.py)
    add_test(NAME headless_batch COMMAND ${CMAKE_COMMAND} -E env
        MINT_BATCH_TOOL=$<TARGET_FILE:mint_headless>
        ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/batch_test.py)
    if(UNIX)
        add_test(NAME analysis_budget COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/analysis_budget_test.py" $<TARGET_FILE:mint_analysis_budget_test>)
        set_tests_properties(analysis_budget PROPERTIES TIMEOUT 120)
        add_test(NAME automation_json_contract COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/automation_json_test.py" $<TARGET_FILE:mint_headless>)
        set_tests_properties(automation_json_contract PROPERTIES TIMEOUT 180)
    endif()
    # Projects that release 0.9 wrote: their variable names stand on the same variables.
    add_test(NAME release09_names COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/release09_names_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_CURRENT_LIST_DIR}/fixtures/release09")
    set_tests_properties(release09_names PROPERTIES TIMEOUT 600 LABELS prod003)
endif()
add_test(NAME types COMMAND mint_types_test)
add_test(NAME ssa_opaque_join COMMAND mint_ssa_test)
add_test(NAME ssa_depth COMMAND mint_ssa_depth_test)
add_test(NAME expression_depth COMMAND mint_expression_depth_test)
add_test(NAME unwind COMMAND mint_unwind_test)
add_test(NAME native_loaders COMMAND mint_native_loader_test)
add_test(NAME program_platform COMMAND mint_program_platform_test)
add_test(NAME program_cache COMMAND mint_program_cache_test)
# Three architectures, nine edits each and a per-class substitution block; ~2 min
# under ASan.
set_tests_properties(program_cache PROPERTIES TIMEOUT 300)
add_test(NAME program_recovery COMMAND mint_program_recovery_test $<TARGET_FILE:mint_headless>)
# One row of the derived-artifact invalidation table per case, plus row-removal
# mutations that must fail their own check.
add_test(NAME invalidation COMMAND mint_invalidation_test)
set_tests_properties(invalidation PROPERTIES TIMEOUT 120 LABELS prod003)
set_tests_properties(program_recovery PROPERTIES TIMEOUT 300)
add_test(NAME program_migration COMMAND mint_program_migration_test)
set_tests_properties(program_migration PROPERTIES TIMEOUT 120)
# One seeded schedule per run: edits, prototype/type changes, code and table
# patches, undo/redo, reopens, cache damage, a MINTPR01 migration and an archive
# round trip, with a fresh-full comparison every fifth step. MINT_STATE_STEPS
# shortens it for CI; the default is the long run.
add_test(NAME program_state COMMAND mint_program_state_test)
set_tests_properties(program_state PROPERTIES TIMEOUT 600)
add_test(NAME stack_analysis COMMAND mint_stack_analysis_test)
add_test(NAME elf32 COMMAND mint_elf32_test)
add_test(NAME dwarf COMMAND mint_dwarf_test)
add_test(NAME big_endian COMMAND mint_big_endian_test)
add_test(NAME lua COMMAND mint_lua_test)
add_test(NAME assembler COMMAND mint_assembler_test)
add_test(NAME native_isa COMMAND mint_native_isa_test)
add_test(NAME plugin_sdk COMMAND mint_plugin_test $<TARGET_FILE:mint_sample_plugin> $<TARGET_FILE:mint_sample_extension>)
add_test(NAME sdk_contract COMMAND mint_sdk_contract_test $<TARGET_FILE:mint_sdk_contract> $<TARGET_FILE:mint_sdk_bad_arch>)
set_tests_properties(sdk_contract PROPERTIES TIMEOUT 30)
if(UNIX AND Python3_Interpreter_FOUND)
    add_test(NAME sdk_external_examples COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_LIST_DIR}/sdk_examples_test.py" $<TARGET_FILE:mint_sdk_examples_test>
        "${CMAKE_COMMAND}" "${CMAKE_C_COMPILER}")
    set_tests_properties(sdk_external_examples PROPERTIES TIMEOUT 180)
endif()
add_test(NAME architecture_sdk COMMAND mint_architecture_sdk_test $<TARGET_FILE:mint_sample_architecture> $<TARGET_FILE:mint_sample_plugin> $<TARGET_FILE:mint_sample_semantics>)
add_test(NAME debugger_protocols COMMAND mint_debugger_test)
add_test(NAME version_tracking COMMAND mint_version_tracking_test)
add_test(NAME indirect_flow COMMAND mint_indirect_flow_test)
add_test(NAME analysis_memory COMMAND mint_analysis_memory_test)
add_test(NAME no_return_proof COMMAND mint_no_return_test)
add_test(NAME interprocedural_prototypes COMMAND mint_interprocedural_test)
add_test(NAME call_signatures COMMAND mint_call_signature_test)
add_test(NAME exception_metadata COMMAND mint_exception_metadata_test)
add_test(NAME control_flow_ast COMMAND mint_control_flow_ast_test)
add_test(NAME stage_boundary_generated_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_control_flow_ast_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/stage_boundary_c_test.cmake)
set_tests_properties(stage_boundary_generated_c PROPERTIES TIMEOUT 60)
add_test(NAME control_flow_random_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_control_flow_ast_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/control_flow_random_test.cmake)
set_tests_properties(control_flow_random_c PROPERTIES TIMEOUT 600)
add_test(NAME function_origin COMMAND mint_function_origin_test $<TARGET_FILE:mint_headless>)
add_dependencies(mint_function_origin_test mint_headless)
add_test(NAME signature_libraries COMMAND mint_signature_library_test)
add_test(NAME platform_extensions COMMAND mint_platform_extensions_test)
add_test(NAME pe32 COMMAND mint_pe32_test)
add_test(NAME external_debug COMMAND mint_external_debug_test)
add_test(NAME debug_identity_contract COMMAND mint_debug_identity_test)
add_test(NAME analysis_depth COMMAND mint_analysis_depth_tests)
add_test(NAME floating_atomic_semantics COMMAND mint_floating_atomic_tests)
add_test(NAME type_recovery_semantics COMMAND mint_type_recovery_tests)
add_test(NAME codeview_source_lines COMMAND mint_codeview_lines_tests)
add_test(NAME riscv_calling_conventions COMMAND mint_riscv_abi_tests)
add_test(NAME aapcs_aggregate_storage COMMAND mint_aapcs_aggregate_tests)
add_test(NAME memory_phi_semantics COMMAND mint_memory_phi_tests)
add_test(NAME optimization_soundness_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_optimization_soundness_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/optimization_soundness_c_test.cmake)
set_tests_properties(optimization_soundness_c PROPERTIES TIMEOUT 180 LABELS prod006)
add_test(NAME expression_reduction_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_expression_reduction_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -DCASES=expression-reduction-cases
    -DSUPPORT=${CMAKE_CURRENT_LIST_DIR}/../../docs/user
    # Random code compares values with themselves and may not read a parameter. Conditions are joined as the
    # processor joins them, bit by bit. A condition that chooses between two empty ways is not written, but what
    # was computed for it is.
    "-DALLOWED_WARNINGS=-Wno-unused-but-set-variable$<SEMICOLON>-Wno-bitwise-instead-of-logical$<SEMICOLON>-Wno-tautological-compare$<SEMICOLON>-Wno-tautological-constant-compare$<SEMICOLON>-Wno-unused-parameter$<SEMICOLON>-Wno-type-limits"
    -P ${CMAKE_CURRENT_LIST_DIR}/optimization_soundness_c_test.cmake)
set_tests_properties(expression_reduction_c PROPERTIES TIMEOUT 180 LABELS prod006)
add_test(NAME source_navigation COMMAND mint_source_navigation_test)
add_test(NAME pdb_omap_mapping COMMAND mint_pdb_omap_test)
add_test(NAME bounded_inflate COMMAND mint_bounded_inflate_test)
add_test(NAME analysis_cancellation COMMAND mint_analysis_cancellation_test ${CORE_DIR}/src/main/assets/libmintdemo.so)
add_test(NAME edit_fallback COMMAND mint_analysis_cancellation_test --profile-edits)
set_tests_properties(edit_fallback PROPERTIES TIMEOUT 90)
set_tests_properties(analysis_cancellation bounded_inflate PROPERTIES TIMEOUT 30)
add_test(NAME arm_vfp_semantics COMMAND mint_arm_vfp_tests)
add_test(NAME debugger_portability COMMAND mint_debugger_portability_tests)
add_test(NAME microsoft_rtti COMMAND mint_msvc_rtti_test)
add_test(NAME arm_neon_semantics COMMAND mint_arm_neon_tests)
add_test(NAME interprocedural_session_memory COMMAND mint_interprocedural_session_test)
add_test(NAME interprocedural_memory_effects COMMAND mint_interprocedural_memory_tests)
add_test(NAME interprocedural_type_evidence COMMAND mint_interprocedural_types_test)
add_test(NAME layout_propagation_rules COMMAND mint_layout_propagation_test)
add_test(NAME layout_propagation_oracle COMMAND mint_layout_propagation_oracle 300)
add_test(NAME x86_pic_switch COMMAND mint_x86_switch_test)
add_test(NAME arm64_guarded_switch COMMAND mint_arm64_switch_test)
add_test(NAME computed_transfers COMMAND mint_computed_transfer_test)
add_test(NAME computed_chains COMMAND mint_computed_chain_test)
add_test(NAME computed_chains_generated_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_computed_chain_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/computed_chain_c_test.cmake)
add_test(NAME x86_tail_calls COMMAND mint_x86_tail_call_test)
add_test(NAME tail_call_state COMMAND mint_tail_call_state_test)
add_test(NAME tail_call_ir COMMAND mint_tail_call_ir_test)
add_test(NAME interpreter_boundaries COMMAND mint_interpreter_test)
add_test(NAME tail_call_generated_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_tail_call_ir_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/tail_call_c_test.cmake)
set_tests_properties(tail_call_generated_c PROPERTIES TIMEOUT 60)
add_test(NAME interprocedural_type_session COMMAND mint_interprocedural_type_session_test)
add_test(NAME prototype_edit COMMAND mint_prototype_edit_test)
add_test(NAME type_memory_contract COMMAND mint_type_memory_test)
add_test(NAME memory_dependencies COMMAND mint_memory_dependency_test)
add_test(NAME memory_effect_rules COMMAND mint_memory_effects_test)
add_test(NAME callee_cleanup COMMAND mint_callee_cleanup_test)
# Every instruction of a DEX method: its length, its text and what it computes.
add_test(NAME dalvik_methods COMMAND mint_dalvik_test)
# The names that 0.9 saved belong to its form of the code, one instruction at a time.
add_test(NAME release09_forms COMMAND mint_release09_forms_test "${CMAKE_CURRENT_LIST_DIR}/fixtures/release09_forms.txt")
# Random programs that follow a calling convention: every published fact against an interpreter.
add_test(NAME memory_effect_oracle COMMAND mint_memory_effects_oracle 300)
add_test(NAME callee_cache COMMAND mint_callee_cache_test 60)
add_test(NAME type_memory_generated_c COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_type_memory_test>
    -DCOMPILER=${CMAKE_C_COMPILER}
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/type_memory_c_test.cmake)
set_tests_properties(type_memory_generated_c PROPERTIES TIMEOUT 60)
set_tests_properties(
    program_platform program_cache program_recovery invalidation program_migration
    program_state
    interprocedural_session_memory interprocedural_memory_effects
    interprocedural_type_evidence interprocedural_type_session prototype_edit
    indirect_flow computed_chains x86_pic_switch x86_tail_calls tail_call_state
    PROPERTIES LABELS prod003)
add_custom_target(mint_state_tests DEPENDS
    mint_headless mint_program_platform_test mint_program_cache_test mint_program_recovery_test
    mint_invalidation_test
    mint_program_migration_test mint_program_state_test
    mint_interprocedural_session_test mint_interprocedural_memory_tests
    mint_interprocedural_types_test mint_interprocedural_type_session_test mint_prototype_edit_test
    mint_indirect_flow_test mint_computed_chain_test mint_x86_switch_test mint_arm64_switch_test mint_x86_tail_call_test
    mint_tail_call_state_test)
if(MINT_HOST_CORPUS)
    add_dependencies(mint_state_tests mint_debug_loader_corpus_files)
    foreach(_arch IN ITEMS aarch64 x86_64)
        add_test(NAME elf64_semantics_${_arch} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/elf64_semantics_test.py" $<TARGET_FILE:mint_headless>
            "${CMAKE_C_COMPILER}" "${_arch}" "${CMAKE_CURRENT_BINARY_DIR}/corpus/semantic-score-${_arch}.elf")
        set_tests_properties(elf64_semantics_${_arch} PROPERTIES TIMEOUT 120 LABELS prod004)
        add_test(NAME elf64_production_semantics_${_arch} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/elf64_production_semantics_test.py" $<TARGET_FILE:mint_headless>
            "${CMAKE_C_COMPILER}" "${_arch}" "${CMAKE_CURRENT_BINARY_DIR}/corpus/production-semantics-${_arch}.elf")
        add_test(NAME elf64_reproducibility_${_arch} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/elf64_reproducibility_test.py" $<TARGET_FILE:mint_headless>
            "${_arch}" "${CMAKE_CURRENT_BINARY_DIR}/corpus/production")
        set_tests_properties(elf64_production_semantics_${_arch} elf64_reproducibility_${_arch}
            PROPERTIES TIMEOUT 120 LABELS prod004)
    endforeach()
    # Recovered C against the source it was compiled from, both ISAs, five levels.
    foreach(_suite IN ITEMS semantic_differential semantic_differential_fp)
        add_test(NAME ${_suite} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_LIST_DIR}/semantic_differential_test.py" $<TARGET_FILE:mint_headless>
            "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/${_suite}.c")
        set_tests_properties(${_suite} PROPERTIES TIMEOUT 600 LABELS prod004)
    endforeach()
    add_test(NAME unwind_semantics COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/unwind_semantics_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/unwind.cpp")
    set_tests_properties(unwind_semantics PROPERTIES TIMEOUT 300 LABELS prod004)
    add_test(NAME compiler_idioms COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/compiler_idioms_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/compiler_idioms.c")
    set_tests_properties(compiler_idioms PROPERTIES TIMEOUT 300 LABELS prod004)
    find_program(MINT_PDBUTIL llvm-pdbutil HINTS /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin)
    if(MINT_PDBUTIL)
        add_test(NAME pdb_matrix COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/pdb_matrix_test.py"
            $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${MINT_PDBUTIL}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/pdb_matrix.cpp")
        set_tests_properties(pdb_matrix PROPERTIES TIMEOUT 300 LABELS prod004)
    endif()
    # Cost needs an optimized build without sanitizers and a quiet machine.
    if(NOT MINT_HOST_SANITIZE)
        add_test(NAME quality_baseline COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/../../tools/mint_baseline.py" check
            $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_BINARY_DIR}/corpus" --cost)
        set_tests_properties(quality_baseline PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE LABELS prod004)
    endif()
    add_test(NAME layout_acceptance COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/layout_acceptance_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/layouts.c")
    set_tests_properties(layout_acceptance PROPERTIES TIMEOUT 300 LABELS prod004)
    add_test(NAME cxx_layout COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/cxx_layout_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/cxx_layouts.cpp")
    set_tests_properties(cxx_layout PROPERTIES TIMEOUT 300 LABELS prod004)
    add_test(NAME dwarf_matrix COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/dwarf_matrix_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/dwarf_matrix.c")
    set_tests_properties(dwarf_matrix PROPERTIES TIMEOUT 600 LABELS prod004)
    add_test(NAME source_navigation_compiled COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/source_navigation_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    set_tests_properties(source_navigation_compiled PROPERTIES TIMEOUT 300 LABELS prod004)
    add_test(NAME local_variables COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/local_variables_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/local_variables.c")
    set_tests_properties(local_variables PROPERTIES TIMEOUT 900 LABELS prod004)
    add_test(NAME pseudo_map COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/pseudo_map_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/semantic_differential.c")
    add_test(NAME string_addresses COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/string_addresses_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    # The arguments shown for undeclared callees against the source of every call.
    add_test(NAME call_arguments COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/call_arguments_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/call_arguments.c")
    # The same for callers that know which registers a function of their file leaves alone, as GCC compiles them.
    add_test(NAME call_arguments_kept COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/call_arguments_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/call_arguments.c" --kept)
    add_test(NAME function_results_kept COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/function_results_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/function_results.c" --kept)
    add_test(NAME number_registers_kept COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/number_registers_test.py" $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" --kept)
    # The arguments that a literal format names, in eleven kinds of files: recovered functions print what the source prints.
    add_test(NAME format_calls COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/format_calls_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/format_calls.c")
    # The results of undeclared functions against the source, and the same values from both when they run.
    add_test(NAME function_results COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/function_results_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/function_results.c")
    # Jumps into the middle of an instruction: the recovered functions run and return what the assembly returns.
    add_test(NAME overlapping_code COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/overlapping_code_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}")
    # Functions that never return, and the code behind their calls, against the source.
    add_test(NAME no_return COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/no_return_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/no_return.c")
    # Functions that end with a jump to another one: whose code is whose, against the source, saved projects and patches.
    add_test(NAME leaving_jumps COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/leaving_jumps_test.py"
        $<TARGET_FILE:mint_headless> $<TARGET_FILE:mint_leaving_jumps_test> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/leaving_jumps.c")
    # Tables that nothing limits, behind the jump in ARM and Thumb code: every case and its label.
    add_test(NAME open_tables COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/open_tables_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    # Tables of distances in the data that nothing limits: every case, a saved project, and the recovered functions.
    add_test(NAME open_switches COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/open_switches_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/open_switches.c")
    # Conditional instructions of ARM and Thumb and the `switch` of GCC: recovered functions, and random code in the interpreter.
    add_test(NAME conditional_code COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/conditional_code_test.py"
        $<TARGET_FILE:mint_headless> $<TARGET_FILE:mint_conditional_code_test> $<TARGET_FILE:mint_decided_branches_test> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}")
    # Conditions that the code in front of a jump decides: recovered functions, saved projects, edits, and random code in the interpreter.
    add_test(NAME decided_branches COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/decided_branches_test.py"
        $<TARGET_FILE:mint_headless> $<TARGET_FILE:mint_decided_branches_test> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}")
    # Calls through the pointers the loader fills, for ELF, PE and Mach-O, against the same source linked with stubs.
    add_test(NAME import_slots COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/import_slots_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/import_slots.c")
    # Callees of 32-bit Windows that take their arguments off the stack. The name of an import does not say so.
    add_test(NAME removed_arguments COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/removed_arguments_test.py"
        $<TARGET_FILE:mint_headless> $<TARGET_FILE:mint_callee_cleanup_test> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/removed_arguments.c")
    # Functions that end with a jump leave their stack arguments to the next one, such as those of a linker that lead to an import.
    add_test(NAME jump_arguments COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/jump_arguments_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/jump_arguments.c")
    # Functions that end with a call through a pointer, of which the compiler makes a jump, and the stubs of own functions.
    add_test(NAME pointer_exits COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/pointer_exits_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/pointer_exits.c")
    add_test(NAME guard_dispatch COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/guard_dispatch_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/guard_dispatch.c")
    set_tests_properties(guard_dispatch PROPERTIES TIMEOUT 120 LABELS prod004)
    # Helpers like `__chkstk` there, which lower the stack pointer of their caller.
    add_test(NAME stack_room COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/stack_room_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/stack_room.c")
    # Jumps that the linker leads through its own instructions, in Thumb code to every import, elsewhere to far code.
    add_test(NAME linker_thunks COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/linker_thunks_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/linker_thunks.c")
    # Pieces of functions that the linker moves because of a fault of the processor: the same text as without them.
    add_test(NAME moved_code COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/moved_code_test.py" $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    # Functions that only their address leads to: found, missed and invented ones against the symbols, in ten kinds of files.
    add_test(NAME address_entries COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/address_entries_test.py"
        $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/address_entries.c")
    # Functions that only the unwind table of an ARM library names, against the symbols, with ARM and Thumb code side by side.
    add_test(NAME unwind_starts COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/unwind_starts_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/unwind_starts.cpp")
    add_test(NAME number_registers COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/number_registers_test.py" $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" --set 0 13 15)
    add_test(NAME argument_lists COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/argument_lists_test.py" $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    add_test(NAME unknown_results COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/unknown_results_test.py"
        $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/unknown_results.c")
    # The time that long functions, and files with many functions, take in proportion to their length.
    add_test(NAME long_functions COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/long_functions_test.py" $<TARGET_FILE:mint_headless> "${_mint_corpus_clang}")
    set_tests_properties(long_functions PROPERTIES TIMEOUT 900 LABELS prod004)
    set_tests_properties(pseudo_map string_addresses call_arguments format_calls function_results overlapping_code decided_branches conditional_code no_return leaving_jumps open_tables open_switches import_slots removed_arguments jump_arguments pointer_exits stack_room linker_thunks moved_code address_entries unwind_starts number_registers argument_lists unknown_results
        call_arguments_kept function_results_kept number_registers_kept PROPERTIES TIMEOUT 300 LABELS prod004)
    # Lifted code of the same fixtures run in the interpreter, all seven modes.
    add_test(NAME machine_execution COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/machine_execution_test.py"
        $<TARGET_FILE:mint_machine_execution_test> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}")
    # Single x86 instructions on the processor, in the interpreter and as recovered C.
    add_test(NAME x86_instructions COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/x86_instructions_test.py"
        $<TARGET_FILE:mint_machine_execution_test> $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}")
    set_tests_properties(x86_instructions PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300 LABELS prod004)
    add_test(NAME x86_cmpxchg COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/x86_instructions_test.py"
        $<TARGET_FILE:mint_machine_execution_test> $<TARGET_FILE:mint_headless> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}" --cmpxchg)
    set_tests_properties(x86_cmpxchg PROPERTIES TIMEOUT 120 LABELS prod004)
    # The 80-bit numbers of the x87 registers against exact results.
    add_test(NAME float80_arithmetic COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/float80_test.py" $<TARGET_FILE:mint_float80_test>)
    set_tests_properties(float80_arithmetic PROPERTIES TIMEOUT 120 LABELS prod004)
    add_test(NAME isa_inventory COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/isa_inventory_test.py"
        $<TARGET_FILE:mint_isa_inventory> $<TARGET_FILE:mint_machine_execution_test> "${CMAKE_C_COMPILER}" "${_mint_corpus_clang}"
        "${CORE_DIR}/.." "${CMAKE_CURRENT_BINARY_DIR}/corpus")
    # Values placed by the ABI model against the code Clang emits for the same prototype.
    add_test(NAME abi_matrix COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/abi_matrix_test.py"
        $<TARGET_FILE:mint_abi_matrix_test> "${_mint_corpus_clang}")
    # Every recovered case label against the block the lifted code really enters.
    add_test(NAME switch_matrix COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/switch_matrix_test.py"
        $<TARGET_FILE:mint_switch_matrix_test> "${_mint_corpus_clang}" --host-compiler "${CMAKE_C_COMPILER}")
    # Signatures inferred without declarations against the storage of the declared types.
    add_test(NAME signature_inference COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/signature_inference_test.py"
        $<TARGET_FILE:mint_signature_inference_test> "${_mint_corpus_clang}")
    add_test(NAME container_matrix COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/container_matrix_test.py"
        $<TARGET_FILE:mint_container_facts> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/container_matrix.c")
    add_test(NAME optional_metadata COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/container_matrix_test.py"
        $<TARGET_FILE:mint_optional_metadata_test> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/container_matrix.c" --damage)
    # A library contract is for one function of one library, not for a name.
    add_test(NAME library_contracts COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/library_contract_test.py"
        $<TARGET_FILE:mint_library_contracts> "${_mint_corpus_clang}")
    # Compiled code in the interpreter: every published memory fact has to hold in every run.
    add_test(NAME memory_trace COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/memory_trace_test.py"
        $<TARGET_FILE:mint_memory_trace> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/memory_trace.c")
    # Recovered layouts against the offsets the compiler wrote into the same image.
    add_test(NAME compiled_layouts COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/compiled_layouts_test.py"
        $<TARGET_FILE:mint_compiled_layouts> "${_mint_corpus_clang}" "${CMAKE_CURRENT_LIST_DIR}/fixtures/compiled_layouts.c")
    set_tests_properties(machine_execution isa_inventory abi_matrix switch_matrix signature_inference container_matrix optional_metadata library_contracts memory_trace compiled_layouts PROPERTIES TIMEOUT 300 LABELS prod004)
    add_test(NAME x86_pic_switch_compiler_corpus COMMAND mint_x86_switch_test ${MINT_X86_SWITCH_BINARIES})
    add_test(NAME arm64_guarded_switch_compiler_corpus COMMAND mint_arm64_switch_test ${MINT_ARM64_SWITCH_BINARIES})
    add_test(NAME x86_pic_switch_copy_elided_corpus COMMAND mint_x86_switch_test --copy-elided ${MINT_X86_COPY_ELIDED_BINARY})
    add_test(NAME x86_tail_call_compiler_corpus COMMAND mint_x86_tail_call_test ${MINT_X86_TAIL_BINARIES})
    set_tests_properties(x86_pic_switch_compiler_corpus x86_pic_switch_copy_elided_corpus
        x86_tail_call_compiler_corpus PROPERTIES LABELS prod003)
    add_test(NAME microsoft_rtti_compiler_corpus COMMAND mint_msvc_rtti_test ${MINT_MSVC_RTTI_BINARIES})
    add_test(NAME aapcs_aggregate_compiler_corpus COMMAND mint_aapcs_aggregate_tests ${MINT_AAPCS_AGGREGATE_BINARIES})
    add_test(NAME riscv_abi_compiler_corpus COMMAND mint_riscv_abi_tests ${MINT_RISCV_ABI_ARGUMENTS})
    # Same bytes, permuted root order: one debug fixture per ISA that exercises a
    # different decoder, so an order-sensitive pass cannot hide in one of them.
    set(MINT_DETERMINISM_BINARIES ${MINT_CORPUS_BINARIES})
    list(FILTER MINT_DETERMINISM_BINARIES INCLUDE REGEX "/(aarch64|arm|thumb|x86_64)-O2\\.elf$")
    add_test(NAME determinism_compiler_corpus COMMAND mint_determinism_test ${MINT_DETERMINISM_BINARIES})
    set_tests_properties(determinism_compiler_corpus PROPERTIES LABELS prod006 TIMEOUT 180)
endif()
add_test(NAME loader_depth COMMAND mint_loader_depth_test)
add_test(NAME security_open_contract COMMAND mint_security_open_test)
add_test(NAME determinism COMMAND mint_determinism_test ${CORE_DIR}/src/main/assets/libmintdemo.so)
set_tests_properties(determinism PROPERTIES LABELS prod006 TIMEOUT 120)
if(MINT_HOST_CORPUS)
    include(${CMAKE_CURRENT_LIST_DIR}/production_corpus.cmake)
    include(${CMAKE_CURRENT_LIST_DIR}/scope04_corpus.cmake)
    add_test(NAME native_compiler_corpus COMMAND mint_corpus_test ${MINT_CORPUS_BINARIES} ${MINT_CORPUS_LIBRARIES})
    set_tests_properties(native_compiler_corpus PROPERTIES TIMEOUT 300)
    add_test(NAME big_endian_cxx COMMAND mint_cxx_metadata_test ${MINT_BIG_ENDIAN_CXX})
    add_test(NAME big_endian_exceptions COMMAND mint_exception_metadata_test ${MINT_BIG_ENDIAN_EXCEPTIONS})
    add_test(NAME big_endian_compiler_corpus COMMAND mint_big_endian_test ${MINT_BIG_ENDIAN_BINARIES})
    add_test(NAME dwarf_program_integration COMMAND mint_platform_extensions_test ${MINT_DWARF_BINARIES})
    add_test(NAME real_exception_metadata COMMAND mint_exception_metadata_test ${MINT_EXCEPTION_BINARIES})
    add_test(NAME external_debug_integration COMMAND mint_external_debug_test ${MINT_DEBUG_LOADER_BINARIES})
    # The debug-binding payload class needs a real external object; it is the
    # `--only-keep-debug` sidecar of that fixture list.
    list(GET MINT_DEBUG_LOADER_BINARIES 1 MINT_DEBUG_SIDECAR)
    add_test(NAME program_migration_debug COMMAND mint_program_migration_test
        "${MINT_DEBUG_SIDECAR}")
    set_tests_properties(program_migration_debug PROPERTIES TIMEOUT 120 LABELS prod003)
    add_test(NAME cxx_group_reconstruction COMMAND mint_cxx_metadata_test ${MINT_CXX_GROUP_FIXTURE})
    add_test(NAME pdb_program_integration COMMAND mint_pdb_test ${MINT_PDB_BINARIES})
endif()
add_test(NAME headless_summary COMMAND mint_headless ${CORE_DIR}/src/main/assets/libmintdemo.so summary)
add_test(NAME feature_demo COMMAND mint_feature_test ${CORE_DIR}/src/main/assets/libmintdemo.so)
add_test(NAME program_outline COMMAND mint_program_outline_test ${CORE_DIR}/src/main/assets/libmintdemo.so)
add_test(NAME headless_script COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_headless>
    -DINPUT=${CORE_DIR}/src/main/assets/libmintdemo.so
    -DSCRIPT=${CMAKE_CURRENT_LIST_DIR}/fixtures/codebrowser.mint
    -DTEMP_ROOT=${CMAKE_CURRENT_BINARY_DIR}
    -P ${CMAKE_CURRENT_LIST_DIR}/headless_test.cmake)
add_test(NAME support_matrix_mirror COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_LIST_DIR}/contract_mirror_test.py $<TARGET_FILE:mint_headless>
    ${CORE_DIR}/../docs/production/support-matrix.json
    ${CORE_DIR}/src/main/assets/libmintdemo.so)
set_tests_properties(support_matrix_mirror PROPERTIES TIMEOUT 120)
# Process death and cold start. A child is SIGSTOPped on a save boundary, killed
# there and reopened by a fresh process; the confirmed edits must survive, the
# unfinished operation must be reported and ignored, and the reopened views must
# equal an independent full analysis. See project_process_death_test.py.
add_test(NAME project_process_death COMMAND "${Python3_EXECUTABLE}"
    ${CMAKE_CURRENT_LIST_DIR}/project_process_death_test.py $<TARGET_FILE:mint_headless>)
set_tests_properties(project_process_death PROPERTIES TIMEOUT 300)
# The stale read a user would see: `decompile`/`ir` after a patch. Enabled, the
# second rendering differs; with the table off, the first rendering is printed
# again byte for byte and `derived-status` names the invalidated artifact.
add_test(NAME invalidation_headless COMMAND "${Python3_EXECUTABLE}"
    ${CMAKE_CURRENT_LIST_DIR}/invalidation_headless_test.py $<TARGET_FILE:mint_headless>)
set_tests_properties(invalidation_headless PROPERTIES TIMEOUT 120)

# JNI stays unsanitized: the system JVM has no preloaded ASan runtime.
find_package(JNI)
if(JNI_FOUND)
    file(GLOB_RECURSE JNI_SOURCES CONFIGURE_DEPENDS ${CORE_DIR}/src/main/cpp/jni/*.cpp)
    add_library(mintcore SHARED ${ENGINE_SOURCES} ${JNI_SOURCES})
    target_include_directories(mintcore PRIVATE ${CORE_DIR}/src/main/cpp ${CMAKE_CURRENT_LIST_DIR}/shim ${JNI_INCLUDE_DIRS})
    target_include_directories(mintcore PRIVATE ${MINT_ENGINE_GENERATED_DIR})
    target_link_libraries(mintcore PRIVATE capstone mint_lua ${MINT_ZLIB_LIBRARY} ${CMAKE_DL_LIBS})
    target_compile_options(mintcore PRIVATE -Wall -Wextra -Wno-unused-parameter)
    set_target_properties(mintcore PROPERTIES SUFFIX ".dylib")
endif()

# Fuzz targets are opt-in, so only the fuzz build carries a smoke test and the
# regression replay. Both fail on a crash or a violated harness invariant.
if(MINT_HOST_FUZZ_PARSERS AND Python3_Interpreter_FOUND)
    add_test(NAME fuzz_wiring COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/fuzz/wiring_test.py
        --build ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(fuzz_wiring PROPERTIES TIMEOUT 600 LABELS fuzz)
    add_test(NAME fuzz_smoke COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/fuzz/driver.py smoke
        --build ${CMAKE_CURRENT_BINARY_DIR} --report ${CMAKE_CURRENT_BINARY_DIR}/fuzz-smoke.json)
    set_tests_properties(fuzz_smoke PROPERTIES TIMEOUT 1200 LABELS fuzz)
    add_test(NAME fuzz_regressions COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/fuzz/driver.py regress
        --build ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(fuzz_regressions PROPERTIES TIMEOUT 600 LABELS fuzz)
endif()
