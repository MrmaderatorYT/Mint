# This first production slice is small enough to rebuild for each test run.
# Use the same NDK selection as the broader native compiler corpus.
find_package(Python3 COMPONENTS Interpreter REQUIRED)
set(_production_root "${CMAKE_CURRENT_LIST_DIR}/../..")
set(_production_spec "${_production_root}/quality/corpus")
set(_production_output "${CMAKE_CURRENT_BINARY_DIR}/corpus/production")
set(_production_tools
    --clang "${_mint_corpus_clang}"
    --linker "${_mint_corpus_toolchain}/bin/ld.lld${CMAKE_EXECUTABLE_SUFFIX}"
    --strip "${_mint_corpus_toolchain}/bin/llvm-strip${CMAKE_EXECUTABLE_SUFFIX}")

file(READ "${_production_spec}/manifest.json" _production_manifest)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_production_spec}/manifest.json")
string(JSON _production_program_count LENGTH "${_production_manifest}" programs)
string(JSON _production_target_count LENGTH "${_production_manifest}" targets)
math(EXPR _production_last_program "${_production_program_count} - 1")
math(EXPR _production_last_target "${_production_target_count} - 1")
set(_production_binaries)
set(_production_sources)
foreach(_program_index RANGE ${_production_last_program})
    string(JSON _id GET "${_production_manifest}" programs ${_program_index} id)
    string(JSON _source GET "${_production_manifest}" programs ${_program_index} source)
    list(APPEND _production_sources "${_production_root}/${_source}")
    foreach(_target_index RANGE ${_production_last_target})
        string(JSON _arch MEMBER "${_production_manifest}" targets ${_target_index})
        foreach(_variant IN ITEMS debug stripped)
            list(APPEND _production_binaries "${_production_output}/${_id}-${_arch}-${_variant}.elf")
        endforeach()
    endforeach()
endforeach()

add_custom_command(OUTPUT "${_production_output}/manifest.json" ${_production_binaries}
    COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/generate.py" "${_production_output}" ${_production_tools}
    DEPENDS "${_production_spec}/generate.py" "${_production_spec}/manifest.json" ${_production_sources}
            "${_mint_corpus_clang}" "${_mint_corpus_toolchain}/bin/ld.lld${CMAKE_EXECUTABLE_SUFFIX}"
            "${_mint_corpus_toolchain}/bin/llvm-strip${CMAKE_EXECUTABLE_SUFFIX}"
    VERBATIM COMMENT "Generate the production ELF64 corpus and provenance manifest")
add_custom_target(mint_production_corpus_files DEPENDS "${_production_output}/manifest.json" ${_production_binaries})
add_dependencies(mint_headless mint_production_corpus_files)
add_dependencies(mint_state_tests mint_probe mint_production_corpus_files)

add_test(NAME production_elf64_corpus
    COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/verify.py" "${_production_output}"
        --headless "$<TARGET_FILE:mint_headless>"
        --report "${_production_output}/qualification" ${_production_tools})
set_tests_properties(production_elf64_corpus PROPERTIES TIMEOUT 600)

# The declared manifest is checked without a toolchain, and the generated one
# together with the digests of every file it lists.
add_test(NAME production_corpus_manifest
    COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/manifest_check.py"
        "${_production_spec}/manifest.json")
set_tests_properties(production_corpus_manifest PROPERTIES TIMEOUT 60)
add_test(NAME production_corpus_manifest_files
    COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/manifest_check.py"
        "${_production_output}/manifest.json" --base "${_production_output}")
set_tests_properties(production_corpus_manifest_files PROPERTIES TIMEOUT 120)

# No network dependency. The first check audits the checked-in QA-04 run.
# A provisioned macOS qualifier can additionally rebuild the complete set.
add_test(NAME production_corpus_size_evidence
    COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/production_size.py" --check)
set(MINT_PROGRAMS_ARCHIVE "" CACHE FILEPATH "Pinned TheAlgorithms/C archive for full QA-04 qualification")
if(MINT_PROGRAMS_ARCHIVE)
    add_test(NAME production_corpus_size_rebuild
        COMMAND "${Python3_EXECUTABLE}" "${_production_spec}/production_size.py"
            --archive "${MINT_PROGRAMS_ARCHIVE}" --ndk "${MINT_CORPUS_NDK}"
            --mint "$<TARGET_FILE:mint_headless>" --output "${CMAKE_CURRENT_BINARY_DIR}/corpus/qa04")
    set_tests_properties(production_corpus_size_rebuild PROPERTIES TIMEOUT 2400)
endif()

add_test(NAME function_origin_probe COMMAND ${CMAKE_COMMAND}
    -DTOOL=$<TARGET_FILE:mint_probe>
    -DINPUT=${_production_output}/workspace-demo-aarch64-stripped.elf
    -P ${CMAKE_CURRENT_LIST_DIR}/function_origin_probe_test.cmake)
set_tests_properties(function_origin_probe PROPERTIES TIMEOUT 60 LABELS prod003)

# The longer reference corpus is built by mint_host_tools for qualification.
# The standalone headless and PR smoke targets keep the small fixtures above.
set(_upstream_output "${CMAKE_CURRENT_BINARY_DIR}/corpus/upstream")
set(_upstream_spec "${_production_spec}/upstream_manifest.json")
set(_upstream_script "${_production_spec}/upstream.py")
set(_upstream_tools ${_production_tools}
    --ndk "${MINT_CORPUS_NDK}"
    --clang-cxx "${_mint_corpus_toolchain}/bin/clang++${CMAKE_EXECUTABLE_SUFFIX}"
    --nm "${_mint_corpus_toolchain}/bin/llvm-nm${CMAKE_EXECUTABLE_SUFFIX}")
execute_process(COMMAND "${_mint_corpus_clang}" -print-resource-dir
    OUTPUT_VARIABLE _upstream_resource
    OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
file(READ "${_upstream_spec}" _upstream_manifest)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_upstream_spec}")
string(JSON _upstream_project_count LENGTH "${_upstream_manifest}" projects)
math(EXPR _upstream_last_project "${_upstream_project_count} - 1")

function(mint_upstream_resolve output locator)
    if(locator MATCHES "^toolchain:(.*)$")
        set(value "${_mint_corpus_toolchain}/${CMAKE_MATCH_1}")
    elseif(locator MATCHES "^resource:(.*)$")
        set(value "${_upstream_resource}/${CMAKE_MATCH_1}")
    elseif(locator MATCHES "^ndk:(.*)$")
        set(value "${MINT_CORPUS_NDK}/${CMAKE_MATCH_1}")
    elseif(locator MATCHES "^repo:(.*)$")
        set(value "${_production_root}/${CMAKE_MATCH_1}")
    else()
        message(FATAL_ERROR "Unknown upstream corpus source: ${locator}")
    endif()
    set("${output}" "${value}" PARENT_SCOPE)
endfunction()

set(_upstream_binaries)
set(_upstream_inputs "${MINT_CORPUS_NDK}/source.properties")
foreach(_project_index RANGE ${_upstream_last_project})
    string(JSON _project_id GET "${_upstream_manifest}" projects ${_project_index} id)
    string(JSON _license GET "${_upstream_manifest}" projects ${_project_index} license_file)
    mint_upstream_resolve(_license_path "${_license}")
    list(APPEND _upstream_inputs "${_license_path}")
    string(JSON _artifact ERROR_VARIABLE _artifact_error GET
        "${_upstream_manifest}" projects ${_project_index} artifact)
    if(_artifact_error)
        string(JSON _source_root GET "${_upstream_manifest}" projects ${_project_index} source_root)
        mint_upstream_resolve(_source_root_path "${_source_root}")
        file(GLOB_RECURSE _source_files CONFIGURE_DEPENDS
            "${_source_root_path}/*.h" "${_source_root_path}/*.c" "${_source_root_path}/*.cc")
        list(APPEND _upstream_inputs ${_source_files})
        set(_variants debug stripped)
    else()
        set(_variants packaged)
    endif()
    foreach(_target_index RANGE ${_production_last_target})
        string(JSON _arch MEMBER "${_production_manifest}" targets ${_target_index})
        # Upstream inputs are Android builds; the NDK ships no other variant.
        string(JSON _toolchain GET "${_production_manifest}" targets "${_arch}" toolchain)
        if(NOT _toolchain STREQUAL "android")
            continue()
        endif()
        if(NOT _artifact_error)
            string(REPLACE "{arch}" "${_arch}" _artifact_locator "${_artifact}")
            mint_upstream_resolve(_artifact_path "${_artifact_locator}")
            list(APPEND _upstream_inputs "${_artifact_path}")
        endif()
        foreach(_variant IN LISTS _variants)
            list(APPEND _upstream_binaries "${_upstream_output}/${_project_id}-${_arch}-${_variant}.elf")
        endforeach()
    endforeach()
endforeach()
add_custom_command(OUTPUT "${_upstream_output}/manifest.json" ${_upstream_binaries}
    COMMAND "${Python3_EXECUTABLE}" "${_upstream_script}" "${_upstream_output}" ${_upstream_tools}
    DEPENDS "${_upstream_spec}" "${_upstream_script}" "${_production_spec}/manifest.json"
            "${_production_spec}/generate.py" "${_production_spec}/verify.py" ${_upstream_inputs}
            "${_mint_corpus_clang}" "${_mint_corpus_toolchain}/bin/clang++${CMAKE_EXECUTABLE_SUFFIX}"
            "${_mint_corpus_toolchain}/bin/ld.lld${CMAKE_EXECUTABLE_SUFFIX}"
            "${_mint_corpus_toolchain}/bin/llvm-strip${CMAKE_EXECUTABLE_SUFFIX}"
            "${_mint_corpus_toolchain}/bin/llvm-nm${CMAKE_EXECUTABLE_SUFFIX}"
    VERBATIM COMMENT "Generate upstream Android ELF64 binaries and provenance manifest")
add_custom_target(mint_production_upstream_corpus_files
    DEPENDS "${_upstream_output}/manifest.json" ${_upstream_binaries})
add_dependencies(mint_host_tools mint_production_upstream_corpus_files)

foreach(_arch IN ITEMS aarch64 x86_64)
    add_test(NAME production_upstream_elf64_${_arch}
        COMMAND "${Python3_EXECUTABLE}" "${_upstream_script}" "${_upstream_output}"
            --headless "$<TARGET_FILE:mint_headless>" --verify "${_arch}" ${_upstream_tools})
    set_tests_properties(production_upstream_elf64_${_arch} PROPERTIES TIMEOUT 2460)
endforeach()
# What the search finds in real libraries has to pass the proof that opening a project again asks for.
add_test(NAME saved_analysis_upstream COMMAND mint_determinism_test --restored ${_upstream_binaries})
set_tests_properties(saved_analysis_upstream PROPERTIES TIMEOUT 900 LABELS prod006)
