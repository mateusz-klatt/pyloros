# Verify that tests/c_api_exports_windows.cmake rejects non-release DLLs
# (dynamic /MD runtime, dynamic OpenSSL, or missing DependentLoadFlags 0x800).
foreach(required_var IN ITEMS MODULE HEADER COMPILER_DIR)
    if(NOT DEFINED ${required_var} OR "${${required_var}}" STREQUAL "")
        message(FATAL_ERROR "Expected -D${required_var}=...")
    endif()
endforeach()

set(exports_script "${CMAKE_CURRENT_LIST_DIR}/c_api_exports_windows.cmake")

function(expect_exports_failure label expected_regex)
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            "-DMODULE=${MODULE}"
            "-DHEADER=${HEADER}"
            "-DCOMPILER_DIR=${COMPILER_DIR}"
            ${ARGN}
            -P "${exports_script}"
        RESULT_VARIABLE status
        OUTPUT_VARIABLE stdout
        ERROR_VARIABLE stderr
    )
    set(combined "${stdout}\n${stderr}")
    if(status EQUAL 0)
        message(FATAL_ERROR
            "Negative check '${label}' unexpectedly succeeded for ${MODULE}\n${combined}")
    endif()
    if(NOT combined MATCHES "${expected_regex}")
        message(FATAL_ERROR
            "Negative check '${label}' failed with unexpected error for ${MODULE} "
            "(expected '${expected_regex}'):\n${combined}")
    endif()
endfunction()

expect_exports_failure(
    "SYSTEM_DLLS_ONLY rejects /MD or non-system DLLs"
    "Non-system DLL import"
    -DOPENSSL_STATIC=OFF
    -DSYSTEM_DLLS_ONLY=ON
    -DREQUIRE_DEPENDENT_LOAD_FLAG=OFF
)

expect_exports_failure(
    "OPENSSL_STATIC rejects dynamic OpenSSL DLLs"
    "Unexpected dynamic OpenSSL DLL import"
    -DOPENSSL_STATIC=ON
    -DSYSTEM_DLLS_ONLY=OFF
    -DREQUIRE_DEPENDENT_LOAD_FLAG=OFF
)

expect_exports_failure(
    "REQUIRE_DEPENDENT_LOAD_FLAG rejects DLL without 0x800"
    "DependentLoadFlags"
    -DOPENSSL_STATIC=OFF
    -DSYSTEM_DLLS_ONLY=OFF
    -DREQUIRE_DEPENDENT_LOAD_FLAG=ON
)
