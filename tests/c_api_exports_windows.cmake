if(NOT DEFINED MODULE)
    message(FATAL_ERROR "Expected -DMODULE=<path to pyloros.dll>")
endif()
if(NOT DEFINED HEADER)
    message(FATAL_ERROR "Expected -DHEADER=<path to include/pyloros/pyloros.h>")
endif()

# 1. Verify frozen ABI 1.0 header SHA-256 matches 90c0c4cc98c94177f86a6054c5252c3232284d64a491a80c324967201b26f5ce
# Normalize CRLF to LF so Windows core.autocrlf=true checkouts match the canonical git blob hash.
set(expected_header_sha256 "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e")
file(READ "${HEADER}" header_contents)
string(REPLACE "\r\n" "\n" header_contents_lf "${header_contents}")
string(SHA256 actual_header_sha256 "${header_contents_lf}")
if(NOT actual_header_sha256 STREQUAL expected_header_sha256)
    message(FATAL_ERROR
        "Frozen include/pyloros/pyloros.h SHA-256 mismatch: '${actual_header_sha256}' != '${expected_header_sha256}'")
endif()

# 2. Verify shipped Windows DLL filename per Q1 decision (pyloros.dll)
get_filename_component(module_name "${MODULE}" NAME)
string(TOLOWER "${module_name}" module_name_lower)
if(NOT module_name_lower STREQUAL "pyloros.dll")
    message(FATAL_ERROR "Unexpected Windows shared library filename: '${module_name}' (expected 'pyloros.dll')")
endif()

# 3. Inspect PE exports and imports using dumpbin (MSVC), llvm-objdump (Clang), or objdump (MinGW)
set(tool_hints "")
if(DEFINED COMPILER_DIR AND NOT COMPILER_DIR STREQUAL "")
    list(APPEND tool_hints "${COMPILER_DIR}")
endif()

find_program(DUMPBIN_EXECUTABLE NAMES dumpbin HINTS ${tool_hints})
find_program(LLVM_OBJDUMP_EXECUTABLE NAMES llvm-objdump HINTS ${tool_hints})
find_program(OBJDUMP_EXECUTABLE NAMES objdump HINTS ${tool_hints})

set(symbols "")
set(import_dlls "")

if(DUMPBIN_EXECUTABLE)
    execute_process(
        COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /EXPORTS "${MODULE}"
        RESULT_VARIABLE exp_status
        OUTPUT_VARIABLE exp_output
        ERROR_VARIABLE exp_error
    )
    if(NOT exp_status EQUAL 0)
        message(FATAL_ERROR "dumpbin /EXPORTS failed: ${exp_error}")
    endif()
    string(REPLACE "\r\n" "\n" exp_output "${exp_output}")
    string(REPLACE "\n" ";" exp_lines "${exp_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS exp_lines)
        if(line MATCHES "^[ \t]*ordinal[ \t]+hint[ \t]+RVA[ \t]+name")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*Summary")
                break()
            endif()
            if(line MATCHES "^[ \t]*[0-9]+[ \t]+[0-9A-Fa-f]+[ \t]+[0-9A-Fa-f]+[ \t]+([^ \t(]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
    endforeach()

    execute_process(
        COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /IMPORTS "${MODULE}"
        RESULT_VARIABLE imp_status
        OUTPUT_VARIABLE imp_output
        ERROR_VARIABLE imp_error
    )
    if(NOT imp_status EQUAL 0)
        message(FATAL_ERROR "dumpbin /IMPORTS failed: ${imp_error}")
    endif()
    string(REPLACE "\r\n" "\n" imp_output "${imp_output}")
    string(REPLACE "\n" ";" imp_lines "${imp_output}")
    foreach(line IN LISTS imp_lines)
        if(line MATCHES "^[ \t]+([A-Za-z0-9._-]+\\.[Dd][Ll][Ll])[ \t]*$")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
elseif(LLVM_OBJDUMP_EXECUTABLE)
    execute_process(
        COMMAND "${LLVM_OBJDUMP_EXECUTABLE}" -p "${MODULE}"
        RESULT_VARIABLE obj_status
        OUTPUT_VARIABLE obj_output
        ERROR_VARIABLE obj_error
    )
    if(NOT obj_status EQUAL 0)
        message(FATAL_ERROR "llvm-objdump -p failed: ${obj_error}")
    endif()
    string(REPLACE "\r\n" "\n" obj_output "${obj_output}")
    string(REPLACE "\n" ";" obj_lines "${obj_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS obj_lines)
        if(line MATCHES "^[ \t]*Ordinal[ \t]+RVA[ \t]+Name")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*$" OR line MATCHES "^[A-Za-z]")
                set(in_exports FALSE)
            elseif(line MATCHES "^[ \t]*[0-9]+[ \t]+0x[0-9A-Fa-f]+[ \t]+([^ \t]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
        if(line MATCHES "DLL Name:[ \t]+([^ \t]+)")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
elseif(OBJDUMP_EXECUTABLE)
    execute_process(
        COMMAND "${OBJDUMP_EXECUTABLE}" -p "${MODULE}"
        RESULT_VARIABLE obj_status
        OUTPUT_VARIABLE obj_output
        ERROR_VARIABLE obj_error
    )
    if(NOT obj_status EQUAL 0)
        message(FATAL_ERROR "objdump -p failed: ${obj_error}")
    endif()
    string(REPLACE "\r\n" "\n" obj_output "${obj_output}")
    string(REPLACE "\n" ";" obj_lines "${obj_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS obj_lines)
        if(line MATCHES "\\[Ordinal/Name Pointer\\] Table")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*$")
                set(in_exports FALSE)
            elseif(line MATCHES "^[ \t]*\\[[ \t]*[0-9]+\\][ \t]+([^ \t]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
        if(line MATCHES "DLL Name:[ \t]+([^ \t]+)")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
else()
    message(FATAL_ERROR "No PE inspection tool found (expected dumpbin, llvm-objdump, or objdump)")
endif()

list(SORT symbols)
set(expected
    "pyloros_abi_version"
    "pyloros_attempt_ack_prompt"
    "pyloros_attempt_cancel"
    "pyloros_attempt_get_prompt"
    "pyloros_attempt_poll"
    "pyloros_attempt_release"
    "pyloros_attempt_start"
    "pyloros_client_close"
    "pyloros_client_open_remote"
    "pyloros_client_release"
)
if(NOT symbols STREQUAL expected)
    message(FATAL_ERROR "Unexpected PE exports in ${MODULE}: '${symbols}' (expected '${expected}')")
endif()

# 4. Verify PE imports contain no PC/SC or PAM libraries, list at least one system DLL,
#    and enforce static-OpenSSL / system-DLL-only rules when configured.
list(LENGTH import_dlls import_count)
if(import_count EQUAL 0)
    message(FATAL_ERROR "PE import inspection reported zero imported DLLs for ${MODULE}")
endif()
set(allowed_system_dlls
    "advapi32.dll"
    "bcrypt.dll"
    "bcryptprimitives.dll"
    "crypt32.dll"
    "gdi32.dll"
    "iphlpapi.dll"
    "kernel32.dll"
    "ntdll.dll"
    "ole32.dll"
    "rpcrt4.dll"
    "secur32.dll"
    "user32.dll"
    "ws2_32.dll"
)
foreach(dll IN LISTS import_dlls)
    string(TOLOWER "${dll}" dll_lower)
    foreach(forbidden IN ITEMS "winscard" "pcsclite" "pcsc" "libpam")
        if(dll_lower MATCHES "${forbidden}")
            message(FATAL_ERROR "Forbidden DLL import in ${MODULE}: '${dll}'")
        endif()
    endforeach()
    if(OPENSSL_STATIC)
        if(dll_lower MATCHES "^lib(ssl|crypto)")
            message(FATAL_ERROR "Unexpected dynamic OpenSSL DLL import in static-OpenSSL ${MODULE}: '${dll}'")
        endif()
    endif()
    if(SYSTEM_DLLS_ONLY)
        list(FIND allowed_system_dlls "${dll_lower}" sys_idx)
        if(sys_idx EQUAL -1)
            message(FATAL_ERROR "Non-system DLL import in release ${MODULE}: '${dll}' (allowed: ${allowed_system_dlls})")
        endif()
    endif()
endforeach()

# 5. Verify no C API test-hook symbols or strings were compiled into the shipped DLL
set(c_api_test_hooks_regex
    "set_runtime_overrides_for_tests|reset_runtime_overrides_for_tests|active_worker_count_for_tests|open_test_client_for_tests|set_transport_faults_for_tests|set_resolver_for_tests|configure_pin_for_tests|configure_openssl_init_for_tests|configure_for_tests|apply_overrides_for_tests")
find_program(NM_EXECUTABLE NAMES llvm-nm nm HINTS ${tool_hints})
if(NM_EXECUTABLE)
    execute_process(
        COMMAND "${NM_EXECUTABLE}" "${MODULE}"
        RESULT_VARIABLE nm_status
        OUTPUT_VARIABLE nm_output
        ERROR_VARIABLE nm_error
    )
    if(nm_status EQUAL 0 AND nm_output MATCHES "${c_api_test_hooks_regex}")
        message(FATAL_ERROR "Shipped ${MODULE} contains C API test-hook symbols")
    endif()
endif()
file(STRINGS "${MODULE}" c_api_test_hook_strings REGEX "${c_api_test_hooks_regex}")
if(c_api_test_hook_strings)
    message(FATAL_ERROR "Shipped ${MODULE} contains C API test-hook strings")
endif()

# 6. Verify PE Load Config DependentLoadFlags == 0x0800 (LOAD_LIBRARY_SEARCH_SYSTEM32) on MSVC / clang-cl
if(REQUIRE_DEPENDENT_LOAD_FLAG)
    set(dep_load_flag_hex "")
    if(DUMPBIN_EXECUTABLE)
        execute_process(
            COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /LOADCONFIG "${MODULE}"
            RESULT_VARIABLE lc_status
            OUTPUT_VARIABLE lc_output
            ERROR_VARIABLE lc_error
        )
        if(NOT lc_status EQUAL 0)
            message(FATAL_ERROR "dumpbin /LOADCONFIG failed: ${lc_error}")
        endif()
        if(lc_output MATCHES "[ \t]+([0-9A-Fa-f]+)[ \t]+Dependent Load Flag")
            set(dep_load_flag_hex "${CMAKE_MATCH_1}")
        endif()
    else()
        find_program(LLVM_READOBJ_EXECUTABLE NAMES llvm-readobj HINTS ${tool_hints})
        if(NOT LLVM_READOBJ_EXECUTABLE)
            message(FATAL_ERROR
                "REQUIRE_DEPENDENT_LOAD_FLAG is ON but neither dumpbin nor llvm-readobj was found")
        endif()
        execute_process(
            COMMAND "${LLVM_READOBJ_EXECUTABLE}" --coff-load-config "${MODULE}"
            RESULT_VARIABLE lc_status
            OUTPUT_VARIABLE lc_output
            ERROR_VARIABLE lc_error
        )
        if(NOT lc_status EQUAL 0)
            message(FATAL_ERROR "llvm-readobj --coff-load-config failed: ${lc_error}")
        endif()
        if(lc_output MATCHES "DependentLoadFlags:[ \t]+0[xX]([0-9A-Fa-f]+)")
            set(dep_load_flag_hex "${CMAKE_MATCH_1}")
        endif()
    endif()
    if(dep_load_flag_hex STREQUAL "")
        message(FATAL_ERROR "PE Load Config DependentLoadFlags field not found in ${MODULE}")
    endif()
    string(TOLOWER "${dep_load_flag_hex}" dep_load_flag_lower)
    string(REGEX REPLACE "^0+" "" dep_load_flag_trimmed "${dep_load_flag_lower}")
    if(NOT dep_load_flag_trimmed STREQUAL "800")
        message(FATAL_ERROR
            "Unexpected PE DependentLoadFlags in ${MODULE}: '0x${dep_load_flag_hex}' (expected 0x800 / LOAD_LIBRARY_SEARCH_SYSTEM32)")
    endif()
endif()
