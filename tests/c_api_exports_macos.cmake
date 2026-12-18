if(NOT DEFINED MODULE)
    message(FATAL_ERROR "Expected -DMODULE=<path to libpyloros.dylib>")
endif()
if(NOT DEFINED HEADER)
    message(FATAL_ERROR "Expected -DHEADER=<path to include/pyloros/pyloros.h>")
endif()

# 1. Verify frozen ABI 1.0 header SHA-256 matches 90c0c4cc98c94177f86a6054c5252c3232284d64a491a80c324967201b26f5ce
set(expected_header_sha256 "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e")
file(SHA256 "${HEADER}" actual_header_sha256)
if(NOT actual_header_sha256 STREQUAL expected_header_sha256)
    message(FATAL_ERROR
        "Frozen include/pyloros/pyloros.h SHA-256 mismatch: '${actual_header_sha256}' != '${expected_header_sha256}'")
endif()

# 2. Verify exported Mach-O symbols via nm -gU match the exact 10 _pyloros_* ABI 1.0 functions
find_program(NM_EXECUTABLE NAMES nm REQUIRED)
execute_process(
    COMMAND "${NM_EXECUTABLE}" -gU "${MODULE}"
    RESULT_VARIABLE nm_status
    OUTPUT_VARIABLE nm_output
    ERROR_VARIABLE nm_error
)
if(NOT nm_status EQUAL 0)
    message(FATAL_ERROR "nm -gU failed: ${nm_error}")
endif()
string(STRIP "${nm_output}" nm_output)
string(REPLACE "\n" ";" nm_lines "${nm_output}")
set(symbols "")
foreach(line IN LISTS nm_lines)
    string(STRIP "${line}" trimmed)
    if(trimmed STREQUAL "")
        continue()
    endif()
    if(NOT trimmed MATCHES "^[0-9A-Fa-f]+ T (_[A-Za-z0-9_]+)$")
        message(FATAL_ERROR "Unexpected non-function or malformed export in ${MODULE}: '${trimmed}'")
    endif()
    list(APPEND symbols "${CMAKE_MATCH_1}")
endforeach()
list(SORT symbols)
set(expected
    "_pyloros_abi_version"
    "_pyloros_attempt_ack_prompt"
    "_pyloros_attempt_cancel"
    "_pyloros_attempt_get_prompt"
    "_pyloros_attempt_poll"
    "_pyloros_attempt_release"
    "_pyloros_attempt_start"
    "_pyloros_client_close"
    "_pyloros_client_open_remote"
    "_pyloros_client_release"
)
if(NOT symbols STREQUAL expected)
    message(FATAL_ERROR "Unexpected Mach-O exports in ${MODULE}: '${symbols}' (expected '${expected}')")
endif()

# 2b. Verify no test-hook symbols were compiled into the shipped dylib (even as local symbols)
execute_process(
    COMMAND "${NM_EXECUTABLE}" -U "${MODULE}"
    RESULT_VARIABLE nm_all_status
    OUTPUT_VARIABLE nm_all_output
    ERROR_VARIABLE nm_all_error
)
if(NOT nm_all_status EQUAL 0)
    message(FATAL_ERROR "nm -U failed: ${nm_all_error}")
endif()
if(nm_all_output MATCHES "for_tests")
    message(FATAL_ERROR "Shipped ${MODULE} contains test-hook symbols matching 'for_tests'")
endif()

# 3. Verify install name (LC_ID_DYLIB) via otool -D is @rpath/libpyloros.dylib
find_program(OTOOL_EXECUTABLE NAMES otool REQUIRED)
execute_process(
    COMMAND "${OTOOL_EXECUTABLE}" -D "${MODULE}"
    RESULT_VARIABLE id_status
    OUTPUT_VARIABLE id_output
    ERROR_VARIABLE id_error
)
if(NOT id_status EQUAL 0)
    message(FATAL_ERROR "otool -D failed: ${id_error}")
endif()
string(STRIP "${id_output}" id_output)
string(REPLACE "\n" ";" id_lines "${id_output}")
list(LENGTH id_lines id_line_count)
if(NOT id_line_count EQUAL 2)
    message(FATAL_ERROR "Unexpected otool -D output for ${MODULE}: '${id_output}'")
endif()
list(GET id_lines 1 install_name)
string(STRIP "${install_name}" install_name)
if(NOT install_name STREQUAL "@rpath/libpyloros.dylib")
    message(FATAL_ERROR "Unexpected install_name in ${MODULE}: '${install_name}' (expected '@rpath/libpyloros.dylib')")
endif()

# 4. Verify dynamic dependencies via otool -L contain no PC/SC or PAM linkage
execute_process(
    COMMAND "${OTOOL_EXECUTABLE}" -L "${MODULE}"
    RESULT_VARIABLE deps_status
    OUTPUT_VARIABLE deps_output
    ERROR_VARIABLE deps_error
)
if(NOT deps_status EQUAL 0)
    message(FATAL_ERROR "otool -L failed: ${deps_error}")
endif()
string(STRIP "${deps_output}" deps_output)
string(REPLACE "\n" ";" deps_lines "${deps_output}")
list(LENGTH deps_lines deps_line_count)
if(deps_line_count LESS 3)
    message(FATAL_ERROR "Unexpected otool -L output for ${MODULE}: '${deps_output}'")
endif()
list(SUBLIST deps_lines 1 -1 deps_entries)
set(saw_self FALSE)
set(linked_deps "")
foreach(entry IN LISTS deps_entries)
    string(STRIP "${entry}" trimmed)
    string(REGEX REPLACE " \\(.*$" "" dep_path "${trimmed}")
    if(NOT saw_self AND dep_path STREQUAL "@rpath/libpyloros.dylib")
        set(saw_self TRUE)
        continue()
    endif()
    string(TOLOWER "${dep_path}" dep_lower)
    foreach(forbidden IN ITEMS "pcsc.framework" "pcsclite" "winscard" "libpam")
        if(dep_lower MATCHES "${forbidden}")
            message(FATAL_ERROR "Forbidden dynamic dependency in ${MODULE}: '${dep_path}'")
        endif()
    endforeach()
    list(APPEND linked_deps "${dep_path}")
endforeach()
if(NOT saw_self)
    message(FATAL_ERROR "otool -L did not report @rpath/libpyloros.dylib install_name for ${MODULE}")
endif()
list(LENGTH linked_deps linked_dep_count)
if(linked_dep_count EQUAL 0)
    message(FATAL_ERROR "otool -L reported zero linked dependencies for ${MODULE}")
endif()
