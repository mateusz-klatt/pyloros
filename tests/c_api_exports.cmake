if(NOT DEFINED MODULE)
    message(FATAL_ERROR "Expected -DMODULE=<path to libpyloros.so>")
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

# 2. Verify dynamic exports match the exact 10 pyloros_* ABI 1.0 symbols (zero C++/OpenSSL leaks)
find_program(NM_EXECUTABLE NAMES nm REQUIRED)
execute_process(
    COMMAND "${NM_EXECUTABLE}" -D --defined-only --format=posix "${MODULE}"
    RESULT_VARIABLE status
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
)
if(NOT status EQUAL 0)
    message(FATAL_ERROR "nm failed: ${error}")
endif()
string(STRIP "${output}" output)
string(REPLACE "\n" ";" lines "${output}")
set(symbols "")
foreach(line IN LISTS lines)
    string(REGEX REPLACE " .*$" "" symbol "${line}")
    if(NOT symbol STREQUAL "")
        list(APPEND symbols "${symbol}")
    endif()
endforeach()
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
    message(FATAL_ERROR "Unexpected dynamic exports in ${MODULE}: '${symbols}' (expected '${expected}')")
endif()
