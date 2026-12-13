if(NOT DEFINED MODULE)
    message(FATAL_ERROR "Expected -DMODULE=<path to pam_pyloros.so>")
endif()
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
set(expected "pam_sm_authenticate;pam_sm_setcred")
if(NOT symbols STREQUAL expected)
    message(FATAL_ERROR "Unexpected dynamic exports in ${MODULE}: '${symbols}' (expected '${expected}')")
endif()
