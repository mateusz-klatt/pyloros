if(NOT DEFINED EXECUTABLE OR EXECUTABLE STREQUAL "")
    message(FATAL_ERROR "EXECUTABLE must be set")
endif()

execute_process(
    COMMAND "${EXECUTABLE}" --help
    RESULT_VARIABLE help_status
    OUTPUT_VARIABLE help_stdout
    ERROR_VARIABLE help_stderr
)
if(NOT help_status EQUAL 0)
    message(FATAL_ERROR "Expected --help exit status 0, got ${help_status}")
endif()
# The release scripts also look for this text.
if(NOT help_stdout MATCHES "^Usage: pylorosctl")
    message(FATAL_ERROR "Expected --help usage text on stdout, got: ${help_stdout}")
endif()
if(NOT help_stderr STREQUAL "")
    message(FATAL_ERROR "Expected empty stderr for --help, got: ${help_stderr}")
endif()

execute_process(
    COMMAND "${EXECUTABLE}" serve-proxy --help
    RESULT_VARIABLE proxy_help_status
    OUTPUT_VARIABLE proxy_help_stdout
    ERROR_VARIABLE proxy_help_stderr
)
if(NOT proxy_help_status EQUAL 0)
    message(FATAL_ERROR "Expected serve-proxy --help exit status 0, got ${proxy_help_status}")
endif()
if(NOT proxy_help_stdout MATCHES "^Usage:" OR NOT proxy_help_stdout MATCHES "serve-proxy")
    message(FATAL_ERROR "Expected serve-proxy --help usage text on stdout, got: ${proxy_help_stdout}")
endif()
if(NOT proxy_help_stderr STREQUAL "")
    message(FATAL_ERROR "Expected empty stderr for serve-proxy --help, got: ${proxy_help_stderr}")
endif()

execute_process(
    COMMAND "${EXECUTABLE}" --invalid
    RESULT_VARIABLE invalid_status
    OUTPUT_VARIABLE invalid_stdout
    ERROR_VARIABLE invalid_stderr
)
if(NOT invalid_status EQUAL 2)
    message(FATAL_ERROR "Expected --invalid exit status 2, got ${invalid_status}")
endif()
if(NOT invalid_stdout STREQUAL "")
    message(FATAL_ERROR "Expected empty stdout for --invalid, got: ${invalid_stdout}")
endif()
if(NOT invalid_stderr MATCHES "^Usage:")
    message(FATAL_ERROR "Expected --invalid usage text on stderr, got: ${invalid_stderr}")
endif()

if(DEFINED EXPECTED_VERSION AND NOT EXPECTED_VERSION STREQUAL "")
    foreach(flag IN ITEMS --version -V)
        execute_process(
            COMMAND "${EXECUTABLE}" "${flag}"
            RESULT_VARIABLE ver_status
            OUTPUT_VARIABLE ver_stdout
            ERROR_VARIABLE ver_stderr
        )
        if(NOT ver_status EQUAL 0)
            message(FATAL_ERROR "Expected ${flag} exit status 0, got ${ver_status}")
        endif()
        string(STRIP "${ver_stdout}" ver_trimmed)
        if(NOT ver_trimmed STREQUAL "pylorosctl ${EXPECTED_VERSION}")
            message(FATAL_ERROR "Expected 'pylorosctl ${EXPECTED_VERSION}' for ${flag}, got: ${ver_stdout}")
        endif()
        if(NOT ver_stderr STREQUAL "")
            message(FATAL_ERROR "Expected empty stderr for ${flag}, got: ${ver_stderr}")
        endif()
    endforeach()
endif()
