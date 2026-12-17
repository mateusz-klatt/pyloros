if(NOT DEFINED EXECUTABLE OR EXECUTABLE STREQUAL "")
    message(FATAL_ERROR "EXECUTABLE must be set")
endif()
if(NOT DEFINED EXPECTED_VERSION OR EXPECTED_VERSION STREQUAL "")
    message(FATAL_ERROR "EXPECTED_VERSION must be set")
endif()
if(NOT DEFINED EXPECTED_CONFIG)
    set(EXPECTED_CONFIG "")
endif()
if(NOT DEFINED TARGET_KIND OR TARGET_KIND STREQUAL "")
    set(TARGET_KIND "App")
endif()

find_program(POWERSHELL_EXECUTABLE NAMES powershell.exe powershell REQUIRED)

execute_process(
    COMMAND "${POWERSHELL_EXECUTABLE}"
        -NoProfile
        -NonInteractive
        -ExecutionPolicy Bypass
        -File "${CMAKE_CURRENT_LIST_DIR}/verify_windows_resources.ps1"
        -Executable "${EXECUTABLE}"
        -ExpectedVersion "${EXPECTED_VERSION}"
        -ExpectedConfig "${EXPECTED_CONFIG}"
        -TargetKind "${TARGET_KIND}"
    RESULT_VARIABLE status
    OUTPUT_VARIABLE stdout
    ERROR_VARIABLE stderr
)
if(NOT status EQUAL 0)
    message(FATAL_ERROR
        "Windows PE resource verification failed (exit ${status})\nstdout:\n${stdout}\nstderr:\n${stderr}")
endif()
