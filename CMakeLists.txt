cmake_minimum_required(VERSION 3.20)
project(pyloros VERSION 1.6.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    option(PYLOROS_BUILD_PAM "Build the Linux-PAM module" ON)
endif()

# Deterministic Release outputs across checkout and build directory paths:
# scoped strictly to Release so Debug coverage (gcovr / llvm-cov) and SonarCloud
# source-path resolution remain unchanged.
function(pyloros_escape_genex input out_var)
    string(LENGTH "${input}" len)
    set(escaped "")
    if(len GREATER 0)
        math(EXPR last "${len} - 1")
        foreach(idx RANGE 0 ${last})
            string(SUBSTRING "${input}" ${idx} 1 ch)
            if(ch STREQUAL "$")
                string(APPEND escaped "$<1:$>")
            elseif(ch STREQUAL ">")
                string(APPEND escaped "$<ANGLE-R>")
            elseif(ch STREQUAL ",")
                string(APPEND escaped "$<COMMA>")
            elseif(ch STREQUAL ";")
                string(APPEND escaped "$<SEMICOLON>")
            else()
                string(APPEND escaped "${ch}")
            endif()
        endforeach()
    endif()
    set("${out_var}" "${escaped}" PARENT_SCOPE)
endfunction()
file(TO_CMAKE_PATH "${CMAKE_SOURCE_DIR}" PYLOROS_NORM_SOURCE_DIR)
file(TO_CMAKE_PATH "${CMAKE_BINARY_DIR}" PYLOROS_NORM_BINARY_DIR)
pyloros_escape_genex("${PYLOROS_NORM_SOURCE_DIR}" PYLOROS_ESC_SOURCE_DIR)
pyloros_escape_genex("${PYLOROS_NORM_BINARY_DIR}" PYLOROS_ESC_BINARY_DIR)
if(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
    add_compile_options(
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:-ffile-prefix-map=${PYLOROS_ESC_SOURCE_DIR}=.>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:-ffile-prefix-map=${PYLOROS_ESC_BINARY_DIR}=build>"
    )
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_link_options("$<$<CONFIG:Release>:LINKER:--build-id=sha1>")
    elseif(APPLE)
        add_link_options("$<$<CONFIG:Release>:LINKER:-oso_prefix$<COMMA>.>")
    endif()
elseif(MSVC)
    cmake_path(NATIVE_PATH PYLOROS_NORM_SOURCE_DIR NORMALIZE PYLOROS_NATIVE_SOURCE_DIR)
    cmake_path(NATIVE_PATH PYLOROS_NORM_BINARY_DIR NORMALIZE PYLOROS_NATIVE_BINARY_DIR)
    pyloros_escape_genex("${PYLOROS_NATIVE_SOURCE_DIR}" PYLOROS_ESC_NATIVE_SOURCE_DIR)
    pyloros_escape_genex("${PYLOROS_NATIVE_BINARY_DIR}" PYLOROS_ESC_NATIVE_BINARY_DIR)
    add_compile_options(
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/Brepro>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/experimental:deterministic>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/pathmap:${PYLOROS_ESC_NATIVE_SOURCE_DIR}=.>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/pathmap:${PYLOROS_ESC_NATIVE_BINARY_DIR}=build>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/pathmap:${PYLOROS_ESC_SOURCE_DIR}=.>"
        "$<$<AND:$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>>,$<CONFIG:Release>>:/pathmap:${PYLOROS_ESC_BINARY_DIR}=build>"
    )
    add_link_options("$<$<CONFIG:Release>:LINKER:/BREPRO>")
    string(APPEND CMAKE_STATIC_LINKER_FLAGS_RELEASE " /BREPRO")
endif()

# Fault injection for the tests. A release build has no tests and no hooks. Turn this off to
# build release targets in a tree that has tests; the tests that need hooks then do not compile.
option(BUILD_TESTING "Build the tests" ON)
include(CMakeDependentOption)
cmake_dependent_option(PYLOROS_TEST_HOOKS "Compile fault injection into the libraries" ON "BUILD_TESTING" OFF)

# Fuzz targets for libFuzzer, see tests/fuzz/README.md. All libraries get the instrumentation.
option(PYLOROS_BUILD_FUZZERS "Build the fuzz targets (needs Clang)" OFF)
if(PYLOROS_BUILD_FUZZERS)
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(pyloros_diagnostics STATIC src/diagnostics.cpp)
target_include_directories(pyloros_diagnostics PUBLIC include)

add_library(pyloros_presentation STATIC src/presentation.cpp)
target_include_directories(pyloros_presentation PUBLIC include)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
add_library(pyloros_emv STATIC src/emv_key.cpp src/emv_card.cpp src/emv_legacy_digest.cpp)
target_include_directories(pyloros_emv PUBLIC include)
target_link_libraries(pyloros_emv PRIVATE OpenSSL::Crypto)

add_library(pyloros_piv STATIC src/piv.cpp)
target_include_directories(pyloros_piv PUBLIC include)
target_link_libraries(pyloros_piv PRIVATE OpenSSL::Crypto)

add_library(pyloros_token STATIC src/token.cpp)
target_include_directories(pyloros_token PUBLIC include)
target_link_libraries(pyloros_token PUBLIC pyloros_piv pyloros_emv PRIVATE OpenSSL::Crypto)

add_library(pyloros_account_name STATIC src/account_name.cpp)

add_library(pyloros_operation STATIC src/operation.cpp)
target_include_directories(pyloros_operation PUBLIC include)
target_link_libraries(pyloros_operation PRIVATE pyloros_account_name OpenSSL::Crypto)

# TPM 2.0 endorsement, attestation, and credential activation checks (1.7.0).
add_library(pyloros_tpm_attestation STATIC src/tpm_attestation.cpp)
target_include_directories(pyloros_tpm_attestation PUBLIC include)
target_link_libraries(pyloros_tpm_attestation PRIVATE OpenSSL::Crypto)

add_library(pyloros_hello STATIC src/hello.cpp)
target_include_directories(pyloros_hello PUBLIC include src)
target_link_libraries(pyloros_hello PUBLIC pyloros_piv PRIVATE pyloros_account_name OpenSSL::Crypto)

add_library(pyloros_remote_reader STATIC src/remote_reader.cpp)
target_include_directories(pyloros_remote_reader PUBLIC include)
target_link_libraries(pyloros_remote_reader PUBLIC pyloros_token pyloros_operation PRIVATE OpenSSL::SSL OpenSSL::Crypto)

add_library(pyloros_remote_config STATIC src/remote_config.cpp)
target_include_directories(pyloros_remote_config PUBLIC include)
target_link_libraries(pyloros_remote_config PUBLIC pyloros_remote_reader PRIVATE OpenSSL::Crypto)
if(PYLOROS_TEST_HOOKS)
    target_compile_definitions(pyloros_remote_config PUBLIC PYLOROS_ENABLE_TEST_HOOKS)
endif()

add_library(pyloros_pki STATIC src/pki.cpp)
target_include_directories(pyloros_pki PUBLIC include)
target_link_libraries(pyloros_pki PUBLIC pyloros_remote_reader PRIVATE OpenSSL::Crypto)

add_library(pyloros_pcsc STATIC src/pcsc.cpp)
target_include_directories(pyloros_pcsc PUBLIC include)
if(WIN32)
    target_link_libraries(pyloros_pcsc PRIVATE Winscard)
elseif(APPLE)
    find_library(PCSC_FRAMEWORK PCSC REQUIRED)
    target_link_libraries(pyloros_pcsc PRIVATE "${PCSC_FRAMEWORK}")
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(PCSC REQUIRED IMPORTED_TARGET libpcsclite)
    target_link_libraries(pyloros_pcsc PRIVATE PkgConfig::PCSC)
endif()

find_package(Threads REQUIRED)
add_library(pyloros_pilot_reader STATIC src/pilot_reader.cpp)
target_include_directories(pyloros_pilot_reader PUBLIC include)
target_link_libraries(pyloros_pilot_reader PUBLIC pyloros_presentation pyloros_pcsc pyloros_token)

function(add_pyloros_remote_client target)
    add_library(${target} STATIC src/remote_socket.cpp src/remote_client.cpp)
    target_include_directories(${target} PUBLIC include)
    target_link_libraries(${target} PUBLIC pyloros_remote_reader
                                     PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(WIN32)
        target_link_libraries(${target} PRIVATE ws2_32)
    endif()
endfunction()

add_pyloros_remote_client(pyloros_remote_client)

add_library(pyloros_hello_protocol STATIC src/hello_protocol.cpp)
target_include_directories(pyloros_hello_protocol PUBLIC include PRIVATE src)
target_link_libraries(pyloros_hello_protocol PUBLIC pyloros_hello pyloros_tpm_attestation pyloros_operation pyloros_remote_client
                                             PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(WIN32)
    target_link_libraries(pyloros_hello_protocol PRIVATE ws2_32)
endif()

add_library(pyloros_hello_pipe_io STATIC src/hello_pipe_io.cpp)
target_include_directories(pyloros_hello_pipe_io PUBLIC include src)
target_link_libraries(pyloros_hello_pipe_io PUBLIC pyloros_hello PRIVATE Threads::Threads)

add_library(pyloros_remote_transport STATIC src/remote_transport.cpp)
target_include_directories(pyloros_remote_transport PUBLIC include)
target_link_libraries(pyloros_remote_transport PUBLIC pyloros_remote_client pyloros_pilot_reader pyloros_hello_protocol
                                               PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(PYLOROS_TEST_HOOKS)
    target_compile_definitions(pyloros_remote_transport PUBLIC PYLOROS_ENABLE_TEST_HOOKS)
endif()
if(WIN32)
    target_link_libraries(pyloros_remote_transport PRIVATE ws2_32)
endif()

add_executable(pylorosctl src/main.cpp src/cli.cpp src/doctor_cli.cpp src/emv_cli.cpp src/piv_cli.cpp src/pki_cli.cpp src/proxy_cli.cpp src/remote_cli.cpp)
target_compile_definitions(pylorosctl PRIVATE PYLOROS_VERSION="${PROJECT_VERSION}")
target_link_libraries(pylorosctl PRIVATE pyloros_diagnostics pyloros_pki pyloros_remote_config
                                         pyloros_remote_transport pyloros_hello_pipe_io OpenSSL::Crypto)
if(WIN32)
    enable_language(RC)
    set(PYLOROS_VERSION_TWEAK "${PROJECT_VERSION_TWEAK}")
    if(PYLOROS_VERSION_TWEAK STREQUAL "")
        set(PYLOROS_VERSION_TWEAK 0)
    endif()
    set(PYLOROS_WINRES_DIR "${CMAKE_CURRENT_BINARY_DIR}/winres")
    set(PYLOROS_WINDOWS_ICON "${PYLOROS_WINRES_DIR}/pyloros.ico")
    set(PYLOROS_WINDOWS_RC "${PYLOROS_WINRES_DIR}/pylorosctl.rc")
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/windows/pyloros.ico"
        "${PYLOROS_WINDOWS_ICON}"
        COPYONLY
    )
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/windows/pylorosctl.rc.in"
        "${PYLOROS_WINDOWS_RC}"
        @ONLY
    )
    set_source_files_properties("${PYLOROS_WINDOWS_RC}" PROPERTIES
        OBJECT_DEPENDS "${PYLOROS_WINDOWS_ICON}"
        COMPILE_DEFINITIONS "$<$<CONFIG:Debug>:PYLOROS_DEBUG_BUILD>"
    )
    target_sources(pylorosctl PRIVATE "${PYLOROS_WINDOWS_RC}")
    target_include_directories(pylorosctl PRIVATE "${PYLOROS_WINRES_DIR}")
endif()
install(TARGETS pylorosctl RUNTIME DESTINATION bin)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(pyloros_bindings STATIC src/bindings.cpp)
    target_include_directories(pyloros_bindings PUBLIC include)
    target_link_libraries(pyloros_bindings PUBLIC pyloros_account_name)
    add_library(pyloros_hello_bindings STATIC src/hello_bindings.cpp)
    target_include_directories(pyloros_hello_bindings PUBLIC include src)
    target_link_libraries(pyloros_hello_bindings PUBLIC pyloros_hello pyloros_account_name PRIVATE OpenSSL::Crypto)
    add_library(pyloros_deadline STATIC src/deadline_supervisor.cpp)
    target_include_directories(pyloros_deadline PUBLIC include)
    target_link_libraries(pyloros_deadline PRIVATE pyloros_account_name)
    target_sources(pylorosctl PRIVATE src/bindings_cli.cpp src/deadline_cli.cpp src/hello_cli.cpp)
    target_link_libraries(pylorosctl PRIVATE pyloros_bindings pyloros_hello_bindings pyloros_hello_protocol
                                             pyloros_deadline)
endif()

if(PYLOROS_BUILD_PAM)
    find_path(PAM_INCLUDE_DIR security/pam_modules.h REQUIRED)
    find_library(PAM_LIBRARY pam REQUIRED)
    add_library(pam_pyloros MODULE src/pam.cpp)
    set_target_properties(pam_pyloros PROPERTIES PREFIX "")
    target_include_directories(pam_pyloros PRIVATE src "${PAM_INCLUDE_DIR}")
    target_link_libraries(pam_pyloros PRIVATE
        pyloros_diagnostics pyloros_pcsc pyloros_pilot_reader pyloros_bindings pyloros_hello_bindings
        pyloros_deadline pyloros_token pyloros_remote_config pyloros_remote_client pyloros_hello_protocol
        "${PAM_LIBRARY}")
    target_link_options(pam_pyloros PRIVATE
        "LINKER:-z,nodelete"
        "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/pam_pyloros.map")
    set_property(TARGET pam_pyloros APPEND PROPERTY LINK_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/pam_pyloros.map")
    install(TARGETS pam_pyloros LIBRARY DESTINATION lib/pyloros)
    target_link_options(pam_pyloros PRIVATE "LINKER:-z,relro,-z,now,-z,nodelete")
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_subdirectory(tests/pcsc)
    add_executable(diagnostics_test tests/diagnostics_test.cpp)
    target_link_libraries(diagnostics_test PRIVATE pyloros_diagnostics)
    add_test(NAME diagnostics COMMAND diagnostics_test)

    add_executable(presentation_test tests/presentation_test.cpp)
    target_link_libraries(presentation_test PRIVATE pyloros_presentation)
    add_test(NAME card_presentation COMMAND presentation_test)

    add_executable(emv_test tests/emv_test.cpp)
    target_link_libraries(emv_test PRIVATE pyloros_emv OpenSSL::Crypto)
    add_test(NAME emv_crypto COMMAND emv_test)

    add_executable(piv_test tests/piv_test.cpp)
    target_link_libraries(piv_test PRIVATE pyloros_piv OpenSSL::Crypto)
    add_test(NAME piv_crypto COMMAND piv_test)

    add_executable(token_test tests/token_test.cpp)
    target_link_libraries(token_test PRIVATE pyloros_token OpenSSL::Crypto)
    add_test(NAME token_crypto COMMAND token_test)

    add_executable(operation_test tests/operation_test.cpp)
    target_link_libraries(operation_test PRIVATE pyloros_operation pyloros_account_name)
    add_test(NAME operation COMMAND operation_test)

    add_test(NAME hello_vectors
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/hello_vectors.py" --check)

    add_executable(tpm_attestation_test tests/tpm_attestation_test.cpp)
    target_link_libraries(tpm_attestation_test PRIVATE pyloros_tpm_attestation OpenSSL::Crypto)
    add_test(NAME tpm_attestation COMMAND tpm_attestation_test)
    add_executable(hello_test tests/hello_test.cpp)
    target_include_directories(hello_test PRIVATE tests)
    target_link_libraries(hello_test PRIVATE pyloros_hello pyloros_operation pyloros_pki OpenSSL::Crypto)
    add_test(NAME hello_crypto COMMAND hello_test)

    add_executable(remote_reader_test tests/remote_reader_test.cpp)
    target_link_libraries(remote_reader_test PRIVATE pyloros_remote_reader OpenSSL::SSL OpenSSL::Crypto)
    add_test(NAME remote_reader_mtls COMMAND remote_reader_test)

    add_executable(remote_config_test tests/remote_config_test.cpp)
    target_link_libraries(remote_config_test PRIVATE pyloros_remote_config OpenSSL::Crypto)
    add_test(NAME remote_config COMMAND remote_config_test)

    add_executable(pilot_reader_test tests/pilot_reader_test.cpp)
    target_link_libraries(pilot_reader_test PRIVATE pyloros_pilot_reader OpenSSL::Crypto Threads::Threads)
    add_test(NAME pilot_reader COMMAND pilot_reader_test)

    add_executable(remote_client_test tests/remote_client_test.cpp)
    target_link_libraries(remote_client_test PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(PYLOROS_TEST_HOOKS)
        # The production client is also linked by libpyloros and PAM in test builds.
        add_pyloros_remote_client(pyloros_remote_client_test_support)
        target_compile_definitions(pyloros_remote_client_test_support PUBLIC PYLOROS_ENABLE_TEST_HOOKS)
        target_link_libraries(remote_client_test PRIVATE pyloros_remote_client_test_support)
    else()
        target_link_libraries(remote_client_test PRIVATE pyloros_remote_client)
    endif()
    if(WIN32)
        target_link_libraries(remote_client_test PRIVATE ws2_32)
    endif()
    add_test(NAME remote_client COMMAND remote_client_test)
    add_test(NAME remote_client_no_pcsc
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_no_pcsc_deps.py"
                --executable "$<TARGET_FILE:remote_client_test>"
                --system "${CMAKE_SYSTEM_NAME}")

    add_executable(hello_protocol_test tests/hello_protocol_test.cpp)
    target_include_directories(hello_protocol_test PRIVATE src tests)
    target_link_libraries(hello_protocol_test PRIVATE pyloros_hello_protocol pyloros_remote_transport
                                                      pyloros_hello_pipe_io pyloros_pki
                                                      OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(WIN32)
        target_link_libraries(hello_protocol_test PRIVATE ws2_32)
    endif()
    add_test(NAME hello_protocol_mtls COMMAND hello_protocol_test)

    add_executable(remote_transport_test tests/remote_transport_test.cpp)
    target_link_libraries(remote_transport_test PRIVATE pyloros_remote_transport OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(WIN32)
        target_link_libraries(remote_transport_test PRIVATE ws2_32)
    endif()
    add_test(NAME remote_transport_mtls COMMAND remote_transport_test)

    add_executable(cli_test tests/cli_test.cpp src/cli.cpp src/emv_cli.cpp)
    target_compile_definitions(cli_test PRIVATE PYLOROS_VERSION="${PROJECT_VERSION}")
    target_include_directories(cli_test PRIVATE src)
    target_link_libraries(cli_test PRIVATE pyloros_diagnostics pyloros_emv OpenSSL::Crypto)
    add_test(NAME cli_with_simulated_reader COMMAND cli_test)

    add_executable(emv_cli_test tests/emv_cli_test.cpp src/emv_cli.cpp)
    target_include_directories(emv_cli_test PRIVATE src)
    target_link_libraries(emv_cli_test PRIVATE pyloros_diagnostics pyloros_emv OpenSSL::Crypto)
    add_test(NAME emv_cli_options COMMAND emv_cli_test)

    add_executable(piv_cli_test tests/piv_cli_test.cpp src/piv_cli.cpp)
    target_include_directories(piv_cli_test PRIVATE src)
    target_link_libraries(piv_cli_test PRIVATE pyloros_diagnostics pyloros_piv OpenSSL::Crypto)
    add_test(NAME piv_cli_export COMMAND piv_cli_test)

    add_executable(pki_test tests/pki_test.cpp src/pki_cli.cpp)
    target_include_directories(pki_test PRIVATE src)
    target_link_libraries(pki_test PRIVATE pyloros_pki OpenSSL::SSL OpenSSL::Crypto)
    add_test(NAME pki_cli COMMAND pki_test)

    add_executable(doctor_cli_test tests/doctor_cli_test.cpp src/doctor_cli.cpp)
    target_compile_definitions(doctor_cli_test PRIVATE PYLOROS_VERSION="${PROJECT_VERSION}")
    target_include_directories(doctor_cli_test PRIVATE src)
    target_link_libraries(doctor_cli_test PRIVATE pyloros_diagnostics pyloros_pki pyloros_remote_config
                                                  pyloros_remote_client OpenSSL::Crypto)
    add_test(NAME doctor_cli COMMAND doctor_cli_test)

    add_executable(proxy_cli_test tests/proxy_cli_test.cpp src/proxy_cli.cpp)
    target_include_directories(proxy_cli_test PRIVATE src tests)
    target_link_libraries(proxy_cli_test PRIVATE pyloros_diagnostics pyloros_remote_config
                                                 pyloros_remote_transport pyloros_hello_pipe_io
                                                 OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(WIN32)
        target_link_libraries(proxy_cli_test PRIVATE ws2_32)
    endif()
    add_test(NAME proxy_cli COMMAND proxy_cli_test)
    if(WIN32)
        add_executable(proxy_process_test tests/proxy_process_test.cpp src/proxy_cli.cpp)
        target_include_directories(proxy_process_test PRIVATE src)
        target_link_libraries(proxy_process_test PRIVATE pyloros_diagnostics pyloros_pki pyloros_remote_config
                                                         pyloros_remote_transport pyloros_hello_pipe_io
                                                         OpenSSL::SSL OpenSSL::Crypto
                                                         Threads::Threads ws2_32)
        add_test(NAME proxy_process COMMAND proxy_process_test)
    endif()

    # doctor --connect needs the same proxy and configuration files as remote verify.
    add_executable(remote_cli_test tests/remote_cli_test.cpp src/remote_cli.cpp src/doctor_cli.cpp)
    target_compile_definitions(remote_cli_test PRIVATE PYLOROS_VERSION="${PROJECT_VERSION}")
    target_include_directories(remote_cli_test PRIVATE src)
    target_link_libraries(remote_cli_test PRIVATE pyloros_diagnostics pyloros_remote_config pyloros_remote_transport
                                                  OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(WIN32)
        target_link_libraries(remote_cli_test PRIVATE ws2_32)
    endif()
    add_test(NAME remote_cli COMMAND remote_cli_test)

    add_test(NAME cli_help COMMAND ${CMAKE_COMMAND}
        -DEXECUTABLE=$<TARGET_FILE:pylorosctl>
        -DEXPECTED_VERSION=${PROJECT_VERSION}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_process.cmake)
    if(WIN32)
        add_test(NAME windows_resources COMMAND ${CMAKE_COMMAND}
            -DEXECUTABLE=$<TARGET_FILE:pylorosctl>
            -DEXPECTED_VERSION=${PROJECT_VERSION}
            -DEXPECTED_CONFIG=$<CONFIG>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_resources.cmake)
    endif()

    if(TARGET pyloros_bindings)
        target_link_libraries(cli_test PRIVATE pyloros_bindings pyloros_hello_bindings pyloros_hello_protocol
                                               pyloros_remote_config pyloros_token)
        add_executable(bindings_test tests/bindings_test.cpp tests/bindings_io.cpp)
        target_link_options(bindings_test PRIVATE
            "LINKER:--wrap=open" "LINKER:--wrap=fstat" "LINKER:--wrap=openat" "LINKER:--wrap=fsync"
            "LINKER:--wrap=fchmod" "LINKER:--wrap=linkat" "LINKER:--wrap=renameat" "LINKER:--wrap=unlinkat"
            "LINKER:--wrap=close" "LINKER:--wrap=read" "LINKER:--wrap=__read_chk" "LINKER:--wrap=write")
        target_include_directories(bindings_test PRIVATE src)
        target_link_libraries(bindings_test PRIVATE pyloros_bindings Threads::Threads)
        add_test(NAME account_bindings COMMAND bindings_test)

        add_executable(bindings_cli_test tests/bindings_cli_test.cpp src/bindings_cli.cpp)
        target_include_directories(bindings_cli_test PRIVATE src)
        target_link_libraries(bindings_cli_test PRIVATE pyloros_bindings pyloros_token OpenSSL::Crypto)
        add_test(NAME account_bindings_cli COMMAND bindings_cli_test)

        add_executable(hello_bindings_test tests/hello_bindings_test.cpp)
        target_link_options(hello_bindings_test PRIVATE
            "LINKER:--wrap=mkdir" "LINKER:--wrap=open" "LINKER:--wrap=fstat" "LINKER:--wrap=openat"
            "LINKER:--wrap=fsync" "LINKER:--wrap=fchmod" "LINKER:--wrap=renameat" "LINKER:--wrap=unlinkat"
            "LINKER:--wrap=read" "LINKER:--wrap=__read_chk" "LINKER:--wrap=write" "LINKER:--wrap=fcntl"
            "LINKER:--wrap=fdopendir" "LINKER:--wrap=readdir")
        target_include_directories(hello_bindings_test PRIVATE src tests)
        target_link_libraries(hello_bindings_test PRIVATE pyloros_hello_bindings pyloros_bindings pyloros_token)
        add_test(NAME hello_account_bindings COMMAND hello_bindings_test)

        add_executable(hello_cli_test tests/hello_cli_test.cpp src/hello_cli.cpp)
        target_include_directories(hello_cli_test PRIVATE src tests)
        target_link_libraries(hello_cli_test PRIVATE pyloros_hello_bindings pyloros_bindings pyloros_hello_protocol
                                                     pyloros_remote_config pyloros_remote_transport
                                                     pyloros_pki OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
        add_test(NAME hello_cli COMMAND hello_cli_test)
    endif()

    if(TARGET pyloros_deadline)
        add_executable(deadline_supervisor_test tests/deadline_supervisor_test.cpp)
        target_include_directories(deadline_supervisor_test PRIVATE src)
        target_link_libraries(deadline_supervisor_test PRIVATE pyloros_deadline pyloros_bindings Threads::Threads)
        add_test(NAME deadline_supervisor COMMAND deadline_supervisor_test)

        add_executable(deadline_cli_test tests/deadline_cli_test.cpp src/deadline_cli.cpp)
        target_include_directories(deadline_cli_test PRIVATE src)
        target_link_libraries(deadline_cli_test PRIVATE pyloros_deadline pyloros_bindings pyloros_pilot_reader
                                                        pyloros_diagnostics OpenSSL::Crypto Threads::Threads)
        add_test(NAME deadline_cli COMMAND deadline_cli_test)
    endif()

    if(TARGET pam_pyloros)
        add_library(pam_test_module SHARED src/pam.cpp tests/pam_fake.cpp)
        target_include_directories(pam_test_module PRIVATE src "${PAM_INCLUDE_DIR}")
        target_link_libraries(pam_test_module PRIVATE
            pyloros_diagnostics pyloros_account_name pyloros_pilot_reader pyloros_deadline pyloros_token
            pyloros_remote_config pyloros_remote_client pyloros_hello_protocol OpenSSL::Crypto "${PAM_LIBRARY}")
        target_link_options(pam_test_module PRIVATE "LINKER:-z,nodelete" "LINKER:--wrap=pam_get_user"
                            "LINKER:--wrap=pam_get_item" "LINKER:--wrap=pam_syslog")
        add_executable(pam_test tests/pam_test.cpp)
        target_include_directories(pam_test PRIVATE src "${PAM_INCLUDE_DIR}")
        target_link_libraries(pam_test PRIVATE pam_test_module pyloros_deadline pyloros_remote_transport
            pyloros_pki OpenSSL::SSL OpenSSL::Crypto Threads::Threads "${PAM_LIBRARY}")
        add_test(NAME isolated_pam_stack COMMAND pam_test $<TARGET_FILE:pam_test_module>)
        add_test(NAME pam_module_exports COMMAND "${CMAKE_COMMAND}"
            "-DMODULE=$<TARGET_FILE:pam_pyloros>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/pam_exports.cmake")
    endif()
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpyloros.cmake")

# A fuzz target, and a test that replays its corpus with any compiler.
function(add_pyloros_fuzz_target name library)
    if(PYLOROS_BUILD_FUZZERS)
        add_executable(${name}_fuzzer tests/fuzz/${name}_fuzzer.cpp)
        target_include_directories(${name}_fuzzer PRIVATE src)
        target_link_libraries(${name}_fuzzer PRIVATE ${library} -fsanitize=fuzzer)
    endif()
    if(BUILD_TESTING)
        add_executable(${name}_fuzz_replay tests/fuzz/${name}_fuzzer.cpp tests/fuzz/replay.cpp)
        target_include_directories(${name}_fuzz_replay PRIVATE src)
        target_link_libraries(${name}_fuzz_replay PRIVATE ${library})
        add_test(NAME fuzz_corpus_${name}
            COMMAND ${name}_fuzz_replay "${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/corpus/${name}")
    endif()
endfunction()
add_pyloros_fuzz_target(http pyloros_remote_reader)
add_pyloros_fuzz_target(config pyloros_remote_config)
add_pyloros_fuzz_target(piv pyloros_piv)
add_pyloros_fuzz_target(operation pyloros_operation)
add_pyloros_fuzz_target(tpm_attestation pyloros_tpm_attestation)
add_pyloros_fuzz_target(hello pyloros_hello)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_pyloros_fuzz_target(supervisor pyloros_deadline)
endif()
