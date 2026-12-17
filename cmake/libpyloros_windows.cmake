enable_language(RC)
if(NOT DEFINED PYLOROS_VERSION_TWEAK OR PYLOROS_VERSION_TWEAK STREQUAL "")
    set(PYLOROS_VERSION_TWEAK "${PROJECT_VERSION_TWEAK}")
    if(PYLOROS_VERSION_TWEAK STREQUAL "")
        set(PYLOROS_VERSION_TWEAK 0)
    endif()
endif()
set(PYLOROS_DLL_WINRES_DIR "${CMAKE_CURRENT_BINARY_DIR}/winres")
set(PYLOROS_DLL_WINDOWS_RC "${PYLOROS_DLL_WINRES_DIR}/pyloros.rc")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/windows/pyloros.rc.in"
    "${PYLOROS_DLL_WINDOWS_RC}"
    @ONLY
)
set_source_files_properties("${PYLOROS_DLL_WINDOWS_RC}" PROPERTIES
    COMPILE_DEFINITIONS "$<$<CONFIG:Debug>:PYLOROS_DEBUG_BUILD>"
)

# Shipped pyloros.dll is built strictly WITHOUT test hooks or fault injection.
add_library(pyloros SHARED
    src/c_api.cpp
    src/c_api_transport.cpp
    "${PYLOROS_DLL_WINDOWS_RC}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/libpyloros.def")
target_include_directories(pyloros PUBLIC include PRIVATE src)
target_compile_definitions(pyloros PRIVATE PYLOROS_BUILDING_LIBRARY)
if(OPENSSL_USE_STATIC_LIBS)
    target_compile_definitions(pyloros PRIVATE PYLOROS_PRIVATE_OPENSSL)
endif()
set_target_properties(pyloros PROPERTIES
    PREFIX ""
    OUTPUT_NAME "pyloros")
target_link_libraries(pyloros PRIVATE
    pyloros_remote_client pyloros_remote_config OpenSSL::SSL OpenSSL::Crypto Threads::Threads ws2_32)
if(MINGW AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_link_options(pyloros PRIVATE "LINKER:--exclude-libs,ALL")
endif()
# Pin DLL import resolution to Windows System32 (LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800) on
# MSVC and clang-cl release builds with static OpenSSL AND static MSVC CRT (/MT), where
# pyloros.dll imports only Windows system DLLs. Dynamic-OpenSSL dev/CI builds
# (OPENSSL_USE_STATIC_LIBS=OFF) and app-local /MD CRT builds (vcruntime140.dll/msvcp140.dll
# outside System32) must omit this flag so consumers do not fail with STATUS_DLL_NOT_FOUND
# (0xc0000135). GNU MinGW ld and MinGW-mode lld do not emit Load Config DependentLoadFlags,
# so MinGW builds skip this flag explicitly.
set(PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG OFF)
if(MSVC AND OPENSSL_USE_STATIC_LIBS AND CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "^MultiThreaded$")
    target_link_options(pyloros PRIVATE "/DEPENDENTLOADFLAG:0x800")
    set(PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG ON)
endif()
set_property(TARGET pyloros APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/libpyloros.def")
install(TARGETS pyloros
    RUNTIME DESTINATION bin
    ARCHIVE DESTINATION lib)
install(FILES include/pyloros/pyloros.h DESTINATION include/pyloros)

if(BUILD_TESTING)
    enable_language(C)

    add_executable(c_api_consumer_c tests/abi/consumer/consumer.c tests/c_api_consumer_link.c)
    set_target_properties(c_api_consumer_c PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF)
    target_link_libraries(c_api_consumer_c PRIVATE pyloros)
    add_test(NAME c_api_consumer_c COMMAND c_api_consumer_c)

    set(PYLOROS_CONSUMER_CXX "${CMAKE_CURRENT_BINARY_DIR}/c_api_consumer_copy.cpp")
    set(PYLOROS_CONSUMER_LINK_CXX "${CMAKE_CURRENT_BINARY_DIR}/c_api_consumer_link_copy.cpp")
    configure_file(tests/abi/consumer/consumer.c "${PYLOROS_CONSUMER_CXX}" COPYONLY)
    configure_file(tests/c_api_consumer_link.c "${PYLOROS_CONSUMER_LINK_CXX}" COPYONLY)
    add_executable(c_api_consumer_cxx "${PYLOROS_CONSUMER_CXX}" "${PYLOROS_CONSUMER_LINK_CXX}")
    target_link_libraries(c_api_consumer_cxx PRIVATE pyloros)
    add_test(NAME c_api_consumer_cxx COMMAND c_api_consumer_cxx)

    option(PYLOROS_REQUIRE_SYSTEM_DLLS_ONLY
        "Require pyloros.dll to import only Windows system DLLs (for static OpenSSL + static CRT release builds)"
        OFF)
    set(PYLOROS_SYSTEM_DLLS_ONLY OFF)
    if(PYLOROS_REQUIRE_SYSTEM_DLLS_ONLY
        OR (OPENSSL_USE_STATIC_LIBS AND CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "^MultiThreaded$"))
        set(PYLOROS_SYSTEM_DLLS_ONLY ON)
    endif()

    get_filename_component(PYLOROS_CXX_TOOL_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_test(NAME c_api_exports COMMAND "${CMAKE_COMMAND}"
        "-DMODULE=$<TARGET_FILE:pyloros>"
        "-DHEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/pyloros/pyloros.h"
        "-DCOMPILER_DIR=${PYLOROS_CXX_TOOL_DIR}"
        "-DOPENSSL_STATIC=${OPENSSL_USE_STATIC_LIBS}"
        "-DSYSTEM_DLLS_ONLY=${PYLOROS_SYSTEM_DLLS_ONLY}"
        "-DREQUIRE_DEPENDENT_LOAD_FLAG=${PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/c_api_exports_windows.cmake")

    add_test(NAME windows_dll_resources COMMAND "${CMAKE_COMMAND}"
        "-DEXECUTABLE=$<TARGET_FILE:pyloros>"
        "-DEXPECTED_VERSION=${PROJECT_VERSION}"
        "-DEXPECTED_CONFIG=$<CONFIG>"
        "-DTARGET_KIND=Dll"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_resources.cmake")

    if(MSVC AND NOT OPENSSL_USE_STATIC_LIBS AND NOT PYLOROS_SYSTEM_DLLS_ONLY AND NOT PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG)
        add_test(NAME c_api_exports_rejects_non_release_dll COMMAND "${CMAKE_COMMAND}"
            "-DMODULE=$<TARGET_FILE:pyloros>"
            "-DHEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/pyloros/pyloros.h"
            "-DCOMPILER_DIR=${PYLOROS_CXX_TOOL_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/c_api_exports_windows_negative.cmake")
    endif()

    add_test(NAME c_api_no_pcsc
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_no_pcsc_deps.py"
                --executable "$<TARGET_FILE:pyloros>"
                --system "${CMAKE_SYSTEM_NAME}")

    # Dedicated test binary with test hooks isolated outside the shipped shared library.
    add_executable(c_api_test tests/c_api_test.cpp src/c_api.cpp src/c_api_transport.cpp)
    add_dependencies(c_api_test pyloros)
    target_include_directories(c_api_test PRIVATE src include)
    target_compile_definitions(c_api_test PRIVATE
        PYLOROS_BUILDING_LIBRARY
        PYLOROS_ENABLE_C_API_TEST_HOOKS
        PYLOROS_ABI_CASES_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/abi/cases.json"
        PYLOROS_SHARED_LIB_PATH="$<TARGET_FILE:pyloros>")
    if(OPENSSL_USE_STATIC_LIBS)
        target_compile_definitions(c_api_test PRIVATE PYLOROS_PRIVATE_OPENSSL)
    endif()
    target_link_libraries(c_api_test PRIVATE
        pyloros_remote_transport pyloros_remote_config pyloros_pki
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads ws2_32)
    add_test(NAME c_api_runtime COMMAND c_api_test)
endif()
