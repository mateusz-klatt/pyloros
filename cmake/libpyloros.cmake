if(BUILD_TESTING)
    add_test(NAME pyloros_abi_contract
        COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/abi/check_contract.py")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Shipped libpyloros.so is built strictly WITHOUT test hooks or fault injection.
    add_library(pyloros SHARED src/c_api.cpp src/c_api_transport.cpp)
    target_include_directories(pyloros PUBLIC include PRIVATE src)
    target_compile_definitions(pyloros PRIVATE PYLOROS_BUILDING_LIBRARY)
    if(OPENSSL_USE_STATIC_LIBS)
        target_compile_definitions(pyloros PRIVATE PYLOROS_PRIVATE_OPENSSL)
    endif()
    set_target_properties(pyloros PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        POSITION_INDEPENDENT_CODE ON)
    target_link_libraries(pyloros PRIVATE
        pyloros_remote_client pyloros_remote_config OpenSSL::SSL OpenSSL::Crypto Threads::Threads "${CMAKE_DL_LIBS}")
    target_link_options(pyloros PRIVATE
        "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/libpyloros.map"
        "LINKER:--exclude-libs,ALL"
        "LINKER:-z,relro,-z,now")
    set_property(TARGET pyloros APPEND PROPERTY LINK_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/libpyloros.map")
    install(TARGETS pyloros LIBRARY DESTINATION lib)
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

        add_test(NAME c_api_exports COMMAND "${CMAKE_COMMAND}"
            "-DMODULE=$<TARGET_FILE:pyloros>"
            "-DHEADER=${CMAKE_CURRENT_SOURCE_DIR}/include/pyloros/pyloros.h"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/c_api_exports.cmake")

        add_test(NAME c_api_no_pcsc
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_no_pcsc_deps.py"
                    --executable "$<TARGET_FILE:pyloros>"
                    --system "${CMAKE_SYSTEM_NAME}")

        # Dedicated test binary with test hooks isolated outside the shipped shared library.
        add_executable(c_api_test tests/c_api_test.cpp src/c_api.cpp src/c_api_transport.cpp)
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
            OpenSSL::SSL OpenSSL::Crypto Threads::Threads "${CMAKE_DL_LIBS}")
        add_test(NAME c_api_runtime COMMAND c_api_test)
    endif()
elseif(APPLE AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpyloros_macos.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpyloros_macos.cmake")
elseif(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpyloros_windows.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/libpyloros_windows.cmake")
endif()
