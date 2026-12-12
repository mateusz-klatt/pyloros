# Use the platform headers and compile the actual backend. This executable
# supplies the OS functions at link time and never loads a PC/SC service.
add_executable(pcsc_test pcsc_test.cpp ../../src/pcsc.cpp)
target_include_directories(pcsc_test PRIVATE ../../include)
if(WIN32)
    target_compile_definitions(pcsc_test PRIVATE WINSCARDDATA= WINSCARDAPI=)
elseif(NOT APPLE)
    target_include_directories(pcsc_test PRIVATE ${PCSC_INCLUDE_DIRS})
endif()
add_test(NAME pcsc_backend COMMAND pcsc_test)
