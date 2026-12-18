cmake_minimum_required(VERSION 3.20)
project(pyloros_abi_consumer LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Compile the same external consumer in both languages without linking a library.
configure_file(consumer.c consumer.cpp COPYONLY)
add_library(pyloros_abi_c OBJECT consumer.c)
add_library(pyloros_abi_cxx OBJECT "${CMAKE_CURRENT_BINARY_DIR}/consumer.cpp")
target_include_directories(pyloros_abi_c PRIVATE ../../../include)
target_include_directories(pyloros_abi_cxx PRIVATE ../../../include)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
enable_testing()
add_test(NAME pyloros_abi_contract
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../check_contract.py")
