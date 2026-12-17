# C ABI consumer checks

From the repository root, run these commands with CMake 3.20 or newer, Python 3
and a 64-bit toolchain that supports C11 and C++20.

```sh
cmake -S tests/abi/consumer -B build/abi-consumer
cmake --build build/abi-consumer --config Release
ctest --test-dir build/abi-consumer -C Release --output-on-failure
```

The build compiles both consumer targets against the public header. The checks
cover the ABI version constant, the function pointer types and the struct
layouts and field types published for ABI 1.0. CTest runs the shared contract
model. These checks require no Pyloros library, credential files or reader.
Binary linkage and loading remain part of the native integration tests.
