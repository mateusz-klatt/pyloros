#include "pyloros/diagnostics.hpp"

#include <iostream>
#include <stdexcept>

namespace {

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::logic_error(message);
    }
}

template<typename Operation>
void expect_rejection(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::logic_error(message);
}

void test_selection()
{
    const std::string picc = "ACS ACR1252U Dual PICC-SAM Reader [ACR1252 Dual Reader PICC] 00 00";
    const std::string sam = "ACS ACR1252U Dual PICC-SAM Reader [ACR1252 Dual Reader SAM] 01 00";
    const std::string windows = "ACS ACR1252 1S CL Reader PICC 0";
    const std::string compatible = "Test Contactless Reader 0";
    const auto select = pyloros::select_reader;

    check(select({sam, picc}, {}) == picc, "Linux PICC slot not selected");
    check(select({windows}, {}) == windows, "Windows PICC reader not selected");
    check(select({picc, windows, sam}, windows) == windows, "Exact name did not disambiguate");
    check(select({compatible}, compatible) == compatible, "Explicit contactless reader rejected");
    expect_rejection([&] { select({}, {}); }, "Empty device list accepted");
    expect_rejection([&] { select({compatible}, {}); }, "Unsupported model selected automatically");
    expect_rejection([&] { select({sam, picc}, sam); }, "Explicit SAM selected");
    expect_rejection([&] { select({sam}, {}); }, "SAM selected automatically");
    expect_rejection([&] { select({windows, picc}, {}); }, "Ambiguous selection accepted");
    expect_rejection([&] { select({windows}, "PICC"); }, "Partial reader name accepted");
    expect_rejection([&] { select({windows, windows}, windows); }, "Duplicate full name accepted");
    expect_rejection([&] { select({"ACS ACR1252 1S CL Reader 0"}, {}); }, "Unmarked reader selected");
}

void test_uid_response()
{
    for (const std::size_t length : {4U, 7U, 10U}) {
        std::vector<std::uint8_t> response(length, 0xA5);
        response.insert(response.end(), {0x90, 0x00});
        check(pyloros::uid_length(response) == length, "Valid UID length misreported");
    }
    const std::vector<std::vector<std::uint8_t>> invalid{
        {}, {0x90}, {0x90, 0x00}, {0xA5, 0x90, 0x00},
        {0xA5, 0xA5, 0xA5, 0xA5, 0x6A, 0x00},
        {0xA5, 0xA5, 0xA5, 0xA5, 0x90, 0x01},
    };
    for (const auto& response : invalid) {
        expect_rejection([&] { pyloros::uid_length(response); }, "Invalid Get UID reply accepted");
    }
}

} // namespace

int main()
{
    try {
        test_selection();
        test_uid_response();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
