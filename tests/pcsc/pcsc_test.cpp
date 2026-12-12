#include "pyloros/pcsc.hpp"

#ifdef _WIN32
#include <windows.h>
#define PCSC_CALL WINAPI
#else
#define PCSC_CALL
#endif
#ifdef __APPLE__
#include <PCSC/winscard.h>
#else
#include <winscard.h>
#endif

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

using Word = decltype(SCARD_IO_REQUEST::dwProtocol);
using Status = decltype(SCardReleaseContext(SCARDCONTEXT{}));
constexpr SCARDCONTEXT context = 27;
constexpr SCARDHANDLE card = 13;
constexpr std::string_view reader = "Synthetic PICC reader";
constexpr std::array<std::uint8_t, 6> response{0xa1, 0xb2, 0xc3, 0xd4, 0x90, 0x00};

struct Service {
    Status establish_result{};
    Status list_size_result{};
    Status list_fill_result{};
    Status connect_result{};
    Status transmit_result{};
    Word protocol = SCARD_PROTOCOL_T1;
    std::string names{"PICC\0SAM\0\0", 10};
    Word size_report = 10;
    Word size_after_first_fill{};
    Word fill_report = 10;
    Word response_report = response.size();
    unsigned opened{}, released{}, connected{}, disconnected{}, transmitted{}, size_queries{};
    bool invalid_call{};
};

Service service;

void check(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

void check_resources(unsigned contexts, unsigned cards, unsigned transmissions)
{
    check(!service.invalid_call, "Unexpected arguments passed to PC/SC");
    check(service.opened == contexts && service.released == contexts, "Wrong context lifetime");
    check(service.connected == cards && service.disconnected == cards, "Wrong card lifetime");
    check(service.transmitted == transmissions, "Wrong number of transmissions");
}

template<class Operation>
void expect_error(Operation operation, std::string_view message)
{
    try {
        operation();
    } catch (const std::exception& error) {
        check(std::string_view(error.what()).find(message) != std::string_view::npos,
              "Incorrect diagnosis for PC/SC error");
        return;
    }
    throw std::logic_error("Expected PC/SC failure");
}

auto read_card()
{
    return pyloros::read_uid_response(std::string(reader));
}

void test_list()
{
    using pyloros::list_readers;
    service = {};
    check(list_readers() == std::vector<std::string>{"PICC", "SAM"}, "Corrupt reader names");
    check_resources(1, 0, 0);

    service = {};
    service.list_size_result = static_cast<Status>(SCARD_E_NO_READERS_AVAILABLE);
    check(list_readers().empty(), "Empty reader list reported as populated");
    service.list_size_result = SCARD_S_SUCCESS;
    service.size_report = 0;
    check(list_readers().empty(), "Zero-length reader list reported as populated");
    service.size_report = 10;
    service.list_fill_result = static_cast<Status>(SCARD_E_NO_READERS_AVAILABLE);
    check(list_readers().empty(), "Disconnected reader included in result");
    check_resources(3, 0, 0);

    service = {};
    service.size_report = 5;
    service.size_after_first_fill = 10;
    check(list_readers() == std::vector<std::string>{"PICC", "SAM"},
          "Newly connected reader missing after retry");
    check(service.size_queries == 2, "Reader list size was not queried again");
    check_resources(1, 0, 0);

    service = {};
    service.list_fill_result = static_cast<Status>(SCARD_E_INSUFFICIENT_BUFFER);
    expect_error(list_readers, "Listing PC/SC readers");
    check(service.size_queries == 2, "An unstable reader list must be retried only once");
    check_resources(1, 0, 0);

    service = {};
    service.establish_result = static_cast<Status>(SCARD_E_NO_SERVICE);
    expect_error(list_readers, "Opening the PC/SC service");
    check_resources(0, 0, 0);
    service.establish_result = SCARD_S_SUCCESS;
    service.list_size_result = static_cast<Status>(SCARD_E_SERVICE_STOPPED);
    expect_error(list_readers, "Listing PC/SC readers");
    check_resources(1, 0, 0);

    service = {};
    service.fill_report = service.size_report + 1;
    expect_error(list_readers, "Oversized PC/SC reader list");
    service.fill_report = 4;
    expect_error(list_readers, "Malformed PC/SC reader list");
    service.fill_report = 0;
    check(list_readers().empty(), "Reader data returned beyond the final reported length");
    check_resources(3, 0, 0);
}

void test_read()
{
    for (const Word protocol : {SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T1}) {
        service = {};
        service.protocol = protocol;
        const auto actual = read_card();
        check(std::ranges::equal(actual, response), "Incorrect Get UID reply");
        check_resources(1, 1, 1);
    }

    service = {};
    for (const auto& name : {std::string{}, std::string{"PICC\0SAM", 8}}) {
        expect_error([&] { pyloros::read_uid_response(name); }, "Invalid PC/SC reader name");
    }
    check_resources(0, 0, 0);

    for (const Status error : {static_cast<Status>(SCARD_E_NO_SERVICE),
                               static_cast<Status>(SCARD_E_SERVICE_STOPPED)}) {
        service = {};
        service.establish_result = error;
        expect_error(read_card, "Start the PC/SC smart card service");
        check_resources(0, 0, 0);
    }
    service = {};
    service.establish_result = static_cast<Status>(SCARD_W_SECURITY_VIOLATION);
    expect_error(read_card, "Check access permissions for the PC/SC service and reader");
    check_resources(0, 0, 0);

    service = {};
    service.connect_result = static_cast<Status>(SCARD_E_NO_SMARTCARD);
    expect_error(read_card, "Place a test card");
    check_resources(1, 0, 0);

    service = {};
    service.protocol = 0;
    expect_error(read_card, "Unsupported PC/SC protocol");
    check_resources(1, 1, 0);

    service = {};
    service.transmit_result = static_cast<Status>(SCARD_W_REMOVED_CARD);
    expect_error(read_card, "Place a test card");
    check_resources(1, 1, 1);

    service = {};
    service.response_report = 259;
    expect_error(read_card, "Oversized PC/SC response");
    check_resources(1, 1, 1);
}

} // namespace

extern "C" {

decltype(g_rgSCardT0Pci) g_rgSCardT0Pci{SCARD_PROTOCOL_T0, sizeof(SCARD_IO_REQUEST)};
decltype(g_rgSCardT1Pci) g_rgSCardT1Pci{SCARD_PROTOCOL_T1, sizeof(SCARD_IO_REQUEST)};

Status PCSC_CALL SCardEstablishContext(Word scope, const void* first, const void* second,
                                       SCARDCONTEXT* output)
{
    if (scope != SCARD_SCOPE_USER || first || second || !output) {
        service.invalid_call = true;
        return static_cast<Status>(SCARD_E_INVALID_PARAMETER);
    }
    if (service.establish_result == SCARD_S_SUCCESS) {
        ++service.opened;
        *output = context;
    }
    return service.establish_result;
}

Status PCSC_CALL SCardReleaseContext(SCARDCONTEXT handle)
{
    service.invalid_call |= handle != context || service.connected != service.disconnected;
    ++service.released;
    return SCARD_S_SUCCESS;
}

#ifdef _WIN32
Status PCSC_CALL SCardListReadersA(
#else
Status PCSC_CALL SCardListReaders(
#endif
    SCARDCONTEXT handle, const char* groups, char* buffer, Word* length)
{
    service.invalid_call |= handle != context || groups != nullptr;
    if (!buffer) {
        ++service.size_queries;
        *length = service.size_report;
        return service.list_size_result;
    }
    if (service.size_after_first_fill != 0) {
        service.size_report = service.size_after_first_fill;
        service.size_after_first_fill = 0;
        return static_cast<Status>(SCARD_E_INSUFFICIENT_BUFFER);
    }
    const auto count = std::min<std::size_t>(*length, service.names.size());
    std::copy_n(service.names.begin(), count, buffer);
    *length = service.fill_report;
    return service.list_fill_result;
}

#ifdef _WIN32
Status PCSC_CALL SCardConnectA(
#else
Status PCSC_CALL SCardConnect(
#endif
    SCARDCONTEXT handle, const char* name, Word sharing, Word protocols,
    SCARDHANDLE* output, Word* negotiated)
{
    service.invalid_call |= handle != context || !name || name != reader
                            || sharing != SCARD_SHARE_SHARED
                            || protocols != (SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1);
    if (service.connect_result == SCARD_S_SUCCESS) {
        ++service.connected;
        *output = card;
        *negotiated = service.protocol;
    }
    return service.connect_result;
}

Status PCSC_CALL SCardDisconnect(SCARDHANDLE handle, Word disposition)
{
    service.invalid_call |= handle != card || disposition != SCARD_LEAVE_CARD;
    ++service.disconnected;
    return SCARD_S_SUCCESS;
}

Status PCSC_CALL SCardTransmit(SCARDHANDLE handle, const SCARD_IO_REQUEST* pci,
                               const unsigned char* command, Word size, SCARD_IO_REQUEST* receive_pci,
                               unsigned char* output, Word* length)
{
    constexpr std::array<std::uint8_t, 5> get_uid{0xff, 0xca, 0x00, 0x00, 0x00};
    const auto* expected_pci = service.protocol == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
    service.invalid_call |= handle != card || pci != expected_pci || receive_pci != nullptr
                            || size != get_uid.size() || !command
                            || !std::equal(get_uid.begin(), get_uid.end(), command);
    ++service.transmitted;
    if (*length < response.size()) {
        return static_cast<Status>(SCARD_E_INSUFFICIENT_BUFFER);
    }
    std::copy(response.begin(), response.end(), output);
    *length = service.response_report;
    return service.transmit_result;
}

} // extern "C"

int main()
{
    try {
        test_list();
        test_read();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
