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
#include <chrono>
#include <concepts>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {

constexpr auto read_uid_call = [](auto&&... args)
    -> decltype(pyloros::read_uid_response(static_cast<decltype(args)>(args)...)) {
    return pyloros::read_uid_response(static_cast<decltype(args)>(args)...);
};
static_assert(std::invocable<decltype(read_uid_call), const std::string&>);
static_assert(!std::invocable<decltype(read_uid_call)>);

using Word = decltype(SCARD_IO_REQUEST::dwProtocol);
using Status = decltype(SCardReleaseContext(SCARDCONTEXT{}));
#ifdef _WIN32
using ReaderStateRecord = SCARD_READERSTATEA;
#else
using ReaderStateRecord = SCARD_READERSTATE;
#endif
using StateWord = decltype(ReaderStateRecord::dwEventState);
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
    Status status_change_result{};
    Word protocol = SCARD_PROTOCOL_T1;
    Word expected_sharing = SCARD_SHARE_SHARED;
    std::vector<std::uint8_t> expected_command{0xff, 0xca, 0x00, 0x00, 0x00};
    std::string names{"PICC\0SAM\0\0", 10};
    Word size_report = 10;
    Word size_after_first_fill{};
    Word fill_report = 10;
    std::vector<std::uint8_t> reply{response.begin(), response.end()};
    Word response_report = response.size();
    Word transmit_capacity{};
    StateWord event_state{};
    StateWord last_current_state{};
    Word last_status_timeout{};
    unsigned opened{}, released{}, connected{}, disconnected{}, transmitted{}, size_queries{},
        list_calls{}, list_fill_calls{}, status_change_calls{};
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
    // A non-empty PC/SC multi-string truncated right after a single NUL lacks its list terminator.
    service.fill_report = 5;
    expect_error(list_readers, "Malformed PC/SC reader list");
    service.fill_report = 0;
    check(list_readers().empty(), "Reader data returned beyond the final reported length");
    check_resources(4, 0, 0);

    // Reader list size above the 64 KiB cap must fail before allocating or issuing the fill call.
    service = {};
    service.size_report = 65537;
    expect_error(list_readers, "Oversized PC/SC reader list");
    check(service.size_queries == 1 && service.list_fill_calls == 0,
          "Oversized reader list size query proceeded to the fill call");
    check_resources(1, 0, 0);

    // Exact 64 KiB boundary must still be accepted.
    service = {};
    service.size_report = 65536;
    check(list_readers() == std::vector<std::string>{"PICC", "SAM"},
          "Exact 64 KiB reader list size was rejected");
    check(service.size_queries == 1 && service.list_fill_calls == 1,
          "Exact 64 KiB reader list did not complete the fill call");
    check_resources(1, 0, 0);

    // An initial successful zero-size query must return immediately without a second call.
    service = {};
    service.size_report = 0;
    check(list_readers().empty(), "Zero-length reader list reported as populated");
    check(service.list_calls == 1 && service.size_queries == 1 && service.list_fill_calls == 0,
          "Zero-length reader list performed an extra SCardListReaders call");
    check_resources(1, 0, 0);

    // Size one must not take the zero-length fast path; fill errors must surface.
    service = {};
    service.size_report = 1;
    service.list_fill_result = static_cast<Status>(SCARD_E_INSUFFICIENT_BUFFER);
    expect_error(list_readers, "Listing PC/SC readers");
    check(service.size_queries == 2 && service.list_fill_calls == 2,
          "Size-one reader list skipped the fill call");
    check_resources(1, 0, 0);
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
    service.establish_result = static_cast<Status>(SCARD_E_INVALID_HANDLE);
    try {
        read_card();
        throw std::logic_error("Expected PC/SC failure for SCARD_E_INVALID_HANDLE");
    } catch (const std::runtime_error& error) {
        check(std::string_view(error.what()) == "Opening the PC/SC service failed (PC/SC 0x80100003).",
              "Unexpected hint appended to generic PC/SC error");
    }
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

    // Transmit must advertise exactly the 258-byte response buffer capacity.
    service = {};
    const auto standard = read_card();
    check(std::ranges::equal(standard, response), "Incorrect Get UID reply");
    check(service.transmit_capacity == 258, "SCardTransmit advertised an unexpected buffer capacity");
    check_resources(1, 1, 1);

    // Raw backend must accept responses longer than 12 bytes (up to full 258 bytes).
    service = {};
    service.reply.assign(
        {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x90, 0x00});
    service.response_report = static_cast<Word>(service.reply.size());
    const auto thirteen = read_card();
    check(service.transmit_capacity == 258, "Unexpected capacity for 13-byte raw response");
    check(thirteen == service.reply, "13-byte raw PC/SC response was not returned intact");
    check_resources(1, 1, 1);

    // A response filling the exact 258-byte capacity must succeed and be returned in full.
    service = {};
    service.reply.resize(258);
    for (std::size_t i = 0; i < 256; ++i) {
        service.reply[i] = static_cast<std::uint8_t>((i + 1) & 0xff);
    }
    service.reply[256] = 0x90;
    service.reply[257] = 0x00;
    service.response_report = 258;
    const auto full = read_card();
    check(service.transmit_capacity == 258, "Unexpected capacity for 258-byte raw response");
    check(full == service.reply, "Full 258-byte raw PC/SC response was not returned intact");
    check_resources(1, 1, 1);

    service = {};
    const auto inspected = pyloros::read_uid_response(std::string(reader),
        [](std::span<const std::uint8_t> uid, const pyloros::ApduExchange& exchange) {
            check(std::ranges::equal(uid, response), "Inspector received the wrong UID response");
            check(service.connected == 1 && service.disconnected == 0 && service.transmitted == 1,
                  "Inspector must use the live shared connection after Get UID");
            constexpr std::array<std::uint8_t, 5> get_picc_data{0xff, 0xca, 0x00, 0x02, 0x00};
            service.expected_command.assign(get_picc_data.begin(), get_picc_data.end());
            service.reply = {0x6a, 0x81};
            service.response_report = static_cast<Word>(service.reply.size());
            check(exchange(get_picc_data) == service.reply, "Inspector received the wrong PICC data");
        });
    check(std::ranges::equal(inspected, response), "Inspection changed the Get UID response");
    check_resources(1, 1, 2);
}

void test_with_card()
{
    const std::string name(reader);
    service = {};
    service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
    pyloros::with_card(name, [](const pyloros::ApduExchange& exchange) {
        const std::array<std::uint8_t, 4> first{0xfa, 0x01, 0x02, 0x03};
        service.expected_command.assign(first.begin(), first.end());
        check(std::ranges::equal(exchange(first), response), "Incorrect first exchange reply");

        std::vector<std::uint8_t> full(261, 0xab);
        full.back() = 0xcd;
        service.expected_command = full;
        service.reply = {0x6a, 0x82};
        service.response_report = static_cast<Word>(service.reply.size());
        check(exchange(full) == service.reply, "Incorrect reply for maximum-length command");
        check(service.connected == 1 && service.disconnected == 0,
              "Exchanges must share a live card connection");
    });
    check_resources(1, 1, 2);

    service = {};
    service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
    expect_error([&] {
        pyloros::with_card(name, [](const pyloros::ApduExchange& exchange) {
            exchange({});
        });
    }, "APDU is shorter than the 4-byte command header");
    check_resources(1, 1, 0);

    service = {};
    service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
    expect_error([&] {
        pyloros::with_card(name, [](const pyloros::ApduExchange& exchange) {
            const std::array<std::uint8_t, 3> undersized{0xfa, 0x01, 0x02};
            exchange(undersized);
        });
    }, "APDU is shorter than the 4-byte command header");
    check_resources(1, 1, 0);

    service = {};
    service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
    expect_error([&] {
        pyloros::with_card(name, [](const pyloros::ApduExchange& exchange) {
            const std::array<std::uint8_t, 262> oversized{};
            exchange(oversized);
        });
    }, "APDU exceeds short command length");
    check_resources(1, 1, 0);

    service = {};
    service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
    service.connect_result = static_cast<Status>(SCARD_E_SHARING_VIOLATION);
    expect_error([&] {
        pyloros::with_card(name, [](const pyloros::ApduExchange&) {
            throw std::logic_error("Callback invoked after exclusive connection failed");
        });
    }, "Connecting to the card");
    check_resources(1, 0, 0);

    // Typed PcscError classification covers every mapped status code and fallback category.
    struct ErrorCase {
        Status status;
        pyloros::PcscErrorCategory category;
    };
    const std::array<ErrorCase, 13> error_cases{{
        {static_cast<Status>(SCARD_E_SHARING_VIOLATION), pyloros::PcscErrorCategory::card_busy},
        {static_cast<Status>(SCARD_E_NO_SMARTCARD), pyloros::PcscErrorCategory::card_removed},
        {static_cast<Status>(SCARD_W_REMOVED_CARD), pyloros::PcscErrorCategory::card_removed},
        {static_cast<Status>(SCARD_W_UNRESPONSIVE_CARD), pyloros::PcscErrorCategory::card_removed},
        {static_cast<Status>(SCARD_W_UNPOWERED_CARD), pyloros::PcscErrorCategory::card_removed},
        {static_cast<Status>(SCARD_E_NOT_TRANSACTED), pyloros::PcscErrorCategory::card_removed},
        {static_cast<Status>(SCARD_W_RESET_CARD), pyloros::PcscErrorCategory::card_reset},
        {static_cast<Status>(SCARD_E_NO_SERVICE), pyloros::PcscErrorCategory::reader_unavailable},
        {static_cast<Status>(SCARD_E_SERVICE_STOPPED), pyloros::PcscErrorCategory::reader_unavailable},
        {static_cast<Status>(SCARD_E_READER_UNAVAILABLE), pyloros::PcscErrorCategory::reader_unavailable},
        {static_cast<Status>(SCARD_E_UNKNOWN_READER), pyloros::PcscErrorCategory::reader_unavailable},
        {static_cast<Status>(SCARD_W_SECURITY_VIOLATION), pyloros::PcscErrorCategory::reader_unavailable},
        {static_cast<Status>(SCARD_E_COMM_DATA_LOST), pyloros::PcscErrorCategory::other},
    }};
    for (const auto& entry : error_cases) {
        service = {};
        service.expected_sharing = SCARD_SHARE_EXCLUSIVE;
        service.connect_result = entry.status;
        bool caught = false;
        try {
            pyloros::with_card(name, [](const pyloros::ApduExchange&) {});
        } catch (const pyloros::PcscError& error) {
            caught = true;
            check(error.status_code() == static_cast<std::uint32_t>(entry.status),
                  "PcscError status_code mismatch");
            check(error.category() == entry.category, "PcscError category mismatch");
        }
        check(caught, "Expected typed PcscError from with_card");
        check_resources(1, 0, 0);
    }
}

void test_watch_reader_status()
{
    using namespace std::chrono_literals;
    using pyloros::ReaderCardState;
    const std::string name(reader);

    // Invalid reader names and null callbacks must fail before establishing a PC/SC context.
    service = {};
    for (const auto& bad : {std::string{}, std::string{"PICC\0SAM", 8}}) {
        expect_error([&] {
            pyloros::watch_reader_status(bad, [](const pyloros::ReaderStatusPoll&) {});
        }, "Invalid PC/SC reader name");
    }
    expect_error([&] { pyloros::watch_reader_status(name, {}); }, "Missing PC/SC reader status callback");
    check_resources(0, 0, 0);

    // Full baseline -> timeout -> empty -> present_usable -> mute -> unpowered -> spurious/bare changed
    // -> contradictory -> unavailable sequence inside one live PC/SC context.
    service = {};
    pyloros::watch_reader_status(name, [](const pyloros::ReaderStatusPoll& poll) {
        // Out-of-bounds timeouts fail without calling SCardGetStatusChange.
        expect_error([&] { poll(-1ms); }, "Invalid PC/SC status timeout");
        expect_error([&] { poll(pyloros::max_reader_status_timeout + 1ms); }, "Invalid PC/SC status timeout");
        check(service.status_change_calls == 0, "Invalid timeout invoked SCardGetStatusChange");

        // Baseline observation (0 ms timeout, event counter 0x00010000 preserved in tracked state).
        service.event_state = static_cast<StateWord>(0x00010000U | SCARD_STATE_EMPTY | SCARD_STATE_CHANGED);
        auto obs = poll(0ms);
        check(obs.state == ReaderCardState::empty && !obs.timed_out, "Baseline empty state misclassified");
        check(service.last_current_state == static_cast<StateWord>(SCARD_STATE_UNAWARE)
              && service.last_status_timeout == 0,
              "Baseline poll did not use SCARD_STATE_UNAWARE and 0 ms timeout");

        // Timeout preserves tracked state (including event counter without SCARD_STATE_CHANGED).
        service.status_change_result = static_cast<Status>(SCARD_E_TIMEOUT);
        obs = poll(250ms);
        check(obs.state == ReaderCardState::unchanged && obs.timed_out, "Timeout not reported as unchanged+timed_out");
        check(service.last_current_state == static_cast<StateWord>(0x00010000U | SCARD_STATE_EMPTY)
              && service.last_status_timeout == 250,
              "Timeout poll did not carry baseline state and bounded timeout");

        // Usable card arrives at max allowed timeout boundary.
        service.status_change_result = SCARD_S_SUCCESS;
        service.event_state = static_cast<StateWord>(0x00020000U | SCARD_STATE_PRESENT | SCARD_STATE_CHANGED);
        obs = poll(pyloros::max_reader_status_timeout);
        check(obs.state == ReaderCardState::present_usable && !obs.timed_out,
              "Present usable state misclassified");
        check(service.last_current_state == static_cast<StateWord>(0x00010000U | SCARD_STATE_EMPTY)
              && service.last_status_timeout == static_cast<Word>(pyloros::max_reader_status_timeout.count()),
              "Poll after timeout lost tracked baseline state");

        // Spurious success without SCARD_STATE_CHANGED after baseline reports unchanged.
        service.event_state = static_cast<StateWord>(0x00020000U | SCARD_STATE_PRESENT);
        obs = poll(100ms);
        check(obs.state == ReaderCardState::unchanged && !obs.timed_out,
              "Missing SCARD_STATE_CHANGED after baseline was not ignored");

        // Bare SCARD_STATE_CHANGED (with no empty/present/unavailable bit) reports unchanged.
        service.event_state = static_cast<StateWord>(SCARD_STATE_CHANGED | SCARD_STATE_INUSE);
        obs = poll(100ms);
        check(obs.state == ReaderCardState::unchanged && !obs.timed_out,
              "Bare SCARD_STATE_CHANGED without card state bit was not reported as unchanged");

        // Mute and unpowered present cards both classify as present_mute.
        for (const StateWord flag : {static_cast<StateWord>(SCARD_STATE_MUTE),
                                     static_cast<StateWord>(SCARD_STATE_UNPOWERED)}) {
            service.event_state = static_cast<StateWord>(SCARD_STATE_PRESENT | flag | SCARD_STATE_CHANGED);
            obs = poll(100ms);
            check(obs.state == ReaderCardState::present_mute && !obs.timed_out,
                  "Mute or unpowered card was not classified as present_mute");
        }

        // Contradictory EMPTY | PRESENT fails closed as unavailable.
        service.event_state = static_cast<StateWord>(
            SCARD_STATE_EMPTY | SCARD_STATE_PRESENT | SCARD_STATE_CHANGED);
        obs = poll(100ms);
        check(obs.state == ReaderCardState::unavailable && !obs.timed_out,
              "Contradictory EMPTY|PRESENT flags did not fail closed as unavailable");

        // UNKNOWN, UNAVAILABLE, and IGNORE flags all classify as unavailable.
        for (const StateWord flag : {static_cast<StateWord>(SCARD_STATE_UNKNOWN),
                                     static_cast<StateWord>(SCARD_STATE_UNAVAILABLE),
                                     static_cast<StateWord>(SCARD_STATE_IGNORE)}) {
            service.event_state = static_cast<StateWord>(flag | SCARD_STATE_CHANGED);
            obs = poll(100ms);
            check(obs.state == ReaderCardState::unavailable && !obs.timed_out,
                  "Unavailable reader flag was not classified as unavailable");
        }

        // SCARD_E_UNKNOWN_READER and SCARD_E_READER_UNAVAILABLE report unavailable and reset baseline.
        for (const Status err : {static_cast<Status>(SCARD_E_UNKNOWN_READER),
                                 static_cast<Status>(SCARD_E_READER_UNAVAILABLE)}) {
            service.status_change_result = err;
            obs = poll(50ms);
            check(obs.state == ReaderCardState::unavailable && !obs.timed_out,
                  "Unknown/unavailable reader status was not reported as unavailable");
        }
        service.status_change_result = SCARD_S_SUCCESS;
        service.event_state = static_cast<StateWord>(SCARD_STATE_EMPTY | SCARD_STATE_CHANGED);
        obs = poll(50ms);
        check(obs.state == ReaderCardState::empty
              && service.last_current_state == static_cast<StateWord>(SCARD_STATE_UNAWARE),
              "Baseline did not reset to SCARD_STATE_UNAWARE after reader-unavailable status");
    });
    check(service.status_change_calls == 14, "Unexpected number of SCardGetStatusChange calls");
    check_resources(1, 0, 0);

    // Service-level failure (e.g., SCARD_E_SERVICE_STOPPED) surfaces as a PC/SC diagnostic exception.
    service = {};
    service.status_change_result = static_cast<Status>(SCARD_E_SERVICE_STOPPED);
    expect_error([&] {
        pyloros::watch_reader_status(name, [](const pyloros::ReaderStatusPoll& poll) {
            poll(100ms);
        });
    }, "Observing the PC/SC reader status");
    check_resources(1, 0, 0);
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
    ++service.list_calls;
    service.invalid_call |= handle != context || groups != nullptr;
    if (!buffer) {
        ++service.size_queries;
        *length = service.size_report;
        return service.list_size_result;
    }
    ++service.list_fill_calls;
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
                            || sharing != service.expected_sharing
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
    const auto* expected_pci = service.protocol == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
    service.invalid_call |= handle != card || pci != expected_pci || receive_pci != nullptr
                            || size != service.expected_command.size() || !command
                            || !std::equal(service.expected_command.begin(),
                                           service.expected_command.end(), command);
    service.transmit_capacity = length ? *length : 0;
    ++service.transmitted;
    if (!length || !output || *length < service.reply.size()) {
        return static_cast<Status>(SCARD_E_INSUFFICIENT_BUFFER);
    }
    std::copy(service.reply.begin(), service.reply.end(), output);
    *length = service.response_report;
    return service.transmit_result;
}

#ifdef _WIN32
Status PCSC_CALL SCardGetStatusChangeA(
#else
Status PCSC_CALL SCardGetStatusChange(
#endif
    SCARDCONTEXT handle, Word timeout, ReaderStateRecord* states, Word count)
{
    ++service.status_change_calls;
    service.invalid_call |= handle != context || states == nullptr || count != 1
                            || states[0].szReader == nullptr || states[0].szReader != reader;
    service.last_status_timeout = timeout;
    if (states != nullptr && count >= 1) {
        service.last_current_state = states[0].dwCurrentState;
        if (service.status_change_result == SCARD_S_SUCCESS) {
            states[0].dwEventState = service.event_state;
        }
    }
    return service.status_change_result;
}

} // extern "C"

int main()
{
    try {
        test_list();
        test_read();
        test_with_card();
        test_watch_reader_status();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
