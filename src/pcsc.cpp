#include "pyloros/pcsc.hpp"

#ifdef _WIN32
#include <windows.h>
#endif
#ifdef __APPLE__
#include <PCSC/winscard.h>
#else
#include <winscard.h>
#endif

#include <array>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace pyloros {
namespace {

#ifdef _WIN32
using ReaderStateRecord = SCARD_READERSTATEA;
constexpr auto list_names = SCardListReadersA;
constexpr auto connect_reader = SCardConnectA;
constexpr auto get_status_change = SCardGetStatusChangeA;
#else
using ReaderStateRecord = SCARD_READERSTATE;
constexpr auto list_names = SCardListReaders;
constexpr auto connect_reader = SCardConnect;
constexpr auto get_status_change = SCardGetStatusChange;
#endif

using PcscWord = decltype(SCARD_IO_REQUEST::dwProtocol);
using StateWord = decltype(ReaderStateRecord::dwEventState);

using PcscStatus = decltype(SCardReleaseContext(SCARDCONTEXT{}));

PcscErrorCategory classify_pcsc_error(PcscStatus status) noexcept
{
    switch (static_cast<std::uint32_t>(status)) {
    case static_cast<std::uint32_t>(SCARD_E_SHARING_VIOLATION):
        return PcscErrorCategory::card_busy;
    case static_cast<std::uint32_t>(SCARD_E_NO_SMARTCARD):
    case static_cast<std::uint32_t>(SCARD_W_REMOVED_CARD):
    case static_cast<std::uint32_t>(SCARD_W_UNRESPONSIVE_CARD):
    case static_cast<std::uint32_t>(SCARD_W_UNPOWERED_CARD):
    // A contactless token lifted during an APDU (measured in docs/piv-verification.md).
    case static_cast<std::uint32_t>(SCARD_E_NOT_TRANSACTED):
        return PcscErrorCategory::card_removed;
    case static_cast<std::uint32_t>(SCARD_W_RESET_CARD):
        return PcscErrorCategory::card_reset;
    case static_cast<std::uint32_t>(SCARD_E_NO_SERVICE):
    case static_cast<std::uint32_t>(SCARD_E_SERVICE_STOPPED):
    case static_cast<std::uint32_t>(SCARD_E_READER_UNAVAILABLE):
    case static_cast<std::uint32_t>(SCARD_E_UNKNOWN_READER):
    // The system refused access (polkit on Linux), so another tap cannot help.
    case static_cast<std::uint32_t>(SCARD_W_SECURITY_VIOLATION):
        return PcscErrorCategory::reader_unavailable;
    default:
        return PcscErrorCategory::other;
    }
}

void check_status(PcscStatus status, const char* operation)
{
    if (status == SCARD_S_SUCCESS) {
        return;
    }
    const auto status_code = static_cast<std::uint32_t>(status);
    std::ostringstream message;
    message << operation << " failed (PC/SC 0x" << std::hex << status_code << ").";
    if (status == static_cast<PcscStatus>(SCARD_E_NO_SERVICE)
        || status == static_cast<PcscStatus>(SCARD_E_SERVICE_STOPPED)) {
        message << " Start the PC/SC smart card service.";
    } else if (status == static_cast<PcscStatus>(SCARD_E_NO_SMARTCARD)
               || status == static_cast<PcscStatus>(SCARD_W_REMOVED_CARD)) {
        message << " Place a test card on the contactless reader.";
    } else if (status == static_cast<PcscStatus>(SCARD_W_SECURITY_VIOLATION)) {
        message << " Check access permissions for the PC/SC service and reader.";
    }
    throw PcscError(status_code, classify_pcsc_error(status), message.str());
}

class Context {
public:
    Context()
    {
        check_status(SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &handle),
                     "Opening the PC/SC service");
    }
    ~Context() { SCardReleaseContext(handle); }
    Context(const Context&) = delete;
    Context& operator=(const Context&) = delete;

    SCARDCONTEXT handle{};
};

class Card {
public:
    Card(SCARDCONTEXT context, const std::string& reader, PcscWord sharing)
    {
        const auto status = connect_reader(context, reader.c_str(), sharing,
                                           SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                                           &handle, &protocol);
        check_status(status, "Connecting to the card");
    }
    ~Card() { SCardDisconnect(handle, SCARD_LEAVE_CARD); }
    Card(const Card&) = delete;
    Card& operator=(const Card&) = delete;

    SCARDHANDLE handle{};
    PcscWord protocol{};
};

std::vector<std::string> parse_reader_names(std::string_view remaining)
{
    std::vector<std::string> readers;
    while (!remaining.empty() && remaining.front() != '\0') {
        const auto end = remaining.find('\0');
        if (end == std::string_view::npos) {
            throw std::runtime_error("Malformed PC/SC reader list");
        }
        readers.emplace_back(remaining.substr(0, end));
        remaining.remove_prefix(end + 1);
    }
    if (!readers.empty() && remaining.empty()) {
        throw std::runtime_error("Malformed PC/SC reader list");
    }
    return readers;
}

const SCARD_IO_REQUEST* protocol_request(PcscWord protocol)
{
    switch (protocol) {
    case SCARD_PROTOCOL_T0: return SCARD_PCI_T0;
    case SCARD_PROTOCOL_T1: return SCARD_PCI_T1;
    default: throw std::runtime_error("Unsupported PC/SC protocol");
    }
}

void validate_reader(const std::string& reader)
{
    if (reader.empty() || reader.find('\0') != std::string::npos) {
        throw std::invalid_argument("Invalid PC/SC reader name");
    }
}

std::vector<std::uint8_t> transmit(Card& card, const SCARD_IO_REQUEST* pci,
                                   std::span<const std::uint8_t> command, const char* operation)
{
    if (command.size() < 4) {
        throw std::invalid_argument("APDU is shorter than the 4-byte command header");
    }
    if (command.size() > 261) {
        throw std::invalid_argument("APDU exceeds short command length");
    }
    std::array<std::uint8_t, 258> response{};
    PcscWord length = static_cast<PcscWord>(response.size());
    check_status(SCardTransmit(card.handle, pci, command.data(), static_cast<PcscWord>(command.size()),
                               nullptr, response.data(), &length), operation);
    if (length > response.size()) {
        throw std::runtime_error("Oversized PC/SC response");
    }
    return {response.data(), response.data() + length};
}

ReaderCardState classify_reader_state(StateWord event_state)
{
    constexpr StateWord unavailable_mask = static_cast<StateWord>(SCARD_STATE_UNKNOWN)
        | static_cast<StateWord>(SCARD_STATE_UNAVAILABLE)
        | static_cast<StateWord>(SCARD_STATE_IGNORE);
    if ((event_state & unavailable_mask) != 0) {
        return ReaderCardState::unavailable;
    }
    const bool empty = (event_state & static_cast<StateWord>(SCARD_STATE_EMPTY)) != 0;
    const bool present = (event_state & static_cast<StateWord>(SCARD_STATE_PRESENT)) != 0;
    if (empty && present) {
        return ReaderCardState::unavailable;
    }
    if (empty) {
        return ReaderCardState::empty;
    }
    if (present) {
        constexpr StateWord unusable_mask = static_cast<StateWord>(SCARD_STATE_MUTE)
            | static_cast<StateWord>(SCARD_STATE_UNPOWERED);
        return (event_state & unusable_mask) != 0 ? ReaderCardState::present_mute
                                                  : ReaderCardState::present_usable;
    }
    return ReaderCardState::unchanged;
}

} // namespace

std::vector<std::string> list_readers()
{
    Context context;
    for (int attempt = 0;; ++attempt) {
        PcscWord length = 0;
        auto status = list_names(context.handle, nullptr, nullptr, &length);
        if (status == static_cast<PcscStatus>(SCARD_E_NO_READERS_AVAILABLE)) {
            return {};
        }
        check_status(status, "Listing PC/SC readers");
        if (length == 0) {
            return {};
        }
        constexpr PcscWord max_reader_list_bytes = 65536;
        if (length > max_reader_list_bytes) {
            throw std::runtime_error("Oversized PC/SC reader list");
        }

        std::vector<char> names(length);
        status = list_names(context.handle, nullptr, names.data(), &length);
        if (status == static_cast<PcscStatus>(SCARD_E_NO_READERS_AVAILABLE)) {
            return {}; // All readers were disconnected between the two calls.
        }
        if (status == static_cast<PcscStatus>(SCARD_E_INSUFFICIENT_BUFFER) && attempt == 0) {
            continue; // A reader may have been connected after the size query.
        }
        check_status(status, "Listing PC/SC readers");
        if (length > names.size()) {
            throw std::runtime_error("Oversized PC/SC reader list");
        }
        return parse_reader_names({names.data(), length});
    }
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader)
{
    return read_uid_response(reader, {});
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader, const UidInspection& inspect)
{
    validate_reader(reader);
    Context context;
    Card card(context.handle, reader, SCARD_SHARE_SHARED);
    constexpr std::array<std::uint8_t, 5> get_uid{0xff, 0xca, 0x00, 0x00, 0x00};
    const auto* pci = protocol_request(card.protocol);
    auto response = transmit(card, pci, get_uid, "Reading the card UID");
    if (inspect) {
        inspect(response, [&card, pci](std::span<const std::uint8_t> command) {
            return transmit(card, pci, command, "Reading PICC data");
        });
    }
    return response;
}

void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use)
{
    validate_reader(reader);
    Context context;
    Card card(context.handle, reader, SCARD_SHARE_EXCLUSIVE);
    const auto* pci = protocol_request(card.protocol);
    use([&card, pci](std::span<const std::uint8_t> command) {
        return transmit(card, pci, command, "Exchanging an APDU with the card");
    });
}

void watch_reader_status(const std::string& reader,
                         const std::function<void(const ReaderStatusPoll&)>& observe)
{
    validate_reader(reader);
    if (!observe) {
        throw std::invalid_argument("Missing PC/SC reader status callback");
    }
    Context context;
    StateWord tracked_state = static_cast<StateWord>(SCARD_STATE_UNAWARE);
    observe([&context, &reader, &tracked_state](std::chrono::milliseconds timeout) -> ReaderObservation {
        if (timeout < std::chrono::milliseconds::zero() || timeout > max_reader_status_timeout) {
            throw std::invalid_argument("Invalid PC/SC status timeout");
        }
        ReaderStateRecord record{};
        record.szReader = reader.c_str();
        record.dwCurrentState = tracked_state;
        const auto status = get_status_change(
            context.handle, static_cast<PcscWord>(timeout.count()), &record, 1);
        if (status == static_cast<PcscStatus>(SCARD_E_TIMEOUT)) {
            return {ReaderCardState::unchanged, true};
        }
        if (status == static_cast<PcscStatus>(SCARD_E_UNKNOWN_READER)
            || status == static_cast<PcscStatus>(SCARD_E_READER_UNAVAILABLE)) {
            tracked_state = static_cast<StateWord>(SCARD_STATE_UNAWARE);
            return {ReaderCardState::unavailable, false};
        }
        check_status(status, "Observing the PC/SC reader status");
        const auto event = record.dwEventState;
        const bool had_baseline = tracked_state != static_cast<StateWord>(SCARD_STATE_UNAWARE);
        tracked_state = event & ~static_cast<StateWord>(SCARD_STATE_CHANGED);
        if (had_baseline && (event & static_cast<StateWord>(SCARD_STATE_CHANGED)) == 0) {
            return {ReaderCardState::unchanged, false};
        }
        return {classify_reader_state(event), false};
    });
}

} // namespace pyloros
