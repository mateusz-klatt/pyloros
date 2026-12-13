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
constexpr auto list_names = SCardListReadersA;
constexpr auto connect_reader = SCardConnectA;
#else
constexpr auto list_names = SCardListReaders;
constexpr auto connect_reader = SCardConnect;
#endif

using PcscWord = decltype(SCARD_IO_REQUEST::dwProtocol);

using PcscStatus = decltype(SCardReleaseContext(SCARDCONTEXT{}));

void check_status(PcscStatus status, const char* operation)
{
    if (status == SCARD_S_SUCCESS) {
        return;
    }
    std::ostringstream message;
    message << operation << " failed (PC/SC 0x" << std::hex
            << static_cast<std::uint32_t>(status) << ").";
    if (status == static_cast<PcscStatus>(SCARD_E_NO_SERVICE)
        || status == static_cast<PcscStatus>(SCARD_E_SERVICE_STOPPED)) {
        message << " Start the PC/SC smart card service.";
    } else if (status == static_cast<PcscStatus>(SCARD_E_NO_SMARTCARD)
               || status == static_cast<PcscStatus>(SCARD_W_REMOVED_CARD)) {
        message << " Place a test card on the contactless reader.";
    } else if (status == static_cast<PcscStatus>(SCARD_W_SECURITY_VIOLATION)) {
        message << " Check access permissions for the PC/SC service and reader.";
    }
    throw std::runtime_error(message.str());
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

} // namespace pyloros
