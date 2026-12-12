#include "pyloros/pcsc.hpp"

#ifdef _WIN32
#include <windows.h>
#endif
#include <winscard.h>

#include <array>
#include <memory>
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

void check_status(LONG status, const char* operation)
{
    if (status == SCARD_S_SUCCESS) {
        return;
    }
    std::ostringstream message;
    message << operation << " failed (PC/SC 0x" << std::hex
            << static_cast<std::uint32_t>(status) << ").";
    if (status == SCARD_E_NO_SERVICE || status == SCARD_E_SERVICE_STOPPED) {
        message << " Start the PC/SC smart card service.";
    } else if (status == SCARD_E_NO_SMARTCARD || status == SCARD_W_REMOVED_CARD) {
        message << " Place a test card on the contactless reader.";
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
    Card(SCARDCONTEXT context, const std::string& reader)
    {
        const auto status = connect_reader(context, reader.c_str(), SCARD_SHARE_SHARED,
                                           SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                                           &handle, &protocol);
        check_status(status, "Connecting to the card");
    }
    ~Card() { SCardDisconnect(handle, SCARD_LEAVE_CARD); }
    Card(const Card&) = delete;
    Card& operator=(const Card&) = delete;

    SCARDHANDLE handle{};
    DWORD protocol{};
};

} // namespace

std::vector<std::string> list_readers()
{
    Context context;
    char* names = nullptr;
    DWORD length = SCARD_AUTOALLOCATE;
    const auto status = list_names(context.handle, nullptr, reinterpret_cast<char*>(&names), &length);
    if (status == SCARD_E_NO_READERS_AVAILABLE) {
        return {};
    }
    check_status(status, "Listing PC/SC readers");
    const auto release_names = [&context](char* ptr) { SCardFreeMemory(context.handle, ptr); };
    const std::unique_ptr<char, decltype(release_names)> storage(names, release_names);
    if (names == nullptr || length == 0) {
        return {};
    }

    std::vector<std::string> readers;
    std::string_view remaining(names, length);
    while (!remaining.empty() && remaining.front() != '\0') {
        const auto end = remaining.find('\0');
        if (end == std::string_view::npos) {
            throw std::runtime_error("Malformed PC/SC reader list");
        }
        readers.emplace_back(remaining.substr(0, end));
        remaining.remove_prefix(end + 1);
    }
    return readers;
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader)
{
    if (reader.empty() || reader.find('\0') != std::string::npos) {
        throw std::invalid_argument("Invalid PC/SC reader name");
    }
    Context context;
    Card card(context.handle, reader);
    const SCARD_IO_REQUEST* pci = nullptr;
    switch (card.protocol) {
    case SCARD_PROTOCOL_T0: pci = SCARD_PCI_T0; break;
    case SCARD_PROTOCOL_T1: pci = SCARD_PCI_T1; break;
    default: throw std::runtime_error("Unsupported PC/SC protocol");
    }

    constexpr std::array<BYTE, 5> get_uid{0xff, 0xca, 0x00, 0x00, 0x00};
    std::array<BYTE, 258> response{};
    DWORD length = static_cast<DWORD>(response.size());
    check_status(SCardTransmit(card.handle, pci, get_uid.data(), static_cast<DWORD>(get_uid.size()),
                               nullptr, response.data(), &length),
                 "Reading the card UID");
    if (length > response.size()) {
        throw std::runtime_error("Oversized PC/SC response");
    }
    return {response.data(), response.data() + length};
}

} // namespace pyloros
