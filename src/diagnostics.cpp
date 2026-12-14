#include "pyloros/diagnostics.hpp"

#include <stdexcept>
#include <string_view>

namespace pyloros {
namespace {

std::string words(std::string_view name)
{
    std::string result{" "};
    for (const char byte : name) {
        if (byte >= 'A' && byte <= 'Z') {
            result += static_cast<char>(byte + ('a' - 'A'));
        } else if ((byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9')) {
            result += byte;
        } else {
            result += ' ';
        }
    }
    return result + ' ';
}

bool matches_reader(std::string_view name, bool explicit_name)
{
    if (!explicit_name && !is_acr1252_reader(name)) {
        return false;
    }

    // pcsc-lite can put both slot types in the common product name and
    // distinguish the actual USB interface in square brackets.
    const auto open = name.rfind('[');
    const auto close = name.rfind(']');
    const auto slot = open < close && close != std::string_view::npos
                        ? words(name.substr(open + 1, close - open - 1))
                        : words(name);
    return slot.find(" sam ") == std::string::npos
        && (explicit_name || slot.find(" picc ") != std::string::npos
            || slot.find(" contactless ") != std::string::npos);
}

} // namespace

bool is_acr1252_reader(std::string_view name)
{
    const auto model = words(name);
    return model.find(" acr1252 ") != std::string::npos || model.find(" acr1252u ") != std::string::npos;
}

std::string select_reader(const std::vector<std::string>& readers,
                          const std::optional<std::string>& requested)
{
    const std::string* selected = nullptr;
    for (const auto& reader : readers) {
        if (requested && reader != *requested) {
            continue;
        }
        if (!matches_reader(reader, requested.has_value())) {
            continue;
        }
        if (selected) {
            throw std::runtime_error("Multiple readers match. Select a unique reader by its full name.");
        }
        selected = &reader;
    }
    if (!selected) {
        throw std::runtime_error(requested ? "Requested reader is unavailable."
                                           : "No ACR1252 contactless reader found. Use --reader with an exact name from pylorosctl readers.");
    }
    return *selected;
}

std::size_t uid_length(std::span<const std::uint8_t> response)
{
    if (response.size() < 2) {
        throw std::runtime_error("Get UID response is missing its status word.");
    }
    const auto length = response.size() - 2;
    if (response[length] != 0x90 || response[length + 1] != 0x00) {
        throw std::runtime_error("Reader returned a failure status for Get UID.");
    }
    if (length != 4 && length != 7 && length != 10) {
        throw std::runtime_error("Reader returned an unsupported UID length.");
    }
    return length;
}

} // namespace pyloros
