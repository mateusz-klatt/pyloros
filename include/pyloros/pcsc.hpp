#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace pyloros {

std::vector<std::string> list_readers();

// Returns the complete Get UID response, including the two status bytes.
std::vector<std::uint8_t> read_uid_response(const std::string& reader);

using ApduExchange = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;

// Keep one exclusive connection open for an application-level exchange.
void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use);

} // namespace pyloros
