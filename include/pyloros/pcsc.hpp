#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pyloros {

std::vector<std::string> list_readers();

// Returns the complete Get UID response, including the two status bytes.
std::vector<std::uint8_t> read_uid_response(const std::string& reader);

} // namespace pyloros
