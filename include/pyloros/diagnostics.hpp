#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace pyloros {

std::string select_reader(const std::vector<std::string>& readers,
                          const std::optional<std::string>& requested);

std::size_t uid_length(std::span<const std::uint8_t> response);

} // namespace pyloros
