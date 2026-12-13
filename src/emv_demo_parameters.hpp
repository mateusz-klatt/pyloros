#pragma once

#include <array>
#include <cstdint>

namespace pyloros::emv::detail {

inline constexpr std::array<std::uint8_t, 6> demo_amount{};
inline constexpr std::array<std::uint8_t, 2> demo_currency{0x09, 0x85}; // PLN
inline constexpr std::uint8_t demo_transaction_type = 0;

} // namespace pyloros::emv::detail
