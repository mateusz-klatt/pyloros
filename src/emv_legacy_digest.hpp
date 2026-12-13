#pragma once

#include <cstdint>
#include <span>

namespace pyloros::emv::detail {

int legacy_rsa_digest(std::span<const std::uint8_t> data, std::span<std::uint8_t, 20> digest);

} // namespace pyloros::emv::detail
