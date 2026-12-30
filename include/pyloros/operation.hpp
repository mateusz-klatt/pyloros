#pragma once

#include "pyloros/token.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>

// What a login is for, as the person at the reader sees it, and its binding to the challenge.
// docs/operation-binding.md describes the format used by the protocol 4 proxy.
namespace pyloros::operation {

using token::Bytes;
using token::Challenge;

// SHA-256 of a description. It has its own type, so that nobody can mix it up with a nonce.
struct Digest {
    std::array<std::uint8_t, 32> bytes{};
};

// The values come from the PAM application, so they are as trustworthy as that application.
struct PamOperation {
    std::string service;
    std::string account;
    // Empty means that the application did not state it.
    std::string requester{};
    std::string tty{};

    bool operator==(const PamOperation&) const = default;
};

// The only byte sequence for this description. Throws std::runtime_error if a value is missing, too
// long or has a character that is not allowed. It never shortens or replaces a value.
[[nodiscard]] Bytes encode(const PamOperation& operation);

// Accepts only what encode returns. Everything else throws std::runtime_error.
[[nodiscard]] PamOperation decode(std::span<const std::uint8_t> description);

[[nodiscard]] Digest digest(std::span<const std::uint8_t> description);

// The challenge that the token signs in place of the nonce.
[[nodiscard]] Challenge bind_challenge(const Challenge& nonce, const Digest& operation_digest);

} // namespace pyloros::operation
