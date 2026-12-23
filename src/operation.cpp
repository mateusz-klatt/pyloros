#include "pyloros/operation.hpp"

#include "account_name.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <stdexcept>
#include <string_view>

namespace pyloros::operation {
namespace {

constexpr std::uint8_t format_version = 1;
constexpr std::uint8_t kind_pam = 1;
constexpr std::string_view binding_context{"Pyloros operation binding v1\0", 29};
constexpr std::string_view allowed_characters =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/@+-";

struct Field {
    std::string PamOperation::*value;
    std::size_t max_size;
    bool required;
};

// The tag of a field is its position in this list, starting with 1.
constexpr std::array fields{
    Field{&PamOperation::service, 64, true},
    Field{&PamOperation::account, 32, true},
    Field{&PamOperation::requester, 64, false},
    Field{&PamOperation::tty, 64, false},
};

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data)
{
    std::array<std::uint8_t, 32> hash{};
    unsigned int length = 0;
    require(EVP_Digest(data.data(), data.size(), hash.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not hash the operation");
    return hash;
}

} // namespace

Bytes encode(const PamOperation& operation)
{
    Bytes description{format_version, kind_pam};
    std::uint8_t tag = 0;
    for (const auto& field : fields) {
        ++tag;
        const std::string& value = operation.*field.value;
        if (value.empty()) {
            require(!field.required, "The operation has no service or no account");
            continue;
        }
        require(value.size() <= field.max_size, "A value of the operation is too long");
        require(value.find_first_not_of(allowed_characters) == std::string::npos,
                "A value of the operation has a character that is not allowed");
        description.push_back(tag);
        description.push_back(static_cast<std::uint8_t>(value.size()));
        std::ranges::transform(value, std::back_inserter(description),
                               [](char character) { return static_cast<std::uint8_t>(character); });
    }
    require(detail::valid_account_name(operation.account), "The operation has an invalid account name");
    return description;
}

PamOperation decode(std::span<const std::uint8_t> description)
{
    constexpr std::size_t header_size = 2;
    require(description.size() >= header_size && description[0] == format_version && description[1] == kind_pam,
            "Unknown kind of operation");
    PamOperation operation;
    auto rest = description.subspan(header_size);
    while (!rest.empty()) {
        require(rest.size() >= 2 && rest[1] <= rest.size() - 2, "The operation is cut off");
        const std::size_t tag = rest[0];
        const std::size_t size = rest[1];
        require(tag >= 1 && tag <= fields.size(), "The operation has an unknown field");
        std::string& value = operation.*fields[tag - 1].value;
        value.resize(size);
        std::ranges::transform(rest.subspan(2, size), value.begin(),
                               [](std::uint8_t byte) { return static_cast<char>(byte); });
        rest = rest.subspan(2 + size);
    }
    // This also refuses fields that are repeated, empty or in another order.
    require(std::ranges::equal(encode(operation), description), "The operation is not in its only valid form");
    return operation;
}

Digest digest(std::span<const std::uint8_t> description)
{
    return {sha256(description)};
}

Challenge bind_challenge(const Challenge& nonce, const Digest& operation_digest)
{
    Bytes input(binding_context.begin(), binding_context.end());
    input.insert(input.end(), nonce.begin(), nonce.end());
    input.insert(input.end(), operation_digest.bytes.begin(), operation_digest.bytes.end());
    return sha256(input);
}

} // namespace pyloros::operation
