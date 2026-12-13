#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <sys/types.h>

namespace pyloros {

enum class BindingKind {
    none,
    uid,
    piv_p256,
};

struct AccountBinding {
    BindingKind kind{BindingKind::none};
    std::array<std::uint8_t, 65> piv_public_key{};
};

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid);
void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid);
AccountBinding load_binding(std::string_view user);
void enroll_piv_binding(std::string_view user, std::span<const std::uint8_t> public_key);

namespace detail {

bool valid_account_name(std::string_view user);

struct BindingDirectory {
    const char* path;
    uid_t owner;
    gid_t group;
};

bool matches_binding(const BindingDirectory& store, std::string_view user,
                     std::span<const std::uint8_t> uid);
void enroll_binding(const BindingDirectory& store, std::string_view user,
                    std::span<const std::uint8_t> uid);
AccountBinding load_binding(const BindingDirectory& store, std::string_view user);
void enroll_piv_binding(const BindingDirectory& store, std::string_view user,
                        std::span<const std::uint8_t> public_key);

} // namespace detail
} // namespace pyloros
