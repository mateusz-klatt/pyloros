#pragma once

#include "pyloros/token.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <span>
#include <string_view>
#include <sys/file.h>
#include <sys/types.h>
#include <vector>

namespace pyloros {

enum class BindingKind {
    none,
    uid,
    keys,
};

struct AccountBinding {
    BindingKind kind{BindingKind::none};
    std::vector<token::EnrolledKey> keys;
};

using KeyIndexSelector = std::function<std::size_t(std::span<const token::EnrolledKey>)>;

inline constexpr std::size_t max_enrolled_keys = 16;

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid);
void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid);
AccountBinding load_binding(std::string_view user);
void enroll_piv_binding(std::string_view user, std::span<const std::uint8_t> public_key);
void enroll_key_binding(std::string_view user, const token::EnrolledKey& key, bool add_to_existing = false);
void replace_key_binding(std::string_view user, std::span<const token::EnrolledKey> keys);
std::size_t revoke_key_binding(std::string_view user, const KeyIndexSelector& select_index);
void remove_binding(std::string_view user);
uid_t supervisor_owner_uid() noexcept;

namespace detail {

bool valid_account_name(std::string_view user);

struct BindingDirectory {
    const char* path;
    uid_t owner;
    gid_t group;
    int (*lock_fn)(int, int){&::flock};
    std::chrono::milliseconds lock_timeout{10'000};
};

bool matches_binding(const BindingDirectory& store, std::string_view user,
                     std::span<const std::uint8_t> uid);
void enroll_binding(const BindingDirectory& store, std::string_view user,
                    std::span<const std::uint8_t> uid);
AccountBinding load_binding(const BindingDirectory& store, std::string_view user);
void enroll_piv_binding(const BindingDirectory& store, std::string_view user,
                        std::span<const std::uint8_t> public_key);
void enroll_key_binding(const BindingDirectory& store, std::string_view user,
                        const token::EnrolledKey& key, bool add_to_existing = false);
void replace_key_binding(const BindingDirectory& store, std::string_view user,
                         std::span<const token::EnrolledKey> keys);
std::size_t revoke_key_binding(const BindingDirectory& store, std::string_view user,
                               const KeyIndexSelector& select_index);
void remove_binding(const BindingDirectory& store, std::string_view user);

} // namespace detail
} // namespace pyloros
