#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <sys/types.h>

namespace pyloros {

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid);
void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid);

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

} // namespace detail
} // namespace pyloros
