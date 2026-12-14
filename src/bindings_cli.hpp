#pragma once

#include "bindings.hpp"

#include <functional>
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>

namespace pyloros {

inline constexpr std::string_view list_keys_usage =
    "       pylorosctl list-keys <user>\n";
inline constexpr std::string_view revoke_key_usage =
    "       pylorosctl revoke-key <user> (<sha256-prefix> | --all)\n";

// Compute the canonical 64-character lowercase hex SHA-256 fingerprint of an
// enrolled key's SubjectPublicKeyInfo DER encoding (matching
// `openssl pkey -pubin -outform DER | sha256sum`).
[[nodiscard]] std::string key_fingerprint_sha256(const token::EnrolledKey& key);

struct BindingsCliRuntime {
    std::function<AccountBinding(std::string_view)> load_binding{&pyloros::load_binding};
    std::function<void(std::string_view, std::span<const token::EnrolledKey>)> replace_key_binding{
        &pyloros::replace_key_binding};
    std::function<void(std::string_view)> remove_binding{&pyloros::remove_binding};
};

int run_list_keys_cli(std::span<const std::string_view> args,
                      std::ostream& out,
                      std::ostream& err,
                      const BindingsCliRuntime& runtime);

int run_list_keys_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

int run_revoke_key_cli(std::span<const std::string_view> args,
                       std::ostream& out,
                       std::ostream& err,
                       const BindingsCliRuntime& runtime);

int run_revoke_key_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
