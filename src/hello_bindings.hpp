#pragma once

#include "account_name.hpp"
#include "pyloros/hello.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace pyloros {

enum class HelloKeyPolicy : std::uint8_t {
    hello_1_6 = 1,
};

struct HelloKeyRecord {
    std::uint64_t generation{0};
    std::string account;
    std::string server_dns_name;
    hello::Digest server_spki_sha256{};
    std::string rp_id{hello::default_rp_id};
    std::string origin{hello::default_origin};
    hello::Bytes user_handle;
    hello::Bytes credential_id;
    piv::P256PublicKey public_key{};
    HelloKeyPolicy policy{HelloKeyPolicy::hello_1_6};
};

inline constexpr std::size_t max_hello_records_per_account = 16;

[[nodiscard]] std::vector<HelloKeyRecord> load_hello_records(std::string_view user);
[[nodiscard]] std::optional<HelloKeyRecord> find_hello_record(std::string_view user,
                                                              std::string_view server_dns_name);
std::uint64_t enroll_hello_record(const HelloKeyRecord& record, bool create_store_if_missing = true);
bool revoke_hello_record(std::string_view user, std::string_view server_dns_name);
std::size_t revoke_all_hello_records(std::string_view user);

namespace detail {

struct HelloBindingDirectory {
    const char* path{"/etc/security/pyloros-hello"};
    uid_t owner{0};
    gid_t group{0};
    int (*lock_fn)(int, int){&::flock};
    std::chrono::milliseconds lock_timeout{10'000};
};

[[nodiscard]] std::vector<HelloKeyRecord> load_hello_records(const HelloBindingDirectory& store,
                                                             std::string_view user);
[[nodiscard]] std::optional<HelloKeyRecord> find_hello_record(const HelloBindingDirectory& store,
                                                              std::string_view user,
                                                              std::string_view server_dns_name);
std::uint64_t enroll_hello_record(const HelloBindingDirectory& store,
                                  const HelloKeyRecord& record,
                                  bool create_store_if_missing = true);
bool revoke_hello_record(const HelloBindingDirectory& store,
                         std::string_view user,
                         std::string_view server_dns_name);
std::size_t revoke_all_hello_records(const HelloBindingDirectory& store, std::string_view user);

} // namespace detail
} // namespace pyloros
