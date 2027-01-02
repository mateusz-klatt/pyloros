#pragma once

#include "pyloros/remote_reader.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::remote_config {

inline constexpr std::size_t max_config_size = 16384;
inline constexpr std::size_t max_allowed_clients = 64;
inline constexpr std::size_t max_tpm_ek_ca_certs = 16;
inline constexpr std::size_t default_max_connections = 8;
inline constexpr std::size_t max_connections_limit = 64;
inline constexpr std::chrono::milliseconds min_timeout{100};
inline constexpr std::chrono::milliseconds max_timeout{60000};
inline constexpr std::chrono::milliseconds default_client_timeout{5000};
inline constexpr std::chrono::milliseconds default_handshake_timeout{5000};
inline constexpr std::chrono::milliseconds default_request_timeout{15000};
inline constexpr std::chrono::milliseconds min_poll_slice{10};
inline constexpr std::chrono::milliseconds max_poll_slice{5000};
inline constexpr std::chrono::milliseconds default_poll_slice{250};

enum class WindowsHelloPolicy : std::uint8_t {
    off = 0,
    optional = 1,
    required = 2,
};

struct ClientConfig {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    std::string ca_cert_path;
    std::string client_cert_path;
    std::string client_key_path;
    std::chrono::milliseconds timeout{default_client_timeout};
    WindowsHelloPolicy windows_hello{WindowsHelloPolicy::off};
    bool windows_hello_tpm_required{false};
    std::string tpm_ek_ca_cert_path{};
};

struct AllowedClient {
    remote_reader::Fingerprint fingerprint{};
    std::string host_name;
    bool allow_windows_hello{false};
    bool allow_unstated_operation{false};
};

struct ProxyConfig {
    std::string listen_host{"127.0.0.1"};
    std::uint16_t listen_port{0};
    std::string expected_host_header;
    std::optional<std::string> reader;
    std::string ca_cert_path;
    std::string server_cert_path;
    std::string server_key_path;
    std::vector<AllowedClient> allowed_clients;
    std::size_t max_connections{default_max_connections};
    std::chrono::milliseconds handshake_timeout{default_handshake_timeout};
    std::chrono::milliseconds request_timeout{default_request_timeout};
    std::chrono::milliseconds poll_slice{default_poll_slice};
    remote_reader::TokenKindMask allowed_token_kinds{remote_reader::token_kind_mask_all};
    bool require_operation{false};
};

// On POSIX, owner_or_group_read allows 0640 (proxy server keys) and owner_only requires 0600
// (client keys). On Windows there is no POSIX group-read bit, so both policies enforce the same
// NTFS ACL restriction (current user, SYSTEM, and Administrators only).
enum class KeyFilePolicy {
    standard,
    owner_or_group_read,
    owner_only,
};

// Parse and strictly validate a remote client configuration (for remote PAM/CLI clients).
[[nodiscard]] ClientConfig parse_client_config(std::string_view text);
[[nodiscard]] ClientConfig load_client_config(const std::filesystem::path& path);

// Require ca_cert, client_cert and client_key paths in a client config to be absolute.
// On Windows they must start with a drive letter (C:\ or C:/); UNC paths (\\server\share)
// and the device namespaces (\\?\, \\.\) are rejected. Mapped drive letters are accepted.
void require_absolute_client_paths(const ClientConfig& config);

// Parse and strictly validate a stateless HTTPS mTLS proxy server configuration.
[[nodiscard]] ProxyConfig parse_proxy_config(std::string_view text);
[[nodiscard]] ProxyConfig load_proxy_config(const std::filesystem::path& path);

// Read bounded PEM files for CA anchor, leaf certificate and private key, rejecting
// symlinks, non-regular or group/world-writable files on POSIX; on Windows rejecting
// reparse points (final path component), non-regular files, untrusted owners, null DACLs,
// unsupported ACE types, foreign write/delete/ACL-modify rights on every file, and foreign
// read rights on the private key; and rejecting missing, empty, oversized (> max_pem_size),
// malformed, or mismatched certificate/key PEMs. Configuration files are checked the same
// way as the CA anchor and certificate. Configuration text is ASCII-only, so paths taken
// from it convert to the same path in every Windows ANSI code page.
[[nodiscard]] remote_reader::TlsCredentials load_tls_credentials(
    const std::filesystem::path& ca_cert_path,
    const std::filesystem::path& cert_path,
    const std::filesystem::path& key_path,
    KeyFilePolicy key_policy = KeyFilePolicy::standard);

// Read and validate 1..max_tpm_ek_ca_certs PEM-encoded X.509 CA root certificates for TPM
// endorsement certificate chain verification (K3, K4), enforcing the same file safety checks
// and max_pem_size limit as CA anchor files.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> load_tpm_ek_root_certificates(
    const std::filesystem::path& path);

// Populate a thread-safe ClientAllowlist from a validated ProxyConfig.
void populate_client_allowlist(const ProxyConfig& config, remote_reader::ClientAllowlist& allowlist);
[[nodiscard]] bool any_windows_hello_allowed(const ProxyConfig& config) noexcept;

} // namespace pyloros::remote_config
