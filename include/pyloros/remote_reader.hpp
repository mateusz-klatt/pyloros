#pragma once

#include "pyloros/operation.hpp"
#include "pyloros/token.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::remote_reader {

using Fingerprint = std::array<std::uint8_t, 32>;
using TokenKindMask = std::uint32_t;
using Clock = std::function<std::chrono::steady_clock::time_point()>;
using Signer = std::function<piv::Bytes(const piv::Challenge&)>;
using ProofSigner = std::function<token::Proof(const token::Challenge&)>;

inline constexpr std::string_view challenge_path{"/v1/pyloros/challenge"};
inline constexpr std::string_view content_type{"application/octet-stream"};
inline constexpr std::string_view protocol_version_header{"X-Pyloros-Protocol"};
inline constexpr std::string_view protocol_version_v2{"2"};
inline constexpr std::string_view protocol_version_v3{"3"};
inline constexpr std::string_view protocol_version_v4{"4"};
inline constexpr std::string_view protocol_version_v5{"5"};
inline constexpr std::string_view protocol_version_v6{"6"};
// Reserved for connection checks: no proxy may ever support it.
inline constexpr std::string_view protocol_version_probe{"probe"};
inline constexpr std::string_view token_kinds_header{"X-Pyloros-Token-Kinds"};
inline constexpr std::string_view operation_header{"X-Pyloros-Operation"};
inline constexpr std::string_view reserved_header{"X-Pyloros-Reserved"};
inline constexpr std::string_view remaining_ms_header{"X-Pyloros-Remaining-Ms"};
inline constexpr std::string_view token_kind_header{"X-Pyloros-Token-Kind"};
inline constexpr std::string_view card_auth_data_header{"X-Pyloros-Card-Auth-Data"};
inline constexpr int http_status_profile_denied = 422;
inline constexpr TokenKindMask token_kind_mask_piv_p256 = token::mask_piv_p256;
inline constexpr TokenKindMask token_kind_mask_emv_mastercard_cda = token::mask_emv_mastercard_cda;
inline constexpr TokenKindMask token_kind_mask_emv_visa_fdda = token::mask_emv_visa_fdda;
inline constexpr TokenKindMask token_kind_mask_all = token::mask_all;
inline constexpr std::size_t max_http_message_size = 4096;
inline constexpr std::size_t max_pem_size = 16384;
inline constexpr std::size_t max_enrolled_keys = 16;
inline constexpr std::chrono::seconds default_challenge_lifetime{5};
inline constexpr std::chrono::milliseconds max_processing_remaining{86400000};

struct TlsCredentials {
    std::string ca_pem;
    std::string cert_pem;
    std::string key_pem;
};

// Wipe private key material from TlsCredentials in place using OPENSSL_cleanse.
void cleanse_credentials(TlsCredentials& creds) noexcept;

// Validate CA certificate, leaf certificate, private key PEM parsing, and leaf cert/key match.
void validate_tls_credentials(const TlsCredentials& creds);

struct ExchangeResult {
    bool verified = false;
    int http_status = 0;
    std::string authorized_client_host;
    std::optional<token::Kind> token_kind;
    bool reserved = false;
};

// Compute the SHA-256 leaf certificate fingerprint from a PEM-encoded X.509 certificate.
Fingerprint certificate_sha256_pem(std::string_view cert_pem);

// The moment when a PEM-encoded X.509 certificate expires.
std::chrono::sys_seconds certificate_not_after(std::string_view cert_pem);

// How long before the expiry of a certificate the user is told to renew it.
inline constexpr std::chrono::days certificate_expiry_notice{30};

// Format a SHA-256 fingerprint as 64 lowercase hexadecimal characters, and strictly
// parse one. Parsing also accepts uppercase characters.
std::string fingerprint_hex(const Fingerprint& fingerprint);
Fingerprint parse_fingerprint_hex(std::string_view hex);

enum class ProtocolVersion {
    v2 = 2,
    v3 = 3,
    v4 = 4,
    v5 = 5,
    v6 = 6,
};

enum class RequestParseStatus {
    ok,
    bad_request,
    upgrade_required,
};

// Check status == RequestParseStatus::ok before reading any other field.
// On failure all other fields retain their default values.
struct VersionedChallengeRequest {
    RequestParseStatus status{RequestParseStatus::bad_request};
    ProtocolVersion version{ProtocolVersion::v2};
    piv::Challenge challenge{}; // Protocol 4 carries the nonce N here. Bind it to operation before signing.
    std::optional<TokenKindMask> requested_token_kinds;
    std::optional<operation::PamOperation> operation{};
};

struct ParsedErrorResponse {
    int status_code{0};
    bool protocol_v3_confirmed{false};
    bool protocol_v4_confirmed{false};
    bool protocol_v5_confirmed{false};
    bool protocol_v6_confirmed{false};
};

// The digest comes from exactly the bytes encoded in X-Pyloros-Operation.
struct BoundChallengeRequest {
    piv::Bytes bytes;
    operation::Digest digest;
};

// Canonical bitmask helpers for protocol 3 and 4 profile negotiation (bits 1, 2, 4).
[[nodiscard]] TokenKindMask token_kind_bit(token::Kind kind) noexcept;
[[nodiscard]] std::string format_token_kinds_header(TokenKindMask mask);
[[nodiscard]] TokenKindMask parse_token_kinds_header(std::string_view value);
[[nodiscard]] TokenKindMask intersect_token_kinds(TokenKindMask proxy_policy,
                                                  std::optional<TokenKindMask> requested) noexcept;

// Strict HTTP/1.1 framing for the /v1/pyloros/challenge exchange (v2 unchanged).
piv::Bytes format_challenge_request(std::string_view host_header, const piv::Challenge& challenge);
piv::Challenge parse_challenge_request(std::span<const std::uint8_t> raw, std::string_view expected_host);
piv::Bytes format_challenge_response(std::span<const std::uint8_t> der_signature);
piv::Bytes format_proof_response(const token::Proof& proof);
piv::Bytes format_processing_response(std::chrono::milliseconds remaining);
piv::Bytes format_error_response(int status_code, std::string_view reason);
piv::Bytes parse_challenge_response(std::span<const std::uint8_t> raw);
token::Proof parse_proof_response(std::span<const std::uint8_t> raw);
std::chrono::milliseconds parse_processing_response(std::span<const std::uint8_t> raw);

// Strict HTTP/1.1 framing and version-aware parsing.
// parse_versioned_challenge_request maps all data/framing validation failures
// (std::runtime_error) to RequestParseStatus::bad_request and lets non-data
// exceptions (e.g., std::bad_alloc) propagate to the caller.
[[nodiscard]] piv::Bytes format_challenge_request_v3(std::string_view host_header,
                                                     const piv::Challenge& challenge,
                                                     TokenKindMask allowed_token_kinds);
[[nodiscard]] BoundChallengeRequest format_challenge_request_v4(std::string_view host_header,
                                                               const piv::Challenge& nonce,
                                                               TokenKindMask allowed_token_kinds,
                                                               const operation::PamOperation& fields);
[[nodiscard]] VersionedChallengeRequest parse_versioned_challenge_request(
    std::span<const std::uint8_t> raw, std::string_view expected_host);
[[nodiscard]] piv::Bytes format_proof_response(const token::Proof& proof, ProtocolVersion version);
[[nodiscard]] piv::Bytes format_processing_response(std::chrono::milliseconds remaining, ProtocolVersion version);
[[nodiscard]] piv::Bytes format_error_response(int status_code, std::string_view reason, ProtocolVersion version);
[[nodiscard]] piv::Bytes format_proof_response_v3(const token::Proof& proof);
[[nodiscard]] piv::Bytes format_processing_response_v3(std::chrono::milliseconds remaining);
[[nodiscard]] piv::Bytes format_error_response_v3(int status_code, std::string_view reason);
[[nodiscard]] piv::Bytes format_profile_denied_response();
[[nodiscard]] token::Proof parse_proof_response_v3(std::span<const std::uint8_t> raw);
[[nodiscard]] std::chrono::milliseconds parse_processing_response_v3(std::span<const std::uint8_t> raw);
[[nodiscard]] token::Proof parse_proof_response(std::span<const std::uint8_t> raw, ProtocolVersion version);
[[nodiscard]] std::chrono::milliseconds parse_processing_response(std::span<const std::uint8_t> raw,
                                                                  ProtocolVersion version);
[[nodiscard]] ParsedErrorResponse parse_error_response(std::span<const std::uint8_t> raw);
[[nodiscard]] bool is_v3_profile_denied_response(const ParsedErrorResponse& response) noexcept;

// A request with protocol_version_probe and a zero challenge. Every proxy since 1.0 checks the
// client certificate and the Host header first and then answers HTTP 426 without a reservation.
[[nodiscard]] piv::Bytes format_probe_request(std::string_view host_header);

// Thread-safe allowlist of enrolled client leaf certificate SHA-256 fingerprints.
class ClientAllowlist {
public:
    void enroll(const Fingerprint& fingerprint,
                std::string host_name,
                bool allow_windows_hello = false,
                bool allow_unstated_operation = false);
    bool revoke(const Fingerprint& fingerprint);
    bool rotate(const Fingerprint& old_fingerprint, const Fingerprint& new_fingerprint, std::string host_name);
    std::optional<std::string> lookup(const Fingerprint& fingerprint) const;
    [[nodiscard]] bool allows_windows_hello(const Fingerprint& fingerprint) const;
    [[nodiscard]] bool allows_unstated_operation(const Fingerprint& fingerprint) const;

private:
    struct Entry {
        Fingerprint fingerprint{};
        std::string host_name;
        bool allow_windows_hello{false};
        bool allow_unstated_operation{false};
    };

    mutable std::mutex mutex_;
    std::vector<Entry> entries_;
};

// Single-use, atomically consumed client verification attempt bound to server, account, enrolled keys and deadline.
class PendingAttempt {
public:
    PendingAttempt(std::string expected_server_dns,
                   std::string target_account,
                   const piv::P256PublicKey& enrolled_public_key,
                   const piv::Challenge& challenge,
                   std::chrono::steady_clock::duration lifetime = default_challenge_lifetime);

    PendingAttempt(std::string expected_server_dns,
                   std::string target_account,
                   const piv::P256PublicKey& enrolled_public_key,
                   const piv::Challenge& challenge,
                   std::chrono::steady_clock::duration lifetime,
                   Clock clock);

    PendingAttempt(std::string expected_server_dns,
                   std::string target_account,
                   std::vector<token::EnrolledKey> enrolled_keys,
                   const token::Challenge& challenge,
                   std::chrono::steady_clock::duration lifetime = default_challenge_lifetime);

    PendingAttempt(std::string expected_server_dns,
                   std::string target_account,
                   std::vector<token::EnrolledKey> enrolled_keys,
                   const token::Challenge& challenge,
                   std::chrono::steady_clock::duration lifetime,
                   Clock clock);

    const std::string& expected_server_dns() const noexcept;
    const std::string& target_account() const noexcept;
    const piv::Challenge& challenge() const noexcept;
    std::chrono::steady_clock::time_point deadline() const noexcept;

    void abort() noexcept;
    bool verify(std::span<const std::uint8_t> der_signature, std::string_view verified_server_dns);
    // For protocol 4 the attempt holds the wire nonce, and binding is the local request digest.
    bool verify(const token::Proof& proof, std::string_view verified_server_dns,
                std::optional<operation::Digest> binding = std::nullopt);

private:
    std::string expected_server_dns_;
    std::string target_account_;
    std::vector<token::EnrolledKey> enrolled_keys_;
    token::Challenge challenge_;
    Clock clock_;
    std::chrono::steady_clock::time_point deadline_;
    bool consumed_ = false;
    std::mutex mutex_;
};

// Execute a full in-memory TLS 1.3 mutual-authentication challenge exchange over an
// OpenSSL BIO pair, enforcing RFC 9525 DNS SAN verification, clientAuth/serverAuth EKU,
// leaf certificate fingerprint allowlist authorization, strict HTTP/1.1 multi-token proof
// framing (piv-p256, emv-mastercard-cda, emv-visa-fdda), and single-use local verification
// via PendingAttempt.
ExchangeResult exchange_proof_over_mtls_pair(const TlsCredentials& client_credentials,
                                             const TlsCredentials& server_credentials,
                                             std::string_view server_dns_name,
                                             std::string_view host_header,
                                             const ClientAllowlist& allowlist,
                                             const ProofSigner& signer,
                                             PendingAttempt& attempt);

// PIV-only convenience wrapper over exchange_proof_over_mtls_pair.
ExchangeResult exchange_over_mtls_pair(const TlsCredentials& client_credentials,
                                       const TlsCredentials& server_credentials,
                                       std::string_view server_dns_name,
                                       std::string_view host_header,
                                       const ClientAllowlist& allowlist,
                                       const Signer& signer,
                                       PendingAttempt& attempt);

} // namespace pyloros::remote_reader
