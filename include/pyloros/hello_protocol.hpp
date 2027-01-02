#pragma once

#include "pyloros/hello.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/remote_reader.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::hello_protocol {

inline constexpr std::string_view hello_purpose_header{"X-Pyloros-Hello-Purpose"};
inline constexpr std::string_view hello_credential_header{"X-Pyloros-Hello-Credential"};
inline constexpr std::string_view hello_user_handle_header{"X-Pyloros-Hello-User-Handle"};
inline constexpr std::string_view hello_nonce_header{"X-Pyloros-Hello-Nonce"};
inline constexpr std::string_view hello_stage_header{"X-Pyloros-Hello-Stage"};

inline constexpr std::size_t max_hello_tpm_http_message_size = 32768;
inline constexpr std::size_t max_hello_tpm_stage_payload_size = 32000;

enum class HelloPurpose : std::uint8_t {
    auth = 1,
    enroll = 2,
    confirm = 3,
    activate = 4,
};

enum class HelloResponseStage : std::uint8_t {
    asserted = 1,
    registered = 2,
    confirmed = 3,
    tpm_attested = 4,
};

// Thrown before sending any Protocol 5 or 6 request bytes when the authenticated reader's
// SubjectPublicKeyInfo SHA-256 differs from the stored enrollment record (V16).
class ServerKeyChangedError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Thrown before generating or sending any activation secret when the reader host's TPM
// endorsement key SPKI SHA-256 is not confirmed in /etc/security/pyloros-hello/.eks (K1, K2).
class UntrustedEndorsementKeyError : public std::runtime_error {
public:
    UntrustedEndorsementKeyError(const hello::Digest& ek_spki_sha256, const std::string& message);

    [[nodiscard]] const hello::Digest& ek_spki_sha256() const noexcept;

private:
    hello::Digest ek_spki_sha256_{};
};

struct FormattedHelloRequest {
    piv::Bytes bytes;
    operation::Digest operation_digest{};
};

struct ParsedHelloRequest {
    bool valid{false};
    remote_reader::ProtocolVersion protocol{remote_reader::ProtocolVersion::v5};
    HelloPurpose purpose{HelloPurpose::auth};
    piv::Challenge nonce{};
    hello::Bytes operation_bytes;
    operation::Digest operation_digest{};
    std::optional<operation::PamOperation> pam_operation{};
    std::string enroll_account{};
    hello::Bytes credential_id{};
    hello::Bytes user_handle{};
    hello::Bytes activation_blob{};
};

struct ParsedHelloResponse {
    HelloResponseStage stage{HelloResponseStage::asserted};
    hello::Bytes payload;
};

[[nodiscard]] FormattedHelloRequest format_hello_auth_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    const operation::PamOperation& operation,
    std::span<const std::uint8_t> allowed_credential_id = {});

[[nodiscard]] FormattedHelloRequest format_hello_enroll_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    std::span<const std::uint8_t> user_handle);

[[nodiscard]] FormattedHelloRequest format_hello_confirm_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    std::span<const std::uint8_t> credential_id);

[[nodiscard]] ParsedHelloRequest parse_hello_challenge_request(
    std::span<const std::uint8_t> raw,
    std::string_view expected_host,
    bool allow_confirm = false);

[[nodiscard]] piv::Bytes format_hello_stage_response(
    HelloResponseStage stage,
    std::span<const std::uint8_t> payload,
    bool close_connection = true);

[[nodiscard]] ParsedHelloResponse parse_hello_stage_response(
    std::span<const std::uint8_t> raw);

[[nodiscard]] FormattedHelloRequest format_hello_tpm_auth_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    const operation::PamOperation& operation,
    std::span<const std::uint8_t> allowed_credential_id = {});

[[nodiscard]] FormattedHelloRequest format_hello_tpm_enroll_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    std::span<const std::uint8_t> user_handle);

[[nodiscard]] FormattedHelloRequest format_hello_tpm_activate_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    std::span<const std::uint8_t> credential_id,
    std::span<const std::uint8_t> activation_blob);

[[nodiscard]] ParsedHelloRequest parse_hello_tpm_challenge_request(
    std::span<const std::uint8_t> raw,
    std::string_view expected_host,
    bool allow_activate = false);

[[nodiscard]] piv::Bytes format_hello_tpm_stage_response(
    HelloResponseStage stage,
    std::span<const std::uint8_t> payload,
    bool close_connection = true);

[[nodiscard]] ParsedHelloResponse parse_hello_tpm_stage_response(
    std::span<const std::uint8_t> raw);

// Single-use, thread-safe client verification attempt for Protocol 5 Windows Hello authentication.
class HelloPendingAttempt {
public:
    using RecordRecheckFn = std::function<bool()>;

    HelloPendingAttempt(std::string expected_server_dns,
                        std::string target_account,
                        std::uint64_t expected_generation,
                        const hello::Digest& expected_server_spki_sha256,
                        std::string rp_id,
                        std::string origin,
                        hello::Bytes credential_id,
                        hello::Bytes user_handle,
                        const piv::P256PublicKey& public_key,
                        const piv::Challenge& nonce,
                        std::chrono::steady_clock::duration lifetime = remote_reader::default_challenge_lifetime,
                        remote_reader::Clock clock = {},
                        RecordRecheckFn recheck_record = {},
                        bool credential_id_requested = true);

    HelloPendingAttempt(std::string expected_server_dns,
                        std::string target_account,
                        std::uint64_t expected_generation,
                        const hello::Digest& expected_server_spki_sha256,
                        std::string rp_id,
                        std::string origin,
                        hello::Bytes credential_id,
                        hello::Bytes user_handle,
                        const piv::P256PublicKey& public_key,
                        const piv::P256PublicKey& tpm_public_key,
                        const piv::Challenge& nonce,
                        std::chrono::steady_clock::duration lifetime = remote_reader::default_challenge_lifetime,
                        remote_reader::Clock clock = {},
                        RecordRecheckFn recheck_record = {},
                        bool credential_id_requested = true);

    [[nodiscard]] const std::string& expected_server_dns() const noexcept;
    [[nodiscard]] const std::string& target_account() const noexcept;
    [[nodiscard]] std::uint64_t expected_generation() const noexcept;
    [[nodiscard]] const hello::Digest& expected_server_spki_sha256() const noexcept;
    [[nodiscard]] std::span<const std::uint8_t> requested_credential_id() const noexcept;
    [[nodiscard]] const piv::Challenge& nonce() const noexcept;
    [[nodiscard]] std::chrono::steady_clock::time_point deadline() const noexcept;
    [[nodiscard]] bool requires_tpm() const noexcept;

    void abort() noexcept;

    [[nodiscard]] bool verify(const hello::WireAssertionProof& proof,
                              std::string_view verified_server_dns,
                              const operation::Digest& operation_digest,
                              const hello::ExporterOutput& exporter_output);

    [[nodiscard]] bool verify_tpm(const hello::WireTpmAssertionProof& proof,
                                  std::string_view verified_server_dns,
                                  const operation::Digest& operation_digest,
                                  const hello::ExporterOutput& exporter_output);

private:
    std::string expected_server_dns_;
    std::string target_account_;
    std::uint64_t expected_generation_;
    hello::Digest expected_server_spki_sha256_{};
    std::string rp_id_;
    std::string origin_;
    hello::Bytes credential_id_;
    hello::Bytes user_handle_;
    piv::P256PublicKey public_key_{};
    std::optional<piv::P256PublicKey> tpm_public_key_{};
    bool credential_id_requested_{true};
    piv::Challenge nonce_{};
    remote_reader::Clock clock_;
    RecordRecheckFn recheck_record_;
    std::chrono::steady_clock::time_point deadline_{};
    bool consumed_{false};
    std::mutex mutex_;
};

struct HelloClientEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
    operation::PamOperation operation;
    remote_transport::ApprovalPromptObserver on_approval_prompt{};
};

struct HelloAuthExchangeResult {
    bool verified{false};
    int http_status{0};
    bool reserved{false};
};

[[nodiscard]] HelloAuthExchangeResult request_remote_hello_auth(
    const HelloClientEndpoint& endpoint,
    HelloPendingAttempt& attempt);

[[nodiscard]] HelloAuthExchangeResult request_remote_hello_tpm_auth(
    const HelloClientEndpoint& endpoint,
    HelloPendingAttempt& attempt);

struct HelloEnrollEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
    std::string account;
    hello::Bytes user_handle;
    piv::Challenge registration_nonce{};
    piv::Challenge confirmation_nonce{};
    std::string rp_id{hello::default_rp_id};
    std::string origin{hello::default_origin};
    std::chrono::milliseconds timeout{std::chrono::milliseconds{40000}};
    remote_transport::ApprovalPromptObserver on_approval_prompt{};
    std::function<void(const hello::VerifiedRegistration&)> on_registered_precheck{};
};

struct HelloEnrollExchangeResult {
    bool completed{false};
    int http_status{0};
    bool reserved{false};
    hello::Digest server_spki_sha256{};
    hello::Bytes credential_id;
    piv::P256PublicKey public_key{};
};

[[nodiscard]] HelloEnrollExchangeResult request_remote_hello_enrollment(
    const HelloEnrollEndpoint& endpoint);

struct HelloTpmEnrollEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
    std::string account;
    hello::Bytes user_handle;
    piv::Challenge registration_nonce{};
    piv::Challenge confirmation_nonce{};
    std::optional<hello::Digest> confirmed_ek_spki_sha256{};
    std::vector<hello::Bytes> trusted_ek_root_certs_der{};
    std::function<std::time_t()> now{};
    std::string rp_id{hello::default_rp_id};
    std::string origin{hello::default_origin};
    std::chrono::milliseconds timeout{std::chrono::milliseconds{40000}};
    remote_transport::ApprovalPromptObserver on_approval_prompt{};
    std::function<void(const hello::VerifiedRegistration&, const piv::P256PublicKey&)> on_attested_precheck{};
};

struct HelloTpmEnrollExchangeResult {
    bool completed{false};
    int http_status{0};
    bool reserved{false};
    hello::Digest server_spki_sha256{};
    hello::Bytes credential_id;
    piv::P256PublicKey public_key{};
    piv::P256PublicKey tpm_public_key{};
    hello::Digest ek_spki_sha256{};
};

[[nodiscard]] HelloTpmEnrollExchangeResult request_remote_hello_tpm_enrollment(
    const HelloTpmEnrollEndpoint& endpoint);

namespace detail {

[[nodiscard]] hello::ExporterOutput derive_hello_exporter_from_ssl(
    void* ssl_ptr,
    const piv::Challenge& bound_challenge);

[[nodiscard]] hello::Digest peer_certificate_spki_sha256_from_ssl(void* ssl_ptr);

} // namespace detail

} // namespace pyloros::hello_protocol
