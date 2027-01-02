#pragma once

#include "pyloros/piv.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pyloros::hello {

using Bytes = std::vector<std::uint8_t>;
using Digest = std::array<std::uint8_t, 32>;
using ExporterOutput = std::array<std::uint8_t, 32>;
using Aaguid = std::array<std::uint8_t, 16>;

inline constexpr std::string_view default_rp_id = "pyloros.native.invalid";
inline constexpr std::string_view default_origin = "https://pyloros.native.invalid";
inline constexpr std::string_view exporter_label = "EXPORTER-pyloros-native-webauthn-v1";

inline constexpr std::uint8_t native_assertion_profile = 0x01;
inline constexpr std::uint8_t operation_format_version = 0x01;
inline constexpr std::uint8_t operation_kind_enrollment = 0x02;

inline constexpr std::size_t min_credential_id_size = 1;
inline constexpr std::size_t max_credential_id_size = 1023;
inline constexpr std::size_t min_user_handle_size = 1;
inline constexpr std::size_t max_user_handle_size = 64;
inline constexpr std::size_t assertion_authenticator_data_size = 37;
inline constexpr std::size_t cose_p256_key_size = 77;
inline constexpr std::size_t min_registration_authenticator_data_size = 133;
inline constexpr std::size_t max_registration_authenticator_data_size = 1155;
inline constexpr std::size_t max_der_signature_size = 72;

inline constexpr std::uint8_t flag_user_present = 0x01;
inline constexpr std::uint8_t flag_user_verified = 0x04;
inline constexpr std::uint8_t flag_attested_credential_data = 0x40;
inline constexpr std::uint8_t assertion_flags = flag_user_present | flag_user_verified;
inline constexpr std::uint8_t registration_flags =
    flag_user_present | flag_user_verified | flag_attested_credential_data;

inline constexpr std::uint8_t wire_proof_version = 0x01;
inline constexpr std::uint8_t wire_proof_kind_assertion = 0x01;
inline constexpr std::uint8_t wire_proof_kind_enrollment = 0x02;

inline constexpr std::uint8_t pipe_protocol_version = 0x01;
inline constexpr std::size_t min_pipe_frame_size = 10;
inline constexpr std::size_t max_pipe_frame_size = 16384;
inline constexpr std::uint32_t max_pipe_remaining_ms = 86'400'000;

enum class Ceremony : std::uint8_t {
    get,
    create,
};

struct VerifiedRegistration {
    Bytes credential_id;
    piv::P256PublicKey public_key{};
    Aaguid aaguid{};
    std::uint32_t sign_count{0};
};

struct AssertionInput {
    std::span<const std::uint8_t> credential_id;
    std::span<const std::uint8_t> user_handle;
    std::span<const std::uint8_t> authenticator_data;
    std::span<const std::uint8_t> signature;
};

struct ExpectedCredential {
    std::span<const std::uint8_t> credential_id;
    std::span<const std::uint8_t> user_handle;
    piv::P256PublicKey public_key{};
    bool credential_id_requested{true};
};

struct WireAssertionProof {
    Bytes credential_id;
    Bytes user_handle;
    Bytes authenticator_data;
    Bytes signature;
};

struct WireEnrollmentProof {
    Bytes registration_authenticator_data;
    WireAssertionProof possession_proof;
};

enum class PipeFrameType : std::uint8_t {
    approve = 0x01,
    get_assertion = 0x02,
    assertion_result = 0x03,
    make_credential = 0x04,
    credential_result = 0x05,
    cancel = 0x06,
};

enum class PipeResultStatus : std::uint8_t {
    ok = 0,
    user_cancelled = 1,
    timeout = 2,
    session_locked = 3,
    no_credential_or_unsupported = 4,
    error = 5,
};

enum class PipeCancelReason : std::uint8_t {
    client_disconnected = 1,
    deadline_expired = 2,
    rejected = 3,
    shutdown = 4,
};

struct PipeApprove {
    Digest displayed_operation_digest{};
};

struct PipeGetAssertion {
    std::uint32_t remaining_ms{0};
    Digest challenge_w{};
    std::string rp_id;
    std::string origin;
    Bytes credential_id;
};

struct PipeAssertionResult {
    PipeResultStatus status{PipeResultStatus::error};
    Bytes credential_id;
    Bytes user_handle;
    Bytes authenticator_data;
    Bytes signature;
};

struct PipeMakeCredential {
    std::uint32_t remaining_ms{0};
    Digest challenge_w{};
    std::string rp_id;
    std::string origin;
    Bytes user_handle;
    std::string account;
};

struct PipeCredentialResult {
    PipeResultStatus status{PipeResultStatus::error};
    Bytes credential_id;
    Bytes authenticator_data;
};

struct PipeCancel {
    PipeCancelReason reason{PipeCancelReason::rejected};
};

using PipePayload = std::variant<PipeApprove,
                                 PipeGetAssertion,
                                 PipeAssertionResult,
                                 PipeMakeCredential,
                                 PipeCredentialResult,
                                 PipeCancel>;

struct PipeFrame {
    std::uint64_t request_id{0};
    PipePayload payload;
};

// Normalize and validate a configured reader DNS name in lowercase ASCII.
[[nodiscard]] std::string normalize_server_dns_name(std::string_view server_dns_name);

// Compute SHA-256 of the DER-encoded SubjectPublicKeyInfo of a PEM leaf certificate.
[[nodiscard]] Digest certificate_spki_sha256_pem(std::string_view cert_pem);

// Encode and decode the enrollment operation description (version 1, kind 2, account tag 2).
[[nodiscard]] Bytes encode_enrollment_operation(std::string_view account);
[[nodiscard]] std::string decode_enrollment_operation(std::span<const std::uint8_t> description);

// Derive the 32-byte WebAuthn challenge W from the bound operation challenge C and TLS exporter output E.
[[nodiscard]] Digest derive_challenge(Ceremony ceremony,
                                      const piv::Challenge& bound_challenge,
                                      const ExporterOutput& exporter_output,
                                      std::uint8_t profile = native_assertion_profile);

// Unpadded RFC 4648 section 5 base64url encoding.
[[nodiscard]] std::string encode_base64url(std::span<const std::uint8_t> data);

// Deterministic WebAuthn section 5.8.1.1 UTF-8 clientDataJSON serialization.
[[nodiscard]] std::string build_client_data_json(Ceremony ceremony,
                                                 const Digest& challenge_w,
                                                 std::string_view origin = default_origin);

// Validate 1.6.0 registration authenticatorData (flags 0x45, 1..1023-byte credential ID, canonical 77-byte COSE P-256 key).
[[nodiscard]] VerifiedRegistration parse_registration_authenticator_data(
    std::span<const std::uint8_t> authenticator_data,
    std::string_view expected_rp_id = default_rp_id);

// Verify a 37-byte assertion authenticatorData (flags 0x05, RP ID hash) and strict DER ES256 signature.
[[nodiscard]] std::uint32_t verify_assertion_signature(
    std::string_view expected_rp_id,
    std::string_view expected_client_data_json,
    const piv::P256PublicKey& public_key,
    std::span<const std::uint8_t> authenticator_data,
    std::span<const std::uint8_t> der_signature);

// Verify credential ID, user handle rules (A8, A9), authenticatorData and ES256 signature.
[[nodiscard]] std::uint32_t verify_login_assertion(
    std::string_view expected_rp_id,
    std::string_view expected_client_data_json,
    const ExpectedCredential& expected,
    const AssertionInput& response);

// Canonical binary framing for mTLS proof payloads (A16).
[[nodiscard]] Bytes encode_wire_assertion_proof(const WireAssertionProof& proof);
[[nodiscard]] WireAssertionProof decode_wire_assertion_proof(std::span<const std::uint8_t> raw);
[[nodiscard]] Bytes encode_wire_enrollment_proof(const WireEnrollmentProof& proof);
[[nodiscard]] WireEnrollmentProof decode_wire_enrollment_proof(std::span<const std::uint8_t> raw);

// Authenticated local pipe framing between pylorosctl and Pyloros.Tray (L1-L3, A16).
[[nodiscard]] Bytes encode_pipe_frame_body(const PipeFrame& frame);
[[nodiscard]] Bytes encode_pipe_frame(const PipeFrame& frame);
[[nodiscard]] PipeFrame decode_pipe_frame_body(std::span<const std::uint8_t> body);
[[nodiscard]] PipeFrame decode_pipe_frame(std::span<const std::uint8_t> framed);

} // namespace pyloros::hello
