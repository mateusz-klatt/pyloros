#include "pyloros/hello.hpp"

#include "account_name.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <iterator>
#include <limits>
#include <memory>
#include <stdexcept>
#include <utility>

namespace pyloros::hello {
namespace {

using View = std::span<const std::uint8_t>;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

constexpr std::size_t max_pem_size = 16384;
constexpr std::size_t max_dns_name_size = 253;
constexpr std::size_t max_dns_label_size = 63;
constexpr std::size_t max_origin_size = 255;
constexpr std::size_t max_account_field_size = 32;
constexpr std::size_t max_pipe_account_size = 64;
constexpr std::uint8_t enrollment_account_tag = 0x02;
constexpr std::uint8_t uncompressed_point_tag = 0x04;

constexpr std::string_view get_challenge_context{"Pyloros native WebAuthn get v1\0", 31};
constexpr std::string_view create_challenge_context{"Pyloros native WebAuthn create v1\0", 34};
constexpr std::string_view tpm_approve_context{"Pyloros native TPM approve v1\0", 30};
constexpr std::string_view tpm_certify_context{"Pyloros native TPM certify v1\0", 30};
constexpr std::string_view tpm_enroll_confirm_context{"Pyloros native TPM enroll confirm v1\0", 37};

constexpr std::array<std::uint8_t, 10> cose_p256_prefix{
    0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20,
};
constexpr std::array<std::uint8_t, 3> cose_p256_infix{
    0x22, 0x58, 0x20,
};

// NIST P-256 field prime p and group order n (big-endian).
constexpr std::array<std::uint8_t, 32> p256_field_prime{
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
constexpr std::array<std::uint8_t, 32> p256_group_order{
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void free_openssl_bytes(unsigned char* ptr) noexcept
{
    OPENSSL_free(ptr);
}

Digest sha256(View data)
{
    Digest digest{};
    unsigned int length = 0;
    require(EVP_Digest(data.data(), data.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not calculate SHA-256 digest");
    require(length == digest.size(), "Unexpected SHA-256 digest length");
    return digest;
}

Digest sha256_text(std::string_view text)
{
    Bytes raw(text.size());
    std::ranges::transform(text, raw.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
    return sha256(raw);
}

bool less_than_be32(std::span<const std::uint8_t, 32> lhs, std::span<const std::uint8_t, 32> rhs) noexcept
{
    for (std::size_t i = 0; i < 32; ++i) {
        if (lhs[i] != rhs[i]) {
            return lhs[i] < rhs[i];
        }
    }
    return false;
}

bool is_all_zero_32(std::span<const std::uint8_t, 32> value) noexcept
{
    std::uint8_t acc = 0;
    for (std::uint8_t byte : value) {
        acc |= byte;
    }
    return acc == 0;
}

bool equal_constant_time(View lhs, View rhs) noexcept
{
    if (lhs.size() != rhs.size()) {
        return false;
    }
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

bool is_ascii_alnum(unsigned char ch) noexcept
{
    const bool digit = ch >= '0' && ch <= '9';
    const bool upper = ch >= 'A' && ch <= 'Z';
    const bool lower = ch >= 'a' && ch <= 'z';
    return digit || upper || lower;
}

void validate_origin(std::string_view origin)
{
    constexpr std::string_view prefix = "https://";
    require(origin.size() > prefix.size(), "Invalid Windows Hello origin");
    require(origin.size() <= max_origin_size, "Invalid Windows Hello origin");
    require(origin.starts_with(prefix), "Invalid Windows Hello origin");
    const auto authority = origin.substr(prefix.size());
    const auto colon = authority.find(':');
    const auto host = colon == std::string_view::npos ? authority : authority.substr(0, colon);
    const auto normalized = normalize_server_dns_name(host);
    require(normalized == host, "Windows Hello origin host must be lowercase ASCII");
    if (colon != std::string_view::npos) {
        const auto port = authority.substr(colon + 1);
        require(!port.empty(), "Invalid Windows Hello origin port");
        require(port.size() <= 5, "Invalid Windows Hello origin port");
        require(port.front() != '0', "Invalid Windows Hello origin port");
        std::uint32_t port_num = 0;
        for (char ch : port) {
            require(ch >= '0', "Invalid Windows Hello origin port");
            require(ch <= '9', "Invalid Windows Hello origin port");
            port_num = port_num * 10U + static_cast<std::uint32_t>(ch - '0');
        }
        require(port_num <= 65535, "Windows Hello origin port out of range");
    }
}

void validate_rp_id(std::string_view rp_id)
{
    const auto normalized = normalize_server_dns_name(rp_id);
    require(normalized == rp_id, "Windows Hello RP ID must be normalized lowercase ASCII");
}

std::uint32_t read_u32_be_fixed(std::span<const std::uint8_t, 4> bytes) noexcept
{
    return (static_cast<std::uint32_t>(bytes[0]) << 24U)
        | (static_cast<std::uint32_t>(bytes[1]) << 16U)
        | (static_cast<std::uint32_t>(bytes[2]) << 8U)
        | static_cast<std::uint32_t>(bytes[3]);
}

std::array<std::uint8_t, 32> read_strict_der_p256_scalar(View& cursor)
{
    require(cursor.size() >= 3, "Invalid DER ECDSA integer tag");
    require(cursor[0] == 0x02, "Invalid DER ECDSA integer tag");
    const std::size_t length = cursor[1];
    require(length >= 1, "Invalid DER ECDSA integer length");
    require(length <= 33, "Invalid DER ECDSA integer length");
    require(length <= cursor.size() - 2, "Invalid DER ECDSA integer length");
    const auto raw = cursor.subspan(2, length);
    cursor = cursor.subspan(2 + length);

    require((raw[0] & 0x80U) == 0U, "Negative DER ECDSA integer");
    if (length > 1 && raw[0] == 0x00) {
        require((raw[1] & 0x80U) != 0U, "Non-minimal leading zero in DER ECDSA integer");
    }
    if (length == 33) {
        require(raw[0] == 0x00, "ECDSA scalar exceeds 256 bits");
    }

    std::array<std::uint8_t, 32> scalar{};
    const auto significant = length == 33 ? raw.subspan(1) : raw;
    std::ranges::copy(significant, scalar.end() - static_cast<std::ptrdiff_t>(significant.size()));

    const std::span<const std::uint8_t, 32> scalar_span{scalar};
    const std::span<const std::uint8_t, 32> order_span{p256_group_order};
    require(!is_all_zero_32(scalar_span), "Zero ECDSA scalar");
    require(less_than_be32(scalar_span, order_span), "ECDSA scalar out of P-256 group order range");
    return scalar;
}

void validate_strict_der_p256_signature(View signature)
{
    require(signature.size() >= 8, "Invalid ES256 DER signature size");
    require(signature.size() <= max_der_signature_size, "Invalid ES256 DER signature size");
    require(signature[0] == 0x30, "Invalid ES256 DER sequence header");
    require(signature[1] < 0x80U, "Invalid ES256 DER sequence header");
    require(static_cast<std::size_t>(signature[1]) + 2 == signature.size(),
            "ES256 DER sequence length mismatch");
    View cursor = signature.subspan(2);
    static_cast<void>(read_strict_der_p256_scalar(cursor));
    static_cast<void>(read_strict_der_p256_scalar(cursor));
    require(cursor.empty(), "Trailing bytes inside ES256 DER sequence");
}

piv::P256PublicKey parse_canonical_cose_p256_key(View cose)
{
    require(cose.size() == cose_p256_key_size, "Invalid COSE P-256 public-key size");
    require(std::ranges::equal(cose.first(cose_p256_prefix.size()), cose_p256_prefix),
            "Non-canonical COSE ES256 P-256 public-key encoding");
    require(std::ranges::equal(cose.subspan(42, cose_p256_infix.size()), cose_p256_infix),
            "Non-canonical COSE ES256 P-256 public-key encoding");

    const std::span<const std::uint8_t, 32> x{cose.data() + 10, 32};
    const std::span<const std::uint8_t, 32> y{cose.data() + 45, 32};
    const std::span<const std::uint8_t, 32> prime{p256_field_prime};
    require(less_than_be32(x, prime), "COSE P-256 coordinate out of field range");
    require(less_than_be32(y, prime), "COSE P-256 coordinate out of field range");

    piv::P256PublicKey point{};
    point[0] = uncompressed_point_tag;
    std::ranges::copy(x, point.begin() + 1);
    std::ranges::copy(y, point.begin() + 33);
    return piv::read_public_key_bytes(point);
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> import_p256_public_key(const piv::P256PublicKey& public_key)
{
    require(public_key[0] == uncompressed_point_tag, "P-256 public key must use uncompressed SEC1 format");
    const std::span<const std::uint8_t, 32> x{public_key.data() + 1, 32};
    const std::span<const std::uint8_t, 32> y{public_key.data() + 33, 32};
    const std::span<const std::uint8_t, 32> prime{p256_field_prime};
    require(less_than_be32(x, prime), "P-256 public key coordinate out of field range");
    require(less_than_be32(y, prime), "P-256 public key coordinate out of field range");

    const auto validated = piv::read_public_key_bytes(public_key);
    const auto pem = piv::write_public_key_pem(validated);
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate public-key BIO");
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> pkey(
        PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    require(pkey != nullptr, "Could not load validated P-256 public key");
    return pkey;
}

void write_u16_be(Bytes& out, std::size_t value)
{
    require(value <= std::numeric_limits<std::uint16_t>::max(), "Field exceeds 16-bit big-endian limit");
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

std::uint16_t read_u16_be(View& cursor)
{
    require(cursor.size() >= 2, "Truncated 16-bit big-endian length");
    const auto value = static_cast<std::uint16_t>((static_cast<std::uint16_t>(cursor[0]) << 8U) | cursor[1]);
    cursor = cursor.subspan(2);
    return value;
}

void write_u16_le(Bytes& out, std::size_t value)
{
    require(value <= std::numeric_limits<std::uint16_t>::max(), "Field exceeds 16-bit little-endian limit");
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

std::uint16_t read_u16_le(View& cursor)
{
    require(cursor.size() >= 2, "Truncated 16-bit little-endian length");
    const auto value = static_cast<std::uint16_t>(cursor[0] | (static_cast<std::uint16_t>(cursor[1]) << 8U));
    cursor = cursor.subspan(2);
    return value;
}

void write_u32_le(Bytes& out, std::uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

std::uint32_t read_u32_le(View& cursor)
{
    require(cursor.size() >= 4, "Truncated 32-bit little-endian value");
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(cursor[i]) << (i * 8U);
    }
    cursor = cursor.subspan(4);
    return value;
}

void write_u64_le(Bytes& out, std::uint64_t value)
{
    for (unsigned shift = 0; shift < 64; shift += 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

std::uint64_t read_u64_le(View& cursor)
{
    require(cursor.size() >= 8, "Truncated 64-bit little-endian value");
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(cursor[i]) << (i * 8U);
    }
    cursor = cursor.subspan(8);
    return value;
}

View read_slice(View& cursor, std::size_t length)
{
    require(cursor.size() >= length, "Truncated variable-length field");
    const auto slice = cursor.first(length);
    cursor = cursor.subspan(length);
    return slice;
}

Bytes read_u16_le_bytes(View& cursor, std::size_t min_len, std::size_t max_len)
{
    const std::size_t length = read_u16_le(cursor);
    require(length >= min_len, "Pipe byte field length out of bounds");
    require(length <= max_len, "Pipe byte field length out of bounds");
    const auto slice = read_slice(cursor, length);
    return {slice.begin(), slice.end()};
}

std::string read_u16_le_ascii(View& cursor, std::size_t min_len, std::size_t max_len)
{
    const auto raw = read_u16_le_bytes(cursor, min_len, max_len);
    std::string text(raw.size(), '\0');
    for (std::size_t i = 0; i < raw.size(); ++i) {
        require(raw[i] >= 0x21U, "Non-printable ASCII character in pipe string");
        require(raw[i] <= 0x7eU, "Non-printable ASCII character in pipe string");
        text[i] = static_cast<char>(raw[i]);
    }
    return text;
}

void write_u16_le_bytes(Bytes& out, View data, std::size_t min_len, std::size_t max_len)
{
    require(data.size() >= min_len, "Pipe byte field length out of bounds");
    require(data.size() <= max_len, "Pipe byte field length out of bounds");
    write_u16_le(out, data.size());
    out.insert(out.end(), data.begin(), data.end());
}

void write_u16_le_ascii(Bytes& out, std::string_view text, std::size_t min_len, std::size_t max_len)
{
    require(text.size() >= min_len, "Pipe text field length out of bounds");
    require(text.size() <= max_len, "Pipe text field length out of bounds");
    for (char ch : text) {
        const auto byte = static_cast<unsigned char>(ch);
        require(byte >= 0x21U, "Non-printable ASCII character in pipe string");
        require(byte <= 0x7eU, "Non-printable ASCII character in pipe string");
    }
    write_u16_le(out, text.size());
    std::ranges::transform(text, std::back_inserter(out),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
}

PipeResultStatus parse_pipe_status(std::uint8_t raw)
{
    require(raw <= static_cast<std::uint8_t>(PipeResultStatus::error), "Unknown Windows Hello pipe status");
    return static_cast<PipeResultStatus>(raw);
}

PipeCancelReason parse_cancel_reason(std::uint8_t raw)
{
    require(raw >= static_cast<std::uint8_t>(PipeCancelReason::client_disconnected),
            "Unknown Windows Hello cancel reason");
    require(raw <= static_cast<std::uint8_t>(PipeCancelReason::shutdown),
            "Unknown Windows Hello cancel reason");
    return static_cast<PipeCancelReason>(raw);
}

void append_wire_assertion_body(Bytes& out, const WireAssertionProof& proof)
{
    require(proof.credential_id.size() >= min_credential_id_size,
            "Wire assertion credential ID length out of range");
    require(proof.credential_id.size() <= max_credential_id_size,
            "Wire assertion credential ID length out of range");
    require(proof.user_handle.size() <= max_user_handle_size,
            "Wire assertion user handle length out of range");
    require(proof.authenticator_data.size() >= 1,
            "Wire assertion authenticatorData length out of range");
    require(proof.authenticator_data.size() <= 4096,
            "Wire assertion authenticatorData length out of range");
    require(proof.signature.size() >= 1,
            "Wire assertion signature length out of range");
    require(proof.signature.size() <= max_der_signature_size,
            "Wire assertion signature length out of range");

    write_u16_be(out, proof.credential_id.size());
    out.insert(out.end(), proof.credential_id.begin(), proof.credential_id.end());
    write_u16_be(out, proof.user_handle.size());
    out.insert(out.end(), proof.user_handle.begin(), proof.user_handle.end());
    write_u16_be(out, proof.authenticator_data.size());
    out.insert(out.end(), proof.authenticator_data.begin(), proof.authenticator_data.end());
    write_u16_be(out, proof.signature.size());
    out.insert(out.end(), proof.signature.begin(), proof.signature.end());
}

WireAssertionProof read_wire_assertion_body(View& cursor)
{
    WireAssertionProof proof;
    const std::size_t cred_len = read_u16_be(cursor);
    require(cred_len >= min_credential_id_size, "Wire assertion credential ID length out of range");
    require(cred_len <= max_credential_id_size, "Wire assertion credential ID length out of range");
    const auto cred = read_slice(cursor, cred_len);
    proof.credential_id.assign(cred.begin(), cred.end());

    const std::size_t handle_len = read_u16_be(cursor);
    require(handle_len <= max_user_handle_size, "Wire assertion user handle length out of range");
    const auto handle = read_slice(cursor, handle_len);
    proof.user_handle.assign(handle.begin(), handle.end());

    const std::size_t auth_len = read_u16_be(cursor);
    require(auth_len >= 1, "Wire assertion authenticatorData length out of range");
    require(auth_len <= 4096, "Wire assertion authenticatorData length out of range");
    const auto auth = read_slice(cursor, auth_len);
    proof.authenticator_data.assign(auth.begin(), auth.end());

    const std::size_t sig_len = read_u16_be(cursor);
    require(sig_len >= 1, "Wire assertion signature length out of range");
    require(sig_len <= max_der_signature_size, "Wire assertion signature length out of range");
    const auto sig = read_slice(cursor, sig_len);
    proof.signature.assign(sig.begin(), sig.end());
    return proof;
}

void write_u16_be_bytes(Bytes& out, View data, std::size_t min_len, std::size_t max_len)
{
    require(data.size() >= min_len, "Wire byte field length out of range");
    require(data.size() <= max_len, "Wire byte field length out of range");
    write_u16_be(out, data.size());
    out.insert(out.end(), data.begin(), data.end());
}

Bytes read_u16_be_bytes(View& cursor, std::size_t min_len, std::size_t max_len)
{
    const std::size_t length = read_u16_be(cursor);
    require(length >= min_len, "Wire byte field length out of range");
    require(length <= max_len, "Wire byte field length out of range");
    const auto slice = read_slice(cursor, length);
    return {slice.begin(), slice.end()};
}

void encode_pipe_approve(Bytes& out, const PipeApprove& payload)
{
    out.insert(out.end(), payload.displayed_operation_digest.begin(), payload.displayed_operation_digest.end());
}

void encode_pipe_get_assertion(Bytes& out, const PipeGetAssertion& payload)
{
    require(payload.remaining_ms >= 1, "Pipe remaining_ms out of range");
    require(payload.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
    validate_rp_id(payload.rp_id);
    validate_origin(payload.origin);
    write_u32_le(out, payload.remaining_ms);
    out.insert(out.end(), payload.challenge_w.begin(), payload.challenge_w.end());
    write_u16_le_ascii(out, payload.rp_id, 1, max_dns_name_size);
    write_u16_le_ascii(out, payload.origin, 9, max_origin_size);
    write_u16_le_bytes(out, payload.credential_id, 0, max_credential_id_size);
}

void verify_embedded_credential_id(View authenticator_data, View credential_id)
{
    require((authenticator_data[32] & flag_attested_credential_data) != 0U,
            "Pipe credential result authenticatorData lacks attested credential data flag");
    const std::size_t embedded_len = (static_cast<std::uint32_t>(authenticator_data[53]) << 8U)
        | static_cast<std::uint32_t>(authenticator_data[54]);
    require(embedded_len == credential_id.size(),
            "Pipe credential result credential ID length does not match authenticatorData");
    require(55 + embedded_len <= authenticator_data.size(),
            "Pipe credential result embedded credential ID exceeds authenticatorData");
    require(equal_constant_time(authenticator_data.subspan(55, embedded_len), credential_id),
            "Pipe credential result credential ID does not match authenticatorData");
}

void encode_pipe_assertion_result(Bytes& out, const PipeAssertionResult& payload)
{
    const auto status_byte = static_cast<std::uint8_t>(payload.status);
    static_cast<void>(parse_pipe_status(status_byte));
    out.push_back(status_byte);
    if (payload.status != PipeResultStatus::ok) {
        require(payload.credential_id.empty(), "Non-OK pipe assertion result must not carry proof fields");
        require(payload.user_handle.empty(), "Non-OK pipe assertion result must not carry proof fields");
        require(payload.authenticator_data.empty(), "Non-OK pipe assertion result must not carry proof fields");
        require(payload.signature.empty(), "Non-OK pipe assertion result must not carry proof fields");
        return;
    }
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
    write_u16_le_bytes(out, payload.user_handle, 0, max_user_handle_size);
    write_u16_le_bytes(out, payload.authenticator_data, assertion_authenticator_data_size, 4096);
    write_u16_le_bytes(out, payload.signature, 1, max_der_signature_size);
}

void encode_pipe_make_credential(Bytes& out, const PipeMakeCredential& payload)
{
    require(payload.remaining_ms >= 1, "Pipe remaining_ms out of range");
    require(payload.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
    validate_rp_id(payload.rp_id);
    validate_origin(payload.origin);
    require(detail::valid_account_name(payload.account), "Invalid account name in make_credential pipe frame");
    write_u32_le(out, payload.remaining_ms);
    out.insert(out.end(), payload.challenge_w.begin(), payload.challenge_w.end());
    write_u16_le_ascii(out, payload.rp_id, 1, max_dns_name_size);
    write_u16_le_ascii(out, payload.origin, 9, max_origin_size);
    write_u16_le_bytes(out, payload.user_handle, min_user_handle_size, max_user_handle_size);
    write_u16_le_ascii(out, payload.account, 1, max_pipe_account_size);
}

void encode_pipe_credential_result(Bytes& out, const PipeCredentialResult& payload)
{
    const auto status_byte = static_cast<std::uint8_t>(payload.status);
    static_cast<void>(parse_pipe_status(status_byte));
    out.push_back(status_byte);
    if (payload.status != PipeResultStatus::ok) {
        require(payload.credential_id.empty(), "Non-OK pipe credential result must not carry proof fields");
        require(payload.authenticator_data.empty(), "Non-OK pipe credential result must not carry proof fields");
        return;
    }
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
    write_u16_le_bytes(out, payload.authenticator_data, min_registration_authenticator_data_size, 4096);
    verify_embedded_credential_id(payload.authenticator_data, payload.credential_id);
}

void encode_pipe_cancel(Bytes& out, const PipeCancel& payload)
{
    const auto reason_byte = static_cast<std::uint8_t>(payload.reason);
    static_cast<void>(parse_cancel_reason(reason_byte));
    out.push_back(reason_byte);
}

void encode_pipe_tpm_get_assertion(Bytes& out, const PipeTpmGetAssertion& payload)
{
    require(payload.remaining_ms >= 1, "Pipe remaining_ms out of range");
    require(payload.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
    validate_rp_id(payload.rp_id);
    validate_origin(payload.origin);
    write_u32_le(out, payload.remaining_ms);
    out.insert(out.end(), payload.challenge_w.begin(), payload.challenge_w.end());
    out.insert(out.end(), payload.tpm_challenge.begin(), payload.tpm_challenge.end());
    write_u16_le_ascii(out, payload.rp_id, 1, max_dns_name_size);
    write_u16_le_ascii(out, payload.origin, 9, max_origin_size);
    write_u16_le_bytes(out, payload.credential_id, 0, max_credential_id_size);
}

void encode_pipe_tpm_assertion_result(Bytes& out, const PipeTpmAssertionResult& payload)
{
    const auto status_byte = static_cast<std::uint8_t>(payload.status);
    static_cast<void>(parse_pipe_status(status_byte));
    out.push_back(status_byte);
    if (payload.status != PipeResultStatus::ok) {
        require(payload.credential_id.empty(), "Non-OK pipe TPM assertion result must not carry proof fields");
        require(payload.user_handle.empty(), "Non-OK pipe TPM assertion result must not carry proof fields");
        require(payload.authenticator_data.empty(), "Non-OK pipe TPM assertion result must not carry proof fields");
        require(payload.hello_signature.empty(), "Non-OK pipe TPM assertion result must not carry proof fields");
        require(payload.tpm_signature.empty(), "Non-OK pipe TPM assertion result must not carry proof fields");
        return;
    }
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
    write_u16_le_bytes(out, payload.user_handle, 0, max_user_handle_size);
    write_u16_le_bytes(out, payload.authenticator_data, assertion_authenticator_data_size, 4096);
    write_u16_le_bytes(out, payload.hello_signature, 1, max_der_signature_size);
    write_u16_le_bytes(out, payload.tpm_signature, 1, max_der_signature_size);
}

void encode_pipe_tpm_make_credential(Bytes& out, const PipeTpmMakeCredential& payload)
{
    require(payload.remaining_ms >= 1, "Pipe remaining_ms out of range");
    require(payload.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
    validate_rp_id(payload.rp_id);
    validate_origin(payload.origin);
    require(detail::valid_account_name(payload.account), "Invalid account name in tpm_make_credential pipe frame");
    write_u32_le(out, payload.remaining_ms);
    out.insert(out.end(), payload.challenge_w.begin(), payload.challenge_w.end());
    out.insert(out.end(), payload.certify_challenge.begin(), payload.certify_challenge.end());
    write_u16_le_ascii(out, payload.rp_id, 1, max_dns_name_size);
    write_u16_le_ascii(out, payload.origin, 9, max_origin_size);
    write_u16_le_bytes(out, payload.user_handle, min_user_handle_size, max_user_handle_size);
    write_u16_le_ascii(out, payload.account, 1, max_pipe_account_size);
}

void encode_pipe_tpm_credential_result(Bytes& out, const PipeTpmCredentialResult& payload)
{
    const auto status_byte = static_cast<std::uint8_t>(payload.status);
    static_cast<void>(parse_pipe_status(status_byte));
    out.push_back(status_byte);
    if (payload.status != PipeResultStatus::ok) {
        require(payload.credential_id.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.authenticator_data.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.endorsement_spki_der.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.endorsement_certificates.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.attestation_public_area.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.tpm_public_area.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.tpm_certify_info.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        require(payload.tpm_certify_signature.empty(), "Non-OK pipe TPM credential result must not carry proof fields");
        return;
    }
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
    write_u16_le_bytes(out, payload.authenticator_data, min_registration_authenticator_data_size, 4096);
    verify_embedded_credential_id(payload.authenticator_data, payload.credential_id);
    write_u16_le_bytes(out, payload.endorsement_spki_der, 1, max_ek_spki_der_size);
    require(payload.endorsement_certificates.size() <= max_ek_certificates,
            "Too many endorsement certificates in pipe frame");
    out.push_back(static_cast<std::uint8_t>(payload.endorsement_certificates.size()));
    for (const auto& cert : payload.endorsement_certificates) {
        write_u16_le_bytes(out, cert, 1, max_ek_certificate_size);
    }
    write_u16_le_bytes(out, payload.attestation_public_area, 1, max_tpm_public_area_size);
    write_u16_le_bytes(out, payload.tpm_public_area, 1, max_tpm_public_area_size);
    write_u16_le_bytes(out, payload.tpm_certify_info, 1, max_tpm_certify_info_size);
    write_u16_le_bytes(out, payload.tpm_certify_signature, 1, max_tpm_rsa_signature_size);
}

void encode_pipe_tpm_activate_confirm(Bytes& out, const PipeTpmActivateConfirm& payload)
{
    require(payload.remaining_ms >= 1, "Pipe remaining_ms out of range");
    require(payload.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
    validate_rp_id(payload.rp_id);
    validate_origin(payload.origin);
    write_u32_le(out, payload.remaining_ms);
    write_u16_le_bytes(out, payload.activation_blob, 1, max_tpm_activation_blob_size);
    out.insert(out.end(), payload.challenge_w.begin(), payload.challenge_w.end());
    out.insert(out.end(), payload.tpm_confirm_challenge.begin(), payload.tpm_confirm_challenge.end());
    write_u16_le_ascii(out, payload.rp_id, 1, max_dns_name_size);
    write_u16_le_ascii(out, payload.origin, 9, max_origin_size);
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
}

void encode_pipe_tpm_activate_result(Bytes& out, const PipeTpmActivateResult& payload)
{
    const auto status_byte = static_cast<std::uint8_t>(payload.status);
    static_cast<void>(parse_pipe_status(status_byte));
    out.push_back(status_byte);
    if (payload.status != PipeResultStatus::ok) {
        require(is_all_zero_32(payload.activated_secret),
                "Non-OK pipe TPM activate result must not carry proof fields");
        require(payload.credential_id.empty(), "Non-OK pipe TPM activate result must not carry proof fields");
        require(payload.user_handle.empty(), "Non-OK pipe TPM activate result must not carry proof fields");
        require(payload.authenticator_data.empty(), "Non-OK pipe TPM activate result must not carry proof fields");
        require(payload.hello_signature.empty(), "Non-OK pipe TPM activate result must not carry proof fields");
        require(payload.tpm_signature.empty(), "Non-OK pipe TPM activate result must not carry proof fields");
        return;
    }
    out.insert(out.end(), payload.activated_secret.begin(), payload.activated_secret.end());
    write_u16_le_bytes(out, payload.credential_id, min_credential_id_size, max_credential_id_size);
    write_u16_le_bytes(out, payload.user_handle, 0, max_user_handle_size);
    write_u16_le_bytes(out, payload.authenticator_data, assertion_authenticator_data_size, 4096);
    write_u16_le_bytes(out, payload.hello_signature, 1, max_der_signature_size);
    write_u16_le_bytes(out, payload.tpm_signature, 1, max_der_signature_size);
}

PipePayload decode_tpm_pipe_payload(PipeFrameType type, View& cursor)
{
    if (type == PipeFrameType::tpm_get_assertion) {
        PipeTpmGetAssertion req;
        req.remaining_ms = read_u32_le(cursor);
        require(req.remaining_ms >= 1, "Pipe remaining_ms out of range");
        require(req.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
        std::ranges::copy(read_slice(cursor, req.challenge_w.size()), req.challenge_w.begin());
        std::ranges::copy(read_slice(cursor, req.tpm_challenge.size()), req.tpm_challenge.begin());
        req.rp_id = read_u16_le_ascii(cursor, 1, max_dns_name_size);
        req.origin = read_u16_le_ascii(cursor, 9, max_origin_size);
        validate_rp_id(req.rp_id);
        validate_origin(req.origin);
        req.credential_id = read_u16_le_bytes(cursor, 0, max_credential_id_size);
        return req;
    }
    if (type == PipeFrameType::tpm_assertion_result) {
        PipeTpmAssertionResult res;
        res.status = parse_pipe_status(read_slice(cursor, 1)[0]);
        if (res.status == PipeResultStatus::ok) {
            res.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
            res.user_handle = read_u16_le_bytes(cursor, 0, max_user_handle_size);
            res.authenticator_data = read_u16_le_bytes(cursor, assertion_authenticator_data_size, 4096);
            res.hello_signature = read_u16_le_bytes(cursor, 1, max_der_signature_size);
            res.tpm_signature = read_u16_le_bytes(cursor, 1, max_der_signature_size);
        }
        return res;
    }
    if (type == PipeFrameType::tpm_make_credential) {
        PipeTpmMakeCredential req;
        req.remaining_ms = read_u32_le(cursor);
        require(req.remaining_ms >= 1, "Pipe remaining_ms out of range");
        require(req.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
        std::ranges::copy(read_slice(cursor, req.challenge_w.size()), req.challenge_w.begin());
        std::ranges::copy(read_slice(cursor, req.certify_challenge.size()), req.certify_challenge.begin());
        req.rp_id = read_u16_le_ascii(cursor, 1, max_dns_name_size);
        req.origin = read_u16_le_ascii(cursor, 9, max_origin_size);
        validate_rp_id(req.rp_id);
        validate_origin(req.origin);
        req.user_handle = read_u16_le_bytes(cursor, min_user_handle_size, max_user_handle_size);
        req.account = read_u16_le_ascii(cursor, 1, max_pipe_account_size);
        require(detail::valid_account_name(req.account), "Invalid account name in tpm_make_credential pipe frame");
        return req;
    }
    if (type == PipeFrameType::tpm_credential_result) {
        PipeTpmCredentialResult res;
        res.status = parse_pipe_status(read_slice(cursor, 1)[0]);
        if (res.status == PipeResultStatus::ok) {
            res.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
            res.authenticator_data = read_u16_le_bytes(cursor, min_registration_authenticator_data_size, 4096);
            verify_embedded_credential_id(res.authenticator_data, res.credential_id);
            res.endorsement_spki_der = read_u16_le_bytes(cursor, 1, max_ek_spki_der_size);
            const std::size_t cert_count = read_slice(cursor, 1)[0];
            require(cert_count <= max_ek_certificates, "Too many endorsement certificates in pipe frame");
            res.endorsement_certificates.reserve(cert_count);
            for (std::size_t i = 0; i < cert_count; ++i) {
                res.endorsement_certificates.push_back(read_u16_le_bytes(cursor, 1, max_ek_certificate_size));
            }
            res.attestation_public_area = read_u16_le_bytes(cursor, 1, max_tpm_public_area_size);
            res.tpm_public_area = read_u16_le_bytes(cursor, 1, max_tpm_public_area_size);
            res.tpm_certify_info = read_u16_le_bytes(cursor, 1, max_tpm_certify_info_size);
            res.tpm_certify_signature = read_u16_le_bytes(cursor, 1, max_tpm_rsa_signature_size);
        }
        return res;
    }
    if (type == PipeFrameType::tpm_activate_confirm) {
        PipeTpmActivateConfirm req;
        req.remaining_ms = read_u32_le(cursor);
        require(req.remaining_ms >= 1, "Pipe remaining_ms out of range");
        require(req.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
        req.activation_blob = read_u16_le_bytes(cursor, 1, max_tpm_activation_blob_size);
        std::ranges::copy(read_slice(cursor, req.challenge_w.size()), req.challenge_w.begin());
        std::ranges::copy(read_slice(cursor, req.tpm_confirm_challenge.size()), req.tpm_confirm_challenge.begin());
        req.rp_id = read_u16_le_ascii(cursor, 1, max_dns_name_size);
        req.origin = read_u16_le_ascii(cursor, 9, max_origin_size);
        validate_rp_id(req.rp_id);
        validate_origin(req.origin);
        req.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
        return req;
    }
    PipeTpmActivateResult res;
    res.status = parse_pipe_status(read_slice(cursor, 1)[0]);
    if (res.status == PipeResultStatus::ok) {
        std::ranges::copy(read_slice(cursor, res.activated_secret.size()), res.activated_secret.begin());
        res.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
        res.user_handle = read_u16_le_bytes(cursor, 0, max_user_handle_size);
        res.authenticator_data = read_u16_le_bytes(cursor, assertion_authenticator_data_size, 4096);
        res.hello_signature = read_u16_le_bytes(cursor, 1, max_der_signature_size);
        res.tpm_signature = read_u16_le_bytes(cursor, 1, max_der_signature_size);
    }
    return res;
}

PipePayload decode_pipe_payload(PipeFrameType type, View& cursor)
{
    if (type == PipeFrameType::approve) {
        PipeApprove approve;
        const auto digest = read_slice(cursor, approve.displayed_operation_digest.size());
        std::ranges::copy(digest, approve.displayed_operation_digest.begin());
        return approve;
    }
    if (type == PipeFrameType::get_assertion) {
        PipeGetAssertion req;
        req.remaining_ms = read_u32_le(cursor);
        require(req.remaining_ms >= 1, "Pipe remaining_ms out of range");
        require(req.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
        const auto challenge = read_slice(cursor, req.challenge_w.size());
        std::ranges::copy(challenge, req.challenge_w.begin());
        req.rp_id = read_u16_le_ascii(cursor, 1, max_dns_name_size);
        req.origin = read_u16_le_ascii(cursor, 9, max_origin_size);
        validate_rp_id(req.rp_id);
        validate_origin(req.origin);
        req.credential_id = read_u16_le_bytes(cursor, 0, max_credential_id_size);
        return req;
    }
    if (type == PipeFrameType::assertion_result) {
        PipeAssertionResult res;
        const auto status_slice = read_slice(cursor, 1);
        res.status = parse_pipe_status(status_slice[0]);
        if (res.status == PipeResultStatus::ok) {
            res.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
            res.user_handle = read_u16_le_bytes(cursor, 0, max_user_handle_size);
            res.authenticator_data = read_u16_le_bytes(cursor, assertion_authenticator_data_size, 4096);
            res.signature = read_u16_le_bytes(cursor, 1, max_der_signature_size);
        }
        return res;
    }
    if (type == PipeFrameType::make_credential) {
        PipeMakeCredential req;
        req.remaining_ms = read_u32_le(cursor);
        require(req.remaining_ms >= 1, "Pipe remaining_ms out of range");
        require(req.remaining_ms <= max_pipe_remaining_ms, "Pipe remaining_ms out of range");
        const auto challenge = read_slice(cursor, req.challenge_w.size());
        std::ranges::copy(challenge, req.challenge_w.begin());
        req.rp_id = read_u16_le_ascii(cursor, 1, max_dns_name_size);
        req.origin = read_u16_le_ascii(cursor, 9, max_origin_size);
        validate_rp_id(req.rp_id);
        validate_origin(req.origin);
        req.user_handle = read_u16_le_bytes(cursor, min_user_handle_size, max_user_handle_size);
        req.account = read_u16_le_ascii(cursor, 1, max_pipe_account_size);
        require(detail::valid_account_name(req.account), "Invalid account name in make_credential pipe frame");
        return req;
    }
    if (type == PipeFrameType::credential_result) {
        PipeCredentialResult res;
        const auto status_slice = read_slice(cursor, 1);
        res.status = parse_pipe_status(status_slice[0]);
        if (res.status == PipeResultStatus::ok) {
            res.credential_id = read_u16_le_bytes(cursor, min_credential_id_size, max_credential_id_size);
            res.authenticator_data = read_u16_le_bytes(cursor, min_registration_authenticator_data_size, 4096);
            verify_embedded_credential_id(res.authenticator_data, res.credential_id);
        }
        return res;
    }
    if (type == PipeFrameType::cancel) {
        PipeCancel cancel;
        const auto reason_slice = read_slice(cursor, 1);
        cancel.reason = parse_cancel_reason(reason_slice[0]);
        return cancel;
    }
    return decode_tpm_pipe_payload(type, cursor);
}

} // namespace

std::string normalize_server_dns_name(std::string_view server_dns_name)
{
    require(!server_dns_name.empty(), "Invalid server DNS name length");
    require(server_dns_name.size() <= max_dns_name_size, "Invalid server DNS name length");
    require(server_dns_name.front() != '.', "Server DNS name must not start or end with a dot");
    require(server_dns_name.back() != '.', "Server DNS name must not start or end with a dot");

    std::string normalized;
    normalized.reserve(server_dns_name.size());
    std::size_t label_len = 0;
    char prev = '\0';

    for (char ch : server_dns_name) {
        if (ch == '.') {
            require(label_len >= 1, "Invalid label in server DNS name");
            require(label_len <= max_dns_label_size, "Invalid label in server DNS name");
            require(prev != '-', "Invalid label in server DNS name");
            normalized.push_back('.');
            label_len = 0;
        } else if (is_ascii_alnum(static_cast<unsigned char>(ch))) {
            const bool is_upper = ch >= 'A' && ch <= 'Z';
            normalized.push_back(static_cast<char>(is_upper ? (ch - 'A' + 'a') : ch));
            ++label_len;
        } else if (ch == '-') {
            require(label_len > 0, "DNS label must not start with a hyphen");
            normalized.push_back('-');
            ++label_len;
        } else {
            throw std::runtime_error("Invalid character in server DNS name");
        }
        prev = ch;
    }
    require(label_len >= 1, "Invalid final label in server DNS name");
    require(label_len <= max_dns_label_size, "Invalid final label in server DNS name");
    require(prev != '-', "Invalid final label in server DNS name");
    return normalized;
}

Digest certificate_spki_sha256_pem(std::string_view cert_pem)
{
    require(!cert_pem.empty(), "Certificate PEM length out of range");
    require(cert_pem.size() <= max_pem_size, "Certificate PEM length out of range");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate certificate PEM reader");
    OpenSslPtr<X509, X509_free> cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    require(cert != nullptr, "Invalid X.509 certificate PEM");

    const X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert.get());
    require(pubkey != nullptr, "Certificate has no SubjectPublicKeyInfo");
    unsigned char* der = nullptr;
    const int der_len = i2d_X509_PUBKEY(pubkey, &der);
    OpenSslPtr<unsigned char, &free_openssl_bytes> guard(der, &free_openssl_bytes);
    require(der_len > 0, "Could not encode SubjectPublicKeyInfo DER");
    require(der != nullptr, "Missing SubjectPublicKeyInfo DER buffer");
    return sha256(View{der, static_cast<std::size_t>(der_len)});
}

Bytes encode_enrollment_operation(std::string_view account)
{
    require(!account.empty(), "Enrollment operation has an invalid account name");
    require(account.size() <= max_account_field_size, "Enrollment operation has an invalid account name");
    require(detail::valid_account_name(account), "Enrollment operation has an invalid account name");
    Bytes out(4 + account.size());
    out[0] = operation_format_version;
    out[1] = operation_kind_enrollment;
    out[2] = enrollment_account_tag;
    out[3] = static_cast<std::uint8_t>(account.size());
    for (std::size_t i = 0; i < account.size(); ++i) {
        out[4 + i] = static_cast<std::uint8_t>(account[i]);
    }
    return out;
}

std::string decode_enrollment_operation(View description)
{
    require(description.size() >= 5, "Invalid enrollment operation header");
    require(description[0] == operation_format_version, "Invalid enrollment operation header");
    require(description[1] == operation_kind_enrollment, "Invalid enrollment operation header");
    require(description[2] == enrollment_account_tag, "Invalid enrollment operation header");
    const std::size_t len = description[3];
    require(len >= 1, "Invalid enrollment operation length");
    require(len <= max_account_field_size, "Invalid enrollment operation length");
    require(description.size() == 4 + len, "Invalid enrollment operation length");
    const std::string_view account_view(
        static_cast<const char*>(static_cast<const void*>(description.data() + 4)), len);
    require(detail::valid_account_name(account_view), "Enrollment operation has an invalid account name");
    require(std::ranges::equal(encode_enrollment_operation(account_view), description),
            "Enrollment operation is not canonical");
    return std::string(account_view);
}

Digest derive_challenge(Ceremony ceremony,
                        const piv::Challenge& bound_challenge,
                        const ExporterOutput& exporter_output,
                        std::uint8_t profile)
{
    require(profile == native_assertion_profile, "Unsupported Windows Hello profile");
    const auto context = ceremony == Ceremony::get ? get_challenge_context : create_challenge_context;
    Bytes input;
    input.reserve(context.size() + 1 + bound_challenge.size() + exporter_output.size());
    std::ranges::transform(context, std::back_inserter(input),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
    input.push_back(profile);
    input.insert(input.end(), bound_challenge.begin(), bound_challenge.end());
    input.insert(input.end(), exporter_output.begin(), exporter_output.end());
    return sha256(input);
}

Digest derive_tpm_challenge(TpmChallengePurpose purpose,
                            const piv::Challenge& bound_challenge,
                            const ExporterOutput& exporter_output,
                            std::uint8_t profile)
{
    require(profile == native_assertion_profile, "Unsupported Windows Hello profile");
    std::string_view context;
    if (purpose == TpmChallengePurpose::approve) {
        context = tpm_approve_context;
    } else if (purpose == TpmChallengePurpose::certify) {
        context = tpm_certify_context;
    } else {
        require(purpose == TpmChallengePurpose::enroll_confirm, "Unknown TPM challenge purpose");
        context = tpm_enroll_confirm_context;
    }
    Bytes input;
    input.reserve(context.size() + 1 + bound_challenge.size() + exporter_output.size());
    std::ranges::transform(context, std::back_inserter(input),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
    input.push_back(profile);
    input.insert(input.end(), bound_challenge.begin(), bound_challenge.end());
    input.insert(input.end(), exporter_output.begin(), exporter_output.end());
    return sha256(input);
}

std::string encode_base64url(View data)
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const std::size_t full_triples = data.size() / 3;
    const std::size_t rem = data.size() % 3;
    const std::size_t out_len = full_triples * 4 + (rem == 0 ? 0 : (rem + 1));
    std::string out(out_len, '\0');
    char* const dst = out.data();

    std::size_t i = 0;
    std::size_t pos = 0;
    while (i + 3 <= data.size()) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16U)
            | (static_cast<std::uint32_t>(data[i + 1]) << 8U)
            | static_cast<std::uint32_t>(data[i + 2]);
        dst[pos++] = alphabet[(triple >> 18U) & 0x3fU];
        dst[pos++] = alphabet[(triple >> 12U) & 0x3fU];
        dst[pos++] = alphabet[(triple >> 6U) & 0x3fU];
        dst[pos++] = alphabet[triple & 0x3fU];
        i += 3;
    }
    if (rem == 1) {
        const std::uint32_t val = static_cast<std::uint32_t>(data[i]);
        dst[pos++] = alphabet[(val >> 2U) & 0x3fU];
        dst[pos++] = alphabet[(val << 4U) & 0x3fU];
    } else if (rem == 2) {
        const std::uint32_t val = (static_cast<std::uint32_t>(data[i]) << 8U)
            | static_cast<std::uint32_t>(data[i + 1]);
        dst[pos++] = alphabet[(val >> 10U) & 0x3fU];
        dst[pos++] = alphabet[(val >> 4U) & 0x3fU];
        dst[pos++] = alphabet[(val << 2U) & 0x3fU];
    }
    return out;
}

std::string build_client_data_json(Ceremony ceremony,
                                   const Digest& challenge_w,
                                   std::string_view origin)
{
    validate_origin(origin);
    const std::string_view type = ceremony == Ceremony::get ? "webauthn.get" : "webauthn.create";
    const auto encoded_challenge = encode_base64url(challenge_w);

    std::string json;
    json.reserve(64 + type.size() + encoded_challenge.size() + origin.size());
    json.append("{\"type\":\"");
    json.append(type);
    json.append("\",\"challenge\":\"");
    json.append(encoded_challenge);
    json.append("\",\"origin\":\"");
    json.append(origin);
    json.append("\",\"crossOrigin\":false}");
    return json;
}

VerifiedRegistration parse_registration_authenticator_data(
    View authenticator_data,
    std::string_view expected_rp_id)
{
    validate_rp_id(expected_rp_id);
    require(authenticator_data.size() >= min_registration_authenticator_data_size,
            "Invalid registration authenticatorData size");
    require(authenticator_data.size() <= max_registration_authenticator_data_size,
            "Invalid registration authenticatorData size");

    const auto expected_rp_hash = sha256_text(expected_rp_id);
    require(equal_constant_time(authenticator_data.first(32), expected_rp_hash),
            "Registration RP ID hash mismatch");
    require(authenticator_data[32] == registration_flags,
            "Registration authenticatorData flags rejected");

    const std::size_t cred_len = (static_cast<std::uint32_t>(authenticator_data[53]) << 8U)
        | static_cast<std::uint32_t>(authenticator_data[54]);
    require(cred_len >= min_credential_id_size, "Registration credential ID length out of range");
    require(cred_len <= max_credential_id_size, "Registration credential ID length out of range");
    require(authenticator_data.size() == 55 + cred_len + cose_p256_key_size,
            "Registration authenticatorData length does not match credential ID and COSE key");

    VerifiedRegistration verified;
    verified.sign_count = read_u32_be_fixed(std::span<const std::uint8_t, 4>{authenticator_data.data() + 33, 4});
    std::ranges::copy(authenticator_data.subspan(37, 16), verified.aaguid.begin());
    const auto cred = authenticator_data.subspan(55, cred_len);
    verified.credential_id.assign(cred.begin(), cred.end());
    verified.public_key = parse_canonical_cose_p256_key(authenticator_data.subspan(55 + cred_len));
    return verified;
}

std::uint32_t verify_assertion_signature(
    std::string_view expected_rp_id,
    std::string_view expected_client_data_json,
    const piv::P256PublicKey& public_key,
    View authenticator_data,
    View der_signature)
{
    validate_rp_id(expected_rp_id);
    require(!expected_client_data_json.empty(), "Expected clientDataJSON length out of range");
    require(expected_client_data_json.size() <= 4096, "Expected clientDataJSON length out of range");
    require(authenticator_data.size() == assertion_authenticator_data_size,
            "Assertion authenticatorData must be exactly 37 bytes");

    const auto expected_rp_hash = sha256_text(expected_rp_id);
    require(equal_constant_time(authenticator_data.first(32), expected_rp_hash),
            "Assertion RP ID hash mismatch");
    require(authenticator_data[32] == assertion_flags,
            "Assertion authenticatorData flags rejected");

    validate_strict_der_p256_signature(der_signature);
    const auto pkey = import_p256_public_key(public_key);
    const auto client_data_hash = sha256_text(expected_client_data_json);

    std::array<std::uint8_t, assertion_authenticator_data_size + 32> signed_message{};
    std::ranges::copy(authenticator_data, signed_message.begin());
    std::ranges::copy(client_data_hash, signed_message.begin() + 37);

    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(ctx != nullptr, "Could not allocate ES256 verification context");
    require(EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1,
            "Could not initialize ES256 signature verification");
    require(EVP_DigestVerify(ctx.get(), der_signature.data(), der_signature.size(),
                             signed_message.data(), signed_message.size()) == 1,
            "Windows Hello ES256 signature verification failed");

    return read_u32_be_fixed(std::span<const std::uint8_t, 4>{authenticator_data.data() + 33, 4});
}

std::uint32_t verify_login_assertion(
    std::string_view expected_rp_id,
    std::string_view expected_client_data_json,
    const ExpectedCredential& expected,
    const AssertionInput& response)
{
    require(expected.credential_id.size() >= min_credential_id_size,
            "Expected credential ID length out of range");
    require(expected.credential_id.size() <= max_credential_id_size,
            "Expected credential ID length out of range");
    require(expected.user_handle.size() >= min_user_handle_size,
            "Expected user handle length out of range");
    require(expected.user_handle.size() <= max_user_handle_size,
            "Expected user handle length out of range");
    require(equal_constant_time(response.credential_id, expected.credential_id),
            "Assertion credential ID does not match enrolled key");

    if (response.user_handle.empty()) {
        require(expected.credential_id_requested,
                "Discoverable Windows Hello assertion requires a matching user handle");
    } else {
        require(response.user_handle.size() <= max_user_handle_size,
                "Assertion user handle length out of range");
        require(equal_constant_time(response.user_handle, expected.user_handle),
                "Assertion user handle does not match enrolled account");
    }

    return verify_assertion_signature(
        expected_rp_id, expected_client_data_json, expected.public_key,
        response.authenticator_data, response.signature);
}

void verify_tpm_approval_signature(
    const piv::P256PublicKey& tpm_public_key,
    const Digest& expected_tpm_challenge,
    View der_signature)
{
    validate_strict_der_p256_signature(der_signature);
    const auto pkey = import_p256_public_key(tpm_public_key);
    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(ctx != nullptr, "Could not allocate TPM ES256 verification context");
    require(EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1,
            "Could not initialize TPM ES256 signature verification");
    require(EVP_DigestVerify(ctx.get(), der_signature.data(), der_signature.size(),
                             expected_tpm_challenge.data(), expected_tpm_challenge.size()) == 1,
            "TPM P-256 ES256 signature verification failed");
}

std::uint32_t verify_dual_tpm_login_assertion(
    std::string_view expected_rp_id,
    std::string_view expected_client_data_json,
    const ExpectedCredential& expected_hello,
    const piv::P256PublicKey& expected_tpm_public_key,
    const Digest& expected_tpm_challenge,
    const AssertionInput& hello_response,
    View tpm_der_signature)
{
    require(!equal_constant_time(expected_hello.public_key, expected_tpm_public_key),
            "TPM approval key must differ from the Windows Hello key");
    const auto sign_count = verify_login_assertion(
        expected_rp_id, expected_client_data_json, expected_hello, hello_response);
    verify_tpm_approval_signature(expected_tpm_public_key, expected_tpm_challenge, tpm_der_signature);
    return sign_count;
}

Bytes encode_wire_assertion_proof(const WireAssertionProof& proof)
{
    Bytes out{wire_proof_version, wire_proof_kind_assertion};
    append_wire_assertion_body(out, proof);
    return out;
}

WireAssertionProof decode_wire_assertion_proof(View raw)
{
    require(raw.size() >= 10, "Invalid wire assertion proof header");
    require(raw[0] == wire_proof_version, "Invalid wire assertion proof header");
    require(raw[1] == wire_proof_kind_assertion, "Invalid wire assertion proof header");
    View cursor = raw.subspan(2);
    auto proof = read_wire_assertion_body(cursor);
    require(cursor.empty(), "Trailing bytes in wire assertion proof");
    return proof;
}

Bytes encode_wire_enrollment_proof(const WireEnrollmentProof& proof)
{
    require(proof.registration_authenticator_data.size() >= min_registration_authenticator_data_size,
            "Wire enrollment registration authenticatorData length out of range");
    require(proof.registration_authenticator_data.size() <= 4096,
            "Wire enrollment registration authenticatorData length out of range");
    Bytes out{wire_proof_version, wire_proof_kind_enrollment};
    write_u16_be(out, proof.registration_authenticator_data.size());
    out.insert(out.end(),
               proof.registration_authenticator_data.begin(),
               proof.registration_authenticator_data.end());
    append_wire_assertion_body(out, proof.possession_proof);
    return out;
}

WireEnrollmentProof decode_wire_enrollment_proof(View raw)
{
    require(raw.size() >= 12, "Invalid wire enrollment proof header");
    require(raw[0] == wire_proof_version, "Invalid wire enrollment proof header");
    require(raw[1] == wire_proof_kind_enrollment, "Invalid wire enrollment proof header");
    View cursor = raw.subspan(2);
    const std::size_t reg_len = read_u16_be(cursor);
    require(reg_len >= min_registration_authenticator_data_size,
            "Wire enrollment registration authenticatorData length out of range");
    require(reg_len <= 4096,
            "Wire enrollment registration authenticatorData length out of range");
    const auto reg = read_slice(cursor, reg_len);
    auto possession = read_wire_assertion_body(cursor);
    require(cursor.empty(), "Trailing bytes in wire enrollment proof");
    return WireEnrollmentProof{Bytes(reg.begin(), reg.end()), std::move(possession)};
}

Bytes encode_wire_tpm_assertion_proof(const WireTpmAssertionProof& proof)
{
    Bytes out{wire_proof_version, wire_proof_kind_tpm_assertion};
    append_wire_assertion_body(out, proof.hello_proof);
    write_u16_be_bytes(out, proof.tpm_signature, 1, max_der_signature_size);
    return out;
}

WireTpmAssertionProof decode_wire_tpm_assertion_proof(View raw)
{
    require(raw.size() >= 13, "Invalid wire TPM assertion proof header");
    require(raw[0] == wire_proof_version, "Invalid wire TPM assertion proof header");
    require(raw[1] == wire_proof_kind_tpm_assertion, "Invalid wire TPM assertion proof header");
    View cursor = raw.subspan(2);
    WireTpmAssertionProof proof;
    proof.hello_proof = read_wire_assertion_body(cursor);
    proof.tpm_signature = read_u16_be_bytes(cursor, 1, max_der_signature_size);
    require(cursor.empty(), "Trailing bytes in wire TPM assertion proof");
    return proof;
}

Bytes encode_wire_tpm_attestation_offer(const WireTpmAttestationOffer& offer)
{
    Bytes out{wire_proof_version, wire_proof_kind_tpm_attestation};
    write_u16_be_bytes(out, offer.registration_authenticator_data, min_registration_authenticator_data_size, 4096);
    write_u16_be_bytes(out, offer.endorsement_spki_der, 1, max_ek_spki_der_size);
    require(offer.endorsement_certificates.size() <= max_ek_certificates,
            "Too many endorsement certificates in wire TPM offer");
    out.push_back(static_cast<std::uint8_t>(offer.endorsement_certificates.size()));
    for (const auto& cert : offer.endorsement_certificates) {
        write_u16_be_bytes(out, cert, 1, max_ek_certificate_size);
    }
    write_u16_be_bytes(out, offer.attestation_public_area, 1, max_tpm_public_area_size);
    write_u16_be_bytes(out, offer.tpm_public_area, 1, max_tpm_public_area_size);
    write_u16_be_bytes(out, offer.tpm_certify_info, 1, max_tpm_certify_info_size);
    write_u16_be_bytes(out, offer.tpm_certify_signature, 1, max_tpm_rsa_signature_size);
    return out;
}

WireTpmAttestationOffer decode_wire_tpm_attestation_offer(View raw)
{
    require(raw.size() >= 20, "Invalid wire TPM attestation offer header");
    require(raw[0] == wire_proof_version, "Invalid wire TPM attestation offer header");
    require(raw[1] == wire_proof_kind_tpm_attestation, "Invalid wire TPM attestation offer header");
    View cursor = raw.subspan(2);
    WireTpmAttestationOffer offer;
    offer.registration_authenticator_data =
        read_u16_be_bytes(cursor, min_registration_authenticator_data_size, 4096);
    offer.endorsement_spki_der = read_u16_be_bytes(cursor, 1, max_ek_spki_der_size);
    const std::size_t cert_count = read_slice(cursor, 1)[0];
    require(cert_count <= max_ek_certificates, "Too many endorsement certificates in wire TPM offer");
    offer.endorsement_certificates.reserve(cert_count);
    for (std::size_t i = 0; i < cert_count; ++i) {
        offer.endorsement_certificates.push_back(read_u16_be_bytes(cursor, 1, max_ek_certificate_size));
    }
    offer.attestation_public_area = read_u16_be_bytes(cursor, 1, max_tpm_public_area_size);
    offer.tpm_public_area = read_u16_be_bytes(cursor, 1, max_tpm_public_area_size);
    offer.tpm_certify_info = read_u16_be_bytes(cursor, 1, max_tpm_certify_info_size);
    offer.tpm_certify_signature = read_u16_be_bytes(cursor, 1, max_tpm_rsa_signature_size);
    require(cursor.empty(), "Trailing bytes in wire TPM attestation offer");
    return offer;
}

Bytes encode_wire_tpm_activation_confirmation(const WireTpmActivationConfirmation& confirmation)
{
    Bytes out{wire_proof_version, wire_proof_kind_tpm_confirmed};
    out.insert(out.end(), confirmation.activated_secret.begin(), confirmation.activated_secret.end());
    append_wire_assertion_body(out, confirmation.hello_proof);
    write_u16_be_bytes(out, confirmation.tpm_signature, 1, max_der_signature_size);
    return out;
}

WireTpmActivationConfirmation decode_wire_tpm_activation_confirmation(View raw)
{
    require(raw.size() >= 45, "Invalid wire TPM activation confirmation header");
    require(raw[0] == wire_proof_version, "Invalid wire TPM activation confirmation header");
    require(raw[1] == wire_proof_kind_tpm_confirmed, "Invalid wire TPM activation confirmation header");
    View cursor = raw.subspan(2);
    WireTpmActivationConfirmation confirmation;
    std::ranges::copy(read_slice(cursor, confirmation.activated_secret.size()),
                      confirmation.activated_secret.begin());
    confirmation.hello_proof = read_wire_assertion_body(cursor);
    confirmation.tpm_signature = read_u16_be_bytes(cursor, 1, max_der_signature_size);
    require(cursor.empty(), "Trailing bytes in wire TPM activation confirmation");
    return confirmation;
}

bool is_tray_to_proxy_payload(const PipePayload& payload) noexcept
{
    return std::holds_alternative<PipeApprove>(payload)
        || std::holds_alternative<PipeAssertionResult>(payload)
        || std::holds_alternative<PipeCredentialResult>(payload)
        || std::holds_alternative<PipeTpmAssertionResult>(payload)
        || std::holds_alternative<PipeTpmCredentialResult>(payload)
        || std::holds_alternative<PipeTpmActivateResult>(payload);
}

Bytes encode_pipe_frame_body(const PipeFrame& frame)
{
    require(frame.request_id != 0, "Pipe frame request_id must be non-zero");
    Bytes out;
    out.reserve(64);
    out.push_back(pipe_protocol_version);
    out.push_back(static_cast<std::uint8_t>(frame.payload.index() + 1U));
    write_u64_le(out, frame.request_id);

    if (const auto* approve = std::get_if<PipeApprove>(&frame.payload); approve != nullptr) {
        encode_pipe_approve(out, *approve);
    } else if (const auto* get = std::get_if<PipeGetAssertion>(&frame.payload); get != nullptr) {
        encode_pipe_get_assertion(out, *get);
    } else if (const auto* assertion = std::get_if<PipeAssertionResult>(&frame.payload); assertion != nullptr) {
        encode_pipe_assertion_result(out, *assertion);
    } else if (const auto* make = std::get_if<PipeMakeCredential>(&frame.payload); make != nullptr) {
        encode_pipe_make_credential(out, *make);
    } else if (const auto* cred = std::get_if<PipeCredentialResult>(&frame.payload); cred != nullptr) {
        encode_pipe_credential_result(out, *cred);
    } else if (const auto* cancel = std::get_if<PipeCancel>(&frame.payload); cancel != nullptr) {
        encode_pipe_cancel(out, *cancel);
    } else if (const auto* tpm_get = std::get_if<PipeTpmGetAssertion>(&frame.payload); tpm_get != nullptr) {
        encode_pipe_tpm_get_assertion(out, *tpm_get);
    } else if (const auto* tpm_assert = std::get_if<PipeTpmAssertionResult>(&frame.payload); tpm_assert != nullptr) {
        encode_pipe_tpm_assertion_result(out, *tpm_assert);
    } else if (const auto* tpm_make = std::get_if<PipeTpmMakeCredential>(&frame.payload); tpm_make != nullptr) {
        encode_pipe_tpm_make_credential(out, *tpm_make);
    } else if (const auto* tpm_cred = std::get_if<PipeTpmCredentialResult>(&frame.payload); tpm_cred != nullptr) {
        encode_pipe_tpm_credential_result(out, *tpm_cred);
    } else if (const auto* tpm_act = std::get_if<PipeTpmActivateConfirm>(&frame.payload); tpm_act != nullptr) {
        encode_pipe_tpm_activate_confirm(out, *tpm_act);
    } else {
        encode_pipe_tpm_activate_result(out, std::get<PipeTpmActivateResult>(frame.payload));
    }

    require(out.size() <= max_pipe_frame_size, "Encoded pipe frame exceeds size bounds");
    return out;
}

Bytes encode_pipe_frame(const PipeFrame& frame)
{
    const auto body = encode_pipe_frame_body(frame);
    Bytes framed;
    framed.reserve(4 + body.size());
    write_u32_le(framed, static_cast<std::uint32_t>(body.size()));
    framed.insert(framed.end(), body.begin(), body.end());
    return framed;
}

PipeFrame decode_pipe_frame_body(View body)
{
    require(body.size() >= min_pipe_frame_size, "Pipe frame body size out of bounds");
    require(body.size() <= max_pipe_frame_size, "Pipe frame body size out of bounds");
    require(body[0] == pipe_protocol_version, "Unsupported Windows Hello pipe protocol version");
    const std::uint8_t raw_type = body[1];
    require(raw_type >= static_cast<std::uint8_t>(PipeFrameType::approve),
            "Unknown Windows Hello pipe frame type");
    require(raw_type <= static_cast<std::uint8_t>(PipeFrameType::tpm_activate_result),
            "Unknown Windows Hello pipe frame type");

    View cursor = body.subspan(2);
    PipeFrame frame;
    frame.request_id = read_u64_le(cursor);
    require(frame.request_id != 0, "Pipe frame request_id must be non-zero");
    frame.payload = decode_pipe_payload(static_cast<PipeFrameType>(raw_type), cursor);
    require(cursor.empty(), "Trailing bytes in Windows Hello pipe frame");
    return frame;
}

PipeFrame decode_pipe_frame(View framed)
{
    require(framed.size() >= 4 + min_pipe_frame_size, "Truncated length-prefixed pipe frame");
    View cursor = framed;
    const std::size_t length = read_u32_le(cursor);
    require(length >= min_pipe_frame_size, "Pipe frame length prefix mismatch");
    require(length <= max_pipe_frame_size, "Pipe frame length prefix mismatch");
    require(cursor.size() == length, "Pipe frame length prefix mismatch");
    return decode_pipe_frame_body(cursor);
}

} // namespace pyloros::hello
