#include "pyloros/hello_protocol.hpp"
#include "pyloros/tpm_attestation.hpp"

#include "account_name.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <charconv>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace pyloros::hello_protocol {
namespace {

using View = std::span<const std::uint8_t>;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void free_openssl_der(unsigned char* ptr) noexcept
{
    OPENSSL_free(ptr);
}

bool equal_constant_time(std::span<const std::uint8_t, 32> lhs,
                         std::span<const std::uint8_t, 32> rhs) noexcept
{
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

bool equal_p256_keys(const piv::P256PublicKey& lhs, const piv::P256PublicKey& rhs) noexcept
{
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

struct DigestCleanerGuard {
    hello::Digest& target;
    explicit DigestCleanerGuard(hello::Digest& buf) noexcept : target(buf) {}
    ~DigestCleanerGuard() noexcept { OPENSSL_cleanse(target.data(), target.size()); }
    DigestCleanerGuard(const DigestCleanerGuard&) = delete;
    DigestCleanerGuard& operator=(const DigestCleanerGuard&) = delete;
};

std::string encode_lower_hex(View bytes)
{
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string out(bytes.size() * 2, '0');
    char* const dst = out.data();
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        dst[2 * i] = digits[(bytes[i] >> 4U) & 0x0fU];
        dst[2 * i + 1] = digits[bytes[i] & 0x0fU];
    }
    return out;
}

int lower_hex_nibble(char ch) noexcept
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    return -1;
}

hello::Bytes decode_lower_hex(std::string_view hex)
{
    require(!hex.empty(), "Empty hexadecimal header field");
    require((hex.size() % 2) == 0, "Odd-length hexadecimal header field");
    hello::Bytes out(hex.size() / 2);
    std::uint8_t* const dst = out.data();
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = lower_hex_nibble(hex[2 * i]);
        const int lo = lower_hex_nibble(hex[2 * i + 1]);
        require(hi >= 0, "Invalid lowercase hexadecimal character");
        require(lo >= 0, "Invalid lowercase hexadecimal character");
        dst[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

piv::Bytes ascii_with_suffix(std::string_view head, View suffix)
{
    piv::Bytes out(head.size() + suffix.size());
    std::uint8_t* const dst = out.data();
    for (std::size_t i = 0; i < head.size(); ++i) {
        dst[i] = static_cast<std::uint8_t>(head[i]);
    }
    for (std::size_t i = 0; i < suffix.size(); ++i) {
        dst[head.size() + i] = suffix[i];
    }
    return out;
}

struct ParsedHttp {
    std::string start_line;
    std::unordered_map<std::string, std::string> headers;
    View body;
};

bool is_http_tchar(unsigned char ch) noexcept
{
    constexpr std::string_view extra{"!#$%&'*+-.^_`|~"};
    const bool digit = ch >= '0' && ch <= '9';
    const bool upper = ch >= 'A' && ch <= 'Z';
    const bool lower = ch >= 'a' && ch <= 'z';
    return digit || upper || lower || extra.find(static_cast<char>(ch)) != std::string_view::npos;
}

ParsedHttp split_strict_http(View raw, std::size_t max_size = remote_reader::max_http_message_size)
{
    require(!raw.empty(), "Empty HTTP message");
    require(raw.size() <= max_size, "Oversized HTTP message");
    const std::string_view view(
        static_cast<const char*>(static_cast<const void*>(raw.data())), raw.size());
    const auto header_end = view.find("\r\n\r\n");
    require(header_end != std::string_view::npos, "Unterminated HTTP headers");
    const auto head = view.substr(0, header_end);
    const auto first_crlf = head.find("\r\n");
    require(first_crlf != std::string_view::npos, "Missing HTTP headers");

    ParsedHttp parsed;
    parsed.start_line = std::string(head.substr(0, first_crlf));
    parsed.body = raw.subspan(header_end + 4);

    std::size_t pos = first_crlf + 2;
    for (;;) {
        const auto next = head.find("\r\n", pos);
        const auto line = next == std::string_view::npos ? head.substr(pos) : head.substr(pos, next - pos);
        const auto colon = line.find(':');
        require(colon != std::string_view::npos, "Malformed HTTP header line");
        require(colon > 0, "Empty HTTP header name");
        const auto raw_name = line.substr(0, colon);
        for (char ch : raw_name) {
            require(is_http_tchar(static_cast<unsigned char>(ch)), "Invalid HTTP header field name");
        }
        const auto lower_name = remote_reader::detail::to_lower_ascii(raw_name);
        const auto value = std::string(remote_reader::detail::trim_ows(line.substr(colon + 1)));
        require(parsed.headers.emplace(lower_name, value).second, "Duplicate HTTP header");
        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 2;
    }
    return parsed;
}

std::string_view require_header(const ParsedHttp& http, std::string_view lower_name)
{
    const auto it = http.headers.find(std::string(lower_name));
    require(it != http.headers.end(), "Missing required HTTP header");
    return it->second;
}

std::size_t parse_content_length(std::string_view text)
{
    require(!text.empty(), "Empty Content-Length header");
    std::size_t value = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    require(ec == std::errc{}, "Invalid Content-Length header");
    require(ptr == text.data() + text.size(), "Trailing characters in Content-Length header");
    return value;
}

std::string_view purpose_wire_name(HelloPurpose purpose)
{
    if (purpose == HelloPurpose::auth) {
        return "auth";
    }
    if (purpose == HelloPurpose::enroll) {
        return "enroll";
    }
    if (purpose == HelloPurpose::confirm) {
        return "confirm";
    }
    require(purpose == HelloPurpose::activate, "Unknown Windows Hello request purpose");
    return "activate";
}

std::string_view stage_wire_name(HelloResponseStage stage, bool is_tpm)
{
    if (stage == HelloResponseStage::asserted) {
        return "asserted";
    }
    if (!is_tpm && stage == HelloResponseStage::registered) {
        return "registered";
    }
    if (is_tpm && stage == HelloResponseStage::tpm_attested) {
        return "tpm-attested";
    }
    require(stage == HelloResponseStage::confirmed, "Unknown Windows Hello response stage");
    return "confirmed";
}

HelloResponseStage parse_stage_wire_name(std::string_view text, bool is_tpm)
{
    if (text == "asserted") {
        return HelloResponseStage::asserted;
    }
    if (!is_tpm && text == "registered") {
        return HelloResponseStage::registered;
    }
    if (is_tpm && text == "tpm-attested") {
        return HelloResponseStage::tpm_attested;
    }
    require(text == "confirmed", "Unknown X-Pyloros-Hello-Stage value");
    return HelloResponseStage::confirmed;
}

FormattedHelloRequest build_hello_request(std::string_view host_header,
                                          std::string_view wire_protocol_version,
                                          HelloPurpose purpose,
                                          View body,
                                          View operation_bytes,
                                          View credential_id,
                                          View user_handle,
                                          std::optional<piv::Challenge> nonce_header,
                                          bool close_connection)
{
    require(remote_reader::detail::is_clean_header_token(host_header), "Invalid Host header");
    std::string header = "POST ";
    header += remote_reader::challenge_path;
    header += " HTTP/1.1\r\nHost: ";
    header += host_header;
    header += "\r\n";
    header += remote_reader::protocol_version_header;
    header += ": ";
    header += wire_protocol_version;
    header += "\r\n";
    header += hello_purpose_header;
    header += ": ";
    header += purpose_wire_name(purpose);
    header += "\r\n";
    header += remote_reader::operation_header;
    header += ": ";
    header += encode_lower_hex(operation_bytes);
    if (!credential_id.empty()) {
        header += "\r\n";
        header += hello_credential_header;
        header += ": ";
        header += encode_lower_hex(credential_id);
    }
    if (!user_handle.empty()) {
        header += "\r\n";
        header += hello_user_handle_header;
        header += ": ";
        header += encode_lower_hex(user_handle);
    }
    if (nonce_header.has_value()) {
        header += "\r\n";
        header += hello_nonce_header;
        header += ": ";
        header += encode_lower_hex(*nonce_header);
    }
    header += "\r\nContent-Type: ";
    header += remote_reader::content_type;
    header += "\r\nContent-Length: ";
    header += std::to_string(body.size());
    header += "\r\n";
    if (close_connection) {
        header += "Connection: close\r\n";
    }
    header += "\r\n";

    return FormattedHelloRequest{
        ascii_with_suffix(header, body),
        operation::digest(operation_bytes),
    };
}

void extract_tpm_p256_public_key(View tpm_public_area,
                                 tpm_attestation::LoginKey& out_login_key,
                                 piv::P256PublicKey& out_public_key)
{
    require(tpm_public_area.size() >= 86, "Truncated TPM P-256 public area");
    const std::size_t x_offset = tpm_public_area.size() - 66;
    const std::size_t y_offset = tpm_public_area.size() - 32;
    std::copy_n(tpm_public_area.data() + x_offset, 32, out_login_key.x.begin());
    std::copy_n(tpm_public_area.data() + y_offset, 32, out_login_key.y.begin());
    out_public_key[0] = 0x04;
    std::copy_n(out_login_key.x.data(), 32, out_public_key.begin() + 1);
    std::copy_n(out_login_key.y.data(), 32, out_public_key.begin() + 33);
}

class HelloAttemptAbortGuard {
public:
    explicit HelloAttemptAbortGuard(HelloPendingAttempt& attempt) noexcept : attempt_(attempt) {}
    ~HelloAttemptAbortGuard()
    {
        if (!released_) {
            attempt_.abort();
        }
    }
    HelloAttemptAbortGuard(const HelloAttemptAbortGuard&) = delete;
    HelloAttemptAbortGuard& operator=(const HelloAttemptAbortGuard&) = delete;

    void release() noexcept { released_ = true; }

private:
    HelloPendingAttempt& attempt_;
    bool released_{false};
};

piv::Bytes read_final_with_reservation(
    remote_transport::detail::TlsHttpStream& stream,
    const remote_transport::detail::BioContext& bio_ctx,
    SSL* ssl,
    remote_reader::ProtocolVersion protocol,
    std::string_view server_dns,
    const piv::Challenge& bound_challenge,
    std::chrono::steady_clock::time_point deadline,
    const remote_transport::ApprovalPromptObserver& on_prompt,
    bool& saw_reserved_102)
{
    saw_reserved_102 = false;
    for (;;) {
        auto message = remote_transport::detail::read_http_response_message(stream, bio_ctx);
        const int status = remote_transport::detail::extract_http_status_code(message);
        if (status >= 100 && status <= 199) {
            require(status == 102, "Unexpected HTTP 1xx informational response");
            require(!saw_reserved_102, "Duplicate HTTP 102 Processing response");
            const auto proxy_remaining = remote_reader::parse_processing_response(message, protocol);
            saw_reserved_102 = true;
            if (on_prompt) {
                const auto prompt_remaining =
                    (std::min)(remote_transport::detail::remaining_until(deadline), proxy_remaining);
                on_prompt(remote_transport::ApprovalPrompt{
                    std::string(server_dns),
                    remote_transport::detail::derive_comparison_code(ssl, bound_challenge),
                    prompt_remaining,
                    0,
                });
            }
            continue;
        }
        return message;
    }
}

} // namespace

namespace detail {

hello::ExporterOutput derive_hello_exporter_from_ssl(void* ssl_ptr, const piv::Challenge& bound_challenge)
{
    auto* ssl = static_cast<SSL*>(ssl_ptr);
    require(ssl != nullptr, "Missing TLS session for Windows Hello exporter");
    hello::ExporterOutput out{};
    const int ok = SSL_export_keying_material(
        ssl, out.data(), out.size(),
        hello::exporter_label.data(), hello::exporter_label.size(),
        bound_challenge.data(), bound_challenge.size(), 1);
    require(ok == 1, "Could not derive TLS 1.3 Windows Hello exporter");
    return out;
}

hello::Digest peer_certificate_spki_sha256_from_ssl(void* ssl_ptr)
{
    auto* ssl = static_cast<SSL*>(ssl_ptr);
    require(ssl != nullptr, "Missing TLS session for peer certificate SPKI inspection");
    OpenSslPtr<X509, X509_free> peer_cert(SSL_get1_peer_certificate(ssl), X509_free);
    require(peer_cert != nullptr, "Missing authenticated peer certificate");
    const X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(peer_cert.get());
    require(pubkey != nullptr, "Peer certificate has no SubjectPublicKeyInfo");
    unsigned char* der = nullptr;
    const int der_len = i2d_X509_PUBKEY(pubkey, &der);
    OpenSslPtr<unsigned char, &free_openssl_der> guard(der, &free_openssl_der);
    require(der_len > 0, "Could not encode peer SubjectPublicKeyInfo DER");
    require(der != nullptr, "Missing peer SubjectPublicKeyInfo DER buffer");

    hello::Digest digest{};
    unsigned int length = 0;
    require(EVP_Digest(der, static_cast<std::size_t>(der_len), digest.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not hash peer SubjectPublicKeyInfo");
    require(length == digest.size(), "Unexpected peer SubjectPublicKeyInfo digest length");
    return digest;
}

} // namespace detail

UntrustedEndorsementKeyError::UntrustedEndorsementKeyError(const hello::Digest& ek_spki_sha256,
                                                           const std::string& message)
    : std::runtime_error(message), ek_spki_sha256_(ek_spki_sha256)
{
}

const hello::Digest& UntrustedEndorsementKeyError::ek_spki_sha256() const noexcept
{
    return ek_spki_sha256_;
}

FormattedHelloRequest format_hello_auth_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    const operation::PamOperation& operation,
    View allowed_credential_id)
{
    require(allowed_credential_id.size() <= hello::max_credential_id_size,
            "Allowed Windows Hello credential ID exceeds 1023 bytes");
    const auto description = operation::encode(operation);
    return build_hello_request(host_header, remote_reader::protocol_version_v5, HelloPurpose::auth,
                               nonce, description, allowed_credential_id, {}, std::nullopt, true);
}

FormattedHelloRequest format_hello_enroll_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    View user_handle)
{
    require(user_handle.size() >= hello::min_user_handle_size,
            "Windows Hello user handle length out of range");
    require(user_handle.size() <= hello::max_user_handle_size,
            "Windows Hello user handle length out of range");
    const auto description = hello::encode_enrollment_operation(account);
    return build_hello_request(host_header, remote_reader::protocol_version_v5, HelloPurpose::enroll,
                               nonce, description, {}, user_handle, std::nullopt, false);
}

FormattedHelloRequest format_hello_confirm_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    View credential_id)
{
    require(credential_id.size() >= hello::min_credential_id_size,
            "Windows Hello confirmation credential ID length out of range");
    require(credential_id.size() <= hello::max_credential_id_size,
            "Windows Hello confirmation credential ID length out of range");
    const auto description = hello::encode_enrollment_operation(account);
    return build_hello_request(host_header, remote_reader::protocol_version_v5, HelloPurpose::confirm,
                               nonce, description, credential_id, {}, std::nullopt, true);
}

FormattedHelloRequest format_hello_tpm_auth_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    const operation::PamOperation& operation,
    View allowed_credential_id)
{
    require(allowed_credential_id.size() <= hello::max_credential_id_size,
            "Allowed Windows Hello credential ID exceeds 1023 bytes");
    const auto description = operation::encode(operation);
    return build_hello_request(host_header, remote_reader::protocol_version_v6, HelloPurpose::auth,
                               nonce, description, allowed_credential_id, {}, std::nullopt, true);
}

FormattedHelloRequest format_hello_tpm_enroll_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    View user_handle)
{
    require(user_handle.size() >= hello::min_user_handle_size,
            "Windows Hello user handle length out of range");
    require(user_handle.size() <= hello::max_user_handle_size,
            "Windows Hello user handle length out of range");
    const auto description = hello::encode_enrollment_operation(account);
    return build_hello_request(host_header, remote_reader::protocol_version_v6, HelloPurpose::enroll,
                               nonce, description, {}, user_handle, std::nullopt, false);
}

FormattedHelloRequest format_hello_tpm_activate_request(
    std::string_view host_header,
    const piv::Challenge& nonce,
    std::string_view account,
    View credential_id,
    View activation_blob)
{
    require(credential_id.size() >= hello::min_credential_id_size,
            "Windows Hello activation credential ID length out of range");
    require(credential_id.size() <= hello::max_credential_id_size,
            "Windows Hello activation credential ID length out of range");
    require(!activation_blob.empty(),
            "TPM activation blob length out of range");
    require(activation_blob.size() <= hello::max_tpm_activation_blob_size,
            "TPM activation blob length out of range");
    const auto description = hello::encode_enrollment_operation(account);
    return build_hello_request(host_header, remote_reader::protocol_version_v6, HelloPurpose::activate,
                               activation_blob, description, credential_id, {}, nonce, true);
}

ParsedHelloRequest parse_hello_challenge_request(View raw, std::string_view expected_host, bool allow_confirm)
{
    try {
        const auto http = split_strict_http(raw);
        require(http.start_line == "POST /v1/pyloros/challenge HTTP/1.1", "Unexpected HTTP request line");
        require(require_header(http, "host") == expected_host, "Mismatched Host header");
        require(require_header(http, "x-pyloros-protocol") == remote_reader::protocol_version_v5,
                "Expected X-Pyloros-Protocol 5");
        require(require_header(http, "content-type") == remote_reader::content_type,
                "Unsupported Content-Type header");
        require(!http.headers.contains("transfer-encoding"), "Transfer-Encoding is not permitted");
        require(!http.headers.contains("x-pyloros-token-kinds"),
                "X-Pyloros-Token-Kinds is not permitted in Protocol 5");
        require(!http.headers.contains("x-pyloros-hello-nonce"),
                "X-Pyloros-Hello-Nonce is not permitted in Protocol 5");
        require(parse_content_length(require_header(http, "content-length")) == sizeof(piv::Challenge),
                "Unexpected Content-Length for Protocol 5 challenge");
        require(http.body.size() == sizeof(piv::Challenge), "Protocol 5 challenge body size mismatch");

        ParsedHelloRequest out;
        std::ranges::copy(http.body, out.nonce.begin());

        const auto purpose_text = require_header(http, "x-pyloros-hello-purpose");
        const auto op_hex = require_header(http, "x-pyloros-operation");
        require(op_hex.size() <= 468, "Oversized X-Pyloros-Operation header");
        out.operation_bytes = decode_lower_hex(op_hex);
        out.operation_digest = operation::digest(out.operation_bytes);

        const auto cred_it = http.headers.find("x-pyloros-hello-credential");
        const auto handle_it = http.headers.find("x-pyloros-hello-user-handle");

        if (purpose_text == "auth") {
            out.purpose = HelloPurpose::auth;
            out.pam_operation = operation::decode(out.operation_bytes);
            require(handle_it == http.headers.end(),
                    "X-Pyloros-Hello-User-Handle is not permitted for auth");
            if (cred_it != http.headers.end()) {
                out.credential_id = decode_lower_hex(cred_it->second);
                require(out.credential_id.size() >= hello::min_credential_id_size,
                        "Credential ID too short");
                require(out.credential_id.size() <= hello::max_credential_id_size,
                        "Credential ID too long");
            }
        } else if (purpose_text == "enroll") {
            out.purpose = HelloPurpose::enroll;
            out.enroll_account = hello::decode_enrollment_operation(out.operation_bytes);
            require(cred_it == http.headers.end(),
                    "X-Pyloros-Hello-Credential is not permitted for enroll");
            require(handle_it != http.headers.end(),
                    "Missing X-Pyloros-Hello-User-Handle for enroll");
            out.user_handle = decode_lower_hex(handle_it->second);
            require(out.user_handle.size() >= hello::min_user_handle_size, "User handle too short");
            require(out.user_handle.size() <= hello::max_user_handle_size, "User handle too long");
        } else {
            require(purpose_text == "confirm", "Unknown X-Pyloros-Hello-Purpose header");
            require(allow_confirm, "Unexpected standalone confirm request");
            out.purpose = HelloPurpose::confirm;
            out.enroll_account = hello::decode_enrollment_operation(out.operation_bytes);
            require(handle_it == http.headers.end(),
                    "X-Pyloros-Hello-User-Handle is not permitted for confirm");
            require(cred_it != http.headers.end(),
                    "Missing X-Pyloros-Hello-Credential for confirm");
            out.credential_id = decode_lower_hex(cred_it->second);
            require(out.credential_id.size() >= hello::min_credential_id_size,
                    "Credential ID too short");
            require(out.credential_id.size() <= hello::max_credential_id_size,
                    "Credential ID too long");
        }
        out.valid = true;
        return out;
    } catch (const std::runtime_error&) {
        return ParsedHelloRequest{};
    }
}

piv::Bytes format_hello_stage_response(HelloResponseStage stage, View payload, bool close_connection)
{
    require(!payload.empty(), "Empty Protocol 5 response payload");
    require(payload.size() <= 3500, "Oversized Protocol 5 response payload");
    std::string header = "HTTP/1.1 200 OK\r\n";
    header += remote_reader::protocol_version_header;
    header += ": ";
    header += remote_reader::protocol_version_v5;
    header += "\r\n";
    header += hello_stage_header;
    header += ": ";
    header += stage_wire_name(stage, false);
    header += "\r\nContent-Type: ";
    header += remote_reader::content_type;
    header += "\r\nContent-Length: ";
    header += std::to_string(payload.size());
    header += "\r\nCache-Control: no-store\r\n";
    if (close_connection) {
        header += "Connection: close\r\n";
    }
    header += "\r\n";
    return ascii_with_suffix(header, payload);
}

ParsedHelloResponse parse_hello_stage_response(View raw)
{
    const auto http = split_strict_http(raw);
    require(remote_reader::detail::parse_http_status_code(http.start_line) == 200,
            "Remote reader returned non-200 status");
    require(require_header(http, "x-pyloros-protocol") == remote_reader::protocol_version_v5,
            "Missing or invalid X-Pyloros-Protocol 5 header");
    require(require_header(http, "content-type") == remote_reader::content_type,
            "Unexpected Content-Type in Protocol 5 response");
    require(!http.headers.contains("transfer-encoding"),
            "Transfer-Encoding is not permitted in Protocol 5 response");
    const auto stage = parse_stage_wire_name(require_header(http, "x-pyloros-hello-stage"), false);
    const auto declared = parse_content_length(require_header(http, "content-length"));
    require(declared >= 1, "Empty Protocol 5 response body");
    require(declared == http.body.size(), "Protocol 5 response body length mismatch");
    return ParsedHelloResponse{stage, hello::Bytes(http.body.begin(), http.body.end())};
}

ParsedHelloRequest parse_hello_tpm_challenge_request(View raw, std::string_view expected_host, bool allow_activate)
{
    try {
        const auto max_size = allow_activate ? max_hello_tpm_http_message_size : remote_reader::max_http_message_size;
        const auto http = split_strict_http(raw, max_size);
        require(http.start_line == "POST /v1/pyloros/challenge HTTP/1.1", "Unexpected HTTP request line");
        require(require_header(http, "host") == expected_host, "Mismatched Host header");
        require(require_header(http, "x-pyloros-protocol") == remote_reader::protocol_version_v6,
                "Expected X-Pyloros-Protocol 6");
        require(require_header(http, "content-type") == remote_reader::content_type,
                "Unsupported Content-Type header");
        require(!http.headers.contains("transfer-encoding"), "Transfer-Encoding is not permitted");
        require(!http.headers.contains("x-pyloros-token-kinds"),
                "X-Pyloros-Token-Kinds is not permitted in Protocol 6");

        const auto declared_len = parse_content_length(require_header(http, "content-length"));
        require(declared_len == http.body.size(), "Protocol 6 request body size mismatch");

        ParsedHelloRequest out;
        out.protocol = remote_reader::ProtocolVersion::v6;

        const auto purpose_text = require_header(http, "x-pyloros-hello-purpose");
        const auto op_hex = require_header(http, "x-pyloros-operation");
        require(op_hex.size() <= 468, "Oversized X-Pyloros-Operation header");
        out.operation_bytes = decode_lower_hex(op_hex);
        out.operation_digest = operation::digest(out.operation_bytes);

        const auto cred_it = http.headers.find("x-pyloros-hello-credential");
        const auto handle_it = http.headers.find("x-pyloros-hello-user-handle");
        const auto nonce_it = http.headers.find("x-pyloros-hello-nonce");

        if (purpose_text == "auth") {
            require(declared_len == sizeof(piv::Challenge), "Unexpected Content-Length for Protocol 6 auth");
            std::ranges::copy(http.body, out.nonce.begin());
            out.purpose = HelloPurpose::auth;
            out.pam_operation = operation::decode(out.operation_bytes);
            require(handle_it == http.headers.end(),
                    "X-Pyloros-Hello-User-Handle is not permitted for auth");
            require(nonce_it == http.headers.end(),
                    "X-Pyloros-Hello-Nonce is not permitted for auth");
            if (cred_it != http.headers.end()) {
                out.credential_id = decode_lower_hex(cred_it->second);
                require(out.credential_id.size() >= hello::min_credential_id_size,
                        "Credential ID too short");
                require(out.credential_id.size() <= hello::max_credential_id_size,
                        "Credential ID too long");
            }
        } else if (purpose_text == "enroll") {
            require(declared_len == sizeof(piv::Challenge), "Unexpected Content-Length for Protocol 6 enroll");
            std::ranges::copy(http.body, out.nonce.begin());
            out.purpose = HelloPurpose::enroll;
            out.enroll_account = hello::decode_enrollment_operation(out.operation_bytes);
            require(cred_it == http.headers.end(),
                    "X-Pyloros-Hello-Credential is not permitted for enroll");
            require(nonce_it == http.headers.end(),
                    "X-Pyloros-Hello-Nonce is not permitted for enroll");
            require(handle_it != http.headers.end(),
                    "Missing X-Pyloros-Hello-User-Handle for enroll");
            out.user_handle = decode_lower_hex(handle_it->second);
            require(out.user_handle.size() >= hello::min_user_handle_size, "User handle too short");
            require(out.user_handle.size() <= hello::max_user_handle_size, "User handle too long");
        } else {
            require(purpose_text == "activate", "Unknown X-Pyloros-Hello-Purpose header");
            require(allow_activate, "Unexpected standalone activate request");
            out.purpose = HelloPurpose::activate;
            out.enroll_account = hello::decode_enrollment_operation(out.operation_bytes);
            require(handle_it == http.headers.end(),
                    "X-Pyloros-Hello-User-Handle is not permitted for activate");
            require(cred_it != http.headers.end(),
                    "Missing X-Pyloros-Hello-Credential for activate");
            out.credential_id = decode_lower_hex(cred_it->second);
            require(out.credential_id.size() >= hello::min_credential_id_size,
                    "Credential ID too short");
            require(out.credential_id.size() <= hello::max_credential_id_size,
                    "Credential ID too long");
            require(nonce_it != http.headers.end(),
                    "Missing X-Pyloros-Hello-Nonce for activate");
            const auto decoded_nonce = decode_lower_hex(nonce_it->second);
            require(decoded_nonce.size() == sizeof(piv::Challenge),
                    "Invalid X-Pyloros-Hello-Nonce length");
            std::ranges::copy(decoded_nonce, out.nonce.begin());
            require(declared_len >= 1, "Empty TPM activation blob");
            require(declared_len <= hello::max_tpm_activation_blob_size,
                    "Oversized TPM activation blob");
            out.activation_blob.assign(http.body.begin(), http.body.end());
        }
        out.valid = true;
        return out;
    } catch (const std::runtime_error&) {
        return ParsedHelloRequest{};
    }
}

piv::Bytes format_hello_tpm_stage_response(HelloResponseStage stage, View payload, bool close_connection)
{
    require(!payload.empty(), "Empty Protocol 6 response payload");
    require(payload.size() <= max_hello_tpm_stage_payload_size, "Oversized Protocol 6 response payload");
    std::string header = "HTTP/1.1 200 OK\r\n";
    header += remote_reader::protocol_version_header;
    header += ": ";
    header += remote_reader::protocol_version_v6;
    header += "\r\n";
    header += hello_stage_header;
    header += ": ";
    header += stage_wire_name(stage, true);
    header += "\r\nContent-Type: ";
    header += remote_reader::content_type;
    header += "\r\nContent-Length: ";
    header += std::to_string(payload.size());
    header += "\r\nCache-Control: no-store\r\n";
    if (close_connection) {
        header += "Connection: close\r\n";
    }
    header += "\r\n";
    return ascii_with_suffix(header, payload);
}

ParsedHelloResponse parse_hello_tpm_stage_response(View raw)
{
    const auto http = split_strict_http(raw, max_hello_tpm_http_message_size);
    require(remote_reader::detail::parse_http_status_code(http.start_line) == 200,
            "Remote reader returned non-200 status");
    require(require_header(http, "x-pyloros-protocol") == remote_reader::protocol_version_v6,
            "Missing or invalid X-Pyloros-Protocol 6 header");
    require(require_header(http, "content-type") == remote_reader::content_type,
            "Unexpected Content-Type in Protocol 6 response");
    require(!http.headers.contains("transfer-encoding"),
            "Transfer-Encoding is not permitted in Protocol 6 response");
    const auto stage = parse_stage_wire_name(require_header(http, "x-pyloros-hello-stage"), true);
    const auto declared = parse_content_length(require_header(http, "content-length"));
    require(declared >= 1, "Empty Protocol 6 response body");
    require(declared == http.body.size(), "Protocol 6 response body length mismatch");
    return ParsedHelloResponse{stage, hello::Bytes(http.body.begin(), http.body.end())};
}

HelloPendingAttempt::HelloPendingAttempt(std::string expected_server_dns,
                                         std::string target_account,
                                         std::uint64_t expected_generation,
                                         const hello::Digest& expected_server_spki_sha256,
                                         std::string rp_id,
                                         std::string origin,
                                         hello::Bytes credential_id,
                                         hello::Bytes user_handle,
                                         const piv::P256PublicKey& public_key,
                                         const piv::Challenge& nonce,
                                         std::chrono::steady_clock::duration lifetime,
                                         remote_reader::Clock clock,
                                         RecordRecheckFn recheck_record,
                                         bool credential_id_requested)
    : expected_server_dns_(hello::normalize_server_dns_name(expected_server_dns)),
      target_account_(std::move(target_account)),
      expected_generation_(expected_generation),
      expected_server_spki_sha256_(expected_server_spki_sha256),
      rp_id_(std::move(rp_id)),
      origin_(std::move(origin)),
      credential_id_(std::move(credential_id)),
      user_handle_(std::move(user_handle)),
      public_key_(piv::read_public_key_bytes(public_key)),
      credential_id_requested_(credential_id_requested),
      nonce_(nonce),
      clock_(clock ? std::move(clock)
                   : remote_reader::Clock{[] { return std::chrono::steady_clock::now(); }}),
      recheck_record_(std::move(recheck_record))
{
    require(pyloros::detail::valid_account_name(target_account_), "Invalid target account name");
    require(expected_generation_ > 0, "Expected Hello enrollment generation must be positive");
    require(hello::normalize_server_dns_name(rp_id_) == rp_id_,
            "RP ID must be normalized lowercase ASCII");
    static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, hello::Digest{}, origin_));
    require(credential_id_.size() >= hello::min_credential_id_size, "Credential ID too short");
    require(credential_id_.size() <= hello::max_credential_id_size, "Credential ID too long");
    require(user_handle_.size() >= hello::min_user_handle_size, "User handle too short");
    require(user_handle_.size() <= hello::max_user_handle_size, "User handle too long");
    require(lifetime > std::chrono::steady_clock::duration::zero(), "Attempt lifetime must be positive");
    deadline_ = clock_() + lifetime;
}

HelloPendingAttempt::HelloPendingAttempt(std::string expected_server_dns,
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
                                         std::chrono::steady_clock::duration lifetime,
                                         remote_reader::Clock clock,
                                         RecordRecheckFn recheck_record,
                                         bool credential_id_requested)
    : HelloPendingAttempt(std::move(expected_server_dns),
                          std::move(target_account),
                          expected_generation,
                          expected_server_spki_sha256,
                          std::move(rp_id),
                          std::move(origin),
                          std::move(credential_id),
                          std::move(user_handle),
                          public_key,
                          nonce,
                          lifetime,
                          std::move(clock),
                          std::move(recheck_record),
                          credential_id_requested)
{
    tpm_public_key_ = piv::read_public_key_bytes(tpm_public_key);
    require(!equal_p256_keys(public_key_, *tpm_public_key_),
            "TPM approval public key must differ from Windows Hello public key");
}

const std::string& HelloPendingAttempt::expected_server_dns() const noexcept
{
    return expected_server_dns_;
}

const std::string& HelloPendingAttempt::target_account() const noexcept
{
    return target_account_;
}

std::uint64_t HelloPendingAttempt::expected_generation() const noexcept
{
    return expected_generation_;
}

const hello::Digest& HelloPendingAttempt::expected_server_spki_sha256() const noexcept
{
    return expected_server_spki_sha256_;
}

View HelloPendingAttempt::requested_credential_id() const noexcept
{
    if (!credential_id_requested_) {
        return {};
    }
    return credential_id_;
}

const piv::Challenge& HelloPendingAttempt::nonce() const noexcept
{
    return nonce_;
}

std::chrono::steady_clock::time_point HelloPendingAttempt::deadline() const noexcept
{
    return deadline_;
}

bool HelloPendingAttempt::requires_tpm() const noexcept
{
    return tpm_public_key_.has_value();
}

void HelloPendingAttempt::abort() noexcept
{
    std::scoped_lock lock(mutex_);
    consumed_ = true;
}

bool HelloPendingAttempt::verify(const hello::WireAssertionProof& proof,
                                 std::string_view verified_server_dns,
                                 const operation::Digest& operation_digest,
                                 const hello::ExporterOutput& exporter_output)
{
    std::scoped_lock lock(mutex_);
    if (consumed_) {
        return false;
    }
    consumed_ = true;
    if (tpm_public_key_.has_value()) {
        return false;
    }

    std::string normalized_peer;
    try {
        normalized_peer = hello::normalize_server_dns_name(verified_server_dns);
    } catch (const std::runtime_error&) {
        return false;
    }
    if (normalized_peer != expected_server_dns_) {
        return false;
    }
    if (clock_() >= deadline_) {
        return false;
    }

    try {
        const auto bound = operation::bind_challenge(nonce_, operation_digest);
        const auto challenge_w = hello::derive_challenge(hello::Ceremony::get, bound, exporter_output);
        const auto client_data = hello::build_client_data_json(hello::Ceremony::get, challenge_w, origin_);
        const hello::ExpectedCredential expected{
            credential_id_,
            user_handle_,
            public_key_,
            credential_id_requested_,
        };
        const hello::AssertionInput response{
            proof.credential_id,
            proof.user_handle,
            proof.authenticator_data,
            proof.signature,
        };
        static_cast<void>(hello::verify_login_assertion(rp_id_, client_data, expected, response));
    } catch (const std::runtime_error&) {
        return false;
    }

    if (clock_() >= deadline_) {
        return false;
    }
    try {
        if (recheck_record_ && !recheck_record_()) {
            return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

bool HelloPendingAttempt::verify_tpm(const hello::WireTpmAssertionProof& proof,
                                     std::string_view verified_server_dns,
                                     const operation::Digest& operation_digest,
                                     const hello::ExporterOutput& exporter_output)
{
    std::scoped_lock lock(mutex_);
    if (consumed_) {
        return false;
    }
    consumed_ = true;
    if (!tpm_public_key_.has_value()) {
        return false;
    }

    std::string normalized_peer;
    try {
        normalized_peer = hello::normalize_server_dns_name(verified_server_dns);
    } catch (const std::runtime_error&) {
        return false;
    }
    if (normalized_peer != expected_server_dns_) {
        return false;
    }
    if (clock_() >= deadline_) {
        return false;
    }

    try {
        const auto bound = operation::bind_challenge(nonce_, operation_digest);
        const auto challenge_w = hello::derive_challenge(hello::Ceremony::get, bound, exporter_output);
        const auto tpm_challenge = hello::derive_tpm_challenge(
            hello::TpmChallengePurpose::approve, bound, exporter_output);
        const auto client_data = hello::build_client_data_json(hello::Ceremony::get, challenge_w, origin_);
        const hello::ExpectedCredential expected{
            credential_id_,
            user_handle_,
            public_key_,
            credential_id_requested_,
        };
        const hello::AssertionInput response{
            proof.hello_proof.credential_id,
            proof.hello_proof.user_handle,
            proof.hello_proof.authenticator_data,
            proof.hello_proof.signature,
        };
        static_cast<void>(hello::verify_dual_tpm_login_assertion(
            rp_id_, client_data, expected, *tpm_public_key_, tpm_challenge, response, proof.tpm_signature));
    } catch (const std::runtime_error&) {
        return false;
    }

    if (clock_() >= deadline_) {
        return false;
    }
    try {
        if (recheck_record_ && !recheck_record_()) {
            return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

HelloAuthExchangeResult request_remote_hello_auth(
    const HelloClientEndpoint& endpoint,
    HelloPendingAttempt& attempt)
{
    HelloAttemptAbortGuard abort_guard(attempt);
    const auto host_header = remote_transport::detail::checked_endpoint_host_header(
        endpoint.connect_host, endpoint.port, endpoint.server_dns_name, endpoint.host_header);
    const auto normalized_dns = hello::normalize_server_dns_name(endpoint.server_dns_name);
    require(normalized_dns == attempt.expected_server_dns(),
            "Endpoint server_dns_name does not match HelloPendingAttempt");
    require(endpoint.operation.account == attempt.target_account(),
            "PAM operation account does not match HelloPendingAttempt");

    const auto formatted = format_hello_auth_request(
        host_header, attempt.nonce(), endpoint.operation, attempt.requested_credential_id());
    const auto deadline = attempt.deadline();

    remote_transport::detail::ProxyConnection connection(
        endpoint.credentials, endpoint.connect_host, endpoint.port, deadline);
    connection.handshake(endpoint.server_dns_name);
    SSL* const ssl = connection.session();

    // V16 & V17: verify server leaf SPKI SHA-256 right after TLS handshake and BEFORE sending
    // credential_id or nonce N over the wire.
    const auto actual_spki = detail::peer_certificate_spki_sha256_from_ssl(ssl);
    if (!equal_constant_time(actual_spki, attempt.expected_server_spki_sha256())) {
        static_cast<void>(SSL_shutdown(ssl));
        throw ServerKeyChangedError(
            "Remote reader SubjectPublicKeyInfo changed since Windows Hello enrollment");
    }

    remote_transport::detail::write_tls_message(ssl, formatted.bytes);
    remote_transport::detail::TlsHttpStream stream(ssl);
    const auto bound_challenge = operation::bind_challenge(attempt.nonce(), formatted.operation_digest);

    bool saw_reserved_102 = false;
    const auto response_bytes = read_final_with_reservation(
        stream, connection.bio_context(), ssl, remote_reader::ProtocolVersion::v5, endpoint.server_dns_name,
        bound_challenge, deadline, endpoint.on_approval_prompt, saw_reserved_102);
    static_cast<void>(SSL_shutdown(ssl));

    const int status_code = remote_transport::detail::extract_http_status_code(response_bytes);
    if (status_code != 200) {
        if (status_code == remote_reader::http_status_profile_denied) {
            require(remote_reader::parse_error_response(response_bytes).protocol_v5_confirmed,
                    "Missing or invalid X-Pyloros-Protocol 5 header on HTTP 422");
        }
        return HelloAuthExchangeResult{false, status_code, saw_reserved_102};
    }

    require(saw_reserved_102, "Remote reader returned HTTP 200 without reservation confirmation");
    const auto stage_response = parse_hello_stage_response(response_bytes);
    require(stage_response.stage == HelloResponseStage::asserted,
            "Unexpected Protocol 5 stage in login response");
    const auto wire_proof = hello::decode_wire_assertion_proof(stage_response.payload);
    const auto exporter = detail::derive_hello_exporter_from_ssl(ssl, bound_challenge);

    abort_guard.release();
    return HelloAuthExchangeResult{
        attempt.verify(wire_proof, normalized_dns, formatted.operation_digest, exporter),
        200,
        true,
    };
}

HelloAuthExchangeResult request_remote_hello_tpm_auth(
    const HelloClientEndpoint& endpoint,
    HelloPendingAttempt& attempt)
{
    HelloAttemptAbortGuard abort_guard(attempt);
    require(attempt.requires_tpm(), "HelloPendingAttempt has no TPM approval key");
    const auto host_header = remote_transport::detail::checked_endpoint_host_header(
        endpoint.connect_host, endpoint.port, endpoint.server_dns_name, endpoint.host_header);
    const auto normalized_dns = hello::normalize_server_dns_name(endpoint.server_dns_name);
    require(normalized_dns == attempt.expected_server_dns(),
            "Endpoint server_dns_name does not match HelloPendingAttempt");
    require(endpoint.operation.account == attempt.target_account(),
            "PAM operation account does not match HelloPendingAttempt");

    const auto formatted = format_hello_tpm_auth_request(
        host_header, attempt.nonce(), endpoint.operation, attempt.requested_credential_id());
    const auto deadline = attempt.deadline();

    remote_transport::detail::ProxyConnection connection(
        endpoint.credentials, endpoint.connect_host, endpoint.port, deadline);
    connection.handshake(endpoint.server_dns_name);
    SSL* const ssl = connection.session();

    // V16 & V17: verify server leaf SPKI SHA-256 right after TLS handshake and BEFORE sending
    // credential_id or nonce N over the wire.
    const auto actual_spki = detail::peer_certificate_spki_sha256_from_ssl(ssl);
    if (!equal_constant_time(actual_spki, attempt.expected_server_spki_sha256())) {
        static_cast<void>(SSL_shutdown(ssl));
        throw ServerKeyChangedError(
            "Remote reader SubjectPublicKeyInfo changed since Windows Hello enrollment");
    }

    remote_transport::detail::write_tls_message(ssl, formatted.bytes);
    remote_transport::detail::TlsHttpStream stream(ssl);
    const auto bound_challenge = operation::bind_challenge(attempt.nonce(), formatted.operation_digest);

    bool saw_reserved_102 = false;
    const auto response_bytes = read_final_with_reservation(
        stream, connection.bio_context(), ssl, remote_reader::ProtocolVersion::v6, endpoint.server_dns_name,
        bound_challenge, deadline, endpoint.on_approval_prompt, saw_reserved_102);
    static_cast<void>(SSL_shutdown(ssl));

    const int status_code = remote_transport::detail::extract_http_status_code(response_bytes);
    if (status_code != 200) {
        if (status_code == remote_reader::http_status_profile_denied) {
            require(remote_reader::parse_error_response(response_bytes).protocol_v6_confirmed,
                    "Missing or invalid X-Pyloros-Protocol 6 header on HTTP 422");
        }
        return HelloAuthExchangeResult{false, status_code, saw_reserved_102};
    }

    require(saw_reserved_102, "Remote reader returned HTTP 200 without reservation confirmation");
    const auto stage_response = parse_hello_tpm_stage_response(response_bytes);
    require(stage_response.stage == HelloResponseStage::asserted,
            "Unexpected Protocol 6 stage in login response");
    const auto wire_proof = hello::decode_wire_tpm_assertion_proof(stage_response.payload);
    const auto exporter = detail::derive_hello_exporter_from_ssl(ssl, bound_challenge);

    abort_guard.release();
    return HelloAuthExchangeResult{
        attempt.verify_tpm(wire_proof, normalized_dns, formatted.operation_digest, exporter),
        200,
        true,
    };
}

HelloEnrollExchangeResult request_remote_hello_enrollment(const HelloEnrollEndpoint& endpoint)
{
    const auto host_header = remote_transport::detail::checked_endpoint_host_header(
        endpoint.connect_host, endpoint.port, endpoint.server_dns_name, endpoint.host_header);
    static_cast<void>(hello::normalize_server_dns_name(endpoint.server_dns_name));
    require(hello::normalize_server_dns_name(endpoint.rp_id) == endpoint.rp_id,
            "Enrollment RP ID must be normalized lowercase ASCII");
    static_cast<void>(hello::build_client_data_json(hello::Ceremony::create, hello::Digest{}, endpoint.origin));
    require(endpoint.timeout > std::chrono::milliseconds::zero(),
            "Enrollment timeout must be positive");
    require(!equal_constant_time(endpoint.registration_nonce, endpoint.confirmation_nonce),
            "Enrollment confirmation nonce must differ from registration nonce");

    const auto step1_req = format_hello_enroll_request(
        host_header, endpoint.registration_nonce, endpoint.account, endpoint.user_handle);
    const auto deadline = std::chrono::steady_clock::now() + endpoint.timeout;

    remote_transport::detail::ProxyConnection connection(
        endpoint.credentials, endpoint.connect_host, endpoint.port, deadline);
    connection.handshake(endpoint.server_dns_name);
    SSL* const ssl = connection.session();
    const auto server_spki = detail::peer_certificate_spki_sha256_from_ssl(ssl);

    remote_transport::detail::write_tls_message(ssl, step1_req.bytes);
    remote_transport::detail::TlsHttpStream stream(ssl);
    const auto bound_c1 = operation::bind_challenge(endpoint.registration_nonce, step1_req.operation_digest);

    bool saw_reserved_102 = false;
    const auto step1_response = read_final_with_reservation(
        stream, connection.bio_context(), ssl, remote_reader::ProtocolVersion::v5, endpoint.server_dns_name,
        bound_c1, deadline, endpoint.on_approval_prompt, saw_reserved_102);

    const int step1_status = remote_transport::detail::extract_http_status_code(step1_response);
    if (step1_status != 200) {
        static_cast<void>(SSL_shutdown(ssl));
        if (step1_status == remote_reader::http_status_profile_denied) {
            require(remote_reader::parse_error_response(step1_response).protocol_v5_confirmed,
                    "Missing or invalid X-Pyloros-Protocol 5 header on HTTP 422");
        }
        return HelloEnrollExchangeResult{false, step1_status, saw_reserved_102, {}, {}, {}};
    }

    require(saw_reserved_102, "Remote reader returned HTTP 200 without reservation confirmation");
    const auto parsed_step1 = parse_hello_stage_response(step1_response);
    require(parsed_step1.stage == HelloResponseStage::registered,
            "Expected registered stage in Step 1 enrollment response");
    const auto verified_reg = hello::parse_registration_authenticator_data(parsed_step1.payload, endpoint.rp_id);
    if (endpoint.on_registered_precheck) {
        endpoint.on_registered_precheck(verified_reg);
    }

    const auto step2_req = format_hello_confirm_request(
        host_header, endpoint.confirmation_nonce, endpoint.account, verified_reg.credential_id);
    remote_transport::detail::write_tls_message(ssl, step2_req.bytes);
    const auto step2_response = remote_transport::detail::read_http_response_message(
        stream, connection.bio_context());
    static_cast<void>(SSL_shutdown(ssl));

    const int step2_status = remote_transport::detail::extract_http_status_code(step2_response);
    if (step2_status != 200) {
        return HelloEnrollExchangeResult{false, step2_status, true, {}, {}, {}};
    }

    const auto parsed_step2 = parse_hello_stage_response(step2_response);
    require(parsed_step2.stage == HelloResponseStage::confirmed,
            "Expected confirmed stage in Step 2 enrollment response");
    const auto wire_proof = hello::decode_wire_assertion_proof(parsed_step2.payload);

    const auto bound_c2 = operation::bind_challenge(endpoint.confirmation_nonce, step2_req.operation_digest);
    const auto exporter_e2 = detail::derive_hello_exporter_from_ssl(ssl, bound_c2);
    const auto challenge_w2 = hello::derive_challenge(hello::Ceremony::get, bound_c2, exporter_e2);
    const auto client_data_2 = hello::build_client_data_json(
        hello::Ceremony::get, challenge_w2, endpoint.origin);

    const hello::ExpectedCredential expected{
        verified_reg.credential_id,
        endpoint.user_handle,
        verified_reg.public_key,
        true,
    };
    const hello::AssertionInput assertion{
        wire_proof.credential_id,
        wire_proof.user_handle,
        wire_proof.authenticator_data,
        wire_proof.signature,
    };
    static_cast<void>(hello::verify_login_assertion(endpoint.rp_id, client_data_2, expected, assertion));
    require(std::chrono::steady_clock::now() < deadline, "Windows Hello enrollment expired before completion");

    return HelloEnrollExchangeResult{
        true,
        200,
        true,
        server_spki,
        verified_reg.credential_id,
        verified_reg.public_key,
    };
}

HelloTpmEnrollExchangeResult request_remote_hello_tpm_enrollment(const HelloTpmEnrollEndpoint& endpoint)
{
    const auto host_header = remote_transport::detail::checked_endpoint_host_header(
        endpoint.connect_host, endpoint.port, endpoint.server_dns_name, endpoint.host_header);
    static_cast<void>(hello::normalize_server_dns_name(endpoint.server_dns_name));
    require(hello::normalize_server_dns_name(endpoint.rp_id) == endpoint.rp_id,
            "Enrollment RP ID must be normalized lowercase ASCII");
    static_cast<void>(hello::build_client_data_json(hello::Ceremony::create, hello::Digest{}, endpoint.origin));
    require(endpoint.timeout > std::chrono::milliseconds::zero(),
            "Enrollment timeout must be positive");
    require(!equal_constant_time(endpoint.registration_nonce, endpoint.confirmation_nonce),
            "Enrollment confirmation nonce must differ from registration nonce");

    const auto step1_req = format_hello_tpm_enroll_request(
        host_header, endpoint.registration_nonce, endpoint.account, endpoint.user_handle);
    const auto deadline = std::chrono::steady_clock::now() + endpoint.timeout;

    remote_transport::detail::ProxyConnection connection(
        endpoint.credentials, endpoint.connect_host, endpoint.port, deadline);
    connection.handshake(endpoint.server_dns_name);
    SSL* const ssl = connection.session();
    const auto server_spki = detail::peer_certificate_spki_sha256_from_ssl(ssl);

    remote_transport::detail::write_tls_message(ssl, step1_req.bytes);
    remote_transport::detail::TlsHttpStream stream(ssl, max_hello_tpm_http_message_size);
    const auto bound_c1 = operation::bind_challenge(endpoint.registration_nonce, step1_req.operation_digest);

    bool saw_reserved_102 = false;
    const auto step1_response = read_final_with_reservation(
        stream, connection.bio_context(), ssl, remote_reader::ProtocolVersion::v6, endpoint.server_dns_name,
        bound_c1, deadline, endpoint.on_approval_prompt, saw_reserved_102);

    const int step1_status = remote_transport::detail::extract_http_status_code(step1_response);
    if (step1_status != 200) {
        static_cast<void>(SSL_shutdown(ssl));
        if (step1_status == remote_reader::http_status_profile_denied) {
            require(remote_reader::parse_error_response(step1_response).protocol_v6_confirmed,
                    "Missing or invalid X-Pyloros-Protocol 6 header on HTTP 422");
        }
        return HelloTpmEnrollExchangeResult{false, step1_status, saw_reserved_102, {}, {}, {}, {}, {}};
    }

    require(saw_reserved_102, "Remote reader returned HTTP 200 without reservation confirmation");
    const auto parsed_step1 = parse_hello_tpm_stage_response(step1_response);
    require(parsed_step1.stage == HelloResponseStage::tpm_attested,
            "Expected tpm-attested stage in Step 1 enrollment response");
    const auto offer = hello::decode_wire_tpm_attestation_offer(parsed_step1.payload);
    const auto verified_reg = hello::parse_registration_authenticator_data(
        offer.registration_authenticator_data, endpoint.rp_id);

    // K1 & K2: validate canonical RSA EK SPKI and verify root-confirmed EK fingerprint BEFORE
    // generating or sending any activation secret.
    const auto actual_ek_sha256 = tpm_attestation::endorsement_key_sha256(offer.endorsement_spki_der);
    if (!endpoint.confirmed_ek_spki_sha256.has_value()
        || !equal_constant_time(actual_ek_sha256, *endpoint.confirmed_ek_spki_sha256)) {
        static_cast<void>(SSL_shutdown(ssl));
        throw UntrustedEndorsementKeyError(
            actual_ek_sha256,
            "Remote reader TPM endorsement key is not confirmed on this host");
    }

    // K3 & K4: when a manufacturer CA root bundle is configured, require a valid EK certificate
    // chain even when the EK fingerprint is confirmed.
    if (!endpoint.trusted_ek_root_certs_der.empty()) {
        const std::time_t verify_time = endpoint.now ? endpoint.now() : std::time(nullptr);
        tpm_attestation::verify_endorsement_certificates(
            offer.endorsement_spki_der,
            offer.endorsement_certificates,
            endpoint.trusted_ek_root_certs_der,
            verify_time);
    }

    // K5-K7, K9, K10: verify AIK attributes, certify statement, and P-256 TPM key attributes
    // BEFORE generating any activation secret.
    const auto exporter_e1 = detail::derive_hello_exporter_from_ssl(ssl, bound_c1);
    const auto certify_challenge = hello::derive_tpm_challenge(
        hello::TpmChallengePurpose::certify, bound_c1, exporter_e1);
    tpm_attestation::LoginKey tpm_login_key{};
    piv::P256PublicKey tpm_public_key{};
    extract_tpm_p256_public_key(offer.tpm_public_area, tpm_login_key, tpm_public_key);
    const tpm_attestation::Evidence evidence{
        offer.tpm_public_area,
        offer.tpm_certify_info,
        offer.tpm_certify_signature,
    };
    static_cast<void>(tpm_attestation::verify_with_key(
        evidence, offer.attestation_public_area, tpm_login_key, certify_challenge));
    static_cast<void>(piv::read_public_key_bytes(tpm_public_key));
    require(!equal_p256_keys(tpm_public_key, verified_reg.public_key),
            "TPM approval public key must differ from Windows Hello public key");

    if (endpoint.on_attested_precheck) {
        endpoint.on_attested_precheck(verified_reg, tpm_public_key);
    }

    auto activation = tpm_attestation::make_credential_challenge(
        offer.endorsement_spki_der, offer.attestation_public_area);
    const DigestCleanerGuard wipe_expected_secret{activation.secret};

    const auto step2_req = format_hello_tpm_activate_request(
        host_header, endpoint.confirmation_nonce, endpoint.account,
        verified_reg.credential_id, activation.blob);
    remote_transport::detail::write_tls_message(ssl, step2_req.bytes, max_hello_tpm_http_message_size);
    const auto step2_response = remote_transport::detail::read_http_response_message(
        stream, connection.bio_context());
    static_cast<void>(SSL_shutdown(ssl));

    const int step2_status = remote_transport::detail::extract_http_status_code(step2_response);
    if (step2_status != 200) {
        return HelloTpmEnrollExchangeResult{false, step2_status, true, {}, {}, {}, {}, {}};
    }

    const auto parsed_step2 = parse_hello_tpm_stage_response(step2_response);
    require(parsed_step2.stage == HelloResponseStage::confirmed,
            "Expected confirmed stage in Step 2 enrollment response");
    auto wire_confirm = hello::decode_wire_tpm_activation_confirmation(parsed_step2.payload);
    const DigestCleanerGuard wipe_received_secret{wire_confirm.activated_secret};

    // K8: constant-time verification of the 32-byte secret recovered via TPM2_ActivateCredential.
    require(equal_constant_time(wire_confirm.activated_secret, activation.secret),
            "TPM credential activation secret mismatch");

    const auto bound_c2 = operation::bind_challenge(endpoint.confirmation_nonce, step2_req.operation_digest);
    const auto exporter_e2 = detail::derive_hello_exporter_from_ssl(ssl, bound_c2);
    const auto challenge_w2 = hello::derive_challenge(hello::Ceremony::get, bound_c2, exporter_e2);
    const auto tpm_confirm_challenge = hello::derive_tpm_challenge(
        hello::TpmChallengePurpose::enroll_confirm, bound_c2, exporter_e2);
    const auto client_data_2 = hello::build_client_data_json(
        hello::Ceremony::get, challenge_w2, endpoint.origin);

    const hello::ExpectedCredential expected{
        verified_reg.credential_id,
        endpoint.user_handle,
        verified_reg.public_key,
        true,
    };
    const hello::AssertionInput assertion{
        wire_confirm.hello_proof.credential_id,
        wire_confirm.hello_proof.user_handle,
        wire_confirm.hello_proof.authenticator_data,
        wire_confirm.hello_proof.signature,
    };
    static_cast<void>(hello::verify_dual_tpm_login_assertion(
        endpoint.rp_id, client_data_2, expected, tpm_public_key, tpm_confirm_challenge,
        assertion, wire_confirm.tpm_signature));
    require(std::chrono::steady_clock::now() < deadline, "Windows Hello enrollment expired before completion");

    return HelloTpmEnrollExchangeResult{
        true,
        200,
        true,
        server_spki,
        verified_reg.credential_id,
        verified_reg.public_key,
        tpm_public_key,
        actual_ek_sha256,
    };
}

} // namespace pyloros::hello_protocol
