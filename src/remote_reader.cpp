#include "pyloros/remote_reader.hpp"
#include "remote_tls_internal.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <stdexcept>
#include <utility>

namespace pyloros::remote_reader {
namespace {

using View = std::span<const std::uint8_t>;

constexpr std::size_t max_p256_der_signature_size = 72;
constexpr std::size_t min_emv_signature_size = 128;
constexpr std::size_t max_emv_signature_size = 256;
constexpr std::size_t min_visa_card_auth_data_size = 5;
constexpr std::size_t max_visa_card_auth_data_size = 16;
constexpr std::size_t bio_pair_buffer_size = 16384;
constexpr std::size_t fingerprint_hex_size = 64;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

char ascii_lower(char ch) noexcept
{
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool is_clean_reason_phrase(std::string_view value) noexcept
{
    if (value.empty()) {
        return false;
    }
    for (unsigned char ch : value) {
        if (ch < 0x20 || ch >= 0x7f) {
            return false;
        }
    }
    return true;
}

std::string encode_hex(View bytes)
{
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string buffer(bytes.size() * 2, '0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        buffer[2 * i] = digits[(bytes[i] >> 4) & 0x0f];
        buffer[2 * i + 1] = digits[bytes[i] & 0x0f];
    }
    return buffer;
}

std::uint8_t parse_hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return static_cast<std::uint8_t>(ch - '0');
    }
    const char lower = ascii_lower(ch);
    require(lower >= 'a', "Invalid hexadecimal character");
    require(lower <= 'f', "Invalid hexadecimal character");
    return static_cast<std::uint8_t>(10 + (lower - 'a'));
}

piv::Bytes parse_hex_bytes(std::string_view hex)
{
    require(hex.size() % 2 == 0, "Hexadecimal value must have even length");
    piv::Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto high = parse_hex_nibble(hex[2 * i]);
        const auto low = parse_hex_nibble(hex[2 * i + 1]);
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return out;
}

void validate_proof_shape(token::Kind kind, std::size_t signature_size, std::size_t card_auth_data_size)
{
    if (kind == token::Kind::piv_p256) {
        require(signature_size > 0, "Empty PIV signature");
        require(signature_size <= max_p256_der_signature_size, "Oversized PIV signature");
        require(card_auth_data_size == 0, "Unexpected card authentication data for PIV proof");
        return;
    }
    require(signature_size >= min_emv_signature_size, "Truncated EMV signature");
    require(signature_size <= max_emv_signature_size, "Oversized EMV signature");
    if (kind == token::Kind::emv_visa_fdda) {
        require(card_auth_data_size >= min_visa_card_auth_data_size, "Truncated Visa card authentication data");
        require(card_auth_data_size <= max_visa_card_auth_data_size, "Oversized Visa card authentication data");
        return;
    }
    require(card_auth_data_size == 0, "Unexpected card authentication data for Mastercard proof");
}

std::vector<token::EnrolledKey> single_piv_key(const piv::P256PublicKey& key)
{
    return std::vector<token::EnrolledKey>(1, token::EnrolledKey{token::Kind::piv_p256, key});
}

std::size_t parse_decimal_header(std::string_view text,
                                 const char* empty_message,
                                 const char* invalid_message,
                                 const char* trailing_message)
{
    require(!text.empty(), empty_message);
    std::size_t value = 0;
    const auto* begin = text.data();
    const auto* end = begin + text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    require(ec == std::errc{}, invalid_message);
    require(ptr == end, trailing_message);
    return value;
}

std::size_t parse_decimal_size(std::string_view text)
{
    return parse_decimal_header(text,
                                "Empty Content-Length header",
                                "Invalid Content-Length header",
                                "Trailing characters in Content-Length header");
}

std::string bytes_to_ascii(View raw)
{
    std::string out(raw.size(), '\0');
    for (std::size_t i = 0; i < raw.size(); ++i) {
        out[i] = static_cast<char>(raw[i]);
    }
    return out;
}

piv::Bytes ascii_to_bytes(std::string_view text, View suffix = {})
{
    piv::Bytes out(text.size() + suffix.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(text[i]);
    }
    for (std::size_t i = 0; i < suffix.size(); ++i) {
        out[text.size() + i] = suffix[i];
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
    constexpr std::string_view extra_tchars{"!#$%&'*+-.^_`|~"};
    if (ch >= '0' && ch <= '9') {
        return true;
    }
    if (ch >= 'A' && ch <= 'Z') {
        return true;
    }
    if (ch >= 'a' && ch <= 'z') {
        return true;
    }
    return extra_tchars.find(static_cast<char>(ch)) != std::string_view::npos;
}

bool is_valid_http_field_name(std::string_view name) noexcept
{
    for (unsigned char ch : name) {
        if (!is_http_tchar(ch)) {
            return false;
        }
    }
    return true;
}

ParsedHttp split_http_message(View raw, bool strict_field_names = false)
{
    require(!raw.empty(), "Empty HTTP message");
    require(raw.size() <= max_http_message_size, "Oversized HTTP message");
    const std::string text = bytes_to_ascii(raw);
    const std::string_view view(text);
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
        if (strict_field_names) {
            require(is_valid_http_field_name(raw_name), "Invalid HTTP header field name");
        }
        const auto name = detail::to_lower_ascii(raw_name);
        const auto value = std::string(detail::trim_ows(line.substr(colon + 1)));
        require(parsed.headers.emplace(name, value).second, "Duplicate HTTP header");
        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 2;
    }
    return parsed;
}

std::string_view require_header(const ParsedHttp& http, std::string_view name)
{
    const auto it = http.headers.find(std::string(name));
    require(it != http.headers.end(), "Missing required HTTP header");
    return it->second;
}

OpenSslPtr<X509, X509_free> read_cert_pem(std::string_view pem)
{
    require(!pem.empty(), "X.509 certificate PEM is empty");
    require(pem.size() <= max_pem_size, "X.509 certificate PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate certificate PEM reader");
    OpenSslPtr<X509, X509_free> cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    require(cert != nullptr, "Could not parse X.509 certificate PEM");
    return cert;
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> read_private_key_pem(std::string_view pem)
{
    require(!pem.empty(), "Private key PEM is empty");
    require(pem.size() <= max_pem_size, "Private key PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate private key PEM reader");
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, [](char*, int, int, void*) { return -1; }, nullptr),
        EVP_PKEY_free);
    require(key != nullptr, "Could not parse private key PEM");
    return key;
}

Fingerprint certificate_sha256(const X509* cert)
{
    Fingerprint digest{};
    unsigned int length = 0;
    require(X509_digest(cert, EVP_sha256(), digest.data(), &length) == 1, "Could not hash peer certificate");
    require(length == digest.size(), "Unexpected peer certificate digest length");
    return digest;
}

bool handshake_step(SSL* ssl, bool is_server)
{
    const int rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc == 1) {
        return true;
    }
    require(SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ,
            is_server ? "mTLS server handshake failed" : "mTLS client handshake failed");
    return false;
}

void pump_handshake(SSL* client_ssl, SSL* server_ssl)
{
    int done_sides = 0;
    while (done_sides < 2) {
        done_sides = static_cast<int>(handshake_step(client_ssl, false))
                   + static_cast<int>(handshake_step(server_ssl, true));
    }
    require(SSL_version(client_ssl) == TLS1_3_VERSION, "Client did not negotiate TLS 1.3");
    require(SSL_version(server_ssl) == TLS1_3_VERSION, "Server did not negotiate TLS 1.3");
}

piv::Bytes transfer_tls_message(SSL* writer, View outbound, SSL* reader, bool close_after_write)
{
    require(outbound.size() <= max_http_message_size, "Oversized outbound HTTP payload over mTLS");
    std::size_t written = 0;
    while (written < outbound.size()) {
        const int rc = SSL_write(writer, outbound.data() + written,
                                 static_cast<int>(outbound.size() - written));
        require(rc > 0, "mTLS write failed");
        written += static_cast<std::size_t>(rc);
    }
    if (close_after_write) {
        require(SSL_shutdown(writer) >= 0, "mTLS shutdown failed");
    }
    std::array<std::uint8_t, max_http_message_size> buffer{};
    std::size_t received = 0;
    std::array<std::uint8_t, 1024> chunk{};
    for (;;) {
        const int rd = SSL_read(reader, chunk.data(), static_cast<int>(chunk.size()));
        if (rd <= 0) {
            const int err = SSL_get_error(reader, rd);
            require(err == (close_after_write ? SSL_ERROR_ZERO_RETURN : SSL_ERROR_WANT_READ),
                    "mTLS read failed");
            return {buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(received)};
        }
        require(received + static_cast<std::size_t>(rd) <= buffer.size(),
                "Oversized HTTP payload over mTLS");
        std::copy_n(chunk.begin(), rd, buffer.begin() + static_cast<std::ptrdiff_t>(received));
        received += static_cast<std::size_t>(rd);
    }
}

ParsedHttp parse_ok_octet_response(View raw, bool strict_field_names = false)
{
    auto http = split_http_message(raw, strict_field_names);
    require(detail::parse_http_status_code(http.start_line) == 200, "Remote reader returned non-200 status");
    require(require_header(http, "content-type") == content_type, "Unexpected response Content-Type");
    require(!http.headers.contains("transfer-encoding"), "Response Transfer-Encoding is not permitted");
    return http;
}

std::string_view response_protocol(const ParsedHttp& http)
{
    const auto it = http.headers.find("x-pyloros-protocol");
    return it == http.headers.end() ? std::string_view{} : std::string_view{it->second};
}

void check_response_protocol(const ParsedHttp& http, ProtocolVersion version)
{
    if (version == ProtocolVersion::v3) {
        require(response_protocol(http) == protocol_version_v3, "Missing or invalid X-Pyloros-Protocol v3 header");
    } else if (version == ProtocolVersion::v4) {
        require(response_protocol(http) == protocol_version_v4, "Missing or invalid X-Pyloros-Protocol v4 header");
    } else if (version == ProtocolVersion::v5) {
        require(response_protocol(http) == protocol_version_v5, "Missing or invalid X-Pyloros-Protocol v5 header");
    } else if (version == ProtocolVersion::v6) {
        require(response_protocol(http) == protocol_version_v6, "Missing or invalid X-Pyloros-Protocol v6 header");
    } else {
        require(version == ProtocolVersion::v2, "Unknown protocol version");
    }
}

struct ValidatedChallengeHttp {
    ParsedHttp http;
    piv::Challenge challenge{};
};

ValidatedChallengeHttp parse_challenge_request_http(View raw,
                                                    std::string_view expected_host,
                                                    bool strict_field_names = false)
{
    auto http = split_http_message(raw, strict_field_names);
    require(http.start_line == "POST /v1/pyloros/challenge HTTP/1.1", "Unexpected HTTP request line");
    require(require_header(http, "host") == expected_host, "Mismatched Host header");
    require(require_header(http, "content-type") == content_type, "Unsupported Content-Type header");
    require(!http.headers.contains("transfer-encoding"), "Transfer-Encoding is not permitted");
    require(parse_decimal_size(require_header(http, "content-length")) == sizeof(piv::Challenge),
            "Unexpected Content-Length for challenge request");
    require(http.body.size() == sizeof(piv::Challenge), "Challenge body size mismatch");

    piv::Challenge challenge{};
    std::ranges::copy(http.body, challenge.begin());
    return ValidatedChallengeHttp{std::move(http), challenge};
}

piv::Bytes format_challenge_request_impl(std::string_view host_header,
                                         const piv::Challenge& challenge,
                                         std::string_view protocol_version,
                                         std::optional<TokenKindMask> allowed_token_kinds,
                                         View description = {})
{
    require(detail::is_clean_header_token(host_header), "Invalid Host header");
    std::string header = "POST ";
    header += challenge_path;
    header += " HTTP/1.1\r\nHost: ";
    header += host_header;
    header += "\r\n";
    header += protocol_version_header;
    header += ": ";
    header += protocol_version;
    if (allowed_token_kinds.has_value()) {
        header += "\r\n";
        header += token_kinds_header;
        header += ": ";
        header += format_token_kinds_header(*allowed_token_kinds);
    }
    if (!description.empty()) {
        header += "\r\n";
        header += operation_header;
        header += ": ";
        header += encode_hex(description);
    }
    header += "\r\nContent-Type: ";
    header += content_type;
    header += "\r\nContent-Length: 32\r\nConnection: close\r\n\r\n";

    return ascii_to_bytes(header, challenge);
}

operation::PamOperation parse_operation_header(std::string_view value)
{
    require(value.size() >= 16 && value.size() <= 468, "Invalid operation header length");
    require(value.find_first_not_of("0123456789abcdef") == std::string_view::npos,
            "Expected lowercase hexadecimal operation");
    return operation::decode(parse_hex_bytes(value));
}

void append_response_protocol(std::string& response, ProtocolVersion version)
{
    if (version == ProtocolVersion::v2) {
        return;
    }
    std::string_view wire_version{};
    if (version == ProtocolVersion::v3) {
        wire_version = protocol_version_v3;
    } else if (version == ProtocolVersion::v4) {
        wire_version = protocol_version_v4;
    } else if (version == ProtocolVersion::v5) {
        wire_version = protocol_version_v5;
    } else {
        require(version == ProtocolVersion::v6, "Unknown protocol version");
        wire_version = protocol_version_v6;
    }
    response += protocol_version_header;
    response += ": ";
    response += wire_version;
    response += "\r\n";
}

} // namespace

token::Proof parse_proof_response(View raw, ProtocolVersion version)
{
    const auto http = parse_ok_octet_response(raw, version != ProtocolVersion::v2);
    check_response_protocol(http, version);
    const auto kind = token::parse_kind(require_header(http, "x-pyloros-token-kind"));
    piv::Bytes card_auth_data;
    const auto auth_it = http.headers.find("x-pyloros-card-auth-data");
    if (kind == token::Kind::emv_visa_fdda) {
        require(auth_it != http.headers.end(), "Missing Visa card authentication data header");
        card_auth_data = parse_hex_bytes(auth_it->second);
    } else {
        require(auth_it == http.headers.end(), "Unexpected card authentication data header");
    }
    const auto declared_length = parse_decimal_size(require_header(http, "content-length"));
    validate_proof_shape(kind, declared_length, card_auth_data.size());
    require(http.body.size() == declared_length, "Response body length mismatch");

    token::Proof proof;
    proof.kind = kind;
    proof.signature.assign(http.body.begin(), http.body.end());
    proof.card_authentication_data = std::move(card_auth_data);
    return proof;
}

std::chrono::milliseconds parse_processing_response(View raw, ProtocolVersion version)
{
    const auto http = split_http_message(raw, version != ProtocolVersion::v2);
    require(detail::parse_http_status_code(http.start_line) == 102,
            "Unexpected HTTP informational status");
    check_response_protocol(http, version);
    require(!http.headers.contains("transfer-encoding"),
            "Informational Transfer-Encoding is not permitted");
    require(!http.headers.contains("content-length"),
            "Informational Content-Length is not permitted");
    require(http.body.empty(), "Unexpected body in HTTP 102 response");
    require(require_header(http, "x-pyloros-reserved") == "1",
            "Missing or invalid reservation confirmation header");
    const auto remaining_ms = parse_decimal_header(
        require_header(http, "x-pyloros-remaining-ms"),
        "Empty X-Pyloros-Remaining-Ms header",
        "Invalid X-Pyloros-Remaining-Ms header",
        "Trailing characters in X-Pyloros-Remaining-Ms header");
    require(remaining_ms <= static_cast<std::size_t>(max_processing_remaining.count()),
            "Processing remaining time exceeds limit");
    return std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(remaining_ms));
}

namespace detail {

std::string to_lower_ascii(std::string_view input)
{
    std::string out(input);
    for (char& ch : out) {
        ch = ascii_lower(ch);
    }
    return out;
}

std::string_view trim_ows(std::string_view value) noexcept
{
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
        value.remove_prefix(1);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
        value.remove_suffix(1);
    }
    return value;
}

bool is_clean_header_token(std::string_view value) noexcept
{
    if (value.empty()) {
        return false;
    }
    for (unsigned char ch : value) {
        if (ch <= 0x20 || ch >= 0x7f) {
            return false;
        }
    }
    return true;
}

bool is_ascii_digit(char ch) noexcept
{
    return ch >= '0' && ch <= '9';
}

int parse_http_status_code(std::string_view status_line)
{
    require(status_line.starts_with("HTTP/1.1 "), "Unexpected HTTP response version");
    const auto rest = status_line.substr(9);
    require(rest.size() >= 3, "Truncated HTTP status code");
    require(is_ascii_digit(rest[0]) && is_ascii_digit(rest[1]) && is_ascii_digit(rest[2]),
            "Invalid HTTP status code");
    require(rest.size() == 3 || rest[3] == ' ', "Invalid HTTP status delimiter");
    return (rest[0] - '0') * 100 + (rest[1] - '0') * 10 + (rest[2] - '0');
}

SslCtxPtr create_mtls_context(const TlsCredentials& creds, bool is_server)
{
    const SSL_METHOD* method = is_server ? TLS_server_method() : TLS_client_method();
    SslCtxPtr ctx(SSL_CTX_new(method), &SSL_CTX_free);
    require(ctx != nullptr, "Could not allocate OpenSSL TLS context");

    require(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "Could not set TLS 1.3 minimum");
    require(SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) == 1, "Could not set TLS 1.3 maximum");
    SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
    require(SSL_CTX_set_num_tickets(ctx.get(), 0) == 1, "Could not disable TLS 1.3 session tickets");
    SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
    require(SSL_CTX_set_max_early_data(ctx.get(), 0) == 1, "Could not disable TLS 1.3 early data");

    const int verify_mode = is_server ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT) : SSL_VERIFY_PEER;
    SSL_CTX_set_verify(ctx.get(), verify_mode, nullptr);
    const int purpose = is_server ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER;
    require(SSL_CTX_set_purpose(ctx.get(), purpose) == 1, "Could not set X.509 verification purpose");

    const auto ca_cert = read_cert_pem(creds.ca_pem);
    OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
    require(store != nullptr, "Could not allocate private X.509 trust store");
    require(X509_STORE_add_cert(store.get(), ca_cert.get()) == 1, "Could not add private trust anchor");
    SSL_CTX_set_cert_store(ctx.get(), store.release());

    const auto host_cert = read_cert_pem(creds.cert_pem);
    const auto host_key = read_private_key_pem(creds.key_pem);
    require(SSL_CTX_use_certificate(ctx.get(), host_cert.get()) == 1, "Could not load host certificate");
    require(SSL_CTX_use_PrivateKey(ctx.get(), host_key.get()) == 1, "Could not load host private key");
    require(SSL_CTX_check_private_key(ctx.get()) == 1, "Host certificate and private key mismatch");
    return ctx;
}

void configure_client_hostname_check(SSL* client_ssl, std::string_view server_dns_name)
{
    const std::string sni(server_dns_name);
    require(SSL_set_tlsext_host_name(client_ssl, sni.c_str()) == 1, "Could not set TLS SNI");
    X509_VERIFY_PARAM* verify_param = SSL_get0_param(client_ssl);
    require(verify_param != nullptr, "Could not access OpenSSL verification parameters");
    X509_VERIFY_PARAM_set_hostflags(
        verify_param,
        X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    require(X509_VERIFY_PARAM_set1_host(verify_param, sni.c_str(), sni.size()) == 1,
            "Could not configure DNS SAN hostname check");
#else
    require(SSL_set1_host(client_ssl, sni.c_str()) == 1,
            "Could not configure DNS SAN hostname check");
#endif
}

Fingerprint peer_certificate_sha256(SSL* server_ssl)
{
    OpenSslPtr<X509, X509_free> peer_cert(SSL_get1_peer_certificate(server_ssl), X509_free);
    require(peer_cert != nullptr, "Missing authenticated client certificate");
    return certificate_sha256(peer_cert.get());
}

} // namespace detail

void cleanse_credentials(TlsCredentials& creds) noexcept
{
    if (!creds.key_pem.empty()) {
        OPENSSL_cleanse(creds.key_pem.data(), creds.key_pem.size());
        creds.key_pem.clear();
    }
}

void validate_tls_credentials(const TlsCredentials& creds)
{
    static_cast<void>(read_cert_pem(creds.ca_pem));
    const auto host_cert = read_cert_pem(creds.cert_pem);
    const auto host_key = read_private_key_pem(creds.key_pem);
    require(X509_check_private_key(host_cert.get(), host_key.get()) == 1,
            "Host certificate and private key mismatch");
}

Fingerprint certificate_sha256_pem(std::string_view cert_pem)
{
    const auto cert = read_cert_pem(cert_pem);
    return certificate_sha256(cert.get());
}

std::chrono::sys_seconds certificate_not_after(std::string_view cert_pem)
{
    const auto cert = read_cert_pem(cert_pem);
    const OpenSslPtr<ASN1_TIME, ASN1_TIME_free> epoch(ASN1_TIME_set(nullptr, 0), ASN1_TIME_free);
    require(epoch != nullptr, "Could not allocate the reference time for a certificate");
    int days = 0;
    int seconds = 0;
    require(ASN1_TIME_diff(&days, &seconds, epoch.get(), X509_get0_notAfter(cert.get())) == 1,
            "Could not read the expiry of a certificate");
    return std::chrono::sys_seconds(std::chrono::days(days) + std::chrono::seconds(seconds));
}

std::string fingerprint_hex(const Fingerprint& fingerprint)
{
    return encode_hex(fingerprint);
}

Fingerprint parse_fingerprint_hex(std::string_view hex)
{
    require(hex.size() == fingerprint_hex_size, "Fingerprint hex must be 64 characters");
    const auto decoded = parse_hex_bytes(hex);
    Fingerprint out{};
    std::ranges::copy(decoded, out.begin());
    return out;
}

TokenKindMask token_kind_bit(token::Kind kind) noexcept
{
    switch (kind) {
    case token::Kind::piv_p256:
        return token_kind_mask_piv_p256;
    case token::Kind::emv_mastercard_cda:
        return token_kind_mask_emv_mastercard_cda;
    case token::Kind::emv_visa_fdda:
        return token_kind_mask_emv_visa_fdda;
    }
    return 0U;
}

std::string format_token_kinds_header(TokenKindMask mask)
{
    require(mask != 0U, "Token kind mask must not be empty");
    require((mask & ~token_kind_mask_all) == 0U, "Token kind mask contains unknown profile bits");
    static constexpr std::array<std::string_view, 8> canonical_headers{{
        "",
        "piv-p256",
        "emv-mastercard-cda",
        "piv-p256,emv-mastercard-cda",
        "emv-visa-fdda",
        "piv-p256,emv-visa-fdda",
        "emv-mastercard-cda,emv-visa-fdda",
        "piv-p256,emv-mastercard-cda,emv-visa-fdda",
    }};
    return std::string(canonical_headers[mask]);
}

TokenKindMask parse_token_kinds_header(std::string_view value)
{
    require(!value.empty(), "Empty X-Pyloros-Token-Kinds header");
    TokenKindMask mask = 0U;
    TokenKindMask max_bit = 0U;
    std::size_t pos = 0;
    for (;;) {
        const auto comma = value.find(',', pos);
        const auto entry = comma == std::string_view::npos
            ? value.substr(pos)
            : value.substr(pos, comma - pos);
        require(!entry.empty(), "Empty entry in X-Pyloros-Token-Kinds header");
        const auto bit = token_kind_bit(token::parse_kind(entry));
        require((mask & bit) == 0U, "Duplicate entry in X-Pyloros-Token-Kinds header");
        require(bit > max_bit, "Out-of-order entry in X-Pyloros-Token-Kinds header");
        mask |= bit;
        max_bit = bit;
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }
    return mask;
}

TokenKindMask intersect_token_kinds(TokenKindMask proxy_policy,
                                    std::optional<TokenKindMask> requested) noexcept
{
    const TokenKindMask bounded_policy = proxy_policy & token_kind_mask_all;
    if (!requested.has_value()) {
        return bounded_policy;
    }
    return bounded_policy & *requested;
}

piv::Bytes format_challenge_request(std::string_view host_header, const piv::Challenge& challenge)
{
    return format_challenge_request_impl(host_header, challenge, protocol_version_v2, std::nullopt);
}

piv::Challenge parse_challenge_request(View raw, std::string_view expected_host)
{
    const auto validated = parse_challenge_request_http(raw, expected_host);
    const auto& headers = validated.http.headers;
    const auto proto = headers.find("x-pyloros-protocol");
    // This legacy interface cannot tell its caller to bind the nonce.
    require(proto == headers.end() || proto->second != protocol_version_v4, "Expected unbound challenge");
    require(!headers.contains("x-pyloros-operation"), "Unexpected operation header");
    return validated.challenge;
}

piv::Bytes format_challenge_request_v3(std::string_view host_header,
                                       const piv::Challenge& challenge,
                                       TokenKindMask allowed_token_kinds)
{
    return format_challenge_request_impl(host_header, challenge, protocol_version_v3, allowed_token_kinds);
}

BoundChallengeRequest format_challenge_request_v4(std::string_view host_header,
                                                  const piv::Challenge& nonce,
                                                  TokenKindMask allowed_token_kinds,
                                                  const operation::PamOperation& fields)
{
    const auto description = operation::encode(fields);
    return {format_challenge_request_impl(host_header, nonce, protocol_version_v4, allowed_token_kinds, description),
            operation::digest(description)};
}

piv::Bytes format_probe_request(std::string_view host_header)
{
    return format_challenge_request_impl(host_header, {}, protocol_version_probe, std::nullopt);
}

VersionedChallengeRequest parse_versioned_challenge_request(View raw, std::string_view expected_host)
{
    try {
        const auto validated = parse_challenge_request_http(raw, expected_host, true);
        const auto& headers = validated.http.headers;
        const auto proto = headers.find("x-pyloros-protocol");
        const bool has_operation = headers.contains("x-pyloros-operation");
        if (proto == headers.end()) {
            require(!has_operation, "Missing protocol for operation");
            return {RequestParseStatus::upgrade_required, ProtocolVersion::v2, {}, std::nullopt};
        }
        if (proto->second == protocol_version_v2) {
            require(!has_operation, "Unexpected operation header");
            require(!headers.contains("x-pyloros-token-kinds"), "Unexpected token kinds header");
            return {RequestParseStatus::ok, ProtocolVersion::v2, validated.challenge, std::nullopt};
        }
        if (proto->second == protocol_version_v3 || proto->second == protocol_version_v4) {
            const auto requested = parse_token_kinds_header(require_header(validated.http, "x-pyloros-token-kinds"));
            if (proto->second == protocol_version_v4) {
                const auto description = require_header(validated.http, "x-pyloros-operation");
                return {RequestParseStatus::ok, ProtocolVersion::v4, validated.challenge, requested,
                        parse_operation_header(description)};
            }
            require(!has_operation, "Unexpected operation header");
            return {RequestParseStatus::ok, ProtocolVersion::v3, validated.challenge, requested};
        }
        if (proto->second == protocol_version_v5) {
            return {RequestParseStatus::upgrade_required, ProtocolVersion::v5, {}, std::nullopt};
        }
        if (proto->second == protocol_version_v6) {
            return {RequestParseStatus::upgrade_required, ProtocolVersion::v6, {}, std::nullopt};
        }
        return {RequestParseStatus::upgrade_required, ProtocolVersion::v2, {}, std::nullopt};
    } catch (const std::runtime_error&) {
        return {};
    }
}

piv::Bytes format_challenge_response(View der_signature)
{
    require(!der_signature.empty(), "Empty signature for HTTP response");
    require(der_signature.size() <= max_p256_der_signature_size, "Oversized signature for HTTP response");
    std::string header = "HTTP/1.1 200 OK\r\nContent-Type: ";
    header += content_type;
    header += "\r\nContent-Length: ";
    header += std::to_string(der_signature.size());
    header += "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";

    return ascii_to_bytes(header, der_signature);
}

piv::Bytes format_proof_response(const token::Proof& proof, ProtocolVersion version)
{
    validate_proof_shape(proof.kind, proof.signature.size(), proof.card_authentication_data.size());
    std::string header = "HTTP/1.1 200 OK\r\n";
    append_response_protocol(header, version);
    header += "Content-Type: ";
    header += content_type;
    header += "\r\n";
    header += token_kind_header;
    header += ": ";
    header += token::kind_name(proof.kind);
    if (proof.kind == token::Kind::emv_visa_fdda) {
        header += "\r\n";
        header += card_auth_data_header;
        header += ": ";
        header += encode_hex(proof.card_authentication_data);
    }
    header += "\r\nContent-Length: ";
    header += std::to_string(proof.signature.size());
    header += "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";

    return ascii_to_bytes(header, proof.signature);
}

piv::Bytes format_processing_response(std::chrono::milliseconds remaining, ProtocolVersion version)
{
    require(remaining.count() >= 0, "Processing remaining time must be non-negative");
    require(remaining <= max_processing_remaining, "Processing remaining time exceeds limit");
    std::string response = "HTTP/1.1 102 Processing\r\n";
    append_response_protocol(response, version);
    response += reserved_header;
    response += ": 1\r\n";
    response += remaining_ms_header;
    response += ": ";
    response += std::to_string(remaining.count());
    response += "\r\n\r\n";

    return ascii_to_bytes(response);
}

piv::Bytes format_error_response(int status_code, std::string_view reason, ProtocolVersion version)
{
    require(status_code >= 400, "HTTP error status code must be >= 400");
    require(status_code <= 599, "HTTP error status code must be <= 599");
    require(is_clean_reason_phrase(reason), "Invalid HTTP error reason phrase");
    std::string response = "HTTP/1.1 ";
    response += std::to_string(status_code);
    response += ' ';
    response += reason;
    response += "\r\n";
    append_response_protocol(response, version);
    response += "Content-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";

    return ascii_to_bytes(response);
}

piv::Bytes format_proof_response(const token::Proof& proof)
{
    return format_proof_response(proof, ProtocolVersion::v2);
}

piv::Bytes format_proof_response_v3(const token::Proof& proof)
{
    return format_proof_response(proof, ProtocolVersion::v3);
}

piv::Bytes format_processing_response(std::chrono::milliseconds remaining)
{
    return format_processing_response(remaining, ProtocolVersion::v2);
}

piv::Bytes format_processing_response_v3(std::chrono::milliseconds remaining)
{
    return format_processing_response(remaining, ProtocolVersion::v3);
}

piv::Bytes format_error_response(int status_code, std::string_view reason)
{
    return format_error_response(status_code, reason, ProtocolVersion::v2);
}

piv::Bytes format_error_response_v3(int status_code, std::string_view reason)
{
    return format_error_response(status_code, reason, ProtocolVersion::v3);
}

piv::Bytes format_profile_denied_response()
{
    return format_error_response_v3(http_status_profile_denied, "Unprocessable Content");
}

piv::Bytes parse_challenge_response(View raw)
{
    const auto http = parse_ok_octet_response(raw);
    const auto declared_length = parse_decimal_size(require_header(http, "content-length"));
    require(declared_length > 0, "Empty response signature length");
    require(declared_length <= max_p256_der_signature_size, "Oversized response signature length");
    require(http.body.size() == declared_length, "Response body length mismatch");
    return {http.body.begin(), http.body.end()};
}

token::Proof parse_proof_response(View raw)
{
    return parse_proof_response(raw, ProtocolVersion::v2);
}

token::Proof parse_proof_response_v3(View raw)
{
    return parse_proof_response(raw, ProtocolVersion::v3);
}

std::chrono::milliseconds parse_processing_response(View raw)
{
    return parse_processing_response(raw, ProtocolVersion::v2);
}

std::chrono::milliseconds parse_processing_response_v3(View raw)
{
    return parse_processing_response(raw, ProtocolVersion::v3);
}

ParsedErrorResponse parse_error_response(View raw)
{
    const auto http = split_http_message(raw, true);
    const int status = detail::parse_http_status_code(http.start_line);
    require(status >= 400, "Unexpected non-error HTTP status code");
    require(status <= 599, "Unexpected out-of-range HTTP status code");
    require(!http.headers.contains("transfer-encoding"), "Response Transfer-Encoding is not permitted");
    if (const auto cl_it = http.headers.find("content-length"); cl_it != http.headers.end()) {
        require(parse_decimal_size(cl_it->second) == http.body.size(), "Response body length mismatch");
    } else {
        require(http.body.empty(), "Unexpected response body without Content-Length");
    }
    const auto version = response_protocol(http);
    return ParsedErrorResponse{
        status,
        version == protocol_version_v3,
        version == protocol_version_v4,
        version == protocol_version_v5,
        version == protocol_version_v6,
    };
}

bool is_v3_profile_denied_response(const ParsedErrorResponse& response) noexcept
{
    return response.status_code == http_status_profile_denied && response.protocol_v3_confirmed;
}

namespace {

template<typename EntryList>
std::size_t find_entry_constant_time(const EntryList& entries, const Fingerprint& fingerprint) noexcept
{
    std::size_t found = entries.size();
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (CRYPTO_memcmp(entries[i].fingerprint.data(), fingerprint.data(), fingerprint.size()) == 0) {
            found = i;
        }
    }
    return found;
}

template<typename EntryList>
void upsert_entry(EntryList& entries,
                  const Fingerprint& fingerprint,
                  std::string host_name,
                  bool allow_windows_hello,
                  bool allow_unstated_operation)
{
    const auto index = find_entry_constant_time(entries, fingerprint);
    if (index < entries.size()) {
        entries[index].host_name = std::move(host_name);
        entries[index].allow_windows_hello = allow_windows_hello;
        entries[index].allow_unstated_operation = allow_unstated_operation;
        return;
    }
    entries.push_back({fingerprint, std::move(host_name), allow_windows_hello, allow_unstated_operation});
}

template<typename EntryList>
bool erase_entry(EntryList& entries, const Fingerprint& fingerprint)
{
    const auto index = find_entry_constant_time(entries, fingerprint);
    if (index == entries.size()) {
        return false;
    }
    entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(index));
    return true;
}

} // namespace

void ClientAllowlist::enroll(const Fingerprint& fingerprint,
                             std::string host_name,
                             bool allow_windows_hello,
                             bool allow_unstated_operation)
{
    require(!host_name.empty(), "Client host name must not be empty");
    std::scoped_lock lock(mutex_);
    upsert_entry(entries_, fingerprint, std::move(host_name),
                 allow_windows_hello, allow_unstated_operation);
}

bool ClientAllowlist::revoke(const Fingerprint& fingerprint)
{
    std::scoped_lock lock(mutex_);
    return erase_entry(entries_, fingerprint);
}

bool ClientAllowlist::rotate(const Fingerprint& old_fingerprint,
                             const Fingerprint& new_fingerprint,
                             std::string host_name)
{
    require(!host_name.empty(), "Client host name must not be empty");
    std::scoped_lock lock(mutex_);
    const auto old_index = find_entry_constant_time(entries_, old_fingerprint);
    const bool allow_hello = old_index < entries_.size() && entries_[old_index].allow_windows_hello;
    const bool allow_unstated =
        old_index < entries_.size() && entries_[old_index].allow_unstated_operation;
    const bool removed = erase_entry(entries_, old_fingerprint);
    upsert_entry(entries_, new_fingerprint, std::move(host_name), allow_hello, allow_unstated);
    return removed;
}

std::optional<std::string> ClientAllowlist::lookup(const Fingerprint& fingerprint) const
{
    std::scoped_lock lock(mutex_);
    const auto index = find_entry_constant_time(entries_, fingerprint);
    if (index < entries_.size()) {
        return entries_[index].host_name;
    }
    return std::nullopt;
}

bool ClientAllowlist::allows_windows_hello(const Fingerprint& fingerprint) const
{
    std::scoped_lock lock(mutex_);
    const auto index = find_entry_constant_time(entries_, fingerprint);
    return index < entries_.size() && entries_[index].allow_windows_hello;
}

bool ClientAllowlist::allows_unstated_operation(const Fingerprint& fingerprint) const
{
    std::scoped_lock lock(mutex_);
    const auto index = find_entry_constant_time(entries_, fingerprint);
    return index < entries_.size() && entries_[index].allow_unstated_operation;
}

PendingAttempt::PendingAttempt(std::string expected_server_dns,
                               std::string target_account,
                               const piv::P256PublicKey& enrolled_public_key,
                               const piv::Challenge& challenge,
                               std::chrono::steady_clock::duration lifetime)
    : PendingAttempt(std::move(expected_server_dns), std::move(target_account), single_piv_key(enrolled_public_key), challenge, lifetime)
{
}

PendingAttempt::PendingAttempt(std::string expected_server_dns,
                               std::string target_account,
                               const piv::P256PublicKey& enrolled_public_key,
                               const piv::Challenge& challenge,
                               std::chrono::steady_clock::duration lifetime,
                               Clock clock)
    : PendingAttempt(std::move(expected_server_dns), std::move(target_account), single_piv_key(enrolled_public_key), challenge, lifetime, std::move(clock))
{
}

PendingAttempt::PendingAttempt(std::string expected_server_dns,
                               std::string target_account,
                               std::vector<token::EnrolledKey> enrolled_keys,
                               const token::Challenge& challenge,
                               std::chrono::steady_clock::duration lifetime)
    : PendingAttempt(std::move(expected_server_dns), std::move(target_account), std::move(enrolled_keys), challenge, lifetime, [] { return std::chrono::steady_clock::now(); })
{
}

PendingAttempt::PendingAttempt(std::string expected_server_dns,
                               std::string target_account,
                               std::vector<token::EnrolledKey> enrolled_keys,
                               const token::Challenge& challenge,
                               std::chrono::steady_clock::duration lifetime,
                               Clock clock)
    : expected_server_dns_(std::move(expected_server_dns)),
      target_account_(std::move(target_account)),
      enrolled_keys_(std::move(enrolled_keys)),
      challenge_(challenge),
      clock_(std::move(clock))
{
    require(detail::is_clean_header_token(expected_server_dns_), "Invalid expected server DNS name");
    require(!target_account_.empty(), "Target account must not be empty");
    require(!enrolled_keys_.empty(), "At least one enrolled key is required");
    require(enrolled_keys_.size() <= max_enrolled_keys, "Too many enrolled keys");
    require(static_cast<bool>(clock_), "Clock must be provided");
    require(lifetime > std::chrono::steady_clock::duration::zero(), "Attempt lifetime must be positive");
    for (const auto& key : enrolled_keys_) {
        static_cast<void>(token::write_public_key_pem(key));
    }
    deadline_ = clock_() + lifetime;
}

const std::string& PendingAttempt::expected_server_dns() const noexcept
{
    return expected_server_dns_;
}

const std::string& PendingAttempt::target_account() const noexcept
{
    return target_account_;
}

const piv::Challenge& PendingAttempt::challenge() const noexcept
{
    return challenge_;
}

std::chrono::steady_clock::time_point PendingAttempt::deadline() const noexcept
{
    return deadline_;
}

void PendingAttempt::abort() noexcept
{
    std::scoped_lock lock(mutex_);
    consumed_ = true;
}

bool PendingAttempt::verify(View der_signature, std::string_view verified_server_dns)
{
    token::Proof proof;
    proof.kind = token::Kind::piv_p256;
    proof.signature.assign(der_signature.begin(), der_signature.end());
    return verify(proof, verified_server_dns);
}

bool PendingAttempt::verify(const token::Proof& proof, std::string_view verified_server_dns,
                            std::optional<operation::Digest> binding)
{
    std::scoped_lock lock(mutex_);
    if (consumed_) {
        return false;
    }
    consumed_ = true;
    if (verified_server_dns != expected_server_dns_) {
        return false;
    }
    if (clock_() >= deadline_) {
        return false;
    }
    const auto signed_challenge = binding ? operation::bind_challenge(challenge_, *binding) : challenge_;
    if (!token::verify_any_key(enrolled_keys_, signed_challenge, proof)) {
        return false;
    }
    return clock_() < deadline_;
}

ExchangeResult exchange_proof_over_mtls_pair(const TlsCredentials& client_credentials,
                                             const TlsCredentials& server_credentials,
                                             std::string_view server_dns_name,
                                             std::string_view host_header,
                                             const ClientAllowlist& allowlist,
                                             const ProofSigner& signer,
                                             PendingAttempt& attempt)
{
    require(detail::is_clean_header_token(server_dns_name), "Invalid server DNS name");
    require(static_cast<bool>(signer), "Signer callback must be provided");

    const auto client_ctx = detail::create_mtls_context(client_credentials, false);
    const auto server_ctx = detail::create_mtls_context(server_credentials, true);

    OpenSslPtr<SSL, SSL_free> client_ssl(SSL_new(client_ctx.get()), SSL_free);
    OpenSslPtr<SSL, SSL_free> server_ssl(SSL_new(server_ctx.get()), SSL_free);
    require(client_ssl != nullptr, "Could not allocate OpenSSL client SSL session");
    require(server_ssl != nullptr, "Could not allocate OpenSSL server SSL session");

    detail::configure_client_hostname_check(client_ssl.get(), server_dns_name);

    BIO* client_bio = nullptr;
    BIO* server_bio = nullptr;
    require(BIO_new_bio_pair(&client_bio, bio_pair_buffer_size, &server_bio, bio_pair_buffer_size) == 1,
            "Could not allocate OpenSSL BIO pair");
    SSL_set_bio(client_ssl.get(), client_bio, client_bio);
    SSL_set_bio(server_ssl.get(), server_bio, server_bio);

    pump_handshake(client_ssl.get(), server_ssl.get());

    const auto request_bytes = format_challenge_request(host_header, attempt.challenge());
    const auto server_request = transfer_tls_message(client_ssl.get(), request_bytes, server_ssl.get(), false);

    const auto client_fp = detail::peer_certificate_sha256(server_ssl.get());
    ExchangeResult result;
    piv::Bytes server_response;
    if (const auto authorized_host = allowlist.lookup(client_fp); !authorized_host.has_value()) {
        result.http_status = 403;
        server_response = format_error_response(403, "Forbidden");
    } else {
        result.authorized_client_host = *authorized_host;
        const auto challenge = parse_challenge_request(server_request, host_header);
        const auto proof = signer(challenge);
        result.http_status = 200;
        server_response = format_proof_response(proof);
    }

    const auto client_response = transfer_tls_message(server_ssl.get(), server_response, client_ssl.get(), true);

    if (result.http_status != 200) {
        attempt.abort();
        result.verified = false;
        return result;
    }

    const auto proof = parse_proof_response(client_response);
    result.token_kind = proof.kind;
    result.verified = attempt.verify(proof, server_dns_name);
    return result;
}

ExchangeResult exchange_over_mtls_pair(const TlsCredentials& client_credentials,
                                       const TlsCredentials& server_credentials,
                                       std::string_view server_dns_name,
                                       std::string_view host_header,
                                       const ClientAllowlist& allowlist,
                                       const Signer& signer,
                                       PendingAttempt& attempt)
{
    require(static_cast<bool>(signer), "Signer callback must be provided");
    const ProofSigner proof_signer = [&](const token::Challenge& challenge) {
        token::Proof proof;
        proof.kind = token::Kind::piv_p256;
        proof.signature = signer(challenge);
        return proof;
    };
    return exchange_proof_over_mtls_pair(client_credentials, server_credentials, server_dns_name,
                                         host_header, allowlist, proof_signer, attempt);
}

} // namespace pyloros::remote_reader
