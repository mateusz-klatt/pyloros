#pragma once

#include "pyloros/remote_reader.hpp"

#include <openssl/ssl.h>

#include <memory>
#include <string>
#include <string_view>

namespace pyloros::remote_reader::detail {

using SslCtxPtr = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;

std::string to_lower_ascii(std::string_view input);
std::string_view trim_ows(std::string_view value) noexcept;
bool is_clean_header_token(std::string_view value) noexcept;
int parse_http_status_code(std::string_view status_line);
bool has_protocol_v2_header(std::span<const std::uint8_t> raw);

SslCtxPtr create_mtls_context(const TlsCredentials& creds, bool is_server);
void configure_client_hostname_check(SSL* client_ssl, std::string_view server_dns_name);
Fingerprint peer_certificate_sha256(SSL* server_ssl);

} // namespace pyloros::remote_reader::detail
