#pragma once

#include "pyloros/remote_reader.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace pyloros::pki {

inline constexpr std::uint32_t min_validity_days = 1;
inline constexpr std::uint32_t max_validity_days = 3650;
inline constexpr std::uint32_t default_ca_validity_days = 3650;
inline constexpr std::uint32_t default_leaf_validity_days = 365;
inline constexpr std::string_view default_ca_common_name{"Pyloros Private CA"};

struct KeyPairPem {
    std::string cert_pem;
    std::string key_pem;
    remote_reader::Fingerprint fingerprint{};
};

// Generate a self-signed EC P-256 private root CA certificate (CA:TRUE, pathlen:0).
[[nodiscard]] KeyPairPem generate_ca(std::string_view common_name = default_ca_common_name,
                                     std::uint32_t validity_days = default_ca_validity_days);

// Issue an EC P-256 serverAuth leaf certificate with an exact RFC 9525 DNS SAN (no wildcards).
[[nodiscard]] KeyPairPem issue_server_certificate(std::string_view ca_cert_pem,
                                                  std::string_view ca_key_pem,
                                                  std::string_view dns_name,
                                                  std::uint32_t validity_days = default_leaf_validity_days);

// Issue an EC P-256 clientAuth leaf certificate suitable for allow_client fingerprint enrollment.
[[nodiscard]] KeyPairPem issue_client_certificate(std::string_view ca_cert_pem,
                                                  std::string_view ca_key_pem,
                                                  std::string_view host_name,
                                                  std::uint32_t validity_days = default_leaf_validity_days);

} // namespace pyloros::pki
