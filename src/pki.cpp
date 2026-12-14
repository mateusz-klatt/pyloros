#include "pyloros/pki.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace pyloros::pki {
namespace {

constexpr std::size_t max_common_name_length = 64;
constexpr std::size_t max_dns_name_length = 253;
constexpr std::size_t max_dns_label_length = 63;
constexpr long clock_skew_grace_seconds = -300;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool is_ascii_alnum(unsigned char ch) noexcept
{
    const bool digit = ch >= '0' && ch <= '9';
    const bool upper = ch >= 'A' && ch <= 'Z';
    const bool lower = ch >= 'a' && ch <= 'z';
    return digit || upper || lower;
}

bool is_valid_common_name(std::string_view text) noexcept
{
    if (text.empty() || text.size() > max_common_name_length) {
        return false;
    }
    for (unsigned char ch : text) {
        if (ch < 0x20 || ch >= 0x7f) {
            return false;
        }
    }
    return true;
}

bool is_valid_host_token(std::string_view text) noexcept
{
    if (text.empty() || text.size() > max_common_name_length) {
        return false;
    }
    for (unsigned char ch : text) {
        if (!is_ascii_alnum(ch) && ch != '-' && ch != '_' && ch != '.') {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_label(std::string_view label) noexcept
{
    if (label.empty() || label.size() > max_dns_label_length) {
        return false;
    }
    if (label.front() == '-' || label.back() == '-') {
        return false;
    }
    for (unsigned char ch : label) {
        if (!is_ascii_alnum(ch) && ch != '-') {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_name(std::string_view name) noexcept
{
    if (name.empty() || name.size() > max_dns_name_length) {
        return false;
    }
    std::size_t start = 0;
    for (;;) {
        const auto dot = name.find('.', start);
        const auto label = (dot == std::string_view::npos) ? name.substr(start) : name.substr(start, dot - start);
        if (!is_valid_dns_label(label)) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return true;
        }
        start = dot + 1;
    }
}

void validate_validity_days(std::uint32_t validity_days)
{
    require(validity_days >= min_validity_days, "Certificate validity must be at least 1 day");
    require(validity_days <= max_validity_days, "Certificate validity must not exceed 3650 days");
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> generate_p256_key()
{
    EVP_PKEY* raw = EVP_EC_gen("prime256v1");
    require(raw != nullptr, "Could not generate EC P-256 private key");
    return OpenSslPtr<EVP_PKEY, EVP_PKEY_free>(raw, EVP_PKEY_free);
}

OpenSslPtr<X509, X509_free> read_cert_pem(std::string_view pem)
{
    require(!pem.empty(), "CA certificate PEM is empty");
    require(pem.size() <= remote_reader::max_pem_size, "CA certificate PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate CA certificate reader");
    OpenSslPtr<X509, X509_free> cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
    require(cert != nullptr, "Could not parse CA certificate PEM");
    return cert;
}

int reject_encrypted_pem(char*, int, int, void*) noexcept
{
    return -1;
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> read_private_key_pem(std::string_view pem)
{
    require(!pem.empty(), "CA private key PEM is empty");
    require(pem.size() <= remote_reader::max_pem_size, "CA private key PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate CA private key reader");
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, &reject_encrypted_pem, nullptr), EVP_PKEY_free);
    require(key != nullptr, "Could not parse CA private key PEM");
    return key;
}

std::string write_cert_pem(X509* cert)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    require(bio != nullptr, "Could not allocate certificate PEM buffer");
    require(PEM_write_bio_X509(bio.get(), cert) == 1, "Could not serialize X.509 certificate PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    require(size > 0, "Serialized X.509 certificate PEM is empty");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_private_key_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    require(bio != nullptr, "Could not allocate private key PEM buffer");
    require(PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "Could not serialize private key PEM");
    char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    require(size > 0, "Serialized private key PEM is empty");
    std::string pem(data, static_cast<std::size_t>(size));
    OPENSSL_cleanse(data, static_cast<std::size_t>(size));
    return pem;
}

void set_random_serial(X509* cert)
{
    std::array<unsigned char, 16> raw{};
    require(RAND_bytes(raw.data(), static_cast<int>(raw.size())) == 1, "Could not generate random serial");
    raw[0] = static_cast<unsigned char>((raw[0] & 0x7fu) | 0x01u);
    OpenSslPtr<BIGNUM, BN_free> bn(BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr), BN_free);
    require(bn != nullptr, "Could not convert certificate serial");
    require(BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(cert)) != nullptr,
            "Could not assign certificate serial");
}

OpenSslPtr<X509_NAME, X509_NAME_free> make_cn_name(std::string_view common_name)
{
    OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
    require(name != nullptr, "Could not allocate X.509 subject name");
    std::vector<unsigned char> bytes(common_name.begin(), common_name.end());
    require(X509_NAME_add_entry_by_txt(
                name.get(), "CN", MBSTRING_ASC, bytes.data(), static_cast<int>(bytes.size()), -1, 0) == 1,
            "Could not set X.509 common name");
    return name;
}

void add_x509_ext(X509* issuer, X509* subject, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    require(ext != nullptr, "Could not build X.509v3 extension");
    require(X509_add_ext(subject, ext.get(), -1) == 1, "Could not attach X.509v3 extension");
}

OpenSslPtr<X509, X509_free> create_base_cert(EVP_PKEY* public_key,
                                             std::string_view common_name,
                                             std::uint32_t validity_days)
{
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    require(cert != nullptr, "Could not allocate X.509 certificate");
    require(X509_set_version(cert.get(), 2) == 1, "Could not set X.509 v3 version");
    set_random_serial(cert.get());
    require(X509_time_adj_ex(X509_getm_notBefore(cert.get()), 0, clock_skew_grace_seconds, nullptr) != nullptr,
            "Could not set certificate notBefore");
    require(X509_time_adj_ex(X509_getm_notAfter(cert.get()), static_cast<int>(validity_days), 0, nullptr) != nullptr,
            "Could not set certificate notAfter");
    require(X509_set_pubkey(cert.get(), public_key) == 1, "Could not set certificate public key");
    const auto subject = make_cn_name(common_name);
    require(X509_set_subject_name(cert.get(), subject.get()) == 1, "Could not set certificate subject");
    return cert;
}

KeyPairPem finalize_key_pair(X509* cert, EVP_PKEY* key)
{
    auto cert_pem = write_cert_pem(cert);
    auto key_pem = write_private_key_pem(key);
    const auto fingerprint = remote_reader::certificate_sha256_pem(cert_pem);
    return KeyPairPem{std::move(cert_pem), std::move(key_pem), fingerprint};
}

KeyPairPem issue_leaf_certificate(std::string_view ca_cert_pem,
                                  std::string_view ca_key_pem,
                                  std::string_view common_name,
                                  const char* eku,
                                  std::string_view dns_san,
                                  std::uint32_t validity_days)
{
    validate_validity_days(validity_days);
    const auto ca_cert = read_cert_pem(ca_cert_pem);
    const auto ca_key = read_private_key_pem(ca_key_pem);
    require(X509_check_ca(ca_cert.get()) >= 1, "Signing certificate is not a valid CA");
    require(X509_check_private_key(ca_cert.get(), ca_key.get()) == 1,
            "CA certificate does not match CA private key");

    const auto leaf_key = generate_p256_key();
    const auto cert = create_base_cert(leaf_key.get(), common_name, validity_days);
    require(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca_cert.get())) == 1,
            "Could not set leaf certificate issuer");
    add_x509_ext(ca_cert.get(), cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_x509_ext(ca_cert.get(), cert.get(), NID_key_usage, "critical,digitalSignature");
    add_x509_ext(ca_cert.get(), cert.get(), NID_ext_key_usage, eku);
    if (!dns_san.empty()) {
        const std::string san = "DNS:" + std::string(dns_san);
        add_x509_ext(ca_cert.get(), cert.get(), NID_subject_alt_name, san.c_str());
    }
    add_x509_ext(ca_cert.get(), cert.get(), NID_authority_key_identifier, "keyid:always");
    require(X509_sign(cert.get(), ca_key.get(), EVP_sha256()) > 0, "Could not sign leaf certificate");
    return finalize_key_pair(cert.get(), leaf_key.get());
}

} // namespace

KeyPairPem generate_ca(std::string_view common_name, std::uint32_t validity_days)
{
    require(is_valid_common_name(common_name), "Invalid CA common name");
    validate_validity_days(validity_days);

    const auto ca_key = generate_p256_key();
    const auto cert = create_base_cert(ca_key.get(), common_name, validity_days);
    require(X509_set_issuer_name(cert.get(), X509_get_subject_name(cert.get())) == 1,
            "Could not set CA certificate issuer");
    add_x509_ext(cert.get(), cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_x509_ext(cert.get(), cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    add_x509_ext(cert.get(), cert.get(), NID_subject_key_identifier, "hash");
    require(X509_sign(cert.get(), ca_key.get(), EVP_sha256()) > 0, "Could not self-sign CA certificate");
    return finalize_key_pair(cert.get(), ca_key.get());
}

KeyPairPem issue_server_certificate(std::string_view ca_cert_pem,
                                    std::string_view ca_key_pem,
                                    std::string_view dns_name,
                                    std::uint32_t validity_days)
{
    require(is_valid_dns_name(dns_name), "Invalid server DNS name (no wildcards permitted)");
    return issue_leaf_certificate(ca_cert_pem, ca_key_pem, dns_name, "serverAuth", dns_name, validity_days);
}

KeyPairPem issue_client_certificate(std::string_view ca_cert_pem,
                                    std::string_view ca_key_pem,
                                    std::string_view host_name,
                                    std::uint32_t validity_days)
{
    require(is_valid_host_token(host_name), "Invalid client host name");
    return issue_leaf_certificate(ca_cert_pem, ca_key_pem, host_name, "clientAuth", {}, validity_days);
}

} // namespace pyloros::pki
