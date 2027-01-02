#include "pyloros/remote_reader.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace std::chrono_literals;
using pyloros::piv::Bytes;
using pyloros::piv::Challenge;
using pyloros::piv::P256PublicKey;
using pyloros::remote_reader::ClientAllowlist;
using pyloros::remote_reader::Fingerprint;
using pyloros::remote_reader::PendingAttempt;
using pyloros::remote_reader::TlsCredentials;
using pyloros::token::EnrolledKey;
using pyloros::token::Kind;
using pyloros::token::Proof;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Operation>
void expect_rejection(Operation operation, std::string_view expected_fragment, const char* message)
{
    try {
        operation();
    } catch (const std::runtime_error& error) {
        check(std::string_view(error.what()).find(expected_fragment) != std::string_view::npos,
              message);
        return;
    }
    throw std::runtime_error(message);
}

Bytes to_bytes(std::string_view text)
{
    Bytes out;
    out.reserve(text.size());
    for (char ch : text) {
        out.push_back(static_cast<std::uint8_t>(ch));
    }
    return out;
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> generate_p256_key()
{
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
    check(key != nullptr, "Failed to generate P-256 test key");
    return key;
}

std::string write_pubkey_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr, "Failed to allocate public key PEM buffer");
    check(PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to serialize public key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty public key PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_private_key_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr, "Failed to allocate private key PEM buffer");
    check(PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
          "Failed to serialize private key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty private key PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_cert_pem(X509* cert)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr, "Failed to allocate certificate PEM buffer");
    check(PEM_write_bio_X509(bio.get(), cert) == 1, "Failed to serialize certificate PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty certificate PEM");
    return {data, static_cast<std::size_t>(size)};
}

void add_x509_ext(X509* issuer, X509* subject, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    check(ext != nullptr, "Failed to build X.509v3 extension");
    check(X509_add_ext(subject, ext.get(), -1) == 1, "Failed to attach X.509v3 extension");
}

struct TestCa {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key;
    OpenSslPtr<X509, X509_free> cert;
    std::string cert_pem;
    long next_serial = 2;
};

TestCa make_test_ca(const char* common_name)
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate CA X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set CA X509 version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1, "Failed to set CA serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "Failed to set CA notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400) != nullptr, "Failed to set CA notAfter");
    check(X509_set_pubkey(cert.get(), key.get()) == 1, "Failed to set CA public key");

    OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
    check(name != nullptr, "Failed to allocate CA X509_NAME");
    check(X509_NAME_add_entry_by_txt(
              name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0) == 1,
          "Failed to set CA CN");
    check(X509_set_subject_name(cert.get(), name.get()) == 1, "Failed to set CA subject");
    check(X509_set_issuer_name(cert.get(), name.get()) == 1, "Failed to set CA issuer");
    add_x509_ext(cert.get(), cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_x509_ext(cert.get(), cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    add_x509_ext(cert.get(), cert.get(), NID_subject_key_identifier, "hash");
    check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "Failed to self-sign test CA");

    std::string pem = write_cert_pem(cert.get());
    return TestCa{std::move(key), std::move(cert), std::move(pem)};
}

struct IssuedCert {
    std::string cert_pem;
    std::string key_pem;
    Fingerprint fingerprint{};
};

IssuedCert issue_leaf_cert(TestCa& ca,
                           const char* common_name,
                           const char* dns_san,
                           const char* eku,
                           long not_before_offset = -3600,
                           long not_after_offset = 3600)
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate leaf X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set leaf X509 version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), ca.next_serial++) == 1,
          "Failed to set leaf serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), not_before_offset) != nullptr,
          "Failed to set leaf notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), not_after_offset) != nullptr,
          "Failed to set leaf notAfter");
    check(X509_set_pubkey(cert.get(), key.get()) == 1, "Failed to set leaf public key");

    OpenSslPtr<X509_NAME, X509_NAME_free> subject(X509_NAME_new(), X509_NAME_free);
    check(subject != nullptr, "Failed to allocate leaf X509_NAME");
    check(X509_NAME_add_entry_by_txt(
              subject.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0) == 1,
          "Failed to set leaf CN");
    check(X509_set_subject_name(cert.get(), subject.get()) == 1, "Failed to set leaf subject");
    check(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.cert.get())) == 1,
          "Failed to set leaf issuer");
    add_x509_ext(ca.cert.get(), cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_x509_ext(ca.cert.get(), cert.get(), NID_key_usage, "critical,digitalSignature");
    add_x509_ext(ca.cert.get(), cert.get(), NID_ext_key_usage, eku);
    if (dns_san != nullptr) {
        const std::string san_value = std::string("DNS:") + dns_san;
        add_x509_ext(ca.cert.get(), cert.get(), NID_subject_alt_name, san_value.c_str());
    }
    add_x509_ext(ca.cert.get(), cert.get(), NID_authority_key_identifier, "keyid:always");
    check(X509_sign(cert.get(), ca.key.get(), EVP_sha256()) > 0, "Failed to sign leaf cert");

    IssuedCert out;
    out.cert_pem = write_cert_pem(cert.get());
    out.key_pem = write_private_key_pem(key.get());
    out.fingerprint = pyloros::remote_reader::certificate_sha256_pem(out.cert_pem);
    return out;
}

Bytes sign_piv_challenge(EVP_PKEY* token_key, const Challenge& challenge)
{
    const auto message = pyloros::piv::authentication_message(challenge);
    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(ctx != nullptr, "Failed to allocate test signing context");
    check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, token_key) == 1,
          "Failed to initialize test signing");
    std::size_t length = 0;
    check(EVP_DigestSign(ctx.get(), nullptr, &length, message.data(), message.size()) == 1,
          "Failed to query test signature length");
    Bytes signature(length);
    check(EVP_DigestSign(ctx.get(), signature.data(), &length, message.data(), message.size()) == 1,
          "Failed to sign test PIV challenge");
    signature.resize(length);
    return signature;
}

struct SyntheticEmvToken {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> rsa_key;
    pyloros::emv::RsaPublicKey public_key;

    SyntheticEmvToken() : rsa_key(EVP_RSA_gen(1024), EVP_PKEY_free)
    {
        check(rsa_key != nullptr, "Failed to generate synthetic EMV RSA key");
        public_key = pyloros::emv::read_public_key(write_pubkey_pem(rsa_key.get()));
    }

    Bytes raw_rsa_sign(std::span<const std::uint8_t> block) const
    {
        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        check(EVP_PKEY_get_bn_param(rsa_key.get(), "n", &raw_n) == 1, "Missing RSA n");
        OpenSslPtr<BIGNUM, BN_free> n(raw_n, BN_free);
        check(EVP_PKEY_get_bn_param(rsa_key.get(), "d", &raw_d) == 1, "Missing RSA d");
        OpenSslPtr<BIGNUM, BN_free> d(raw_d, BN_free);
        OpenSslPtr<BIGNUM, BN_free> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), BN_free);
        OpenSslPtr<BIGNUM, BN_free> sig_bn(BN_new(), BN_free);
        OpenSslPtr<BN_CTX, BN_CTX_free> ctx(BN_CTX_new(), BN_CTX_free);
        check(m != nullptr && sig_bn != nullptr && ctx != nullptr
                  && BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
              "Raw RSA signing failed");
        Bytes sig(public_key.modulus.size());
        check(BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
                  == static_cast<int>(sig.size()),
              "Raw RSA serialization failed");
        return sig;
    }

    Bytes build_dynamic_signature(std::uint8_t format, const Bytes& dynamic_data,
                                  const Bytes& context_tail) const
    {
        const std::size_t mod_len = public_key.modulus.size();
        const std::size_t pad_body_len = mod_len - 21;
        Bytes block(mod_len, 0xbb);
        block[0] = 0x6a;
        block[1] = format;
        block[2] = 0x01;
        block[3] = static_cast<std::uint8_t>(dynamic_data.size());
        std::ranges::copy(dynamic_data, block.begin() + 4);

        Bytes to_hash(block.begin() + 1, block.begin() + static_cast<std::ptrdiff_t>(pad_body_len));
        to_hash.insert(to_hash.end(), context_tail.begin(), context_tail.end());
        std::array<std::uint8_t, 20> sha1{};
        check(EVP_Q_digest(nullptr, "SHA1", nullptr, to_hash.data(), to_hash.size(), sha1.data(), nullptr) == 1,
              "SHA-1 failed");
        std::ranges::copy(sha1, block.begin() + static_cast<std::ptrdiff_t>(pad_body_len));
        block.back() = 0xbc;
        return raw_rsa_sign(block);
    }

    Proof sign_mastercard(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const Bytes context(un.begin(), un.end());
        Proof proof;
        proof.kind = Kind::emv_mastercard_cda;
        proof.signature = build_dynamic_signature(0x05, dyn, context);
        return proof;
    }

    Proof sign_visa(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        Proof proof;
        proof.kind = Kind::emv_visa_fdda;
        proof.signature = build_dynamic_signature(0x95, dyn, context);
        proof.card_authentication_data = card_auth_data;
        return proof;
    }
};

void test_fingerprints_and_allowlist()
{
    auto ca = make_test_ca("Pyloros Unit Test CA");
    const auto leaf = issue_leaf_cert(ca, "client-a", "client-a.home.internal", "clientAuth");
    const auto leaf2 = issue_leaf_cert(ca, "client-b", "client-b.home.internal", "clientAuth");

    const auto hex = pyloros::remote_reader::fingerprint_hex(leaf.fingerprint);
    check(hex.size() == 64, "Fingerprint hex must be 64 characters");
    check(pyloros::remote_reader::parse_fingerprint_hex(hex) == leaf.fingerprint,
          "Fingerprint hex round-trip failed");

    std::string upper_hex = hex;
    for (char& ch : upper_hex) {
        if (ch >= 'a' && ch <= 'f') {
            ch = static_cast<char>(ch - ('a' - 'A'));
        }
    }
    check(pyloros::remote_reader::parse_fingerprint_hex(upper_hex) == leaf.fingerprint,
          "Uppercase hex fingerprint parsing failed");

    expect_rejection([] { pyloros::remote_reader::parse_fingerprint_hex("deadbeef"); },
                     "64 characters", "Short fingerprint hex accepted");
    std::string bad_below_zero = hex;
    bad_below_zero[0] = '/';
    expect_rejection([&] { pyloros::remote_reader::parse_fingerprint_hex(bad_below_zero); },
                     "Invalid hexadecimal", "Character below '0' accepted");
    std::string bad_between = hex;
    bad_between[1] = ':';
    expect_rejection([&] { pyloros::remote_reader::parse_fingerprint_hex(bad_between); },
                     "Invalid hexadecimal", "Character between '9' and 'a' accepted");
    std::string bad_above_f = hex;
    bad_above_f[2] = 'g';
    expect_rejection([&] { pyloros::remote_reader::parse_fingerprint_hex(bad_above_f); },
                     "Invalid hexadecimal", "Character above 'f' accepted");

    expect_rejection([] { pyloros::remote_reader::certificate_sha256_pem(""); },
                     "empty", "Empty certificate PEM accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::certificate_sha256_pem(
                std::string(pyloros::remote_reader::max_pem_size + 1, 'A'));
        },
        "too large", "Oversized certificate PEM accepted");
    expect_rejection([] { pyloros::remote_reader::certificate_sha256_pem("not a certificate"); },
                     "parse X.509", "Malformed certificate PEM accepted");

    ClientAllowlist allowlist;
    expect_rejection([&] { allowlist.enroll(leaf.fingerprint, ""); },
                     "must not be empty", "Empty host enrolled");
    check(!allowlist.lookup(leaf.fingerprint).has_value(), "Unenrolled fingerprint found");
    check(!allowlist.revoke(leaf.fingerprint), "Revoking unknown fingerprint returned true");

    allowlist.enroll(leaf.fingerprint, "workstation-a");
    check(allowlist.lookup(leaf.fingerprint) == std::optional<std::string>{"workstation-a"},
          "Enrolled fingerprint lookup failed");

    expect_rejection([&] { allowlist.rotate(leaf.fingerprint, leaf2.fingerprint, ""); },
                     "must not be empty", "Empty host rotated");
    check(allowlist.rotate(leaf.fingerprint, leaf2.fingerprint, "workstation-a-v2"),
          "Rotating enrolled fingerprint returned false");
    check(!allowlist.lookup(leaf.fingerprint).has_value(), "Old rotated fingerprint still present");
    check(allowlist.lookup(leaf2.fingerprint) == std::optional<std::string>{"workstation-a-v2"},
          "New rotated fingerprint missing");

    check(!allowlist.rotate(leaf.fingerprint, leaf2.fingerprint, "workstation-a-v3"),
          "Rotating absent fingerprint returned true");
    check(allowlist.lookup(leaf2.fingerprint) == std::optional<std::string>{"workstation-a-v3"},
          "Rotation target was not updated");
    check(!allowlist.allows_windows_hello(leaf2.fingerprint),
          "Default rotated entry must not enable Windows Hello");

    allowlist.enroll(leaf2.fingerprint, "workstation-hello", true);
    check(allowlist.allows_windows_hello(leaf2.fingerprint),
          "Enrolled entry with allow_windows_hello=true must permit Windows Hello");
    check(allowlist.rotate(leaf2.fingerprint, leaf.fingerprint, "workstation-hello-v2"),
          "Rotating Windows Hello-enabled entry returned false");
    check(!allowlist.allows_windows_hello(leaf2.fingerprint)
              && allowlist.allows_windows_hello(leaf.fingerprint),
          "ClientAllowlist::rotate must preserve allow_windows_hello on rotated fingerprint");
    allowlist.enroll(leaf2.fingerprint, "workstation-a-v3", false);
    static_cast<void>(allowlist.revoke(leaf.fingerprint));

    check(allowlist.revoke(leaf2.fingerprint), "Revoking enrolled fingerprint returned false");
    check(!allowlist.lookup(leaf2.fingerprint).has_value(), "Revoked fingerprint still present");
}

void test_http_framing()
{
    const auto challenge = pyloros::piv::generate_challenge();
    const auto request = pyloros::remote_reader::format_challenge_request("reader.home.internal:8443", challenge);
    const std::string request_text(request.begin(), request.end());
    check(request_text.find("X-Pyloros-Protocol: 2\r\n") != std::string::npos,
          "Challenge request must declare X-Pyloros-Protocol: 2");
    const auto parsed = pyloros::remote_reader::parse_challenge_request(request, "reader.home.internal:8443");
    check(parsed == challenge, "HTTP challenge request round-trip mismatch");

    expect_rejection([&] { pyloros::remote_reader::format_challenge_request("", challenge); },
                     "Invalid Host", "Empty Host accepted");
    expect_rejection([&] { pyloros::remote_reader::format_challenge_request("bad host", challenge); },
                     "Invalid Host", "Host with space accepted");
    expect_rejection([&] { pyloros::remote_reader::format_challenge_request("bad\x7fhost", challenge); },
                     "Invalid Host", "Host with DEL accepted");

    // Case-insensitive headers, leading/trailing OWS, and whitespace-only header value.
    std::string ows_req = "POST /v1/pyloros/challenge HTTP/1.1\r\n"
                          "HOST: \t reader.home.internal:8443 \t \r\n"
                          "CONTENT-TYPE: \tapplication/octet-stream\t\r\n"
                          "Content-Length:  32 \r\n"
                          "X-Blank:  \t \r\n\r\n";
    Bytes ows_bytes = to_bytes(ows_req);
    ows_bytes.insert(ows_bytes.end(), challenge.begin(), challenge.end());
    check(pyloros::remote_reader::parse_challenge_request(ows_bytes, "reader.home.internal:8443") == challenge,
          "OWS and mixed-case header request rejected");

    // Negative HTTP message splitting and request validation.
    expect_rejection([] { pyloros::remote_reader::parse_challenge_request({}, "h"); },
                     "Empty HTTP", "Empty HTTP message accepted");
    Bytes oversized(pyloros::remote_reader::max_http_message_size + 1, 'X');
    expect_rejection([&] { pyloros::remote_reader::parse_challenge_request(oversized, "h"); },
                     "Oversized HTTP", "Oversized HTTP message accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_request(to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\n"), "h"); },
        "Unterminated HTTP", "Unterminated HTTP headers accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_request(to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\n\r\n"), "h"); },
        "Missing HTTP headers", "Headerless HTTP message accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_request(to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nNoColon\r\n\r\n"), "h"); },
        "Malformed HTTP header", "Header without colon accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_request(to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\n: val\r\n\r\n"), "h"); },
        "Empty HTTP header name", "Header with empty name accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_request(
                to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"), "a");
        },
        "Duplicate HTTP header", "Duplicate Host header accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_request(
                to_bytes("GET /v1/pyloros/challenge HTTP/1.1\r\nHost: a\r\n\r\n"), "a");
        },
        "Unexpected HTTP request line", "GET request accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_request(
                to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nContent-Type: application/octet-stream\r\n\r\n"), "a");
        },
        "Missing required HTTP header", "Missing Host header accepted");
    expect_rejection(
        [&] { pyloros::remote_reader::parse_challenge_request(request, "other.home.internal:8443"); },
        "Mismatched Host", "Mismatched Host header accepted");

    auto make_req = [&](std::string_view headers, Bytes body) {
        Bytes raw = to_bytes(std::string("POST /v1/pyloros/challenge HTTP/1.1\r\n") + std::string(headers) + "\r\n\r\n");
        raw.insert(raw.end(), body.begin(), body.end());
        return raw;
    };
    const Bytes challenge_vec(challenge.begin(), challenge.end());

    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: text/plain\r\nContent-Length: 32", challenge_vec), "h");
        },
        "Unsupported Content-Type", "Wrong Content-Type accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nContent-Length: 32",
                         challenge_vec),
                "h");
        },
        "Transfer-Encoding", "Transfer-Encoding request accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nContent-Length: ", challenge_vec), "h");
        },
        "Empty Content-Length", "Empty Content-Length accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nContent-Length: abc", challenge_vec), "h");
        },
        "Invalid Content-Length", "Non-numeric Content-Length accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nContent-Length: 32x", challenge_vec), "h");
        },
        "Trailing characters", "Content-Length with trailing text accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nContent-Length: 31", challenge_vec), "h");
        },
        "Unexpected Content-Length", "Content-Length != 32 accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_challenge_request(
                make_req("Host: h\r\nContent-Type: application/octet-stream\r\nContent-Length: 32", Bytes(31, 0xaa)), "h");
        },
        "body size mismatch", "Truncated challenge body accepted");

    // Response formatting and parsing.
    const Bytes sample_sig(64, 0x30);
    const auto response = pyloros::remote_reader::format_challenge_response(sample_sig);
    check(pyloros::remote_reader::parse_challenge_response(response) == sample_sig,
          "HTTP response round-trip mismatch");

    expect_rejection([] { pyloros::remote_reader::format_challenge_response({}); },
                     "Empty signature", "Empty signature formatted");
    expect_rejection([] { pyloros::remote_reader::format_challenge_response(Bytes(73, 0x30)); },
                     "Oversized signature", "73-byte signature formatted");

    const auto err_403 = pyloros::remote_reader::format_error_response(403, "Forbidden");
    const auto err_503 = pyloros::remote_reader::format_error_response(503, "Service Unavailable");
    expect_rejection([&] { pyloros::remote_reader::parse_challenge_response(err_403); },
                     "non-200", "403 error response parsed as 200");
    expect_rejection([&] { pyloros::remote_reader::parse_challenge_response(err_503); },
                     "non-200", "503 error response parsed as 200");

    expect_rejection([] { pyloros::remote_reader::format_error_response(200, "OK"); },
                     ">= 400", "Non-error status < 400 formatted");
    expect_rejection([] { pyloros::remote_reader::format_error_response(600, "Invalid"); },
                     "<= 599", "Out-of-range status > 599 formatted");
    expect_rejection([] { pyloros::remote_reader::format_error_response(403, ""); },
                     "reason phrase", "Empty reason phrase formatted");
    expect_rejection([] { pyloros::remote_reader::format_error_response(403, "Bad\r\n"); },
                     "reason phrase", "Control char in reason phrase formatted");
    expect_rejection([] { pyloros::remote_reader::format_error_response(403, "Bad\x7f"); },
                     "reason phrase", "DEL char in reason phrase formatted");

    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nx")); },
        "response version", "HTTP/1.0 response accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 20\r\nContent-Length: 1\r\n\r\nx")); },
        "Truncated HTTP status", "Truncated status code accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 abc OK\r\nContent-Length: 1\r\n\r\nx")); },
        "Invalid HTTP status", "Non-numeric status code accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 -20 OK\r\nContent-Length: 1\r\n\r\nx")); },
        "Invalid HTTP status", "Signed negative status code accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 2a0 OK\r\nContent-Length: 1\r\n\r\nx")); },
        "Invalid HTTP status", "Mid-character non-digit status code accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 20x OK\r\nContent-Length: 1\r\n\r\nx")); },
        "Invalid HTTP status", "Partially numeric status code accepted");
    expect_rejection(
        [] { pyloros::remote_reader::parse_challenge_response(to_bytes("HTTP/1.1 200X\r\nContent-Length: 1\r\n\r\nx")); },
        "Invalid HTTP status delimiter", "Trailing status-code character without space accepted");
    {
        const auto no_reason = pyloros::remote_reader::parse_challenge_response(
            to_bytes("HTTP/1.1 200\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nx"));
        check(no_reason == Bytes{'x'}, "Exact 3-digit HTTP status without reason phrase rejected");
    }
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_response(
                to_bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nx"));
        },
        "response Content-Type", "Wrong response Content-Type accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_response(
                to_bytes("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx"));
        },
        "Transfer-Encoding", "Transfer-Encoding response accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_response(
                to_bytes("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\n\r\n"));
        },
        "Empty response signature", "Zero-length response accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_response(
                to_bytes("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 73\r\n\r\n" + std::string(73, 'a')));
        },
        "Oversized response signature", "73-byte response accepted");
    expect_rejection(
        [] {
            pyloros::remote_reader::parse_challenge_response(
                to_bytes("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nabc"));
        },
        "body length mismatch", "Truncated response body accepted");

    // Multi-token proof response formatting and parsing (PIV, Mastercard CDA, Visa fDDA).
    const Proof piv_proof{Kind::piv_p256, Bytes(64, 0x30), {}};
    const auto piv_raw = pyloros::remote_reader::format_proof_response(piv_proof);
    const auto piv_parsed = pyloros::remote_reader::parse_proof_response(piv_raw);
    check(piv_parsed.kind == Kind::piv_p256 && piv_parsed.signature == piv_proof.signature
              && piv_parsed.card_authentication_data.empty(),
          "PIV proof HTTP round-trip mismatch");

    const Proof mc_proof{Kind::emv_mastercard_cda, Bytes(192, 0xab), {}};
    const auto mc_raw = pyloros::remote_reader::format_proof_response(mc_proof);
    const auto mc_parsed = pyloros::remote_reader::parse_proof_response(mc_raw);
    check(mc_parsed.kind == Kind::emv_mastercard_cda && mc_parsed.signature == mc_proof.signature
              && mc_parsed.card_authentication_data.empty(),
          "Mastercard CDA proof HTTP round-trip mismatch");

    const Proof visa_proof{Kind::emv_visa_fdda, Bytes(128, 0xcd), {0x01, 0x02, 0x03, 0x04, 0x05}};
    const auto visa_raw = pyloros::remote_reader::format_proof_response(visa_proof);
    const auto visa_parsed = pyloros::remote_reader::parse_proof_response(visa_raw);
    check(visa_parsed.kind == Kind::emv_visa_fdda && visa_parsed.signature == visa_proof.signature
              && visa_parsed.card_authentication_data == visa_proof.card_authentication_data,
          "Visa fDDA proof HTTP round-trip mismatch");

    // Proof shape rejections in format_proof_response.
    expect_rejection([] { pyloros::remote_reader::format_proof_response({Kind::piv_p256, {}, {}}); },
                     "Empty PIV signature", "Empty PIV proof formatted");
    expect_rejection([] { pyloros::remote_reader::format_proof_response({Kind::piv_p256, Bytes(73, 0x30), {}}); },
                     "Oversized PIV signature", "73-byte PIV proof formatted");
    expect_rejection([] { pyloros::remote_reader::format_proof_response({Kind::piv_p256, Bytes(64, 0x30), {0x01}}); },
                     "Unexpected card authentication data for PIV", "PIV proof with 9F69 formatted");
    expect_rejection(
        [] { pyloros::remote_reader::format_proof_response({Kind::emv_mastercard_cda, Bytes(127, 0xaa), {}}); },
        "Truncated EMV signature", "127-byte Mastercard signature formatted");
    expect_rejection(
        [] { pyloros::remote_reader::format_proof_response({Kind::emv_mastercard_cda, Bytes(257, 0xaa), {}}); },
        "Oversized EMV signature", "257-byte Mastercard signature formatted");
    expect_rejection(
        [] { pyloros::remote_reader::format_proof_response({Kind::emv_mastercard_cda, Bytes(128, 0xaa), {0x01}}); },
        "Unexpected card authentication data for Mastercard", "Mastercard proof with 9F69 formatted");
    expect_rejection(
        [] { pyloros::remote_reader::format_proof_response({Kind::emv_visa_fdda, Bytes(128, 0xaa), {1, 2, 3, 4}}); },
        "Truncated Visa card authentication data", "4-byte Visa 9F69 formatted");
    expect_rejection(
        [] { pyloros::remote_reader::format_proof_response({Kind::emv_visa_fdda, Bytes(128, 0xaa), Bytes(17, 0x01)}); },
        "Oversized Visa card authentication data", "17-byte Visa 9F69 formatted");

    // Proof HTTP parsing rejections.
    auto make_proof_resp = [](std::string_view headers, Bytes body) {
        Bytes raw = to_bytes(std::string("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n")
                             + std::string(headers) + "\r\n\r\n");
        raw.insert(raw.end(), body.begin(), body.end());
        return raw;
    };
    expect_rejection(
        [&] { pyloros::remote_reader::parse_proof_response(make_proof_resp("Content-Length: 64", Bytes(64, 0x30))); },
        "Missing required HTTP header", "Missing X-Pyloros-Token-Kind accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(
                make_proof_resp("X-Pyloros-Token-Kind: uid-legacy\r\nContent-Length: 64", Bytes(64, 0x30)));
        },
        "Unsupported token credential kind", "Unknown X-Pyloros-Token-Kind accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(make_proof_resp(
                "X-Pyloros-Token-Kind: piv-p256\r\nX-Pyloros-Card-Auth-Data: 0102030405\r\nContent-Length: 64",
                Bytes(64, 0x30)));
        },
        "Unexpected card authentication data header", "Unexpected 9F69 header for PIV accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(make_proof_resp(
                "X-Pyloros-Token-Kind: emv-mastercard-cda\r\nX-Pyloros-Card-Auth-Data: 0102030405\r\nContent-Length: 128",
                Bytes(128, 0xaa)));
        },
        "Unexpected card authentication data header", "Unexpected 9F69 header for Mastercard accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(
                make_proof_resp("X-Pyloros-Token-Kind: emv-visa-fdda\r\nContent-Length: 128", Bytes(128, 0xaa)));
        },
        "Missing Visa card authentication data header", "Missing 9F69 header for Visa accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(make_proof_resp(
                "X-Pyloros-Token-Kind: emv-visa-fdda\r\nX-Pyloros-Card-Auth-Data: 01020\r\nContent-Length: 128",
                Bytes(128, 0xaa)));
        },
        "even length", "Odd-length Visa 9F69 hex accepted");
    expect_rejection(
        [&] {
            pyloros::remote_reader::parse_proof_response(make_proof_resp(
                "X-Pyloros-Token-Kind: emv-visa-fdda\r\nX-Pyloros-Card-Auth-Data: 0102030405\r\nContent-Length: 128",
                Bytes(127, 0xaa)));
        },
        "body length mismatch", "Truncated proof response body accepted");

    // K1 HTTP 102 Processing reservation response formatting and strict parsing.
    check(pyloros::remote_reader::parse_processing_response(
              pyloros::remote_reader::format_processing_response(0ms)) == 0ms,
          "102 Processing 0ms round-trip mismatch");
    check(pyloros::remote_reader::parse_processing_response(
              pyloros::remote_reader::format_processing_response(4500ms)) == 4500ms,
          "102 Processing 4500ms round-trip mismatch");
    check(pyloros::remote_reader::parse_processing_response(
              pyloros::remote_reader::format_processing_response(
                  pyloros::remote_reader::max_processing_remaining))
              == pyloros::remote_reader::max_processing_remaining,
          "102 Processing max remaining round-trip mismatch");
    expect_rejection(
        [] { static_cast<void>(pyloros::remote_reader::format_processing_response(-1ms)); },
        "non-negative", "Negative 102 remaining time formatted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::format_processing_response(
                pyloros::remote_reader::max_processing_remaining + 1ms));
        },
        "exceeds limit", "Oversized 102 remaining time formatted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 100 Continue\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\n")));
        },
        "informational status", "Non-102 status accepted by parse_processing_response");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nTransfer-Encoding: chunked\r\n"
                         "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\n")));
        },
        "Transfer-Encoding", "102 with Transfer-Encoding accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nContent-Length: 0\r\n"
                         "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\n")));
        },
        "Content-Length", "102 with Content-Length accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\n"
                         "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\nbody")));
        },
        "Unexpected body", "102 with body accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\n")));
        },
        "Missing required HTTP header", "102 without X-Pyloros-Reserved accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 0\r\nX-Pyloros-Remaining-Ms: 100\r\n\r\n")));
        },
        "reservation confirmation", "102 with X-Pyloros-Reserved: 0 accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\n\r\n")));
        },
        "Missing required HTTP header", "102 without X-Pyloros-Remaining-Ms accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: \r\n\r\n")));
        },
        "Empty X-Pyloros-Remaining-Ms", "102 with empty remaining ms accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: -5\r\n\r\n")));
        },
        "Invalid X-Pyloros-Remaining-Ms", "102 with negative remaining ms accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: abc\r\n\r\n")));
        },
        "Invalid X-Pyloros-Remaining-Ms", "102 with non-numeric remaining ms accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 100ms\r\n\r\n")));
        },
        "Trailing characters in X-Pyloros-Remaining-Ms", "102 with trailing chars in remaining ms accepted");
    expect_rejection(
        [] {
            static_cast<void>(pyloros::remote_reader::parse_processing_response(
                to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 86400001\r\n\r\n")));
        },
        "exceeds limit", "102 with oversized remaining ms accepted");
}

void test_pending_attempt()
{
    const auto token_key = generate_p256_key();
    const auto enrolled_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(token_key.get()));
    const auto challenge = pyloros::piv::generate_challenge();
    const auto valid_sig = sign_piv_challenge(token_key.get(), challenge);

    // Default-clock constructor + accessors + single-use replay prevention.
    PendingAttempt default_attempt("reader.home.internal", "alice", enrolled_pub, challenge);
    check(default_attempt.expected_server_dns() == "reader.home.internal", "Unexpected server DNS");
    check(default_attempt.target_account() == "alice", "Unexpected target account");
    check(default_attempt.challenge() == challenge, "Unexpected challenge");
    check(default_attempt.deadline() > std::chrono::steady_clock::now(), "Default deadline not in future");
    check(default_attempt.verify(valid_sig, "reader.home.internal"), "Default attempt failed verification");
    check(!default_attempt.verify(valid_sig, "reader.home.internal"), "Replayed attempt was accepted");

    // Protocol 4 signs C but the pending attempt retains the original wire nonce N.
    const auto binding = pyloros::operation::digest(pyloros::operation::encode({"sudo", "alice"}));
    const auto bound = pyloros::operation::bind_challenge(challenge, binding);
    const Proof bound_proof{Kind::piv_p256, sign_piv_challenge(token_key.get(), bound), {}};
    PendingAttempt bound_attempt("reader.home.internal", "alice", enrolled_pub, challenge);
    check(bound_attempt.verify(bound_proof, "reader.home.internal", binding), "Bound proof failed verification");
    check(bound_attempt.challenge() == challenge && !bound_attempt.verify(valid_sig, "reader.home.internal"),
          "Bound verification changed the nonce or left the attempt reusable");
    PendingAttempt unbound("reader.home.internal", "alice", enrolled_pub, challenge);
    check(!unbound.verify(Proof{Kind::piv_p256, valid_sig, {}}, "reader.home.internal", binding)
              && !unbound.verify(bound_proof, "reader.home.internal", binding),
          "Proof over the nonce was accepted or failed to consume the attempt");
    PendingAttempt other("reader.home.internal", "alice", enrolled_pub, challenge);
    const auto other_binding = pyloros::operation::digest(pyloros::operation::encode({"su", "alice"}));
    check(!other.verify(bound_proof, "reader.home.internal", other_binding),
          "Proof for a different operation was accepted");

    // Constructor validation.
    const auto base = std::chrono::steady_clock::time_point{100s};
    auto fixed_clock = [&] { return base; };
    expect_rejection([&] { PendingAttempt("", "alice", enrolled_pub, challenge, 5s, fixed_clock); },
                     "expected server DNS", "Empty server DNS accepted");
    expect_rejection([&] { PendingAttempt("reader.home.internal", "", enrolled_pub, challenge, 5s, fixed_clock); },
                     "Target account", "Empty target account accepted");
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, {}); },
                     "Clock", "Null clock accepted");
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", enrolled_pub, challenge, 0s, fixed_clock); },
                     "positive", "Zero lifetime accepted");
    P256PublicKey invalid_pub{};
    invalid_pub[0] = 0x04;
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", invalid_pub, challenge, 5s, fixed_clock); },
                     "PIV P-256", "Invalid enrolled key accepted");

    // Aborted attempt rejects valid signature.
    PendingAttempt aborted("reader.home.internal", "alice", enrolled_pub, challenge, 5s, fixed_clock);
    aborted.abort();
    check(!aborted.verify(valid_sig, "reader.home.internal"), "Aborted attempt accepted signature");

    // Wrong verified server DNS rejects and consumes attempt.
    PendingAttempt wrong_server("reader.home.internal", "alice", enrolled_pub, challenge, 5s, fixed_clock);
    check(!wrong_server.verify(valid_sig, "other.home.internal"), "Wrong server DNS accepted");
    check(!wrong_server.verify(valid_sig, "reader.home.internal"), "Wrong-server attempt was reusable");

    // Expired before verification.
    auto now = base;
    PendingAttempt expired("reader.home.internal", "alice", enrolled_pub, challenge, 5s, [&] { return now; });
    now = base + 5s;
    check(!expired.verify(valid_sig, "reader.home.internal"), "Expired attempt accepted");

    // Tampered signature rejected and consumes attempt.
    now = base;
    PendingAttempt bad_sig_attempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, [&] { return now; });
    auto altered = valid_sig;
    altered.back() ^= 0x01;
    check(!bad_sig_attempt.verify(altered, "reader.home.internal"), "Tampered signature accepted");
    check(!bad_sig_attempt.verify(valid_sig, "reader.home.internal"), "Failed-signature attempt was reusable");

    // Deadline expires between pre-check and post-verify check.
    int clock_calls = 0;
    auto stepping_clock = [&]() {
        ++clock_calls;
        if (clock_calls == 1) {
            return base;
        }
        if (clock_calls == 2) {
            return base + 4s;
        }
        return base + 5s;
    };
    PendingAttempt late_finish("reader.home.internal", "alice", enrolled_pub, challenge, 5s, stepping_clock);
    check(!late_finish.verify(valid_sig, "reader.home.internal"), "Signature completed at deadline accepted");

    // Multi-key PendingAttempt constructor validation & default-clock multi-token verification.
    const SyntheticEmvToken walletmor_mc;
    const SyntheticEmvToken old_visa;
    const std::vector<EnrolledKey> multi_keys{
        EnrolledKey{Kind::piv_p256, enrolled_pub},
        EnrolledKey{Kind::emv_mastercard_cda, walletmor_mc.public_key},
        EnrolledKey{Kind::emv_visa_fdda, old_visa.public_key},
    };
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", std::vector<EnrolledKey>{}, challenge, 5s, fixed_clock); },
                     "At least one enrolled key", "Empty enrolled key list accepted");
    std::vector<EnrolledKey> too_many_keys(pyloros::remote_reader::max_enrolled_keys + 1,
                                           EnrolledKey{Kind::piv_p256, enrolled_pub});
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", std::move(too_many_keys), challenge, 5s, fixed_clock); },
                     "Too many enrolled keys", "Over-limit enrolled key list accepted");
    const std::vector<EnrolledKey> bad_variant_keys{EnrolledKey{Kind::emv_mastercard_cda, enrolled_pub}};
    expect_rejection([&] { PendingAttempt("reader.home.internal", "alice", bad_variant_keys, challenge, 5s, fixed_clock); },
                     "RSA public key", "Mismatched EMV key variant accepted");

    PendingAttempt multi_default("reader.home.internal", "alice", multi_keys, challenge);
    check(multi_default.verify(walletmor_mc.sign_mastercard(challenge), "reader.home.internal"),
          "Default-clock multi-key attempt rejected valid Mastercard CDA proof");
    check(!multi_default.verify(old_visa.sign_visa(challenge), "reader.home.internal"),
          "Multi-key attempt was reusable after verification");
}

void test_mtls_exchange()
{
    auto ca = make_test_ca("Pyloros Private Test CA");
    auto other_ca = make_test_ca("Rogue External CA");

    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto wildcard_server_cert = issue_leaf_cert(ca, "reader-wc", "*.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-1", "client-1.home.internal", "clientAuth");
    const auto client_cert_v2 = issue_leaf_cert(ca, "client-1-v2", "client-1.home.internal", "clientAuth");
    const auto rogue_client_cert = issue_leaf_cert(other_ca, "rogue", "rogue.home.internal", "clientAuth");
    const auto rogue_server_cert = issue_leaf_cert(other_ca, "reader", "reader.home.internal", "serverAuth");
    const auto expired_server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth", -7200, -60);
    const auto expired_client_cert = issue_leaf_cert(ca, "client-exp", "client-exp.home.internal", "clientAuth", -7200, -60);
    const auto wrong_eku_server = issue_leaf_cert(ca, "reader", "reader.home.internal", "clientAuth");
    const auto wrong_eku_client = issue_leaf_cert(ca, "client-eku", "client-eku.home.internal", "serverAuth");

    const TlsCredentials valid_server{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials valid_client{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
    const TlsCredentials valid_client_v2{ca.cert_pem, client_cert_v2.cert_pem, client_cert_v2.key_pem};

    const auto token_key = generate_p256_key();
    const auto enrolled_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(token_key.get()));
    const auto base = std::chrono::steady_clock::time_point{1000s};
    auto now = base;
    auto clock = [&] { return now; };

    ClientAllowlist allowlist;
    allowlist.enroll(client_cert.fingerprint, "workstation-1");

    int signer_calls = 0;
    const auto signer = [&](const Challenge& challenge) {
        ++signer_calls;
        return sign_piv_challenge(token_key.get(), challenge);
    };

    // 1. Valid mTLS 1.3 exchange + enrolled client + valid P-256 PIV signature.
    {
        const auto challenge = pyloros::piv::generate_challenge();
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, clock);
        const auto res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, signer, attempt);
        check(res.verified && res.http_status == 200 && res.authorized_client_host == "workstation-1",
              "Valid mTLS exchange did not verify");
        check(signer_calls == 1, "Signer was not called exactly once");
    }

    // 2. Valid CA client NOT in allowlist -> 403 Forbidden, signer NOT called, attempt aborted.
    {
        signer_calls = 0;
        const auto challenge = pyloros::piv::generate_challenge();
        const auto valid_sig = sign_piv_challenge(token_key.get(), challenge);
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, clock);
        const auto res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client_v2, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, signer, attempt);
        check(!res.verified && res.http_status == 403 && res.authorized_client_host.empty(),
              "Unenrolled client was not rejected with 403");
        check(signer_calls == 0, "Signer was invoked for unenrolled client");
        check(!attempt.verify(valid_sig, "reader.home.internal"),
              "Attempt was not aborted after 403 response");
    }

    // 3. Certificate rotation and revocation.
    check(allowlist.rotate(client_cert.fingerprint, client_cert_v2.fingerprint, "workstation-1-rot"),
          "Client certificate rotation failed");
    {
        signer_calls = 0;
        PendingAttempt old_attempt("reader.home.internal", "alice", enrolled_pub,
                                   pyloros::piv::generate_challenge(), 5s, clock);
        const auto old_res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, signer, old_attempt);
        check(!old_res.verified && old_res.http_status == 403 && signer_calls == 0,
              "Rotated-out client certificate was accepted");

        PendingAttempt new_attempt("reader.home.internal", "alice", enrolled_pub,
                                   pyloros::piv::generate_challenge(), 5s, clock);
        const auto new_res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client_v2, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, signer, new_attempt);
        check(new_res.verified && new_res.http_status == 200
                  && new_res.authorized_client_host == "workstation-1-rot" && signer_calls == 1,
              "Rotated-in client certificate was rejected");
    }
    check(allowlist.revoke(client_cert_v2.fingerprint), "Revoking rotated client failed");
    {
        signer_calls = 0;
        PendingAttempt revoked_attempt("reader.home.internal", "alice", enrolled_pub,
                                       pyloros::piv::generate_challenge(), 5s, clock);
        const auto res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client_v2, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, signer, revoked_attempt);
        check(!res.verified && res.http_status == 403 && signer_calls == 0,
              "Revoked client certificate was accepted");
    }
    allowlist.enroll(client_cert.fingerprint, "workstation-1");
    allowlist.enroll(client_cert.fingerprint, "workstation-1-updated");
    check(allowlist.lookup(client_cert.fingerprint) == std::optional<std::string>{"workstation-1-updated"},
          "Re-enrolling existing fingerprint did not update host name");
    allowlist.enroll(client_cert.fingerprint, "workstation-1");
    check(!allowlist.revoke(rogue_client_cert.fingerprint), "Revoking missing fingerprint returned true");

    // 3b. Credential validation and private key cleansing helpers.
    {
        TlsCredentials creds = valid_client;
        pyloros::remote_reader::validate_tls_credentials(creds);
        pyloros::remote_reader::cleanse_credentials(creds);
        check(creds.key_pem.empty(), "cleanse_credentials did not clear key_pem");
        pyloros::remote_reader::cleanse_credentials(creds);
        check(creds.key_pem.empty(), "cleanse_credentials failed on empty key_pem");

        const TlsCredentials mismatched{ca.cert_pem, client_cert.cert_pem, server_cert.key_pem};
        expect_rejection([&] { pyloros::remote_reader::validate_tls_credentials(mismatched); },
                         "private key mismatch", "Mismatched certificate/key passed validation");
        const TlsCredentials bad_key{ca.cert_pem, client_cert.cert_pem, "not a key"};
        expect_rejection([&] { pyloros::remote_reader::validate_tls_credentials(bad_key); },
                         "parse private key PEM", "Malformed key PEM passed validation");
    }

    // 4. Untrusted client certificate (different CA) -> handshake fails, signer not called.
    {
        signer_calls = 0;
        const TlsCredentials rogue_client{ca.cert_pem, rogue_client_cert.cert_pem, rogue_client_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    rogue_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS server handshake failed", "Untrusted client CA accepted");
        check(signer_calls == 0, "Signer called for untrusted client");
    }

    // 5. Untrusted server certificate (different CA) -> client handshake fails.
    {
        const TlsCredentials rogue_server{ca.cert_pem, rogue_server_cert.cert_pem, rogue_server_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, rogue_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "Untrusted server CA accepted");
    }

    // 6. Server DNS SAN mismatch and wildcard DNS SAN -> client handshake fails.
    {
        PendingAttempt attempt("wrong.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, valid_server, "wrong.home.internal", "wrong.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "Mismatched server DNS SAN accepted");
    }
    {
        const TlsCredentials wc_server{ca.cert_pem, wildcard_server_cert.cert_pem, wildcard_server_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, wc_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "Wildcard server DNS SAN accepted");
    }
    {
        const auto cn_only_server_cert = issue_leaf_cert(ca, "reader.home.internal", nullptr, "serverAuth");
        const TlsCredentials cn_only_server{ca.cert_pem, cn_only_server_cert.cert_pem, cn_only_server_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, cn_only_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "CN-only server certificate without DNS SAN accepted");
    }

    // 7. Expired server and expired client certificates rejected.
    {
        const TlsCredentials exp_server{ca.cert_pem, expired_server_cert.cert_pem, expired_server_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, exp_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "Expired server certificate accepted");
    }
    {
        const TlsCredentials exp_client{ca.cert_pem, expired_client_cert.cert_pem, expired_client_cert.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    exp_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS server handshake failed", "Expired client certificate accepted");
    }

    // 8. Wrong EKU rejected on both sides.
    {
        const TlsCredentials bad_eku_srv{ca.cert_pem, wrong_eku_server.cert_pem, wrong_eku_server.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, bad_eku_srv, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS client handshake failed", "Server certificate without serverAuth EKU accepted");
    }
    {
        const TlsCredentials bad_eku_cli{ca.cert_pem, wrong_eku_client.cert_pem, wrong_eku_client.key_pem};
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    bad_eku_cli, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "mTLS server handshake failed", "Client certificate without clientAuth EKU accepted");
    }

    // 9. Credential validation (empty/oversized/malformed/mismatched private key) & input guards.
    {
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub,
                               pyloros::piv::generate_challenge(), 5s, clock);
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, valid_server, "", "reader.home.internal:8443", allowlist, signer, attempt);
            },
            "Invalid server DNS", "Empty server DNS accepted");
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, {}, attempt);
            },
            "Signer callback", "Null signer accepted");

        const TlsCredentials empty_key{ca.cert_pem, client_cert.cert_pem, ""};
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    empty_key, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "Private key PEM is empty", "Empty private key accepted");

        const TlsCredentials huge_key{ca.cert_pem, client_cert.cert_pem,
                                      std::string(pyloros::remote_reader::max_pem_size + 1, 'K')};
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    huge_key, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "too large", "Oversized private key accepted");

        const TlsCredentials bad_key{ca.cert_pem, client_cert.cert_pem, "not a key"};
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    bad_key, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "parse private key", "Malformed private key accepted");

        const TlsCredentials mismatched_key{ca.cert_pem, client_cert.cert_pem, client_cert_v2.key_pem};
        expect_rejection(
            [&] {
                pyloros::remote_reader::exchange_over_mtls_pair(
                    mismatched_key, valid_server, "reader.home.internal", "reader.home.internal:8443",
                    allowlist, signer, attempt);
            },
            "private key", "Mismatched certificate and private key accepted");
    }

    // 10. Tampered signature over valid mTLS fails verification.
    {
        const auto challenge = pyloros::piv::generate_challenge();
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, clock);
        const auto bad_signer = [&](const Challenge& c) {
            auto sig = sign_piv_challenge(token_key.get(), c);
            sig.back() ^= 0x01;
            return sig;
        };
        const auto res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, bad_signer, attempt);
        check(!res.verified && res.http_status == 200, "Tampered signature over mTLS verified");
    }

    // 11. Late response over valid mTLS fails verification.
    {
        now = base;
        const auto challenge = pyloros::piv::generate_challenge();
        PendingAttempt attempt("reader.home.internal", "alice", enrolled_pub, challenge, 5s, clock);
        const auto slow_signer = [&](const Challenge& c) {
            now = base + 6s;
            return sign_piv_challenge(token_key.get(), c);
        };
        const auto res = pyloros::remote_reader::exchange_over_mtls_pair(
            valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
            allowlist, slow_signer, attempt);
        check(!res.verified && res.http_status == 200, "Late response over mTLS verified");
    }

    // 12. Multi-token stateless HTTPS mTLS proxy: one account with YubiKey PIV + Walletmor Mastercard + old Visa!
    {
        now = base;
        const SyntheticEmvToken walletmor_mc;
        const SyntheticEmvToken old_visa;
        const SyntheticEmvToken rogue_mc;
        const std::vector<EnrolledKey> account_keys{
            EnrolledKey{Kind::piv_p256, enrolled_pub},
            EnrolledKey{Kind::emv_mastercard_cda, walletmor_mc.public_key},
            EnrolledKey{Kind::emv_visa_fdda, old_visa.public_key},
        };

        // Null ProofSigner guard.
        {
            PendingAttempt attempt("reader.home.internal", "alice", account_keys,
                                   pyloros::piv::generate_challenge(), 5s, clock);
            expect_rejection(
                [&] {
                    pyloros::remote_reader::exchange_proof_over_mtls_pair(
                        valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443",
                        allowlist, {}, attempt);
                },
                "Signer callback", "Null proof signer accepted");
        }

        // Tap YubiKey PIV -> verified with token_kind == piv_p256.
        {
            const auto challenge = pyloros::piv::generate_challenge();
            PendingAttempt attempt("reader.home.internal", "alice", account_keys, challenge, 5s, clock);
            const auto res = pyloros::remote_reader::exchange_proof_over_mtls_pair(
                valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443", allowlist,
                [&](const Challenge& c) { return Proof{Kind::piv_p256, sign_piv_challenge(token_key.get(), c), {}}; },
                attempt);
            check(res.verified && res.http_status == 200 && res.authorized_client_host == "workstation-1"
                      && res.token_kind == Kind::piv_p256,
                  "Multi-token mTLS exchange rejected enrolled YubiKey PIV");
        }

        // Tap Walletmor Mastercard CDA -> verified with token_kind == emv_mastercard_cda.
        {
            const auto challenge = pyloros::piv::generate_challenge();
            PendingAttempt attempt("reader.home.internal", "alice", account_keys, challenge, 5s, clock);
            const auto res = pyloros::remote_reader::exchange_proof_over_mtls_pair(
                valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443", allowlist,
                [&](const Challenge& c) { return walletmor_mc.sign_mastercard(c); }, attempt);
            check(res.verified && res.http_status == 200 && res.authorized_client_host == "workstation-1"
                      && res.token_kind == Kind::emv_mastercard_cda,
                  "Multi-token mTLS exchange rejected enrolled Walletmor Mastercard CDA");
        }

        // Tap old Visa fDDA -> verified with token_kind == emv_visa_fdda.
        {
            const auto challenge = pyloros::piv::generate_challenge();
            PendingAttempt attempt("reader.home.internal", "alice", account_keys, challenge, 5s, clock);
            const auto res = pyloros::remote_reader::exchange_proof_over_mtls_pair(
                valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443", allowlist,
                [&](const Challenge& c) { return old_visa.sign_visa(c); }, attempt);
            check(res.verified && res.http_status == 200 && res.authorized_client_host == "workstation-1"
                      && res.token_kind == Kind::emv_visa_fdda,
                  "Multi-token mTLS exchange rejected enrolled old Visa fDDA");
        }

        // Tap unenrolled rogue Mastercard -> rejected cleanly with verified == false.
        {
            const auto challenge = pyloros::piv::generate_challenge();
            PendingAttempt attempt("reader.home.internal", "alice", account_keys, challenge, 5s, clock);
            const auto res = pyloros::remote_reader::exchange_proof_over_mtls_pair(
                valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443", allowlist,
                [&](const Challenge& c) { return rogue_mc.sign_mastercard(c); }, attempt);
            check(!res.verified && res.http_status == 200 && res.token_kind == Kind::emv_mastercard_cda,
                  "Multi-token mTLS exchange accepted unenrolled rogue Mastercard");
        }

        // Tampered Visa 9F69 Card Auth Data over valid mTLS -> rejected cleanly.
        {
            const auto challenge = pyloros::piv::generate_challenge();
            PendingAttempt attempt("reader.home.internal", "alice", account_keys, challenge, 5s, clock);
            const auto res = pyloros::remote_reader::exchange_proof_over_mtls_pair(
                valid_client, valid_server, "reader.home.internal", "reader.home.internal:8443", allowlist,
                [&](const Challenge& c) {
                    auto proof = old_visa.sign_visa(c);
                    proof.card_authentication_data.back() ^= 0xff;
                    return proof;
                },
                attempt);
            check(!res.verified && res.http_status == 200 && res.token_kind == Kind::emv_visa_fdda,
                  "Multi-token mTLS exchange accepted tampered Visa 9F69 data");
        }
    }
}

void test_protocol_v3_framing()
{
    using pyloros::remote_reader::ProtocolVersion;
    using pyloros::remote_reader::RequestParseStatus;
    using pyloros::remote_reader::TokenKindMask;
    using pyloros::remote_reader::token_kind_mask_all;
    using pyloros::remote_reader::token_kind_mask_emv_mastercard_cda;
    using pyloros::remote_reader::token_kind_mask_emv_visa_fdda;
    using pyloros::remote_reader::token_kind_mask_piv_p256;

    // 1. Canonical profile bit values match ABI 1.0 (1, 2, 4).
    check(pyloros::remote_reader::token_kind_bit(Kind::piv_p256) == token_kind_mask_piv_p256,
          "Unexpected PIV token kind bit");
    check(pyloros::remote_reader::token_kind_bit(Kind::emv_mastercard_cda) == token_kind_mask_emv_mastercard_cda,
          "Unexpected Mastercard CDA token kind bit");
    check(pyloros::remote_reader::token_kind_bit(Kind::emv_visa_fdda) == token_kind_mask_emv_visa_fdda,
          "Unexpected Visa fDDA token kind bit");
    check(pyloros::remote_reader::token_kind_bit(static_cast<Kind>(99)) == 0U,
          "Unknown token kind value must map to zero bitmask");

    // 2. All 7 non-empty profile subsets round-trip in canonical bit order.
    const std::array<std::pair<TokenKindMask, std::string_view>, 7> canonical_masks{{
        {token_kind_mask_piv_p256, "piv-p256"},
        {token_kind_mask_emv_mastercard_cda, "emv-mastercard-cda"},
        {token_kind_mask_piv_p256 | token_kind_mask_emv_mastercard_cda, "piv-p256,emv-mastercard-cda"},
        {token_kind_mask_emv_visa_fdda, "emv-visa-fdda"},
        {token_kind_mask_piv_p256 | token_kind_mask_emv_visa_fdda, "piv-p256,emv-visa-fdda"},
        {token_kind_mask_emv_mastercard_cda | token_kind_mask_emv_visa_fdda, "emv-mastercard-cda,emv-visa-fdda"},
        {token_kind_mask_all, "piv-p256,emv-mastercard-cda,emv-visa-fdda"},
    }};
    for (const auto& [mask, expected_header] : canonical_masks) {
        const auto formatted = pyloros::remote_reader::format_token_kinds_header(mask);
        check(formatted == expected_header, "Non-canonical X-Pyloros-Token-Kinds formatting");
        check(pyloros::remote_reader::parse_token_kinds_header(formatted) == mask,
              "X-Pyloros-Token-Kinds round-trip mismatch");
    }

    expect_rejection([] { static_cast<void>(pyloros::remote_reader::format_token_kinds_header(0U)); },
                     "must not be empty", "Empty token kind mask formatted");
    expect_rejection([] { static_cast<void>(pyloros::remote_reader::format_token_kinds_header(8U)); },
                     "unknown profile bits", "Unknown token kind mask bit formatted");
    expect_rejection(
        [] { static_cast<void>(pyloros::remote_reader::format_token_kinds_header(token_kind_mask_all | 8U)); },
        "unknown profile bits", "Mixed unknown token kind mask formatted");

    expect_rejection([] { static_cast<void>(pyloros::remote_reader::parse_token_kinds_header("")); },
                     "Empty X-Pyloros-Token-Kinds", "Empty X-Pyloros-Token-Kinds accepted");
    for (const std::string_view empty_entry : {",", ",piv-p256", "piv-p256,", "piv-p256,,emv-visa-fdda"}) {
        expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_token_kinds_header(empty_entry)); },
                         "Empty entry", "Empty comma entry in X-Pyloros-Token-Kinds accepted");
    }
    for (const std::string_view bad_kind :
         {"piv-p256, emv-visa-fdda", " piv-p256", "PIV-P256", "piv-p256,fido2"}) {
        expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_token_kinds_header(bad_kind)); },
                         "Unsupported token credential kind", "Malformed or unknown token kind accepted");
    }
    for (const std::string_view duplicate : {"piv-p256,piv-p256", "emv-visa-fdda,emv-visa-fdda"}) {
        expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_token_kinds_header(duplicate)); },
                         "Duplicate entry", "Duplicate token kind accepted");
    }
    for (const std::string_view unordered :
         {"emv-mastercard-cda,piv-p256", "emv-visa-fdda,piv-p256", "piv-p256,emv-visa-fdda,emv-mastercard-cda"}) {
        expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_token_kinds_header(unordered)); },
                         "Out-of-order entry", "Out-of-order token kinds accepted");
    }

    // 3. Policy intersection: legacy v2 never widens proxy policy; v3 intersects strictly.
    check(pyloros::remote_reader::intersect_token_kinds(token_kind_mask_piv_p256, std::nullopt)
              == token_kind_mask_piv_p256,
          "Legacy v2 request altered proxy policy");
    check(pyloros::remote_reader::intersect_token_kinds(token_kind_mask_piv_p256 | 0xf0U, std::nullopt)
              == token_kind_mask_piv_p256,
          "Unknown proxy policy bits were not masked");
    check(pyloros::remote_reader::intersect_token_kinds(token_kind_mask_all, token_kind_mask_piv_p256)
              == token_kind_mask_piv_p256,
          "v3 subset intersection failed");
    check(pyloros::remote_reader::intersect_token_kinds(
              token_kind_mask_piv_p256, token_kind_mask_emv_mastercard_cda | token_kind_mask_emv_visa_fdda)
              == 0U,
          "Disjoint v3 policy intersection was not empty");
    check(pyloros::remote_reader::intersect_token_kinds(
              token_kind_mask_piv_p256 | token_kind_mask_emv_visa_fdda,
              token_kind_mask_emv_mastercard_cda | token_kind_mask_emv_visa_fdda)
              == token_kind_mask_emv_visa_fdda,
          "Mixed v3 policy intersection mismatch");

    // 4. Request v3 framing, v1.0.x compatibility, and versioned request parsing.
    const auto challenge = pyloros::piv::generate_challenge();
    const std::string_view host = "reader.home.internal:8443";
    const auto v2_req = pyloros::remote_reader::format_challenge_request(host, challenge);
    {
        const auto parsed_v2 = pyloros::remote_reader::parse_versioned_challenge_request(v2_req, host);
        check(parsed_v2.status == RequestParseStatus::ok && parsed_v2.version == ProtocolVersion::v2
                  && parsed_v2.challenge == challenge && !parsed_v2.requested_token_kinds && !parsed_v2.operation,
              "Valid v2 request failed versioned parse");
    }

    for (const auto& [mask, expected_header] : canonical_masks) {
        const auto v3_req = pyloros::remote_reader::format_challenge_request_v3(host, challenge, mask);
        const std::string req_text(v3_req.begin(), v3_req.end());
        check(req_text.find("X-Pyloros-Protocol: 3\r\n") != std::string::npos,
              "v3 request missing X-Pyloros-Protocol: 3");
        check(req_text.find(std::string("X-Pyloros-Token-Kinds: ") + std::string(expected_header) + "\r\n")
                  != std::string::npos,
              "v3 request missing canonical X-Pyloros-Token-Kinds");

        // 1.0.x proxy compatibility: existing body/header parser succeeds so 1.0.x returns 426, not 400.
        check(pyloros::remote_reader::parse_challenge_request(v3_req, host) == challenge,
              "v3 request broke 1.0.x request parser compatibility");

        const auto parsed_v3 = pyloros::remote_reader::parse_versioned_challenge_request(v3_req, host);
        check(parsed_v3.status == RequestParseStatus::ok && parsed_v3.version == ProtocolVersion::v3
                  && parsed_v3.challenge == challenge && parsed_v3.requested_token_kinds == mask && !parsed_v3.operation,
              "Valid v3 request failed versioned parse");
    }

    expect_rejection(
        [&] {
            static_cast<void>(
                pyloros::remote_reader::format_challenge_request_v3("bad host", challenge, token_kind_mask_piv_p256));
        },
        "Invalid Host", "v3 request accepted bad Host header");
    expect_rejection(
        [&] { static_cast<void>(pyloros::remote_reader::format_challenge_request_v3(host, challenge, 0U)); },
        "must not be empty", "v3 request accepted empty mask");

    auto make_raw_request = [&](std::string_view extra_headers, std::size_t body_len) {
        std::string head = "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: ";
        head += host;
        head += "\r\n";
        head += extra_headers;
        head += "Content-Type: application/octet-stream\r\nContent-Length: ";
        head += std::to_string(body_len);
        head += "\r\nConnection: close\r\n\r\n";
        Bytes raw = to_bytes(head);
        raw.insert(raw.end(), challenge.begin(), challenge.begin() + static_cast<std::ptrdiff_t>(body_len));
        return raw;
    };

    // Missing or unsupported protocol version -> upgrade_required (426).
    check(pyloros::remote_reader::parse_versioned_challenge_request(make_raw_request("", 32), host).status
              == RequestParseStatus::upgrade_required,
          "Missing protocol header did not require upgrade");
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              make_raw_request("X-Pyloros-Protocol: 1\r\n", 32), host)
                  .status
              == RequestParseStatus::upgrade_required,
          "Protocol v1 did not require upgrade");
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              make_raw_request("X-Pyloros-Protocol: 5\r\n", 32), host)
                  .status
              == RequestParseStatus::upgrade_required,
          "Protocol v5 did not require upgrade");
    {
        const auto v6_req = pyloros::remote_reader::parse_versioned_challenge_request(
            make_raw_request("X-Pyloros-Protocol: 6\r\n", 32), host);
        check(v6_req.status == RequestParseStatus::upgrade_required
                  && v6_req.version == ProtocolVersion::v6
                  && v6_req.challenge == Challenge{},
              "Protocol v6 did not yield upgrade_required with ProtocolVersion::v6");
        const auto v6_102 = pyloros::remote_reader::format_processing_response(9000ms, ProtocolVersion::v6);
        check(pyloros::remote_reader::parse_processing_response(v6_102, ProtocolVersion::v6) == 9000ms,
              "Protocol v6 102 Processing round-trip failed");
        expect_rejection(
            [&] {
                static_cast<void>(pyloros::remote_reader::parse_processing_response(
                    pyloros::remote_reader::format_processing_response(9000ms, ProtocolVersion::v5),
                    ProtocolVersion::v6));
            },
            "X-Pyloros-Protocol v6", "Protocol v6 102 parser accepted v5 response");
        const auto v6_422 = pyloros::remote_reader::format_error_response(422, "Unprocessable Content", ProtocolVersion::v6);
        const auto parsed_v6_err = pyloros::remote_reader::parse_error_response(v6_422);
        check(parsed_v6_err.status_code == 422 && parsed_v6_err.protocol_v6_confirmed
                  && !parsed_v6_err.protocol_v5_confirmed,
              "Protocol v6 error response confirmation mismatch");
    }

    // The probe of doctor --connect: well-formed for every parser since 1.0, so only its version is refused.
    const auto probe = pyloros::remote_reader::format_probe_request(host);
    check(pyloros::remote_reader::parse_challenge_request(probe, host) == Challenge{},
          "Probe request is not well-formed or carries a challenge");
    check(pyloros::remote_reader::parse_versioned_challenge_request(probe, host).status
              == RequestParseStatus::upgrade_required,
          "Probe request did not require upgrade");
    check(pyloros::remote_reader::parse_versioned_challenge_request(probe, "other.home.internal:8443").status
              == RequestParseStatus::bad_request,
          "Probe request with a wrong Host header did not yield bad_request");

    // Malformed body/framing -> bad_request (400) before version check, and empty/oversized inputs fail closed.
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              make_raw_request("X-Pyloros-Protocol: 5\r\n", 16), host)
                  .status
              == RequestParseStatus::bad_request,
          "Short challenge body with unknown version did not yield bad_request");
    check(pyloros::remote_reader::parse_versioned_challenge_request({}, host).status
              == RequestParseStatus::bad_request,
          "Empty request did not yield bad_request");
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              Bytes(pyloros::remote_reader::max_http_message_size + 1, 0x41), host)
                  .status
              == RequestParseStatus::bad_request,
          "Oversized request did not yield bad_request");

    // v2 with unexpected X-Pyloros-Token-Kinds -> bad_request (400).
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              make_raw_request("X-Pyloros-Protocol: 2\r\nX-Pyloros-Token-Kinds: piv-p256\r\n", 32), host)
                  .status
              == RequestParseStatus::bad_request,
          "v2 request carrying X-Pyloros-Token-Kinds was not rejected");

    // v3 missing, duplicated, or malformed X-Pyloros-Token-Kinds -> consistent bad_request (400).
    {
        const auto missing_kinds = pyloros::remote_reader::parse_versioned_challenge_request(
            make_raw_request("X-Pyloros-Protocol: 3\r\n", 32), host);
        check(missing_kinds.status == RequestParseStatus::bad_request
                  && missing_kinds.version == ProtocolVersion::v2
                  && missing_kinds.challenge == Challenge{}
                  && !missing_kinds.requested_token_kinds.has_value(),
              "v3 request missing X-Pyloros-Token-Kinds was not consistently rejected");
    }
    check(pyloros::remote_reader::parse_versioned_challenge_request(
              make_raw_request(
                  "X-Pyloros-Protocol: 3\r\nX-Pyloros-Token-Kinds: piv-p256\r\n"
                  "X-Pyloros-Token-Kinds: emv-visa-fdda\r\n",
                  32),
              host)
                  .status
              == RequestParseStatus::bad_request,
          "v3 request with repeated X-Pyloros-Token-Kinds headers was not rejected");
    {
        const auto unordered_kinds = pyloros::remote_reader::parse_versioned_challenge_request(
            make_raw_request("X-Pyloros-Protocol: 3\r\nX-Pyloros-Token-Kinds: emv-visa-fdda,piv-p256\r\n", 32),
            host);
        check(unordered_kinds.status == RequestParseStatus::bad_request
                  && unordered_kinds.version == ProtocolVersion::v2
                  && unordered_kinds.challenge == Challenge{}
                  && !unordered_kinds.requested_token_kinds.has_value(),
              "v3 request with out-of-order X-Pyloros-Token-Kinds was not consistently rejected");
    }

    // RFC 9112 §5.1 field-name validation on versioned/v3 paths (preserve OWS after colon, reject whitespace/invalid chars before colon).
    {
        const auto valid_tchars = pyloros::remote_reader::parse_versioned_challenge_request(
            make_raw_request(
                "X-Pyloros-Protocol: \t 3 \t\r\n"
                "X-Pyloros-Token-Kinds:  piv-p256  \r\n"
                "X-Trace~1: ok\r\n",
                32),
            host);
        check(valid_tchars.status == RequestParseStatus::ok && valid_tchars.version == ProtocolVersion::v3
                  && valid_tchars.requested_token_kinds == token_kind_mask_piv_p256,
              "Valid RFC 9112 tchar field names with OWS after colon were rejected");
    }
    for (const std::string_view bad_header : {
             "X-Pyloros-Protocol : 3\r\nX-Pyloros-Token-Kinds: piv-p256\r\n",
             "X-Pyloros-Protocol\t: 3\r\nX-Pyloros-Token-Kinds: piv-p256\r\n",
             "X-Bad{Name: 1\r\nX-Pyloros-Protocol: 3\r\nX-Pyloros-Token-Kinds: piv-p256\r\n",
         }) {
        const auto rejected = pyloros::remote_reader::parse_versioned_challenge_request(
            make_raw_request(bad_header, 32), host);
        check(rejected.status == RequestParseStatus::bad_request
                  && rejected.version == ProtocolVersion::v2
                  && !rejected.requested_token_kinds.has_value(),
              "Invalid HTTP header field name was not rejected on versioned request path");
    }

    // 5. v3 HTTP 102 Processing framing & strict version verification.
    {
        const auto v3_102 = pyloros::remote_reader::format_processing_response_v3(15000ms);
        const std::string text_102(v3_102.begin(), v3_102.end());
        check(text_102.find("X-Pyloros-Protocol: 3\r\n") != std::string::npos,
              "v3 102 response missing X-Pyloros-Protocol: 3");
        check(pyloros::remote_reader::parse_processing_response_v3(v3_102) == 15000ms,
              "v3 102 response round-trip mismatch");

        const auto v2_102 = pyloros::remote_reader::format_processing_response(15000ms);
        expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_processing_response_v3(v2_102)); },
                         "X-Pyloros-Protocol v3", "v3 102 parser accepted v2 102 without version header");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_processing_response_v3(to_bytes(
                    "HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 2\r\n"
                    "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 5000\r\n\r\n")));
            },
            "X-Pyloros-Protocol v3", "v3 102 parser accepted protocol v2");
    }

    // 6. v3 HTTP 200 proof framing & strict version verification (no downgrade to v2).
    {
        const Proof piv_proof{Kind::piv_p256, Bytes(64, 0x30), {}};
        const Proof mc_proof{Kind::emv_mastercard_cda, Bytes(128, 0xaa), {}};
        const Proof visa_proof{Kind::emv_visa_fdda, Bytes(128, 0xbb), Bytes{0x01, 0x02, 0x03, 0x04, 0x05}};
        for (const auto& proof : {piv_proof, mc_proof, visa_proof}) {
            const auto raw_v3 = pyloros::remote_reader::format_proof_response_v3(proof);
            const std::string text_v3(raw_v3.begin(), raw_v3.end());
            check(text_v3.find("X-Pyloros-Protocol: 3\r\n") != std::string::npos,
                  "v3 200 response missing X-Pyloros-Protocol: 3");
            const auto parsed = pyloros::remote_reader::parse_proof_response_v3(raw_v3);
            check(parsed.kind == proof.kind && parsed.signature == proof.signature
                      && parsed.card_authentication_data == proof.card_authentication_data,
                  "v3 proof response round-trip mismatch");

            const auto raw_v2 = pyloros::remote_reader::format_proof_response(proof);
            expect_rejection([&] { static_cast<void>(pyloros::remote_reader::parse_proof_response_v3(raw_v2)); },
                             "X-Pyloros-Protocol v3", "v3 proof parser silently accepted v2 response");
        }
        expect_rejection(
            [] {
                Bytes raw = to_bytes(
                    "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 2\r\nContent-Type: application/octet-stream\r\n"
                    "X-Pyloros-Token-Kind: piv-p256\r\nContent-Length: 4\r\n\r\n");
                raw.insert(raw.end(), {0x30, 0x02, 0x01, 0x01});
                static_cast<void>(pyloros::remote_reader::parse_proof_response_v3(raw));
            },
            "X-Pyloros-Protocol v3", "v3 proof parser accepted X-Pyloros-Protocol: 2");
    }

    // 7. PYL-4: HTTP 422 + confirmed v3 -> PROFILE_DENIED; 422 without v3 -> REMOTE_ERROR.
    {
        const auto denied_v3 = pyloros::remote_reader::format_profile_denied_response();
        const auto parsed_denied = pyloros::remote_reader::parse_error_response(denied_v3);
        check(parsed_denied.status_code == 422 && parsed_denied.protocol_v3_confirmed
                  && pyloros::remote_reader::is_v3_profile_denied_response(parsed_denied),
              "v3 422 response was not recognized as PROFILE_DENIED");

        const auto raw_422_no_v3 = pyloros::remote_reader::format_error_response(422, "Unprocessable Content");
        const auto parsed_422_no_v3 = pyloros::remote_reader::parse_error_response(raw_422_no_v3);
        check(parsed_422_no_v3.status_code == 422 && !parsed_422_no_v3.protocol_v3_confirmed
                  && !pyloros::remote_reader::is_v3_profile_denied_response(parsed_422_no_v3),
              "422 without v3 header was misclassified as PROFILE_DENIED");

        const auto parsed_422_v2 = pyloros::remote_reader::parse_error_response(to_bytes(
            "HTTP/1.1 422 Unprocessable Content\r\nX-Pyloros-Protocol: 2\r\nContent-Length: 0\r\n\r\n"));
        check(parsed_422_v2.status_code == 422 && !parsed_422_v2.protocol_v3_confirmed
                  && !pyloros::remote_reader::is_v3_profile_denied_response(parsed_422_v2),
              "422 with protocol v2 was misclassified as PROFILE_DENIED");

        const auto raw_403_v3 = pyloros::remote_reader::format_error_response_v3(403, "Forbidden");
        const auto parsed_403_v3 = pyloros::remote_reader::parse_error_response(raw_403_v3);
        check(parsed_403_v3.status_code == 403 && parsed_403_v3.protocol_v3_confirmed
                  && !pyloros::remote_reader::is_v3_profile_denied_response(parsed_403_v3),
              "v3 403 response was misclassified as PROFILE_DENIED");

        const auto raw_426_v1 = pyloros::remote_reader::format_error_response(426, "Upgrade Required");
        const auto parsed_426 = pyloros::remote_reader::parse_error_response(raw_426_v1);
        check(parsed_426.status_code == 426 && !parsed_426.protocol_v3_confirmed,
              "Legacy 426 response failed parse_error_response");

        // Malformed v3 request -> HTTP 400 Bad Request is emitted without X-Pyloros-Protocol: 3.
        const auto raw_400 = pyloros::remote_reader::format_error_response(400, "Bad Request");
        const auto parsed_400 = pyloros::remote_reader::parse_error_response(raw_400);
        check(parsed_400.status_code == 400 && !parsed_400.protocol_v3_confirmed
                  && !pyloros::remote_reader::is_v3_profile_denied_response(parsed_400),
              "HTTP 400 error response unexpectedly confirmed protocol v3");

        // Error response without Content-Length and empty body succeeds; with trailing body rejects.
        const auto parsed_no_cl = pyloros::remote_reader::parse_error_response(
            to_bytes("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"));
        check(parsed_no_cl.status_code == 503 && !parsed_no_cl.protocol_v3_confirmed,
              "503 response without Content-Length failed parse");

        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(
                    to_bytes("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nbody")));
            },
            "without Content-Length", "Error response with unexpected body accepted");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(
                    to_bytes("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nab")));
            },
            "length mismatch", "Error response with Content-Length mismatch accepted");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(
                    to_bytes("HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n")));
            },
            "Transfer-Encoding", "Error response with Transfer-Encoding accepted");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(
                    to_bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")));
            },
            "non-error", "200 status accepted by parse_error_response");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(
                    to_bytes("HTTP/1.1 600 Invalid\r\nContent-Length: 0\r\n\r\n")));
            },
            "out-of-range", "600 status accepted by parse_error_response");

        // RFC 9112 §5.1 invalid field name on v3 102/200/422 fails framing without reservation or PROFILE_DENIED.
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_processing_response_v3(to_bytes(
                    "HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol : 3\r\n"
                    "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 5000\r\n\r\n")));
            },
            "Invalid HTTP header field name", "v3 102 accepted whitespace before colon");
        expect_rejection(
            [] {
                Bytes raw = to_bytes(
                    "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol : 3\r\nContent-Type: application/octet-stream\r\n"
                    "X-Pyloros-Token-Kind: piv-p256\r\nContent-Length: 4\r\n\r\n");
                raw.insert(raw.end(), {0x30, 0x02, 0x01, 0x01});
                static_cast<void>(pyloros::remote_reader::parse_proof_response_v3(raw));
            },
            "Invalid HTTP header field name", "v3 200 accepted whitespace before colon");
        expect_rejection(
            [] {
                static_cast<void>(pyloros::remote_reader::parse_error_response(to_bytes(
                    "HTTP/1.1 422 Unprocessable Content\r\nX-Pyloros-Protocol : 3\r\n"
                    "Content-Length: 0\r\n\r\n")));
            },
            "Invalid HTTP header field name", "422 with malformed header name escaped framing error");
    }
}

void test_protocol_v4_requests()
{
    namespace reader = pyloros::remote_reader;
    using pyloros::operation::PamOperation;
    using reader::ProtocolVersion;
    using reader::RequestParseStatus;

    Challenge nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<std::uint8_t>(i);
    }
    const auto request = [&](const std::string& headers) {
        auto raw = to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader\r\n" + headers
                            + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n");
        raw.insert(raw.end(), nonce.begin(), nonce.end());
        return raw;
    };
    const std::string v4 = "X-Pyloros-Protocol: 4\r\n";
    const std::string kinds = "X-Pyloros-Token-Kinds: piv-p256,emv-visa-fdda\r\n";
    const std::string operation = "X-Pyloros-Operation: ";
    const std::string description = "010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33";
    const auto op = operation + description + "\r\n";
    const auto valid = request(v4 + kinds + op);
    const auto parsed = reader::parse_versioned_challenge_request(valid, "reader");
    const auto mask = reader::token_kind_mask_piv_p256 | reader::token_kind_mask_emv_visa_fdda;
    check(parsed.status == RequestParseStatus::ok && parsed.version == ProtocolVersion::v4
              && parsed.challenge == nonce && parsed.requested_token_kinds == mask
              && parsed.operation == PamOperation{"sudo", "alice", "alice", "/dev/pts/3"},
          "Protocol 4 lost the nonce, profiles or operation from the first test vector");

    const auto written = reader::format_challenge_request_v4("reader", nonce, mask, *parsed.operation);
    auto expected = to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader\r\n" + v4 + kinds + op
                             + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n");
    expected.insert(expected.end(), nonce.begin(), nonce.end());
    check(written.bytes == expected, "Protocol 4 must send the canonical description and the original nonce");
    check(reader::fingerprint_hex(written.digest.bytes)
              == "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7",
          "Protocol 4 request digest does not match the first published vector");
    expect_rejection([&] { static_cast<void>(reader::format_challenge_request_v4("reader", nonce, 0, *parsed.operation)); },
                     "must not be empty", "Protocol 4 request omitted the profile list");
    expect_rejection([&] { static_cast<void>(reader::format_challenge_request_v4("reader", nonce, mask, {"", "alice"})); },
                     "no service", "Protocol 4 request omitted the service");

    // At the minimum and maximum lengths, normal HTTP field-name casing and OWS rules still apply.
    const auto minimum = request(v4 + kinds + "x-pyloros-operation:\t0101010161020162 \t\r\n");
    check(reader::parse_versioned_challenge_request(minimum, "reader").operation == PamOperation{"a", "b"},
          "Protocol 4 rejected the shortest operation");
    const auto longest = "01010140" + std::string(128, '6') + "0220" + std::string(64, '6') + "0340"
        + std::string(128, '6') + "0440" + std::string(128, '6');
    const auto maximum = request(v4 + kinds + operation + longest + "\r\n");
    const std::string field(64, 'f');
    check(reader::parse_versioned_challenge_request(maximum, "reader").operation
              == PamOperation{field, std::string(32, 'f'), field, field},
          "Protocol 4 rejected the longest operation");

    const auto reject = [&](const std::string& headers) {
        const auto result = reader::parse_versioned_challenge_request(request(headers), "reader");
        check(result.status == RequestParseStatus::bad_request && result.version == ProtocolVersion::v2
                  && result.challenge == Challenge{} && !result.requested_token_kinds && !result.operation,
              "Malformed operation request did not fail with an empty bad_request");
    };
    reject(op);
    reject("X-Pyloros-Protocol: 2\r\n" + op);
    reject("X-Pyloros-Protocol: 3\r\n" + kinds + op);
    reject(v4 + kinds);
    reject(v4 + op);
    reject(v4 + kinds + op + "x-pyloros-operation: " + description + "\r\n");
    reject(v4 + kinds + op + kinds);
    reject(v4 + kinds + op + v4);
    reject(v4 + "X-Pyloros-Token-Kinds: emv-visa-fdda,piv-p256\r\n" + op);
    reject(v4 + kinds + "X-Pyloros-Operation : " + description + "\r\n");
    reject(v4 + kinds + operation + longest + "00\r\n");
    // Both headers fit on the wire, but the service and account exceed their own limits.
    reject(v4 + kinds + operation + "01010141" + std::string(130, '6') + "020162\r\n");
    reject(v4 + kinds + operation + "01010101610221" + std::string(66, '6') + "\r\n");
    for (const auto* invalid : {
             "", "01010101610201", "01010101610201620", // empty value, too short, odd
             "010101016F020162", "010101016g020162", "01010101 6020162", // uppercase, non-hex, space
             "0201010161020162", "0102010161020162", // unknown format or kind
             "0101010161020262", "010101016102016200", // truncation and trailing data
             "0101010161020162050163", "01010101610201620300", // unknown or empty optional field
             "0101010161020162020162", "0101020162010161", // duplicate or out of order
             "0101010461616161", "0101020461616161", // missing account or service
             "010101010a020162", "010101016102012e", // control character or invalid account
         }) {
        reject(v4 + kinds + operation + invalid + "\r\n");
    }
    expect_rejection([&] { static_cast<void>(reader::parse_challenge_request(valid, "reader")); },
                     "unbound challenge", "Legacy parser exposed an unbound protocol 4 nonce");
    expect_rejection([&] { static_cast<void>(reader::parse_challenge_request(request(op), "reader")); },
                     "operation header", "Legacy parser ignored the operation");
}

void test_protocol_v4_responses()
{
    namespace reader = pyloros::remote_reader;
    using reader::ProtocolVersion;
    const auto v4 = ProtocolVersion::v4;
    const Proof proof{Kind::piv_p256, Bytes{0x30, 0x02, 0x01, 0x01}, {}};
    const auto processing = reader::format_processing_response(500ms, v4);
    const auto success = reader::format_proof_response(proof, v4);
    const auto denied = reader::format_error_response(422, "Unprocessable Content", v4);
    check(processing == to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 4\r\n"
                                 "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 500\r\n\r\n"),
          "Unexpected protocol 4 processing response");
    check(success == to_bytes("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 4\r\n"
                              "Content-Type: application/octet-stream\r\nX-Pyloros-Token-Kind: piv-p256\r\n"
                              "Content-Length: 4\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                              "\x30\x02\x01\x01"),
          "Unexpected protocol 4 proof response");
    check(denied == to_bytes("HTTP/1.1 422 Unprocessable Content\r\nX-Pyloros-Protocol: 4\r\n"
                             "Content-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"),
          "Unexpected protocol 4 profile denial");
    check(reader::parse_processing_response(processing, v4) == 500ms, "Protocol 4 lost the reservation time");
    const auto parsed_proof = reader::parse_proof_response(success, v4);
    check(parsed_proof.kind == proof.kind && parsed_proof.signature == proof.signature,
          "Protocol 4 proof did not round-trip");
    check(reader::parse_error_response(denied).protocol_v4_confirmed,
          "Protocol 4 profile denial was not confirmed");
    for (const auto older : {ProtocolVersion::v2, ProtocolVersion::v3}) {
        const auto old_processing = reader::format_processing_response(500ms, older);
        const auto old_proof = reader::format_proof_response(proof, older);
        const auto old_denial = reader::format_error_response(422, "Unprocessable Content", older);
        expect_rejection([&] { static_cast<void>(reader::parse_processing_response(old_processing, v4)); },
                         "X-Pyloros-Protocol v4", "Protocol 4 accepted an older reservation");
        expect_rejection([&] { static_cast<void>(reader::parse_proof_response(old_proof, v4)); },
                         "X-Pyloros-Protocol v4", "Protocol 4 accepted an older proof");
        check(!reader::parse_error_response(old_denial).protocol_v4_confirmed,
              "An older profile denial confirmed protocol 4");
    }
    constexpr auto v5 = ProtocolVersion::v5;
    const auto processing_v5 = reader::format_processing_response(500ms, v5);
    const auto denied_v5 = reader::format_error_response(422, "Unprocessable Content", v5);
    check(processing_v5 == to_bytes("HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 5\r\n"
                                    "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 500\r\n\r\n"),
          "Unexpected protocol 5 processing response");
    check(denied_v5 == to_bytes("HTTP/1.1 422 Unprocessable Content\r\nX-Pyloros-Protocol: 5\r\n"
                                "Content-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"),
          "Unexpected protocol 5 denial");
    check(reader::parse_processing_response(processing_v5, v5) == 500ms,
          "Protocol 5 lost the reservation time");
    expect_rejection([&] { static_cast<void>(reader::parse_processing_response(processing, v5)); },
                     "X-Pyloros-Protocol v5", "Protocol 5 accepted protocol 4 reservation");
    check(reader::parse_error_response(denied_v5).protocol_v5_confirmed,
          "Protocol 5 error response was not confirmed");
    check(!reader::parse_error_response(denied).protocol_v5_confirmed,
          "Protocol 4 error response falsely confirmed protocol 5");

    const std::string raw_v5_req =
        "POST /v1/pyloros/challenge HTTP/1.1\r\n"
        "Host: reader.home.internal:8443\r\n"
        "X-Pyloros-Protocol: 5\r\n"
        "X-Pyloros-Operation: 010101047375646f040a2f6465762f7074732f33\r\n"
        "X-Pyloros-Token-Kinds: piv-p256\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: 32\r\n\r\n"
        + std::string(32, 'N');
    const auto parsed_v5 = reader::parse_versioned_challenge_request(to_bytes(raw_v5_req), "reader.home.internal:8443");
    check(parsed_v5.status == reader::RequestParseStatus::upgrade_required
              && parsed_v5.version == ProtocolVersion::v5
              && parsed_v5.challenge == Challenge{}
              && !parsed_v5.requested_token_kinds.has_value()
              && !parsed_v5.operation.has_value(),
          "Protocol 5 request must report upgrade_required with version v5 and carry no legacy data");

    reader::Fingerprint fp_a{};
    fp_a.fill(0x11);
    reader::Fingerprint fp_b{};
    fp_b.fill(0x22);
    reader::ClientAllowlist hello_allow;
    hello_allow.enroll(fp_a, "host-a", true);
    hello_allow.enroll(fp_b, "host-b", false);
    check(hello_allow.allows_windows_hello(fp_a), "host-a should allow Windows Hello");
    check(!hello_allow.allows_windows_hello(fp_b), "host-b should not allow Windows Hello");
    hello_allow.enroll(fp_a, "host-a", false);
    check(!hello_allow.allows_windows_hello(fp_a), "re-enrolling host-a with false should disable Windows Hello");

    reader::Fingerprint fp_c{};
    fp_c.fill(0x33);
    reader::ClientAllowlist unstated_allow;
    unstated_allow.enroll(fp_a, "legacy-sdk", true, true);
    unstated_allow.enroll(fp_b, "strict-host", false, false);
    check(unstated_allow.allows_unstated_operation(fp_a)
              && !unstated_allow.allows_unstated_operation(fp_b),
          "ClientAllowlist::allows_unstated_operation mismatch");
    check(unstated_allow.rotate(fp_a, fp_c, "legacy-sdk"), "rotate failed");
    check(unstated_allow.allows_windows_hello(fp_c)
              && unstated_allow.allows_unstated_operation(fp_c)
              && !unstated_allow.allows_unstated_operation(fp_a),
          "rotate must preserve allow_windows_hello and allow_unstated_operation");
    unstated_allow.enroll(fp_c, "legacy-sdk", false, false);
    check(!unstated_allow.allows_unstated_operation(fp_c),
          "re-enrolling with false must clear allow_unstated_operation");

    constexpr auto unknown = static_cast<ProtocolVersion>(7);
    expect_rejection([&] { static_cast<void>(reader::parse_proof_response(success, unknown)); },
                     "Unknown protocol version", "Unknown proof version implicitly downgraded");
    expect_rejection([&] { static_cast<void>(reader::parse_processing_response(processing, unknown)); },
                     "Unknown protocol version", "Unknown reservation version implicitly downgraded");
    expect_rejection([&] { static_cast<void>(reader::parse_processing_response_v3(processing)); },
                     "X-Pyloros-Protocol v3", "Protocol 3 accepted protocol 4 reservation");
    expect_rejection([&] { static_cast<void>(reader::parse_proof_response_v3(success)); },
                     "X-Pyloros-Protocol v3", "Protocol 3 accepted protocol 4 proof");
    check(!reader::is_v3_profile_denied_response(reader::parse_error_response(denied)),
          "Protocol 3 accepted protocol 4 profile denial");
    expect_rejection([&] { static_cast<void>(reader::format_proof_response(proof, unknown)); },
                     "Unknown protocol version", "Unknown response version implicitly downgraded");
}

} // namespace

int main()
{
    try {
        test_fingerprints_and_allowlist();
        test_http_framing();
        test_protocol_v3_framing();
        test_protocol_v4_requests();
        test_protocol_v4_responses();
        test_pending_attempt();
        test_mtls_exchange();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
