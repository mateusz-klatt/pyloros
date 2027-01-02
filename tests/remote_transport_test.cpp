#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#endif

#include "../src/remote_socket_internal.hpp"
#include "emv_fixture.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/remote_transport.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

namespace {

using namespace std::chrono_literals;
namespace rr = pyloros::remote_reader;
using pyloros::ApduExchange;
using pyloros::ReaderCardState;
using pyloros::ReaderObservation;
using pyloros::ReaderStatusPoll;
using pyloros::emv::Profile;
using pyloros::pilot_reader::Dependencies;
using pyloros::pilot_reader::PilotReader;
using pyloros::pilot_reader::SignResult;
using pyloros::presentation::Outcome;
using pyloros::remote_reader::ClientAllowlist;
using pyloros::remote_reader::Fingerprint;
using pyloros::remote_reader::PendingAttempt;
using pyloros::remote_reader::TlsCredentials;
using pyloros::remote_transport::ApprovalController;
using pyloros::remote_transport::ApprovalControllerOptions;
using pyloros::remote_transport::ApprovalEvent;
using pyloros::remote_transport::ApprovalEventKind;
using pyloros::remote_transport::ApprovalPrompt;
using pyloros::remote_transport::ApprovalRequest;
using pyloros::remote_transport::ChallengeHandler;
using pyloros::remote_transport::ClientEndpoint;
using pyloros::remote_transport::PreReservationRejection;
using pyloros::remote_transport::ProxyResponse;
using pyloros::remote_transport::RemoteReaderServer;
using pyloros::remote_transport::ServerConfig;
using pyloros::token::Bytes;
using pyloros::token::Challenge;
using pyloros::token::EnrolledKey;
using pyloros::token::Kind;
using pyloros::token::Proof;

constexpr std::string_view kReader = "ACS ACR1252 Dual Reader PICC 00 00";
constexpr const char* kLoopback = "127.0.0.1";

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

#ifdef _WIN32
using TestSocket = SOCKET;
constexpr TestSocket kInvalidSocket = INVALID_SOCKET;
void close_test_socket(TestSocket fd) noexcept
{
    if (fd != kInvalidSocket) {
        ::closesocket(fd);
    }
}
#else
using TestSocket = int;
constexpr TestSocket kInvalidSocket = -1;
void close_test_socket(TestSocket fd) noexcept
{
    if (fd != kInvalidSocket) {
        ::close(fd);
    }
}
#endif

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Operation>
void expect_throws(Operation operation, std::string_view expected_substr, const char* message)
{
    try {
        operation();
    } catch (const std::runtime_error& error) {
        if (std::string_view(error.what()).find(expected_substr) != std::string_view::npos) {
            return;
        }
        throw std::runtime_error(std::string(message) + " (got: " + error.what() + ")");
    }
    throw std::runtime_error(message);
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> generate_p256_key()
{
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
    check(key != nullptr, "Failed to generate P-256 key");
    return key;
}

std::string write_pubkey_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to serialize pubkey PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty pubkey PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_private_key_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr && PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
          "Failed to serialize private key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty private key PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_cert_pem(X509* cert)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr && PEM_write_bio_X509(bio.get(), cert) == 1, "Failed to serialize cert PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty cert PEM");
    return {data, static_cast<std::size_t>(size)};
}

void add_x509_ext(X509* issuer, X509* subject, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    check(ext != nullptr && X509_add_ext(subject, ext.get(), -1) == 1, "Failed to add X.509 extension");
}

struct TestCa {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key;
    OpenSslPtr<X509, X509_free> cert;
    std::string cert_pem;
    long next_serial = 2;
};

TestCa make_test_ca(const char* cn)
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr && X509_set_version(cert.get(), 2) == 1
              && ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1
              && X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr
              && X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400) != nullptr
              && X509_set_pubkey(cert.get(), key.get()) == 1,
          "Failed to initialize CA certificate");
    OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
    check(name != nullptr
              && X509_NAME_add_entry_by_txt(
                     name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1
              && X509_set_subject_name(cert.get(), name.get()) == 1
              && X509_set_issuer_name(cert.get(), name.get()) == 1,
          "Failed to configure CA subject");
    add_x509_ext(cert.get(), cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_x509_ext(cert.get(), cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    add_x509_ext(cert.get(), cert.get(), NID_subject_key_identifier, "hash");
    check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "Failed to sign CA certificate");
    std::string pem = write_cert_pem(cert.get());
    return TestCa{std::move(key), std::move(cert), std::move(pem)};
}

struct IssuedCert {
    std::string cert_pem;
    std::string key_pem;
    Fingerprint fingerprint{};
};

IssuedCert issue_leaf_cert(TestCa& ca,
                           const char* cn,
                           const char* dns_san,
                           const char* eku,
                           long not_before = -3600,
                           long not_after = 3600)
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr && X509_set_version(cert.get(), 2) == 1
              && ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), ca.next_serial++) == 1
              && X509_gmtime_adj(X509_getm_notBefore(cert.get()), not_before) != nullptr
              && X509_gmtime_adj(X509_getm_notAfter(cert.get()), not_after) != nullptr
              && X509_set_pubkey(cert.get(), key.get()) == 1,
          "Failed to initialize leaf certificate");
    OpenSslPtr<X509_NAME, X509_NAME_free> subject(X509_NAME_new(), X509_NAME_free);
    check(subject != nullptr
              && X509_NAME_add_entry_by_txt(
                     subject.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1
              && X509_set_subject_name(cert.get(), subject.get()) == 1
              && X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.cert.get())) == 1,
          "Failed to configure leaf subject/issuer");
    add_x509_ext(ca.cert.get(), cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_x509_ext(ca.cert.get(), cert.get(), NID_key_usage, "critical,digitalSignature");
    add_x509_ext(ca.cert.get(), cert.get(), NID_ext_key_usage, eku);
    if (dns_san != nullptr) {
        const std::string san = std::string("DNS:") + dns_san;
        add_x509_ext(ca.cert.get(), cert.get(), NID_subject_alt_name, san.c_str());
    }
    add_x509_ext(ca.cert.get(), cert.get(), NID_authority_key_identifier, "keyid:always");
    check(X509_sign(cert.get(), ca.key.get(), EVP_sha256()) > 0, "Failed to sign leaf certificate");
    IssuedCert out;
    out.cert_pem = write_cert_pem(cert.get());
    out.key_pem = write_private_key_pem(key.get());
    out.fingerprint = pyloros::remote_reader::certificate_sha256_pem(out.cert_pem);
    return out;
}

Bytes sign_p256_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
              && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
          "Failed to init P-256 signer");
    std::size_t len = 0;
    check(EVP_PKEY_sign(ctx.get(), nullptr, &len, digest.data(), digest.size()) == 1, "Failed to size P-256 sig");
    Bytes sig(len);
    check(EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), digest.size()) == 1, "Failed to sign P-256");
    sig.resize(len);
    return sig;
}

ApduExchange make_piv_exchange(EVP_PKEY* key)
{
    const auto select_piv = pyloros::piv::build_select_command();
    return [key, select_piv](std::span<const std::uint8_t> cmd) -> Bytes {
        if (std::ranges::equal(cmd, select_piv)) {
            return {0x61, 0x00, 0x90, 0x00};
        }
        const auto sig = sign_p256_digest(key, cmd.subspan(11, 32));
        Bytes reply{0x7c, static_cast<std::uint8_t>(sig.size() + 2), 0x82, static_cast<std::uint8_t>(sig.size())};
        reply.insert(reply.end(), sig.begin(), sig.end());
        reply.push_back(0x90);
        reply.push_back(0x00);
        return reply;
    };
}

class SyntheticEmvCard {
public:
    SyntheticEmvCard() : rsa_key_(EVP_RSA_gen(1024), EVP_PKEY_free)
    {
        check(rsa_key_ != nullptr, "Failed to generate synthetic RSA key");
        public_key_ = pyloros::emv::read_public_key(write_pubkey_pem(rsa_key_.get()));
    }

    [[nodiscard]] const pyloros::emv::RsaPublicKey& public_key() const noexcept { return public_key_; }

    [[nodiscard]] ApduExchange make_mastercard_exchange(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const auto sig = build_sig(0x05, dyn, Bytes(un.begin(), un.end()));
        auto replies = emv_fixture::replies(Profile::mastercard_cda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                     emv_fixture::tlv("9F4B", sig)})));
        return make_emv_exchange(std::move(replies));
    }

    [[nodiscard]] ApduExchange make_visa_exchange(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const auto sig = build_sig(0x95, {0x04, 0xaa, 0xbb, 0xcc, 0xdd}, context);
        auto replies = emv_fixture::replies(Profile::visa_fdda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                     emv_fixture::tlv("9F69", card_auth_data)})));
        return make_emv_exchange(std::move(replies));
    }

private:
    static ApduExchange make_emv_exchange(std::vector<Bytes> replies)
    {
        const auto select_piv = pyloros::piv::build_select_command();
        auto index = std::make_shared<std::size_t>(0);
        return [select_piv, replies = std::move(replies), index](std::span<const std::uint8_t> cmd) -> Bytes {
            if (std::ranges::equal(cmd, select_piv)) {
                return {0x6a, 0x82};
            }
            check(*index < replies.size(), "Unexpected extra EMV APDU");
            return replies[(*index)++];
        };
    }

    Bytes build_sig(std::uint8_t format, const Bytes& dynamic_data, const Bytes& context_tail) const
    {
        const std::size_t mod_len = public_key_.modulus.size();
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

        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        check(EVP_PKEY_get_bn_param(rsa_key_.get(), "n", &raw_n) == 1
                  && EVP_PKEY_get_bn_param(rsa_key_.get(), "d", &raw_d) == 1,
              "Missing RSA params");
        OpenSslPtr<BIGNUM, BN_free> n(raw_n, BN_free);
        OpenSslPtr<BIGNUM, BN_free> d(raw_d, BN_free);
        OpenSslPtr<BIGNUM, BN_free> m(BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), BN_free);
        OpenSslPtr<BIGNUM, BN_free> sig_bn(BN_new(), BN_free);
        OpenSslPtr<BN_CTX, BN_CTX_free> ctx(BN_CTX_new(), BN_CTX_free);
        check(m != nullptr && sig_bn != nullptr && ctx != nullptr
                  && BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
              "Raw RSA sign failed");
        Bytes sig(mod_len);
        check(BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
                  == static_cast<int>(sig.size()),
              "Raw RSA serialization failed");
        return sig;
    }

    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> rsa_key_;
    pyloros::emv::RsaPublicKey public_key_;
};

// Raw TLS 1.3 helper client for exercising TCP fragmentation, whitespace OWS, and malformed HTTP requests.
std::string raw_mtls_exchange(std::uint16_t port,
                              const TlsCredentials& creds,
                              const std::vector<std::string>& chunks,
                              const std::atomic<bool>* hold_open = nullptr,
                              bool trickle = false,
                              const std::function<void(SSL*)>& on_connected = {})
{
    OpenSslPtr<SSL_CTX, SSL_CTX_free> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    check(ctx != nullptr && SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1,
          "Failed to create raw test SSL_CTX");
    OpenSslPtr<BIO, BIO_free> ca_bio(BIO_new_mem_buf(creds.ca_pem.data(), static_cast<int>(creds.ca_pem.size())), BIO_free);
    OpenSslPtr<X509, X509_free> ca_cert(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), X509_free);
    OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
    check(X509_STORE_add_cert(store.get(), ca_cert.get()) == 1, "Failed to add raw test CA");
    SSL_CTX_set_cert_store(ctx.get(), store.release());

    OpenSslPtr<BIO, BIO_free> cert_bio(BIO_new_mem_buf(creds.cert_pem.data(), static_cast<int>(creds.cert_pem.size())), BIO_free);
    OpenSslPtr<X509, X509_free> leaf(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr), X509_free);
    OpenSslPtr<BIO, BIO_free> key_bio(BIO_new_mem_buf(creds.key_pem.data(), static_cast<int>(creds.key_pem.size())), BIO_free);
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    check(SSL_CTX_use_certificate(ctx.get(), leaf.get()) == 1 && SSL_CTX_use_PrivateKey(ctx.get(), key.get()) == 1,
          "Failed to load raw test client credentials");

    TestSocket fd = ::socket(AF_INET, SOCK_STREAM, 0);
    check(fd != kInvalidSocket, "Failed to open raw test socket");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    check(::inet_pton(AF_INET, kLoopback, &addr.sin_addr) == 1, "inet_pton failed");
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0) {
        close_test_socket(fd);
        return "";
    }

    OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx.get()), SSL_free);
    check(ssl != nullptr && SSL_set_fd(ssl.get(), static_cast<int>(fd)) == 1, "Failed to bind raw SSL");
    if (SSL_connect(ssl.get()) != 1) {
        close_test_socket(fd);
        return "";
    }

    if (on_connected) {
        on_connected(ssl.get());
    }
    for (std::size_t i = 0; i < chunks.size(); ++i) {
        if (!chunks[i].empty()) {
            const int rc = SSL_write(ssl.get(), chunks[i].data(), static_cast<int>(chunks[i].size()));
            if (rc <= 0) {
                close_test_socket(fd);
                return "";
            }
        }
        if (i + 1 < chunks.size()) {
            std::this_thread::sleep_for(15ms);
        }
    }

    while (hold_open != nullptr && hold_open->load()) {
        if (trickle && SSL_write(ssl.get(), "A", 1) <= 0) {
            break;
        }
        std::this_thread::sleep_for(5ms);
    }

    std::string response;
    std::array<char, 1024> buf{};
    for (;;) {
        const int rd = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
        if (rd <= 0) {
            break;
        }
        response.append(buf.data(), static_cast<std::size_t>(rd));
    }
    static_cast<void>(SSL_shutdown(ssl.get()));
    close_test_socket(fd);
    return response;
}

std::string wire_text(const Bytes& bytes)
{
    return {bytes.begin(), bytes.end()};
}

// Compare the entire final response so that an error cannot leak a proof in a header or body.
void check_reserved_v3_error(const std::string& response, const Bytes& error)
{
    const auto end = response.find("\r\n\r\n");
    check(end != std::string::npos, "Missing v3 reservation");
    const Bytes processing(response.begin(), response.begin() + static_cast<std::ptrdiff_t>(end + 4));
    check(rr::parse_processing_response_v3(processing) > 0ms, "Invalid v3 reservation lifetime");
    check(response.substr(end + 4) == wire_text(error), "Unexpected v3 error after reservation");
}

void test_pilot_result_mapping()
{
    const Proof sample{Kind::piv_p256, Bytes(64, 0x30), {}};
    const auto ok = pyloros::remote_transport::response_from_pilot_result({"1", Outcome::signed_ok, sample, 1});
    check(ok.http_status == 200 && ok.proof.has_value(), "signed_ok should map to 200");

    const auto ok_no_proof = pyloros::remote_transport::response_from_pilot_result({"2", Outcome::signed_ok, std::nullopt, 1});
    check(ok_no_proof.http_status == 400 && !ok_no_proof.proof.has_value(), "signed_ok without proof should map to 400");

    check(pyloros::remote_transport::response_from_pilot_result({"3", Outcome::busy, std::nullopt, 0}).http_status == 409,
          "busy should map to 409");
    check(pyloros::remote_transport::response_from_pilot_result({"4", Outcome::deadline, std::nullopt, 0}).http_status == 504,
          "deadline should map to 504");
    check(pyloros::remote_transport::response_from_pilot_result({"5", Outcome::unavailable, std::nullopt, 0}).http_status == 503,
          "unavailable should map to 503");
    check(pyloros::remote_transport::response_from_pilot_result({"6", Outcome::signing_failed, std::nullopt, 1}).http_status == 502,
          "signing_failed should map to 502");
    check(pyloros::remote_transport::response_from_pilot_result({"7", Outcome::disconnected, std::nullopt, 0}).http_status == 400,
          "disconnected should map to 400");
}

void test_end_to_end_multi_token_pilot_over_mtls_tcp()
{
    auto ca = make_test_ca("Pyloros Transport CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-1", "client-1.home.internal", "clientAuth");
    const auto client_cert_v2 = issue_leaf_cert(ca, "client-1-v2", "client-1.home.internal", "clientAuth");
    const auto unenrolled_cert = issue_leaf_cert(ca, "client-2", "client-2.home.internal", "clientAuth");

    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials client_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
    const TlsCredentials client_v2_creds{ca.cert_pem, client_cert_v2.cert_pem, client_cert_v2.key_pem};
    const TlsCredentials unenrolled_creds{ca.cert_pem, unenrolled_cert.cert_pem, unenrolled_cert.key_pem};

    ClientAllowlist allowlist;
    allowlist.enroll(client_cert.fingerprint, "workstation-1");

    // Multi-key account: YubiKey PIV + Walletmor Mastercard CDA + Old Visa fDDA.
    const auto yubikey_evp = generate_p256_key();
    const SyntheticEmvCard walletmor_mc;
    const SyntheticEmvCard old_visa;
    const SyntheticEmvCard rogue_mc;

    const std::vector<EnrolledKey> account_keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
        pyloros::token::parse_public_key_pem(Kind::emv_mastercard_cda,
                                             pyloros::emv::write_public_key(walletmor_mc.public_key())),
        pyloros::token::parse_public_key_pem(Kind::emv_visa_fdda,
                                             pyloros::emv::write_public_key(old_visa.public_key())),
    };

    std::mutex sim_mutex;
    std::condition_variable sim_cv;
    std::deque<ReaderObservation> events;
    ApduExchange active_card;
    bool block_on_wait = false;
    bool in_wait = false;
    bool release_wait = false;
    unsigned int failing_card_sessions = 0;

    Dependencies deps;
    deps.poll_slice = 50ms;
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            std::unique_lock lock(sim_mutex);
            if (timeout > 0ms && block_on_wait) {
                in_wait = true;
                sim_cv.notify_all();
                sim_cv.wait(lock, [&] { return release_wait; });
            }
            if (events.empty()) {
                return {ReaderCardState::unchanged, true};
            }
            const auto next = events.front();
            events.pop_front();
            return next;
        });
    };
    deps.with_card_session = [&](const std::string&,
                                 const std::function<void(const ApduExchange&)>& use) {
        ApduExchange card_copy;
        bool should_fail = false;
        {
            std::scoped_lock lock(sim_mutex);
            card_copy = active_card;
            should_fail = failing_card_sessions > 0;
            failing_card_sessions -= should_fail ? 1U : 0U;
        }
        if (should_fail) {
            throw std::runtime_error("Card removed mid-APDU");
        }
        use(card_copy);
    };

    PilotReader pilot(std::string(kReader), std::move(deps));

    ServerConfig server_cfg;
    server_cfg.listen_host = kLoopback;
    server_cfg.listen_port = 0;
    server_cfg.expected_host_header = "reader.home.internal:8443";
    server_cfg.credentials = server_creds;
    server_cfg.max_connections = 4;
    server_cfg.accept_poll_interval = 20ms;

    RemoteReaderServer server(server_cfg, allowlist, pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_pilot_handler(pilot));
    check(server.bound_port() != 0, "Expected ephemeral bound port");
    check(server.expected_host_header() == "reader.home.internal:8443", "Expected host header mismatch");
    check(!server.is_running(), "Server must not report running before start()");
    server.start();
    server.start(); // Idempotent double start.
    check(server.is_running(), "Server must report running after start()");

    const ClientEndpoint endpoint{
        kLoopback,
        server.bound_port(),
        "reader.home.internal",
        "reader.home.internal:8443",
        client_creds,
    };

    // 1. YubiKey PIV P-256 fresh tap over real TCP mTLS 1.3.
    {
        const auto challenge = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, challenge, 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        check(res.verified && res.reserved && res.http_status == 200 && res.token_kind == Kind::piv_p256,
              "Remote YubiKey PIV fresh tap failed");
    }

    // A PIV card presented for an EMV-only request may be identified, never authenticated.
    {
        auto apdus = std::make_shared<std::atomic<unsigned>>(0);
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = [apdus](std::span<const std::uint8_t> cmd) -> Bytes {
                ++*apdus;
                check(std::ranges::equal(cmd, pyloros::piv::build_select_command()),
                      "Excluded card received a non-SELECT command");
                return {0x90, 0x00};
            };
        }
        const auto request = rr::format_challenge_request_v3(
            server.expected_host_header(), pyloros::piv::generate_challenge(), rr::token_kind_mask_emv_visa_fdda);
        const auto response = raw_mtls_exchange(server.bound_port(), client_creds, {wire_text(request)});
        check_reserved_v3_error(response, rr::format_profile_denied_response());
        check(apdus->load() == 1U && !pilot.owner().has_value(), "Excluded card was used or remained reserved");
    }

    // 2. Walletmor / Mastercard CDA fresh tap (seated -> empty -> present_usable) over real TCP mTLS 1.3.
    {
        const auto challenge = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {
                {ReaderCardState::present_usable, false},
                {ReaderCardState::empty, false},
                {ReaderCardState::present_usable, false},
            };
            active_card = walletmor_mc.make_mastercard_exchange(challenge);
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, challenge, 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        check(res.verified && res.reserved && res.http_status == 200 && res.token_kind == Kind::emv_mastercard_cda,
              "Remote Walletmor Mastercard CDA fresh tap failed");
    }

    // 3. Old Visa qVSDC fDDA v1 fresh tap over real TCP mTLS 1.3 (transports tag 9F69).
    {
        const auto challenge = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = old_visa.make_visa_exchange(challenge);
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, challenge, 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        check(res.verified && res.reserved && res.http_status == 200 && res.token_kind == Kind::emv_visa_fdda,
              "Remote Visa fDDA fresh tap failed");
    }

    // 4. Unenrolled rogue Mastercard -> HTTP 200 but local verification fails and consumes attempt.
    {
        const auto challenge = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = rogue_mc.make_mastercard_exchange(challenge);
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, challenge, 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        check(!res.verified && res.reserved && res.http_status == 200 && res.token_kind == Kind::emv_mastercard_cda,
              "Rogue card must fail client-side verification");
        check(!attempt.verify(Proof{Kind::piv_p256, Bytes(64, 0x30), {}}, "reader.home.internal"),
              "Failed attempt must remain consumed");
    }

    // 5. Concurrent second request while PilotReader is waiting -> HTTP 409 Conflict immediately (not reserved)!
    {
        const auto ch1 = pyloros::piv::generate_challenge();
        const auto ch2 = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = walletmor_mc.make_mastercard_exchange(ch1);
            block_on_wait = true;
            in_wait = false;
            release_wait = false;
        }
        PendingAttempt attempt1("reader.home.internal", "mateusz", account_keys, ch1, 5s);
        pyloros::remote_reader::ExchangeResult res1;
        std::thread t1([&] { res1 = pyloros::remote_transport::request_remote_proof(endpoint, attempt1); });
        {
            std::unique_lock lock(sim_mutex);
            sim_cv.wait(lock, [&] { return in_wait; });
        }

        PendingAttempt attempt2("reader.home.internal", "mateusz", account_keys, ch2, 5s);
        const auto res2 = pyloros::remote_transport::request_remote_proof(endpoint, attempt2);
        check(!res2.verified && !res2.reserved && res2.http_status == 409 && !res2.token_kind.has_value(),
              "Concurrent request must receive 409 Conflict without reservation");

        {
            std::scoped_lock lock(sim_mutex);
            block_on_wait = false;
            release_wait = true;
        }
        sim_cv.notify_all();
        t1.join();
        check(res1.verified && res1.reserved && res1.http_status == 200 && res1.token_kind == Kind::emv_mastercard_cda,
              "First owner request must still succeed after second got 409");
    }

    // 6. Reader unavailable -> 503 (reserved=false); Card removed mid-signing on every tap -> 502
    //    (reserved=true), but only on the first tap -> 200.
    {
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::unavailable, false}};
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        check(!res.verified && !res.reserved && res.http_status == 503,
              "Unavailable reader must return 503 without reservation");
    }
    for (const unsigned int failing_sessions : {1U, pyloros::presentation::max_sign_calls}) {
        {
            std::scoped_lock lock(sim_mutex);
            events.clear();
            for (unsigned int tap = 0; tap < pyloros::presentation::max_sign_calls; ++tap) {
                events.push_back({ReaderCardState::empty, false});
                events.push_back({ReaderCardState::present_usable, false});
            }
            active_card = make_piv_exchange(yubikey_evp.get());
            failing_card_sessions = failing_sessions;
        }
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        const bool another_tap_helps = failing_sessions == 1;
        check(res.verified == another_tap_helps && res.reserved
                  && res.http_status == (another_tap_helps ? 200 : 502),
              "Card APDU errors after reservation must return 502 only after the last allowed tap");
    }

    // 7. Unenrolled client certificate -> 403 Forbidden (reserved=false); certificate rotation works cleanly.
    {
        ClientEndpoint unenrolled_ep = endpoint;
        unenrolled_ep.credentials = unenrolled_creds;
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys, pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(unenrolled_ep, attempt);
        check(!res.verified && !res.reserved && res.http_status == 403,
              "Unenrolled client must receive 403 without reservation");
    }
    check(allowlist.rotate(client_cert.fingerprint, client_cert_v2.fingerprint, "workstation-1"),
          "Certificate rotation failed");
    {
        PendingAttempt old_attempt("reader.home.internal", "mateusz", account_keys, pyloros::piv::generate_challenge(), 5s);
        const auto old_res = pyloros::remote_transport::request_remote_proof(endpoint, old_attempt);
        check(!old_res.verified && !old_res.reserved && old_res.http_status == 403,
              "Rotated-out client must receive 403 without reservation");

        ClientEndpoint v2_ep = endpoint;
        v2_ep.credentials = client_v2_creds;
        const auto ch = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        PendingAttempt v2_attempt("reader.home.internal", "mateusz", account_keys, ch, 5s);
        const auto v2_res = pyloros::remote_transport::request_remote_proof(v2_ep, v2_attempt);
        check(v2_res.verified && v2_res.reserved && v2_res.http_status == 200, "Rotated-in client must succeed");
    }

    server.stop();
    check(!server.is_running(), "Server must report stopped after stop()");
    server.stop(); // Idempotent double stop.

    // 8. Direct make_pilot_handler coverage for empty on_reserved and failing on_reserved (0 card calls).
    {
        auto direct = pyloros::remote_transport::make_pilot_handler(pilot);
        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        ApprovalRequest no_cb_req;
        no_cb_req.challenge = pyloros::piv::generate_challenge();
        no_cb_req.authorized_client_host = "workstation-1";
        no_cb_req.deadline = std::chrono::steady_clock::now() + 5s;
        const auto ok_direct = direct(no_cb_req);
        check(ok_direct.http_status == 200 && ok_direct.proof.has_value(),
              "Direct make_pilot_handler without on_reserved failed");

        {
            std::scoped_lock lock(sim_mutex);
            events = {{ReaderCardState::empty, false}, {ReaderCardState::present_usable, false}};
        }
        ApprovalRequest fail_cb_req = no_cb_req;
        fail_cb_req.on_reserved = [](std::chrono::milliseconds) { return false; };
        const auto cancelled = direct(fail_cb_req);
        check(cancelled.http_status == 400 && !cancelled.proof.has_value(),
              "Direct make_pilot_handler failing on_reserved must cancel cleanly");
    }
}

void test_proxy_profile_negotiation(ServerConfig cfg, const ClientAllowlist& allowlist,
                                    const TlsCredentials& client_creds, EVP_PKEY* key)
{
    const auto challenge = pyloros::piv::generate_challenge();
    cfg.expected_host_header = "reader.home.internal:8443";
    const auto v2 = wire_text(rr::format_challenge_request(cfg.expected_host_header, challenge));
    const auto v3 = [&](rr::TokenKindMask kinds) {
        return wire_text(rr::format_challenge_request_v3(cfg.expected_host_header, challenge, kinds));
    };
    const auto exchange = [&](const RemoteReaderServer& server, const std::string& request) {
        return raw_mtls_exchange(server.bound_port(), client_creds, {request});
    };
    const auto piv = rr::token_kind_mask_piv_p256;
    const auto visa = rr::token_kind_mask_emv_visa_fdda;
    std::atomic<unsigned> calls{0};
    const ChallengeHandler legacy = [&](const Challenge&, std::string_view, pyloros::presentation::TimePoint) {
        ++calls;
        return ProxyResponse{503, "Unavailable", std::nullopt};
    };
    for (const auto invalid : {0U, rr::token_kind_mask_all | 8U}) {
        cfg.allowed_token_kinds = invalid;
        expect_throws([&] { RemoteReaderServer s(cfg, allowlist, legacy); }, "token policy",
                      "Invalid token policy accepted");
    }
    cfg.allowed_token_kinds = rr::token_kind_mask_all;
    {
        RemoteReaderServer server(cfg, allowlist, legacy);
        server.start();
        check(exchange(server, v3(piv)) == wire_text(rr::format_error_response_v3(426, "Upgrade Required"))
                  && calls.load() == 0U, "Legacy callback received a v3 request");
        check(exchange(server, v2) == wire_text(rr::format_error_response(503, "Unavailable"))
                  && calls.load() == 1U, "Unrestricted legacy v2 callback changed");
    }
    cfg.allowed_token_kinds = piv | rr::token_kind_mask_emv_mastercard_cda;
    {
        RemoteReaderServer server(cfg, allowlist, legacy);
        server.start();
        check(exchange(server, v2) == wire_text(rr::format_error_response(502, "Bad Gateway"))
                  && calls.load() == 1U, "Restricted v2 request reached a legacy callback");
    }

    calls = 0;
    enum class Reply { proof, no_reservation, excluded, busy, fail };
    std::atomic<Reply> reply{Reply::proof};
    std::atomic<bool> observed_denial{false};
    cfg.on_pre_reservation_rejection = [&](const PreReservationRejection& rejection) {
        if (rejection.http_status == 422 && rejection.protocol == rr::ProtocolVersion::v3
            && rejection.allowed_token_kinds == 0U && rejection.authorized_client_host == "workstation-sec") {
            observed_denial = true;
        }
    };
    RemoteReaderServer server(cfg, allowlist, pyloros::remote_transport::with_approval,
        [&](const ApprovalRequest& req) -> ProxyResponse {
            ++calls;
            check(req.challenge == challenge, "Proxy changed the challenge");
            check(req.allowed_token_kinds == (req.protocol == rr::ProtocolVersion::v3 ? piv : cfg.allowed_token_kinds),
                  "Proxy did not apply the intersection");
            const auto mode = reply.load();
            if (mode == Reply::busy) {
                return {409, "Conflict", std::nullopt};
            }
            if (mode != Reply::no_reservation) {
                check(req.on_reserved(2000ms), "Reservation failed");
                check(!req.on_reserved(2000ms), "Duplicate reservation accepted");
            }
            if (mode == Reply::fail) {
                throw std::runtime_error("Internal details must not reach the peer");
            }
            if (mode == Reply::excluded) {
                return {200, "OK", Proof{Kind::emv_visa_fdda, Bytes(128, 0x55), {1, 2, 3, 4, 5}}};
            }
            return {200, "OK", pyloros::token::sign_challenge(make_piv_exchange(key), req.challenge)};
        });
    server.start();

    const auto malformed = [&](std::string_view headers) {
        const auto request = "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + cfg.expected_host_header
            + "\r\n" + std::string(headers)
            + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
            + std::string(challenge.begin(), challenge.end());
        check(exchange(server, request) == wire_text(rr::format_error_response(400, "Bad Request")),
              "Malformed negotiation was not refused before reservation");
    };
    for (const auto* header : {
             "",
             "X-Pyloros-Token-Kinds: \r\n",
             "X-Pyloros-Token-Kinds: piv-p256\r\nx-pyloros-token-kinds: piv-p256\r\n",
             "X-Pyloros-Token-Kinds: piv-p256,piv-p256\r\n",
             "X-Pyloros-Token-Kinds: piv-p256,,emv-visa-fdda\r\n",
             "X-Pyloros-Token-Kinds: piv-p256,unknown\r\n",
             "X-Pyloros-Token-Kinds: emv-mastercard-cda,piv-p256\r\n",
         }) {
        malformed(std::string("X-Pyloros-Protocol: 3\r\n") + header);
    }
    malformed("X-Pyloros-Protocol: 2\r\nX-Pyloros-Token-Kinds: piv-p256\r\n");
    check(exchange(server, v3(visa)) == wire_text(rr::format_profile_denied_response())
              && observed_denial.load() && calls.load() == 0U,
          "Malformed or disjoint request reached the handler");

    const auto overlap = v3(piv | visa);
    const auto response = exchange(server, overlap);
    const auto processing = wire_text(rr::format_processing_response_v3(2000ms));
    check(response.starts_with(processing), "Missing v3 reservation for partial intersection");
    const auto proof = rr::parse_proof_response_v3(
        Bytes(response.begin() + static_cast<std::ptrdiff_t>(processing.size()), response.end()));
    pyloros::token::verify_proof(pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(key)),
                                 challenge, proof);
    reply = Reply::busy;
    check(exchange(server, overlap) == wire_text(rr::format_error_response_v3(409, "Conflict")),
          "Missing protocol version on v3 busy response");
    reply = Reply::no_reservation;
    const auto internal_error = rr::format_error_response_v3(500, "Internal Server Error");
    check(exchange(server, overlap) == wire_text(internal_error), "v3 proof returned without reservation");
    reply = Reply::fail;
    check_reserved_v3_error(exchange(server, overlap), internal_error);
    reply = Reply::excluded;
    check_reserved_v3_error(exchange(server, overlap), rr::format_profile_denied_response());
    check(exchange(server, v2) == wire_text(rr::format_processing_response(2000ms))
              + wire_text(rr::format_error_response(502, "Bad Gateway")),
          "v2 request widened restricted policy or leaked a proof");
}

void test_proxy_bound_operation(ServerConfig cfg, const ClientAllowlist& allowlist,
                                const TlsCredentials& client_creds, EVP_PKEY* key)
{
    using pyloros::remote_transport::detail::derive_comparison_code;
    constexpr auto v4 = rr::ProtocolVersion::v4;
    cfg.expected_host_header = "reader.home.internal:8443";
    cfg.allowed_token_kinds = rr::token_kind_mask_piv_p256;
    cfg.on_pre_reservation_rejection = {};
    cfg.supports_operation_binding = true;

    // First published vector. The client knows the expected result independently of proxy code.
    Challenge nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<std::uint8_t>(i);
    }
    constexpr Challenge bound{
        0x9c, 0xd1, 0xab, 0xdc, 0x6f, 0x1a, 0x87, 0xe4, 0x5c, 0x24, 0xb6, 0xf0, 0x93, 0x21, 0x20, 0x85,
        0xf8, 0x61, 0x88, 0x16, 0xb6, 0x79, 0xaa, 0x79, 0xa1, 0x8a, 0xe4, 0x45, 0x19, 0xe6, 0x00, 0xfc};
    const std::string operation_header =
        "X-Pyloros-Operation: 010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33\r\n";
    const auto request = [&](std::string_view profiles, const std::string& header) {
        return "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + cfg.expected_host_header
            + "\r\nX-Pyloros-Protocol: 4\r\nX-Pyloros-Token-Kinds: " + std::string(profiles) + "\r\n" + header
            + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
            + std::string(nonce.begin(), nonce.end());
    };
    std::atomic<unsigned> calls{0};
    std::mutex code_mutex;
    std::string server_code;
    RemoteReaderServer server(cfg, allowlist, pyloros::remote_transport::with_approval,
        [&](const ApprovalRequest& req) -> ProxyResponse {
            ++calls;
            check(req.protocol == v4 && req.challenge == bound && req.allowed_token_kinds == cfg.allowed_token_kinds
                      && req.operation == pyloros::operation::PamOperation{"sudo", "alice", "alice", "/dev/pts/3"},
                  "Wrong operation, protocol, policy or signing challenge");
            {
                std::scoped_lock lock(code_mutex);
                server_code = req.comparison_code;
            }
            check(req.on_reserved(2000ms), "v4 reservation failed");
            return {200, "OK", pyloros::token::sign_challenge(make_piv_exchange(key), req.challenge)};
        });
    server.start();
    for (const auto& invalid : {request("piv-p256", ""),
                                request("piv-p256", operation_header + operation_header),
                                request("piv-p256", "X-Pyloros-Operation: 010101016102014A\r\n"),
                                request("piv-p256", "X-Pyloros-Operation: 0101010161020100\r\n")}) {
        check(raw_mtls_exchange(server.bound_port(), client_creds, {invalid})
                  == wire_text(rr::format_error_response(400, "Bad Request")),
              "Malformed operation reached reservation");
    }
    check(raw_mtls_exchange(server.bound_port(), client_creds, {request("emv-visa-fdda", operation_header)})
              == wire_text(rr::format_error_response(422, "Unprocessable Content", v4)) && calls.load() == 0,
          "v4 profile denial must precede reservation");
    std::string bound_code;
    std::string nonce_code;
    const auto valid = request("piv-p256", operation_header);
    const auto response = raw_mtls_exchange(server.bound_port(), client_creds, {valid}, nullptr, false, [&](SSL* ssl) {
        bound_code = derive_comparison_code(ssl, bound);
        nonce_code = derive_comparison_code(ssl, nonce);
    });
    const auto processing = wire_text(rr::format_processing_response(2000ms, v4));
    check(response.starts_with(processing + "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 4\r\n") && calls.load() == 1,
          "Expected one v4 reservation and a v4 proof");
    const auto proof = rr::parse_proof_response(
        Bytes(response.begin() + static_cast<std::ptrdiff_t>(processing.size()), response.end()));
    pyloros::token::verify_proof(pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(key)),
                                 bound, proof);
    {
        std::scoped_lock lock(code_mutex);
        check(server_code == bound_code && server_code != nonce_code, "v4 comparison must use the bound challenge");
    }

    // Both ends must use the published signing challenge. The callback runs
    // between the reservation and proof and must not change this attempt.
    const auto enrolled = pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(key));
    ClientEndpoint endpoint{kLoopback, server.bound_port(), "reader.home.internal", cfg.expected_host_header,
                            client_creds};
    endpoint.operation = pyloros::operation::PamOperation{"sudo", "alice", "alice", "/dev/pts/3"};
    endpoint.allowed_token_kinds = rr::token_kind_mask_piv_p256;
    std::string client_code;
    endpoint.on_approval_prompt = [&](const ApprovalPrompt& prompt) {
        client_code = prompt.comparison_code;
        endpoint.operation.reset();
        endpoint.allowed_token_kinds.reset();
    };
    PendingAttempt attempt(endpoint.server_dns_name, "alice", {enrolled}, nonce, 5s);
    const auto result = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
    check(result.verified && result.reserved && result.http_status == 200 && calls.load() == 2,
          "The v4 client did not verify a bound proof");
    std::scoped_lock lock(code_mutex);
    check(!client_code.empty() && server_code == client_code, "v4 comparison codes differ");
}

void test_security_framing_validation_and_connection_cap()
{
    auto ca = make_test_ca("Pyloros Sec CA");
    auto other_ca = make_test_ca("Rogue CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto wildcard_cert = issue_leaf_cert(ca, "reader-wc", "*.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-1", "client-1.home.internal", "clientAuth");
    const auto rogue_client_cert = issue_leaf_cert(other_ca, "rogue", "rogue.home.internal", "clientAuth");

    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials wildcard_creds{ca.cert_pem, wildcard_cert.cert_pem, wildcard_cert.key_pem};
    const TlsCredentials client_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
    const TlsCredentials rogue_client_creds{ca.cert_pem, rogue_client_cert.cert_pem, rogue_client_cert.key_pem};

    const auto token_key = generate_p256_key();
    const auto enrolled = pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(token_key.get()));
    const std::vector<EnrolledKey> keys{enrolled};

    ClientAllowlist allowlist;
    allowlist.enroll(client_cert.fingerprint, "workstation-sec");

    // Validation checks on ServerConfig and ClientEndpoint (also covers all branches of is_clean_header_token).
    const ChallengeHandler dummy_handler = [](const Challenge&, std::string_view, pyloros::presentation::TimePoint) {
        return ProxyResponse{503, "Unavailable", std::nullopt};
    };
    {
        ServerConfig bad;
        bad.credentials = server_creds;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "listen host", "Empty listen host accepted");
        bad.listen_host = "bad host";
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "listen host", "Space in listen host accepted");
        bad.listen_host = "bad\x7fhost";
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "listen host", "DEL in listen host accepted");
        bad.listen_host = kLoopback;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, {}); }, "Challenge handler", "Null handler accepted");
        bad.max_connections = 0;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Max connections", "Zero max_connections accepted");
        bad.max_connections = pyloros::remote_transport::max_allowed_connections + 1;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Max connections", "Oversized max_connections accepted");
        bad.max_connections = 1;
        bad.max_preauth_connections_per_peer = 0;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "pre-auth", "Zero preauth cap accepted");
        bad.max_preauth_connections_per_peer = pyloros::remote_transport::max_allowed_connections + 1;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "pre-auth", "Oversized preauth cap accepted");
        bad.max_preauth_connections_per_peer = 2;
        bad.handshake_timeout = 0ms;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Handshake timeout", "Zero handshake_timeout accepted");
        bad.handshake_timeout = 1000ms;
        bad.request_timeout = 0ms;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Request timeout", "Zero request_timeout accepted");
        bad.request_timeout = 2000ms;
        bad.accept_poll_interval = 0ms;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Accept poll interval", "Zero accept_poll_interval accepted");
        bad.accept_poll_interval = 1001ms;
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "Accept poll interval", "Oversized accept_poll_interval accepted");
        bad.accept_poll_interval = 20ms;
        bad.expected_host_header = "bad host";
        expect_throws([&] { RemoteReaderServer s(bad, allowlist, dummy_handler); }, "expected Host", "Bad expected_host_header accepted");
    }

    // Server with default expected_host_header (listen_host:bound_port).
    std::mutex gate_mutex;
    std::condition_variable gate_cv;
    bool hold_request = false;
    bool handler_entered = false;
    bool release_handler = false;
    bool throw_in_handler = false;

    std::mutex rejection_mutex;
    std::vector<PreReservationRejection> rejections;
    ServerConfig cfg;
    cfg.listen_host = kLoopback;
    cfg.listen_port = 0;
    cfg.credentials = server_creds;
    cfg.max_connections = 4;
    cfg.handshake_timeout = 1500ms;
    cfg.request_timeout = 3000ms;
    cfg.accept_poll_interval = 20ms;
    cfg.on_pre_reservation_rejection = [&](const PreReservationRejection& rej) {
        std::scoped_lock lock(rejection_mutex);
        rejections.push_back(rej);
    };

    test_proxy_profile_negotiation(cfg, allowlist, client_creds, token_key.get());
    test_proxy_bound_operation(cfg, allowlist, client_creds, token_key.get());

    std::atomic<unsigned int> handler_calls{0};
    std::uint16_t closed_port = 0;
    {
    RemoteReaderServer server(cfg, allowlist, pyloros::remote_transport::with_approval,
                              [&](const ApprovalRequest& req) -> ProxyResponse {
                                  ++handler_calls;
                                  check(req.authorized_client_host == "workstation-sec", "Unexpected authorized host");
                                  {
                                      std::unique_lock lock(gate_mutex);
                                      if (hold_request) {
                                          handler_entered = true;
                                          gate_cv.notify_all();
                                          gate_cv.wait(lock, [&] { return release_handler; });
                                      }
                                      if (throw_in_handler) {
                                          throw std::runtime_error("Simulated handler exception");
                                      }
                                  }
                                  check(req.on_reserved(2000ms), "102 write failed in framing test");
                                  const auto ex = make_piv_exchange(token_key.get());
                                  return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
                              });
    server.start();
    const auto default_host_hdr = std::string(kLoopback) + ":" + std::to_string(server.bound_port());
    check(server.expected_host_header() == default_host_hdr, "Default expected Host header mismatch");

    // Duplicate bind on same loopback port fails cleanly on POSIX and Windows (SO_EXCLUSIVEADDRUSE).
    {
        ServerConfig dup_cfg = cfg;
        dup_cfg.listen_port = server.bound_port();
        expect_throws([&] { RemoteReaderServer dup(dup_cfg, allowlist, dummy_handler); },
                      "Could not bind", "Duplicate port bind succeeded");
    }

    // 1. Default ClientEndpoint::host_header + mismatched Host -> 400 Bad Request.
    {
        ClientEndpoint ep{kLoopback, server.bound_port(), "reader.home.internal", "", client_creds};
        PendingAttempt attempt("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        // Empty host_header defaults to "reader.home.internal:<port>" which mismatches server's "127.0.0.1:<port>" -> 400!
        const auto res = pyloros::remote_transport::request_remote_proof(ep, attempt);
        check(!res.verified && res.http_status == 400, "Mismatched Host header must return 400");
    }

    // 2. Handler throws -> 500 Internal Server Error.
    {
        {
            std::scoped_lock lock(gate_mutex);
            throw_in_handler = true;
        }
        ClientEndpoint ep{kLoopback, server.bound_port(), "reader.home.internal", default_host_hdr, client_creds};
        PendingAttempt attempt("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(ep, attempt);
        check(!res.verified && res.http_status == 500, "Throwing handler must return 500");
        {
            std::scoped_lock lock(gate_mutex);
            throw_in_handler = false;
        }
    }

    // 3. Untrusted client CA fails TLS 1.3 handshake and aborts attempt.
    {
        ClientEndpoint rogue_ep{kLoopback, server.bound_port(), "reader.home.internal", default_host_hdr, rogue_client_creds};
        PendingAttempt attempt("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(rogue_ep, attempt)); },
                      "mTLS", "Untrusted client CA handshake succeeded");
    }

    // 4. Wrong server DNS SAN fails client TLS verification.
    {
        ClientEndpoint wrong_dns{kLoopback, server.bound_port(), "other.home.internal", default_host_hdr, client_creds};
        PendingAttempt attempt("other.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(wrong_dns, attempt)); },
                      "mTLS client handshake failed", "Wrong server DNS SAN accepted");
    }

    // 5. Wildcard server cert rejected under RFC 9525 NO_WILDCARDS.
    {
        ServerConfig wc_cfg = cfg;
        wc_cfg.credentials = wildcard_creds;
        RemoteReaderServer wc_server(wc_cfg, allowlist, dummy_handler);
        wc_server.start();
        ClientEndpoint ep{kLoopback, wc_server.bound_port(), "reader.home.internal", wc_server.expected_host_header(), client_creds};
        PendingAttempt attempt("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, attempt)); },
                      "mTLS client handshake failed", "Wildcard server cert accepted");
        wc_server.stop();
    }

    // 6. Connection cap (max_connections = 1): 2nd connection closed while 1st holds worker slot.
    {
        {
            std::scoped_lock lock(gate_mutex);
            hold_request = true;
            handler_entered = false;
            release_handler = false;
        }
        ServerConfig cap_cfg = cfg;
        cap_cfg.max_connections = 1;
        RemoteReaderServer cap_server(
            cap_cfg, allowlist, pyloros::remote_transport::with_approval,
            [&](const ApprovalRequest& req) -> ProxyResponse {
                check(req.authorized_client_host == "workstation-sec", "Unexpected authorized host");
                check(req.on_reserved(2000ms), "102 write failed in cap_server");
                {
                    std::unique_lock lock(gate_mutex);
                    if (hold_request) {
                        handler_entered = true;
                        gate_cv.notify_all();
                        gate_cv.wait(lock, [&] { return release_handler; });
                    }
                }
                const auto ex = make_piv_exchange(token_key.get());
                return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
            });
        cap_server.start();
        ClientEndpoint ep{kLoopback, cap_server.bound_port(), "reader.home.internal",
                          cap_server.expected_host_header(), client_creds};
        PendingAttempt a1("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        pyloros::remote_reader::ExchangeResult r1;
        std::thread t1([&] { r1 = pyloros::remote_transport::request_remote_proof(ep, a1); });
        {
            std::unique_lock lock(gate_mutex);
            gate_cv.wait(lock, [&] { return handler_entered; });
        }

        // 2nd connection hits workers.size() >= max_connections and is immediately closed by server.
        PendingAttempt a2("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 2s);
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, a2)); },
                      "mTLS", "Connection beyond max_connections was not closed");

        {
            std::scoped_lock lock(gate_mutex);
            hold_request = false;
            release_handler = true;
        }
        gate_cv.notify_all();
        t1.join();
        cap_server.stop();
        check(r1.verified && r1.http_status == 200, "First request did not succeed after connection cap test");
    }

    // 7. Raw TLS client tests covering TCP fragmentation, OWS, protocol v2 check (426),
    //    pre-reservation rejection observer (400/426/403), and malformed framing.
    {
        const std::string body(32, 'A');
        // Fragmented across 3 writes with mixed space/tab OWS + X-Pyloros-Protocol: 2 -> 102 + 200 OK!
        const auto frag_resp = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {
                "POST /v1/pyloros/",
                "challenge HTTP/1.1\r\nHost: " + default_host_hdr
                    + "\r\nX-Pyloros-Protocol: \t2 \r\n"
                    + "Content-Type: application/octet-stream\r\ncontent-length:\t32 \r\nConnection: close\r\n\r\n",
                body,
            });
        check(frag_resp.starts_with("HTTP/1.1 102 Processing\r\n")
                  && frag_resp.find("\r\n\r\nHTTP/1.1 200 OK\r\n") != std::string::npos,
              "Fragmented valid v2 request failed");

        // Missing X-Pyloros-Protocol header and wrong version (1) -> 426 Upgrade Required BEFORE handler!
        const auto calls_before_426 = handler_calls.load();
        const auto no_proto = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + default_host_hdr
                 + "\r\nContent-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
                 + body});
        check(no_proto.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
              "Missing X-Pyloros-Protocol must return 426");
        const auto v1_proto = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + default_host_hdr
                 + "\r\nX-Pyloros-Protocol: 1\r\n"
                 + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
                 + body});
        check(v1_proto.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
              "Wrong X-Pyloros-Protocol must return 426");
        check(handler_calls.load() == calls_before_426,
              "Protocol version mismatch must reject before invoking handler");

        // Trailing pipelined bytes after challenge body are dropped fail-closed.
        const auto pipelined = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + default_host_hdr
                 + "\r\nX-Pyloros-Protocol: 2\r\n"
                 + "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
                 + body + "EXTRA"});
        check(pipelined.empty(), "Pipelined trailing request data should be dropped cleanly");

        // Tab trailing OWS + non-colon line -> 400 Bad Request.
        const auto tab_resp = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nNoColonLine\r\nContent-Length: 32\t\r\n\r\n" + body});
        check(tab_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "Malformed colon-less request did not return 400");

        // Empty Content-Length value (exercises trim_ows emptying value on both loops) -> 400.
        const auto empty_cl = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nContent-Length:  \t\r\n\r\n"});
        check(empty_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"), "Empty Content-Length did not return 400");

        // Trailing chars in Content-Length -> 400.
        const auto trailing_cl = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nContent-Length: 32x\r\n\r\n"});
        check(trailing_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"), "Trailing Content-Length did not return 400");

        // Oversized Content-Length > max_http_message_size -> 400.
        const auto huge_cl = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nContent-Length: 99999\r\n\r\n"});
        check(huge_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"), "Huge Content-Length did not return 400");

        // Missing Content-Length + no headers at all -> 400.
        const auto no_hdrs = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\n\r\n"});
        check(no_hdrs.starts_with("HTTP/1.1 400 Bad Request\r\n"), "Headerless request did not return 400");

        // Valid-sized Content-Length whose header+body exceeds max_http_message_size -> closed cleanly by server!
        const auto over_buf = raw_mtls_exchange(
            server.bound_port(), client_creds,
            {"POST /v1/pyloros/challenge HTTP/1.1\r\nContent-Length: 4096\r\n\r\n"});
        check(over_buf.empty(), "Oversized header+body message should be dropped cleanly");

        // Verify K2 pre-reservation rejection observer recorded 400, 426, and unenrolled 403!
        const auto unenrolled_leaf = issue_leaf_cert(ca, "stranger-sec", "stranger.home.internal", "clientAuth");
        const TlsCredentials stranger_creds{ca.cert_pem, unenrolled_leaf.cert_pem, unenrolled_leaf.key_pem};
        ClientEndpoint stranger_ep{kLoopback, server.bound_port(), "reader.home.internal", default_host_hdr, stranger_creds};
        PendingAttempt stranger_attempt("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        const auto stranger_res = pyloros::remote_transport::request_remote_proof(stranger_ep, stranger_attempt);
        check(!stranger_res.verified && !stranger_res.reserved && stranger_res.http_status == 403,
              "Unenrolled client must return 403");

        // The answer is sent before the request arrives. Closing the socket at once would
        // reset the connection: on Windows the client can lose the answer, and everywhere
        // the second part of the request can no longer be sent.
        for (int round = 0; round < 5; ++round) {
            const auto late = raw_mtls_exchange(server.bound_port(), stranger_creds,
                                                {"", "", "", body.substr(0, 16), "", body.substr(16)});
            check(late.starts_with("HTTP/1.1 403 Forbidden\r\n"), "Unenrolled client lost the 403 answer");
        }
        // More data than the proxy reads: the answer may be lost, but nothing else breaks.
        static_cast<void>(raw_mtls_exchange(server.bound_port(), stranger_creds,
                                            {std::string(4 * rr::max_http_message_size, 'A')}));

        const auto count_403 = [&] {
            std::scoped_lock lock(rejection_mutex);
            return std::ranges::count_if(rejections, [](const auto& r) { return r.http_status == 403; });
        };
        const auto wait_for_403 = [&](auto before, auto give_up) {
            while (count_403() == before && std::chrono::steady_clock::now() < give_up) {
                std::this_thread::sleep_for(5ms);
            }
        };
        ServerConfig single_cfg = cfg;
        single_cfg.max_connections = 1;

        // An unenrolled client that stays connected holds the only connection slot for a limited
        // time. The limit covers the whole wait: one byte every 5 ms does not extend it, and
        // in 15 s it stays below the size limit.
        for (const bool trickle : {false, true}) {
            RemoteReaderServer single(single_cfg, allowlist, dummy_handler);
            single.start();
            const auto before = count_403();
            const auto give_up = std::chrono::steady_clock::now() + 15s;
            std::atomic<bool> hold_open{true};
            std::thread stranger([&] {
                static_cast<void>(raw_mtls_exchange(single.bound_port(), stranger_creds, {}, &hold_open, trickle));
            });
            wait_for_403(before, give_up);
            bool served = false;
            while (!served && std::chrono::steady_clock::now() < give_up) {
                const auto answer = raw_mtls_exchange(single.bound_port(), client_creds,
                                                      {"POST /v1/pyloros/challenge HTTP/1.1\r\n\r\n"});
                served = answer.starts_with("HTTP/1.1 400 Bad Request\r\n");
            }
            hold_open.store(false);
            stranger.join();
            check(served, trickle ? "Trickling unenrolled client kept the connection slot"
                                  : "Silent unenrolled client kept the connection slot");
        }

        // stop() ends the wait early. The best of five rounds is compared, so one slow round is no failure.
        auto fastest_stop = (std::chrono::steady_clock::duration::max)();
        for (int round = 0; round < 5; ++round) {
            RemoteReaderServer stopped(single_cfg, allowlist, dummy_handler);
            stopped.start();
            const auto before = count_403();
            std::atomic<bool> hold_open{true};
            std::thread stranger([&] {
                static_cast<void>(raw_mtls_exchange(stopped.bound_port(), stranger_creds, {}, &hold_open));
            });
            wait_for_403(before, std::chrono::steady_clock::now() + 15s);
            const auto stop_started = std::chrono::steady_clock::now();
            stopped.stop();
            fastest_stop = (std::min)(fastest_stop, std::chrono::steady_clock::now() - stop_started);
            hold_open.store(false);
            stranger.join();
        }
        check(fastest_stop < 500ms, "stop() waited for an unenrolled client");
        {
            std::scoped_lock lock(rejection_mutex);
            check(std::ranges::any_of(rejections, [](const PreReservationRejection& r) {
                      return r.http_status == 400 && r.authorized_client_host == "workstation-sec" && !r.reason.empty();
                  }),
                  "Expected pre-reservation rejection log for 400");
            check(std::ranges::any_of(rejections, [](const PreReservationRejection& r) {
                      return r.http_status == 426 && r.authorized_client_host == "workstation-sec" && !r.reason.empty();
                  }),
                  "Expected pre-reservation rejection log for 426");
            check(std::ranges::any_of(rejections, [](const PreReservationRejection& r) {
                      return r.http_status == 403 && r.authorized_client_host.empty() && !r.reason.empty();
                  }),
                  "Expected pre-reservation rejection log for 403");
        }
    }

    closed_port = server.bound_port();
    server.stop();
    }

    // 8. ClientEndpoint validation, connect failure on closed port, and already-expired attempt.
    {
        PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        ClientEndpoint bad{"", closed_port, "reader.home.internal", "", client_creds};
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(bad, a)); },
                      "connect host", "Empty connect_host accepted");
    }
    {
        PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        ClientEndpoint bad{kLoopback, 0, "reader.home.internal", "", client_creds};
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(bad, a)); },
                      "non-zero", "Zero client port accepted");
    }
    {
        PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        ClientEndpoint closed_ep{kLoopback, closed_port, "reader.home.internal", "", client_creds};
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(closed_ep, a)); },
                      "Could not connect", "Connect to stopped server succeeded");
        check(!a.verify(Proof{Kind::piv_p256, Bytes(64, 0x30), {}}, "reader.home.internal"),
              "Failed connect must abort attempt");
    }
    {
        const auto past = std::chrono::steady_clock::now() - 10s;
        PendingAttempt expired("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 1s,
                               [past] { return past; });
        ClientEndpoint ep{kLoopback, closed_port, "reader.home.internal", "", client_creds};
        expect_throws([&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, expired)); },
                      "timed out", "Expired attempt should fail timeout");
    }
}

bool is_valid_comparison_code(std::string_view code)
{
    constexpr std::string_view alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    if (code.size() != 9 || code[4] != '-') {
        return false;
    }
    for (std::size_t i = 0; i < code.size(); ++i) {
        if (i != 4 && alphabet.find(code[i]) == std::string_view::npos) {
            return false;
        }
    }
    return true;
}

void test_conscious_request_approval_two_hosts()
{
    auto ca = make_test_ca("Pyloros Approval CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto host_a_cert = issue_leaf_cert(ca, "host-a", "host-a.home.internal", "clientAuth");
    const auto host_b_cert = issue_leaf_cert(ca, "host-b", "host-b.home.internal", "clientAuth");

    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials host_a_creds{ca.cert_pem, host_a_cert.cert_pem, host_a_cert.key_pem};
    const TlsCredentials host_b_creds{ca.cert_pem, host_b_cert.cert_pem, host_b_cert.key_pem};

    ClientAllowlist allowlist;
    allowlist.enroll(host_a_cert.fingerprint, "host-a");
    allowlist.enroll(host_b_cert.fingerprint, "host-b");

    const auto yubikey_evp = generate_p256_key();
    const SyntheticEmvCard walletmor_mc;
    const std::vector<EnrolledKey> account_keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
        pyloros::token::parse_public_key_pem(Kind::emv_mastercard_cda,
                                             pyloros::emv::write_public_key(walletmor_mc.public_key())),
    };

    std::mutex sim_mutex;
    std::condition_variable sim_cv;
    ReaderCardState baseline_state = ReaderCardState::empty;
    bool hold_wait = false;
    bool allow_tap = false;
    bool never_tap = false;
    ApduExchange active_card;
    std::atomic<unsigned int> card_sessions{0};

    Dependencies deps;
    deps.poll_slice = 25ms;
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            ++polls;
            std::unique_lock lock(sim_mutex);
            if (polls == 1) {
                return {baseline_state, false};
            }
            if (never_tap) {
                sim_cv.wait_for(lock, timeout, [&] { return allow_tap; });
                return {ReaderCardState::unchanged, true};
            }
            if (hold_wait) {
                if (!sim_cv.wait_for(lock, timeout, [&] { return allow_tap; })) {
                    return {ReaderCardState::unchanged, true};
                }
            }
            return {ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        ++card_sessions;
        ApduExchange card_copy;
        {
            std::scoped_lock lock(sim_mutex);
            card_copy = active_card;
        }
        use(card_copy);
    };

    PilotReader pilot(std::string(kReader), std::move(deps));

    // Verify production default post-cancel cooldown is 2000ms and validate option bounds.
    check(pyloros::remote_transport::default_post_cancel_cooldown == 2000ms,
          "Production default post-cancel cooldown must be 2000ms");
    expect_throws(
        [&] {
            ApprovalControllerOptions bad;
            bad.post_cancel_cooldown = -1ms;
            ApprovalController c(pilot, {}, std::move(bad));
        },
        "non-negative", "Negative post_cancel_cooldown accepted");
    expect_throws(
        [&] {
            ApprovalControllerOptions bad;
            bad.post_cancel_cooldown = pyloros::remote_transport::max_post_cancel_cooldown + 1ms;
            ApprovalController c(pilot, {}, std::move(bad));
        },
        "exceeds limit", "Oversized post_cancel_cooldown accepted");

    std::mutex clock_mutex;
    auto fake_now = pyloros::presentation::TimePoint{100'000ms};
    auto fake_clock = [&]() -> pyloros::presentation::TimePoint {
        std::scoped_lock lock(clock_mutex);
        return fake_now;
    };
    auto advance_fake_clock = [&](std::chrono::milliseconds delta) {
        std::scoped_lock lock(clock_mutex);
        fake_now += delta;
    };

    std::mutex event_mutex;
    std::condition_variable event_cv;
    std::vector<ApprovalEvent> events;
    ApprovalControllerOptions controller_opts;
    controller_opts.clock = fake_clock;
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            {
                std::scoped_lock lock(event_mutex);
                events.push_back(ev);
            }
            event_cv.notify_all();
        },
        std::move(controller_opts));

    check(!controller.active_request().has_value(), "Idle controller must have no active request");
    check(!controller.reject_active(), "Idle reject_active must return false");
    check(!controller.reject_request(1), "Idle reject_request must return false");

    ServerConfig srv_cfg;
    srv_cfg.listen_host = kLoopback;
    srv_cfg.listen_port = 0;
    srv_cfg.expected_host_header = "reader.home.internal:8443";
    srv_cfg.credentials = server_creds;
    srv_cfg.max_connections = 4;
    srv_cfg.request_timeout = 5000ms;
    srv_cfg.accept_poll_interval = 20ms;

    RemoteReaderServer server(srv_cfg, allowlist, pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_approval_handler(controller));
    server.start();

    auto make_endpoint = [&](const TlsCredentials& creds, std::optional<ApprovalPrompt>& captured) {
        ClientEndpoint ep;
        ep.connect_host = kLoopback;
        ep.port = server.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = creds;
        ep.on_approval_prompt = [&captured](const ApprovalPrompt& prompt) { captured = prompt; };
        return ep;
    };

    // 1. Two-host acceptance: host-a holds reservation, matching code on both ends,
    //    parallel host-b gets 409 busy with NO prompt (K1!), wrong reject_request(id) is ignored,
    //    fresh tap approves ONLY host-a, AND signed_ok does NOT arm cooldown for immediate host-b!
    {
        const auto ch_a = pyloros::piv::generate_challenge();
        const auto ch_b = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            baseline_state = ReaderCardState::empty;
            hold_wait = true;
            allow_tap = false;
            never_tap = false;
            active_card = walletmor_mc.make_mastercard_exchange(ch_a);
        }
        std::optional<ApprovalPrompt> prompt_a;
        const auto ep_a = make_endpoint(host_a_creds, prompt_a);
        PendingAttempt attempt_a("reader.home.internal", "mateusz", account_keys, ch_a, 5s);
        pyloros::remote_reader::ExchangeResult res_a;
        std::thread thread_a([&] { res_a = pyloros::remote_transport::request_remote_proof(ep_a, attempt_a); });

        ApprovalEvent requested_a;
        {
            std::unique_lock lock(event_mutex);
            event_cv.wait(lock, [&] {
                return std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                    return ev.kind == ApprovalEventKind::requested;
                });
            });
            requested_a = events.back();
        }
        check(requested_a.authorized_client_host == "host-a" && requested_a.request_id > 0,
              "Expected host-a with positive request_id in requested event");
        check(is_valid_comparison_code(requested_a.comparison_code), "Invalid comparison code format");
        const auto active_snap = controller.active_request();
        check(active_snap.has_value() && active_snap->peer_host == "host-a"
                  && active_snap->comparison_code == requested_a.comparison_code
                  && active_snap->request_id == requested_a.request_id,
              "Active request snapshot mismatch for host-a");
        check(!controller.reject_request(requested_a.request_id + 99),
              "reject_request with wrong request_id must return false");

        // Parallel host-b gets 409 Conflict immediately with NO 102 and NO client prompt!
        std::optional<ApprovalPrompt> prompt_b;
        const auto ep_b = make_endpoint(host_b_creds, prompt_b);
        PendingAttempt attempt_b("reader.home.internal", "mateusz", account_keys, ch_b, 5s);
        const auto res_b = pyloros::remote_transport::request_remote_proof(ep_b, attempt_b);
        check(!res_b.verified && !res_b.reserved && res_b.http_status == 409 && !res_b.token_kind.has_value(),
              "Parallel host-b must receive 409 Conflict without reservation");
        check(!prompt_b.has_value(), "Parallel host-b must NOT show approval prompt when proxy returns 409");
        const auto active_after_b = controller.active_request();
        check(active_after_b.has_value() && active_after_b->peer_host == "host-a"
                  && active_after_b->comparison_code == requested_a.comparison_code,
              "Parallel host-b must not disturb host-a active approval");

        // Fresh tap approves ONLY host-a.
        {
            std::scoped_lock lock(sim_mutex);
            allow_tap = true;
        }
        sim_cv.notify_all();
        thread_a.join();

        check(res_a.verified && res_a.reserved && res_a.http_status == 200
                  && res_a.token_kind == Kind::emv_mastercard_cda,
              "host-a fresh tap approval failed");
        check(prompt_a.has_value() && prompt_a->peer_host == "reader.home.internal"
                  && prompt_a->comparison_code == requested_a.comparison_code,
              "Client and proxy comparison codes must match identically for host-a");
        check(!controller.active_request().has_value(), "Active slot must clear after host-a approval");
        {
            std::scoped_lock lock(event_mutex);
            check(std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                      return ev.kind == ApprovalEventKind::busy
                          && ev.authorized_client_host == "host-b"
                          && ev.comparison_code.empty();
                  }),
                  "Expected busy event for host-b with empty comparison_code");
            check(events.back().kind == ApprovalEventKind::approved
                      && events.back().authorized_client_host == "host-a"
                      && events.back().request_id == requested_a.request_id
                      && events.back().comparison_code == requested_a.comparison_code,
                  "Expected approved event for host-a");
            events.clear();
        }

        // signed_ok must NOT arm cooldown: immediate host-b (t + 0ms) gets 102 and succeeds!
        {
            std::scoped_lock lock(sim_mutex);
            hold_wait = false;
            allow_tap = true;
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        std::optional<ApprovalPrompt> prompt_b_after_ok;
        const auto ep_b_ok = make_endpoint(host_b_creds, prompt_b_after_ok);
        PendingAttempt attempt_b_ok("reader.home.internal", "mateusz", account_keys,
                                    pyloros::piv::generate_challenge(), 5s);
        const auto res_b_ok = pyloros::remote_transport::request_remote_proof(ep_b_ok, attempt_b_ok);
        check(res_b_ok.verified && res_b_ok.reserved && res_b_ok.http_status == 200
                  && prompt_b_after_ok.has_value(),
              "signed_ok must not arm post-cancel cooldown for subsequent host-b");
        {
            std::scoped_lock lock(event_mutex);
            events.clear();
        }
    }

    // 2. Explicit reject_request(id) cancels host-a (HTTP 403, reserved=true, 0 card calls)
    //    and arms 2000ms per-reader cooldown: host-b gets 409 (no prompt, 0 card calls) inside window
    //    and succeeds with 102 + 200 once 2000ms elapses!
    {
        const auto sessions_before = card_sessions.load();
        const auto ch_a = pyloros::piv::generate_challenge();
        {
            std::scoped_lock lock(sim_mutex);
            hold_wait = true;
            allow_tap = false;
            never_tap = false;
        }
        std::optional<ApprovalPrompt> prompt_a;
        const auto ep_a = make_endpoint(host_a_creds, prompt_a);
        PendingAttempt attempt_a("reader.home.internal", "mateusz", account_keys, ch_a, 5s);
        pyloros::remote_reader::ExchangeResult res_a;
        std::thread thread_a([&] { res_a = pyloros::remote_transport::request_remote_proof(ep_a, attempt_a); });

        ApprovalEvent req_a_ev;
        {
            std::unique_lock lock(event_mutex);
            event_cv.wait(lock, [&] {
                return std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                    return ev.kind == ApprovalEventKind::requested && ev.authorized_client_host == "host-a";
                });
            });
            req_a_ev = events.back();
        }

        check(controller.reject_request(req_a_ev.request_id),
              "First reject_request on active host-a must return true");
        check(!controller.reject_active(), "Duplicate reject_active after reject_request must return false");
        check(!controller.reject_request(req_a_ev.request_id),
              "Duplicate reject_request must return false");
        thread_a.join();

        check(!res_a.verified && res_a.reserved && res_a.http_status == 403 && !res_a.token_kind.has_value(),
              "Rejected host-a must receive HTTP 403 Forbidden with reserved=true");
        check(prompt_a.has_value(), "Rejected host-a should have received its pre-rejection 102 prompt");
        check(card_sessions.load() == sessions_before, "Rejected attempt must never invoke card signing");
        check(!controller.active_request().has_value(), "Slot must be free after rejection");
        {
            std::scoped_lock lock(event_mutex);
            check(events.back().kind == ApprovalEventKind::rejected
                      && events.back().request_id == req_a_ev.request_id
                      && events.back().authorized_client_host == "host-a",
                  "Expected rejected event for host-a");
            events.clear();
        }

        // Also verify legacy reject_active() cancels an active request cleanly.
        advance_fake_clock(2000ms);
        {
            std::optional<ApprovalPrompt> prompt_active_rej;
            const auto ep_ar = make_endpoint(host_a_creds, prompt_active_rej);
            PendingAttempt attempt_ar("reader.home.internal", "mateusz", account_keys,
                                      pyloros::piv::generate_challenge(), 5s);
            pyloros::remote_reader::ExchangeResult res_ar;
            std::thread thread_ar([&] { res_ar = pyloros::remote_transport::request_remote_proof(ep_ar, attempt_ar); });
            {
                std::unique_lock lock(event_mutex);
                event_cv.wait(lock, [&] {
                    return std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                        return ev.kind == ApprovalEventKind::requested && ev.authorized_client_host == "host-a";
                    });
                });
            }
            check(controller.reject_active(), "reject_active on active host-a must return true");
            thread_ar.join();
            check(!res_ar.verified && res_ar.reserved && res_ar.http_status == 403,
                  "reject_active must return HTTP 403 with reserved=true");
            {
                std::scoped_lock lock(event_mutex);
                events.clear();
            }
        }

        // Arm immediate tap during 2000ms cooldown: host-b MUST get 409 with NO prompt and 0 card calls!
        {
            std::scoped_lock lock(sim_mutex);
            hold_wait = false;
            allow_tap = true;
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        std::optional<ApprovalPrompt> prompt_b_cool1;
        const auto ep_b_cool1 = make_endpoint(host_b_creds, prompt_b_cool1);
        PendingAttempt attempt_b_cool1("reader.home.internal", "mateusz", account_keys,
                                       pyloros::piv::generate_challenge(), 5s);
        const auto res_cool1 = pyloros::remote_transport::request_remote_proof(ep_b_cool1, attempt_b_cool1);
        check(!res_cool1.verified && !res_cool1.reserved && res_cool1.http_status == 409
                  && !prompt_b_cool1.has_value() && card_sessions.load() == sessions_before,
              "host-b at t+0ms inside cooldown must get 409 without prompt or card session");

        advance_fake_clock(1999ms);
        std::optional<ApprovalPrompt> prompt_b_cool2;
        const auto ep_b_cool2 = make_endpoint(host_b_creds, prompt_b_cool2);
        PendingAttempt attempt_b_cool2("reader.home.internal", "mateusz", account_keys,
                                       pyloros::piv::generate_challenge(), 5s);
        const auto res_cool2 = pyloros::remote_transport::request_remote_proof(ep_b_cool2, attempt_b_cool2);
        check(!res_cool2.verified && !res_cool2.reserved && res_cool2.http_status == 409
                  && !prompt_b_cool2.has_value() && card_sessions.load() == sessions_before,
              "host-b at t+1999ms inside cooldown must still get 409 without extending cooldown or touching card");

        // Advance final 1ms (2000ms total): cooldown expires and host-b succeeds with YubiKey PIV!
        advance_fake_clock(1ms);
        {
            std::scoped_lock lock(event_mutex);
            events.clear();
        }
        const auto ch_b = pyloros::piv::generate_challenge();
        std::optional<ApprovalPrompt> prompt_b;
        const auto ep_b = make_endpoint(host_b_creds, prompt_b);
        PendingAttempt attempt_b("reader.home.internal", "mateusz", account_keys, ch_b, 5s);
        const auto res_b = pyloros::remote_transport::request_remote_proof(ep_b, attempt_b);
        check(res_b.verified && res_b.reserved && res_b.http_status == 200 && res_b.token_kind == Kind::piv_p256,
              "host-b must succeed cleanly once 2000ms post-cancel cooldown elapses");
        {
            std::scoped_lock lock(event_mutex);
            check(events.size() == 2 && events[0].kind == ApprovalEventKind::requested
                      && events[0].authorized_client_host == "host-b"
                      && prompt_b.has_value() && events[0].comparison_code == prompt_b->comparison_code
                      && events[1].kind == ApprovalEventKind::approved,
                  "host-b approval event sequence mismatch");
            events.clear();
        }
    }

    // 3. Reader unavailable -> HTTP 503 (reserved=false, NO prompt, NO requested event, NO cooldown!).
    {
        {
            std::scoped_lock lock(sim_mutex);
            baseline_state = ReaderCardState::unavailable;
        }
        std::optional<ApprovalPrompt> prompt_a;
        const auto ep_a = make_endpoint(host_a_creds, prompt_a);
        PendingAttempt attempt_a("reader.home.internal", "mateusz", account_keys,
                                 pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(ep_a, attempt_a);
        check(!res.verified && !res.reserved && res.http_status == 503 && !prompt_a.has_value(),
              "Unavailable reader must return 503 without reservation or prompt");
        {
            std::scoped_lock lock(event_mutex);
            check(events.size() == 1 && events[0].kind == ApprovalEventKind::failed,
                  "Unavailable reader must emit failed without requested");
            events.clear();
        }
    }

    // 3b. Client on_approval_prompt throwing (e.g. PAM_CONV_ERR) immediately closes TLS/TCP ->
    //     proxy cancels reservation with 0 card sessions and arms 2000ms cooldown!
    {
        const auto sessions_before = card_sessions.load();
        {
            std::scoped_lock lock(sim_mutex);
            baseline_state = ReaderCardState::empty;
            hold_wait = true;
            allow_tap = false;
            never_tap = false;
        }
        ClientEndpoint throwing_ep;
        throwing_ep.connect_host = kLoopback;
        throwing_ep.port = server.bound_port();
        throwing_ep.server_dns_name = "reader.home.internal";
        throwing_ep.host_header = "reader.home.internal:8443";
        throwing_ep.credentials = host_a_creds;
        throwing_ep.on_approval_prompt = [](const ApprovalPrompt&) {
            throw std::runtime_error("Simulated PAM_CONV_ERR");
        };
        PendingAttempt attempt_a("reader.home.internal", "mateusz", account_keys,
                                 pyloros::piv::generate_challenge(), 5s);
        expect_throws(
            [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(throwing_ep, attempt_a)); },
            "Simulated PAM_CONV_ERR", "Prompt callback exception did not propagate");
        check(!attempt_a.verify(Proof{Kind::piv_p256, Bytes(64, 0x30), {}}, "reader.home.internal"),
              "Failed prompt attempt must be aborted");
        {
            std::unique_lock lock(event_mutex);
            check(event_cv.wait_for(lock, 1500ms, [&] {
                      return std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                          return ev.kind == ApprovalEventKind::failed && ev.authorized_client_host == "host-a";
                      });
                  }),
                  "Proxy did not cancel reservation after client prompt callback threw");
            events.clear();
        }
        check(card_sessions.load() == sessions_before,
              "Client prompt callback failure must cancel with 0 card calls");

        // Cooldown must be active after client prompt-failure disconnect.
        {
            std::scoped_lock lock(sim_mutex);
            hold_wait = false;
            allow_tap = true;
        }
        std::optional<ApprovalPrompt> prompt_b;
        const auto ep_b = make_endpoint(host_b_creds, prompt_b);
        PendingAttempt attempt_b("reader.home.internal", "mateusz", account_keys,
                                 pyloros::piv::generate_challenge(), 5s);
        const auto cool_res = pyloros::remote_transport::request_remote_proof(ep_b, attempt_b);
        check(!cool_res.verified && !cool_res.reserved && cool_res.http_status == 409 && !prompt_b.has_value(),
              "Client disconnect after prompt error must arm 2000ms cooldown");
        advance_fake_clock(2000ms);
        {
            std::scoped_lock lock(event_mutex);
            events.clear();
        }
    }

    // 3c. Direct ApprovalController::handle_request: failing on_reserved (102 write failure) cancels
    //     with 0 card calls, NO requested event, healthy reader, and arms cooldown!
    {
        const auto sessions_before = card_sessions.load();
        ApprovalRequest req;
        req.challenge = pyloros::piv::generate_challenge();
        req.authorized_client_host = "host-a";
        req.comparison_code = "ABCD-EFGH";
        req.deadline = std::chrono::steady_clock::now() + 5s;
        req.on_reserved = [](std::chrono::milliseconds) { return false; };
        const auto resp = controller.handle_request(req);
        check(resp.http_status == 400 && card_sessions.load() == sessions_before && pilot.reader_available(),
              "Failed 102 write must cancel reservation cleanly with 0 card calls and healthy reader");
        {
            std::scoped_lock lock(event_mutex);
            check(events.size() == 1 && events[0].kind == ApprovalEventKind::failed,
                  "Failed 102 write must not emit ApprovalEventKind::requested");
            events.clear();
        }
        // Cooldown must also be armed after 102 write failure.
        const auto blocked = controller.handle_request(req);
        check(blocked.http_status == 409, "102 write failure must arm post-cancel cooldown");
        advance_fake_clock(2000ms);
        {
            std::scoped_lock lock(event_mutex);
            events.clear();
        }
    }

    server.stop();

    // 4. Short request_timeout expiry -> HTTP 504 (reserved=true) + expired event + 2000ms cooldown
    //    + observer-less / zero-cooldown controller coverage.
    {
        {
            std::scoped_lock lock(sim_mutex);
            baseline_state = ReaderCardState::empty;
            never_tap = true;
            allow_tap = false;
        }
        ServerConfig short_cfg = srv_cfg;
        short_cfg.request_timeout = 120ms;
        RemoteReaderServer exp_server(short_cfg, allowlist, pyloros::remote_transport::with_approval,
                                      pyloros::remote_transport::make_approval_handler(controller));
        exp_server.start();
        ClientEndpoint ep;
        ep.connect_host = kLoopback;
        ep.port = exp_server.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = host_a_creds;
        PendingAttempt attempt("reader.home.internal", "mateusz", account_keys,
                               pyloros::piv::generate_challenge(), 5s);
        const auto res = pyloros::remote_transport::request_remote_proof(ep, attempt);
        check(!res.verified && res.reserved && res.http_status == 504,
              "Expired approval must return 504 with reserved=true");
        {
            std::scoped_lock lock(event_mutex);
            check(events.size() == 2 && events[0].kind == ApprovalEventKind::requested
                      && events[1].kind == ApprovalEventKind::expired,
                  "Expected requested -> expired event sequence");
            events.clear();
        }
        // Expiry must arm 2000ms cooldown.
        PendingAttempt cool_attempt("reader.home.internal", "mateusz", account_keys,
                                    pyloros::piv::generate_challenge(), 5s);
        const auto cool_res = pyloros::remote_transport::request_remote_proof(ep, cool_attempt);
        check(!cool_res.verified && !cool_res.reserved && cool_res.http_status == 409,
              "Expired request must arm 2000ms cooldown");
        advance_fake_clock(2000ms);
        exp_server.stop();

        // Observer-less ApprovalController happy path + zero-cooldown rejection path + direct empty on_reserved.
        {
            std::scoped_lock lock(sim_mutex);
            never_tap = false;
            hold_wait = false;
            allow_tap = true;
            active_card = make_piv_exchange(yubikey_evp.get());
        }
        ApprovalController silent_controller(pilot);
        RemoteReaderServer silent_server(srv_cfg, allowlist, pyloros::remote_transport::with_approval,
                                         pyloros::remote_transport::make_approval_handler(silent_controller));
        silent_server.start();
        ep.port = silent_server.bound_port();
        PendingAttempt ok_attempt("reader.home.internal", "mateusz", account_keys,
                                  pyloros::piv::generate_challenge(), 5s);
        const auto ok_res = pyloros::remote_transport::request_remote_proof(ep, ok_attempt);
        check(ok_res.verified && ok_res.reserved && ok_res.http_status == 200, "Silent ApprovalController failed");
        silent_server.stop();

        // Exercise default steady_clock cooldown path on silent_controller (no fake clock).
        ApprovalRequest default_clock_req;
        default_clock_req.challenge = pyloros::piv::generate_challenge();
        default_clock_req.authorized_client_host = "host-a";
        default_clock_req.comparison_code = "9999-8888";
        default_clock_req.deadline = std::chrono::steady_clock::now() + 5s;
        default_clock_req.on_reserved = [](std::chrono::milliseconds) { return false; };
        check(silent_controller.handle_request(default_clock_req).http_status == 400,
              "Silent default-clock 102 write failure should return 400");
        check(silent_controller.handle_request(default_clock_req).http_status == 409,
              "Silent default-clock 2000ms cooldown should reject immediate retry with 409");

        ApprovalControllerOptions zero_opts;
        zero_opts.post_cancel_cooldown = 0ms;
        ApprovalController zero_controller(pilot, {}, std::move(zero_opts));
        ApprovalRequest direct_req;
        direct_req.challenge = pyloros::piv::generate_challenge();
        direct_req.authorized_client_host = "host-a";
        direct_req.comparison_code = "1234-5678";
        direct_req.deadline = std::chrono::steady_clock::now() + 5s;
        check(zero_controller.handle_request(direct_req).http_status == 200,
              "Direct ApprovalController::handle_request without on_reserved failed");
        direct_req.on_reserved = [](std::chrono::milliseconds) { return false; };
        check(zero_controller.handle_request(direct_req).http_status == 400,
              "Zero-cooldown failed 102 write failed");
        direct_req.on_reserved = {};
        check(zero_controller.handle_request(direct_req).http_status == 200,
              "Zero-cooldown controller should not arm cooldown");

        // S1: If an exception escapes after reservation (before signed_ok), ~SlotGuard MUST still
        // clear active_slot/in_flight and arm the 2000ms post-cancel cooldown!
        {
            Dependencies exc_deps;
            exc_deps.watch_status = [](const std::string&,
                                       const std::function<void(const ReaderStatusPoll&)>& observe) {
                int step = 0;
                observe([&](std::chrono::milliseconds) -> ReaderObservation {
                    return ++step == 1 ? ReaderObservation{ReaderCardState::empty, false}
                                       : ReaderObservation{ReaderCardState::present_usable, false};
                });
            };
            exc_deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use(make_piv_exchange(yubikey_evp.get()));
            };
            PilotReader exc_pilot(std::string(kReader), std::move(exc_deps));
            std::mutex exc_clock_mutex;
            auto exc_now = pyloros::presentation::TimePoint{900'000ms};
            ApprovalControllerOptions exc_opts;
            exc_opts.clock = [&]() {
                std::scoped_lock lock(exc_clock_mutex);
                return exc_now;
            };
            bool throw_on_requested = true;
            ApprovalController exc_controller(
                exc_pilot,
                [&](const ApprovalEvent& ev) {
                    if (throw_on_requested && ev.kind == ApprovalEventKind::requested) {
                        throw 42; // Non-std::exception escapes sign_fresh_presentation directly into ~SlotGuard.
                    }
                },
                std::move(exc_opts));
            ApprovalRequest exc_req;
            exc_req.challenge = pyloros::piv::generate_challenge();
            exc_req.authorized_client_host = "host-a";
            exc_req.comparison_code = "EXCE-PT01";
            exc_req.deadline = std::chrono::steady_clock::now() + 5s;
            bool caught_non_std = false;
            try {
                static_cast<void>(exc_controller.handle_request(exc_req));
            } catch (int code) {
                caught_non_std = (code == 42);
            }
            check(caught_non_std && !exc_controller.active_request().has_value(),
                  "Escaping exception after reservation did not unwind SlotGuard cleanly");
            throw_on_requested = false;
            check(exc_controller.handle_request(exc_req).http_status == 409,
                  "Escaping exception after reservation must still arm 2000ms cooldown");
        }
    }
}

void test_dos_hardening_and_client_disconnect()
{
    auto ca = make_test_ca("Pyloros Hardening CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto host_a_cert = issue_leaf_cert(ca, "host-a", "host-a.home.internal", "clientAuth");
    const auto host_b_cert = issue_leaf_cert(ca, "host-b", "host-b.home.internal", "clientAuth");

    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials host_a_creds{ca.cert_pem, host_a_cert.cert_pem, host_a_cert.key_pem};
    const TlsCredentials host_b_creds{ca.cert_pem, host_b_cert.cert_pem, host_b_cert.key_pem};

    ClientAllowlist allowlist;
    allowlist.enroll(host_a_cert.fingerprint, "host-a");
    allowlist.enroll(host_b_cert.fingerprint, "host-b");

    const auto yubikey_evp = generate_p256_key();
    const std::vector<EnrolledKey> account_keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
    };

    // 1. H-1 Slowloris trickle DoS: 1 byte every 25ms must STILL expire at monotonic request_timeout (180ms)!
    {
        ServerConfig slow_cfg;
        slow_cfg.listen_host = kLoopback;
        slow_cfg.listen_port = 0;
        slow_cfg.expected_host_header = "reader.home.internal:8443";
        slow_cfg.credentials = server_creds;
        slow_cfg.max_connections = 2;
        slow_cfg.handshake_timeout = 1000ms;
        slow_cfg.request_timeout = 180ms;
        slow_cfg.accept_poll_interval = 20ms;

        RemoteReaderServer slow_server(
            slow_cfg, allowlist,
            [](const Challenge&, std::string_view, pyloros::presentation::TimePoint) -> ProxyResponse {
                return {503, "Unavailable", std::nullopt};
            });
        slow_server.start();

        // Trickle 1 byte every 25ms across >400ms total; monotonic deadline (180ms) must tear down early.
        std::vector<std::string> trickle;
        const std::string prefix = "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\n";
        for (std::size_t i = 0; i < 20 && i < prefix.size(); ++i) {
            trickle.emplace_back(1, prefix[i]);
        }
        const auto t0 = std::chrono::steady_clock::now();
        const auto resp = raw_mtls_exchange(slow_server.bound_port(), host_a_creds, trickle);
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        check(resp.empty(), "Slowloris trickle connection should be closed without response");
        check(elapsed < 1500ms, "Slowloris trickle connection outlived monotonic deadline");
        slow_server.stop();
    }

    // 2. H-1 server.stop() wakes stalled pre-handshake TCP sockets promptly instead of waiting 5000ms.
    {
        ServerConfig stop_cfg;
        stop_cfg.listen_host = kLoopback;
        stop_cfg.listen_port = 0;
        stop_cfg.credentials = server_creds;
        stop_cfg.max_connections = 2;
        stop_cfg.handshake_timeout = 5000ms;
        stop_cfg.request_timeout = 5000ms;
        stop_cfg.accept_poll_interval = 20ms;

        RemoteReaderServer stop_server(
            stop_cfg, allowlist,
            [](const Challenge&, std::string_view, pyloros::presentation::TimePoint) -> ProxyResponse {
                return {503, "Unavailable", std::nullopt};
            });
        stop_server.start();

        // Open raw TCP connection and send nothing (stalled mid-SSL_accept).
        TestSocket stalled = ::socket(AF_INET, SOCK_STREAM, 0);
        check(stalled != kInvalidSocket, "Failed to create stalled test socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(stop_server.bound_port());
        check(::inet_pton(AF_INET, kLoopback, &addr.sin_addr) == 1, "inet_pton failed");
        check(::connect(stalled, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0,
              "Failed to connect stalled socket");
        std::this_thread::sleep_for(60ms);

        const auto t0 = std::chrono::steady_clock::now();
        stop_server.stop();
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        close_test_socket(stalled);
        check(elapsed < 1500ms, "server.stop() hung on stalled pre-handshake socket");
    }

    // 3. M-4 Client TCP disconnect while waiting for tap immediately cancels PilotReader and frees slot
    //    for host-b, AND server.stop() cancels an active waiting approval cleanly!
    {
        std::mutex sim_mutex;
        std::condition_variable sim_cv;
        bool allow_tap = false;

        Dependencies deps;
        deps.poll_slice = 20ms;
        deps.watch_status = [&](const std::string&,
                                const std::function<void(const ReaderStatusPoll&)>& observe) {
            int polls = 0;
            observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
                ++polls;
                if (polls == 1) {
                    return {ReaderCardState::empty, false};
                }
                std::unique_lock lock(sim_mutex);
                if (!sim_cv.wait_for(lock, timeout, [&] { return allow_tap; })) {
                    return {ReaderCardState::unchanged, true};
                }
                return {ReaderCardState::present_usable, false};
            });
        };
        deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
            use(make_piv_exchange(yubikey_evp.get()));
        };

        PilotReader pilot(std::string(kReader), std::move(deps));

        std::mutex clock_mutex;
        auto fake_now = pyloros::presentation::TimePoint{500'000ms};
        ApprovalControllerOptions ctrl_opts;
        ctrl_opts.clock = [&]() -> pyloros::presentation::TimePoint {
            std::scoped_lock lock(clock_mutex);
            return fake_now;
        };

        std::mutex ev_mutex;
        std::condition_variable ev_cv;
        std::vector<ApprovalEvent> events;
        ApprovalController controller(
            pilot,
            [&](const ApprovalEvent& ev) {
                {
                    std::scoped_lock lock(ev_mutex);
                    events.push_back(ev);
                }
                ev_cv.notify_all();
            },
            std::move(ctrl_opts));

        ServerConfig cfg;
        cfg.listen_host = kLoopback;
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = server_creds;
        cfg.max_connections = 4;
        cfg.handshake_timeout = 3000ms;
        cfg.request_timeout = 5000ms;
        cfg.accept_poll_interval = 20ms;

        RemoteReaderServer server(cfg, allowlist, pyloros::remote_transport::with_approval,
                                  pyloros::remote_transport::make_approval_handler(controller));
        server.start();

        // Helper: connect raw mTLS 1.3 client and send one valid challenge, returning open fd + SSL.
        auto connect_and_send = [&](const TlsCredentials& creds, bool v3) {
            OpenSslPtr<SSL_CTX, SSL_CTX_free> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
            check(ctx != nullptr && SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1,
                  "Failed to init raw client ctx");
            OpenSslPtr<BIO, BIO_free> ca_bio(BIO_new_mem_buf(creds.ca_pem.data(), static_cast<int>(creds.ca_pem.size())), BIO_free);
            OpenSslPtr<X509, X509_free> ca_cert(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), X509_free);
            OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
            check(X509_STORE_add_cert(store.get(), ca_cert.get()) == 1, "Failed to add CA");
            SSL_CTX_set_cert_store(ctx.get(), store.release());
            OpenSslPtr<BIO, BIO_free> cert_bio(BIO_new_mem_buf(creds.cert_pem.data(), static_cast<int>(creds.cert_pem.size())), BIO_free);
            OpenSslPtr<X509, X509_free> leaf(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr), X509_free);
            OpenSslPtr<BIO, BIO_free> key_bio(BIO_new_mem_buf(creds.key_pem.data(), static_cast<int>(creds.key_pem.size())), BIO_free);
            OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
            check(SSL_CTX_use_certificate(ctx.get(), leaf.get()) == 1
                      && SSL_CTX_use_PrivateKey(ctx.get(), key.get()) == 1,
                  "Failed to configure raw client leaf");

            TestSocket fd = ::socket(AF_INET, SOCK_STREAM, 0);
            check(fd != kInvalidSocket, "Failed to open raw client socket");
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(server.bound_port());
            check(::inet_pton(AF_INET, kLoopback, &addr.sin_addr) == 1, "inet_pton failed");
            check(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0,
                  "Raw client connect failed");
            OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx.get()), SSL_free);
            check(ssl != nullptr && SSL_set_fd(ssl.get(), static_cast<int>(fd)) == 1
                      && SSL_connect(ssl.get()) == 1,
                  "Raw client TLS 1.3 handshake failed");
            const auto challenge = pyloros::piv::generate_challenge();
            const auto req = v3
                ? rr::format_challenge_request_v3(cfg.expected_host_header, challenge, rr::token_kind_mask_piv_p256)
                : rr::format_challenge_request(cfg.expected_host_header, challenge);
            check(SSL_write(ssl.get(), req.data(), static_cast<int>(req.size()))
                      == static_cast<int>(req.size()),
                  "Raw client write failed");
            return std::tuple{std::move(ctx), std::move(ssl), fd};
        };

        // 3a. Both protocols must cancel promptly when host-a disconnects during approval.
        for (const bool v3 : {false, true}) {
            {
                std::scoped_lock lock(sim_mutex);
                allow_tap = false;
            }
            const auto matches = [v3](const ApprovalEvent& ev, ApprovalEventKind kind) {
                return ev.kind == kind && ev.authorized_client_host == "host-a"
                    && ev.protocol == (v3 ? rr::ProtocolVersion::v3 : rr::ProtocolVersion::v2)
                    && ev.allowed_token_kinds == (v3 ? rr::token_kind_mask_piv_p256 : rr::token_kind_mask_all);
            };
            auto [ctx, ssl, fd] = connect_and_send(host_a_creds, v3);
            {
                std::unique_lock lock(ev_mutex);
                check(ev_cv.wait_for(lock, 3s, [&] {
                          return std::ranges::any_of(events, [&](const ApprovalEvent& ev) {
                              return matches(ev, ApprovalEventKind::requested);
                          });
                      }), "Approval did not expose the negotiated profile set");
            }
            // Drop TCP connection without waiting for reply.
            ssl.reset();
            ctx.reset();
            close_test_socket(fd);

            // Reader slot must release well before the 5000ms request_timeout!
            const auto t0 = std::chrono::steady_clock::now();
            {
                std::unique_lock lock(ev_mutex);
                check(ev_cv.wait_for(lock, 1500ms, [&] {
                          return std::ranges::any_of(events, [&](const ApprovalEvent& ev) {
                              return matches(ev, ApprovalEventKind::failed);
                          });
                      }),
                      "Client TCP disconnect did not cancel active PilotReader reservation");
                events.clear();
            }
            check(std::chrono::steady_clock::now() - t0 < 1500ms, "Disconnect cancellation took too long");
            check(!controller.active_request().has_value(), "Active slot must clear after client disconnect");

            // Disconnect arms 2000ms cooldown -> immediate host-b gets 409, after 2000ms succeeds!
            {
                std::scoped_lock lock(sim_mutex);
                allow_tap = true;
            }
            ClientEndpoint ep_b;
            ep_b.connect_host = kLoopback;
            ep_b.port = server.bound_port();
            ep_b.server_dns_name = "reader.home.internal";
            ep_b.host_header = "reader.home.internal:8443";
            ep_b.credentials = host_b_creds;
            PendingAttempt attempt_cool("reader.home.internal", "mateusz", account_keys,
                                        pyloros::piv::generate_challenge(), 5s);
            const auto res_cool = pyloros::remote_transport::request_remote_proof(ep_b, attempt_cool);
            check(!res_cool.verified && !res_cool.reserved && res_cool.http_status == 409,
                  "host-b inside post-disconnect cooldown must get 409");
            {
                std::scoped_lock lock(clock_mutex);
                fake_now += 2000ms;
            }
            PendingAttempt attempt_b("reader.home.internal", "mateusz", account_keys,
                                     pyloros::piv::generate_challenge(), 5s);
            const auto res_b = pyloros::remote_transport::request_remote_proof(ep_b, attempt_b);
            check(res_b.verified && res_b.reserved && res_b.http_status == 200,
                  "host-b must succeed cleanly once post-disconnect cooldown elapses");
            {
                std::scoped_lock lock(ev_mutex);
                events.clear();
            }
        }

        // A fresh tap can still be denied after 102. The controller must forward the
        // negotiated mask to the reader and report a policy failure, never an approval.
        {
            const auto request = rr::format_challenge_request_v3(
                cfg.expected_host_header, pyloros::piv::generate_challenge(), rr::token_kind_mask_emv_visa_fdda);
            const auto response = raw_mtls_exchange(server.bound_port(), host_a_creds, {wire_text(request)});
            check_reserved_v3_error(response, rr::format_profile_denied_response());
            check(!controller.active_request(), "Excluded card left the approval slot occupied");
            {
                std::scoped_lock lock(ev_mutex);
                check(events.size() == 2U && events.front().kind == ApprovalEventKind::requested
                          && events.back().kind == ApprovalEventKind::failed
                          && events.back().failure_category == pyloros::pilot_reader::FailureCategory::profile_denied
                          && events.back().protocol == rr::ProtocolVersion::v3
                          && events.back().allowed_token_kinds == rr::token_kind_mask_emv_visa_fdda,
                      "Controller lost the profile denial or negotiated policy");
                events.clear();
            }
            std::scoped_lock lock(clock_mutex);
            fake_now += 2000ms;
        }

        // 3b. server.stop() while host-a is actively waiting on PilotReader cancels promptly!
        {
            {
                std::scoped_lock lock(sim_mutex);
                allow_tap = false;
            }
            auto [ctx, ssl, fd] = connect_and_send(host_a_creds, false);
            {
                std::unique_lock lock(ev_mutex);
                check(ev_cv.wait_for(lock, 3s, [&] {
                          return std::ranges::any_of(events, [](const ApprovalEvent& ev) {
                              return ev.kind == ApprovalEventKind::requested && ev.authorized_client_host == "host-a";
                          });
                      }), "Missing active approval before server stop");
            }
            const auto t0 = std::chrono::steady_clock::now();
            server.stop();
            const auto elapsed = std::chrono::steady_clock::now() - t0;
            ssl.reset();
            ctx.reset();
            close_test_socket(fd);
            check(elapsed < 1500ms, "server.stop() hung while an approval was waiting for tap");
        }
    }
}

void run_scripted_mtls_server(const TlsCredentials& server_creds,
                              const std::function<std::vector<std::string>(const Challenge&)>& build_writes,
                              const std::function<void(std::uint16_t)>& client_fn)
{
    OpenSslPtr<SSL_CTX, SSL_CTX_free> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    check(ctx != nullptr && SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1
              && SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) == 1,
          "Failed to init scripted TLS server context");
    OpenSslPtr<BIO, BIO_free> ca_bio(
        BIO_new_mem_buf(server_creds.ca_pem.data(), static_cast<int>(server_creds.ca_pem.size())), BIO_free);
    OpenSslPtr<X509, X509_free> ca_cert(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), X509_free);
    OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
    check(X509_STORE_add_cert(store.get(), ca_cert.get()) == 1, "Failed to add scripted server CA");
    SSL_CTX_set_cert_store(ctx.get(), store.release());
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    OpenSslPtr<BIO, BIO_free> cert_bio(
        BIO_new_mem_buf(server_creds.cert_pem.data(), static_cast<int>(server_creds.cert_pem.size())), BIO_free);
    OpenSslPtr<X509, X509_free> leaf(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr), X509_free);
    OpenSslPtr<BIO, BIO_free> key_bio(
        BIO_new_mem_buf(server_creds.key_pem.data(), static_cast<int>(server_creds.key_pem.size())), BIO_free);
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(
        PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    check(SSL_CTX_use_certificate(ctx.get(), leaf.get()) == 1
              && SSL_CTX_use_PrivateKey(ctx.get(), key.get()) == 1,
          "Failed to configure scripted server credentials");

    TestSocket listener = ::socket(AF_INET, SOCK_STREAM, 0);
    check(listener != kInvalidSocket, "Failed to create scripted server listener");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    check(::inet_pton(AF_INET, kLoopback, &addr.sin_addr) == 1, "inet_pton failed");
    check(::bind(listener, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0
              && ::listen(listener, 4) == 0,
          "Failed to bind/listen scripted server");
    sockaddr_in bound{};
#ifdef _WIN32
    int bound_len = static_cast<int>(sizeof(bound));
#else
    socklen_t bound_len = static_cast<socklen_t>(sizeof(bound));
#endif
    check(::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0,
          "Failed to query scripted server port");
    const std::uint16_t port = ntohs(bound.sin_port);

    std::thread server_thread([&] {
        TestSocket conn = ::accept(listener, nullptr, nullptr);
        if (conn == kInvalidSocket) {
            return;
        }
        OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx.get()), SSL_free);
        if (ssl != nullptr && SSL_set_fd(ssl.get(), static_cast<int>(conn)) == 1
            && SSL_accept(ssl.get()) == 1) {
            std::vector<std::uint8_t> req_buf;
            std::array<std::uint8_t, 512> tmp{};
            for (;;) {
                const int rd = SSL_read(ssl.get(), tmp.data(), static_cast<int>(tmp.size()));
                if (rd <= 0) {
                    break;
                }
                req_buf.insert(req_buf.end(), tmp.begin(), tmp.begin() + rd);
                const std::string text(req_buf.begin(), req_buf.end());
                const auto hdr_end = text.find("\r\n\r\n");
                if (hdr_end != std::string::npos && req_buf.size() >= hdr_end + 4 + 32) {
                    break;
                }
            }
            const auto parsed = pyloros::remote_reader::parse_versioned_challenge_request(
                req_buf, "reader.home.internal:8443");
            check(parsed.status == pyloros::remote_reader::RequestParseStatus::ok
                      || (parsed.status == pyloros::remote_reader::RequestParseStatus::upgrade_required
                          && parsed.version == pyloros::remote_reader::ProtocolVersion::v5),
                  "Scripted server received invalid challenge request");
            for (const auto& payload : build_writes(parsed.challenge)) {
                if (SSL_write(ssl.get(), payload.data(), static_cast<int>(payload.size())) <= 0) {
                    break;
                }
            }
            static_cast<void>(SSL_shutdown(ssl.get()));
        }
        close_test_socket(conn);
    });

    try {
        client_fn(port);
    } catch (...) {
        close_test_socket(listener);
        server_thread.join();
        throw;
    }
    close_test_socket(listener);
    server_thread.join();
}

void test_protocol_4_client_responses(const TlsCredentials& server_creds, const TlsCredentials& client_creds,
                                      EVP_PKEY* key, const std::vector<EnrolledKey>& keys)
{
    using pyloros::remote_transport::request_remote_proof;
    constexpr auto v4 = rr::ProtocolVersion::v4;
    const auto nonce = pyloros::piv::generate_challenge();
    const auto processing = wire_text(rr::format_processing_response(2s, v4));
    const auto unbound_proof = pyloros::token::sign_challenge(make_piv_exchange(key), nonce);
    const auto other_operation = pyloros::operation::encode({"su", "alice"});
    const auto other_challenge = pyloros::operation::bind_challenge(nonce, pyloros::operation::digest(other_operation));
    const auto other_proof = pyloros::token::sign_challenge(make_piv_exchange(key), other_challenge);

    int prompts = 0;
    const auto exchange = [&](const std::string& response) {
        prompts = 0;
        rr::ExchangeResult result;
        run_scripted_mtls_server(server_creds,
            [&](const Challenge& received) {
                check(received == nonce, "A v4 client must send only the nonce in the request body");
                return std::vector<std::string>{response};
            },
            [&](std::uint16_t port) {
                ClientEndpoint endpoint{kLoopback, port, "reader.home.internal", "reader.home.internal:8443",
                                        client_creds};
                endpoint.operation = pyloros::operation::PamOperation{"sudo", "alice"};
                endpoint.allowed_token_kinds = rr::token_kind_mask_piv_p256;
                endpoint.on_approval_prompt = [&](const ApprovalPrompt&) { ++prompts; };
                PendingAttempt attempt(endpoint.server_dns_name, "alice", keys, nonce, 5s);
                result = request_remote_proof(endpoint, attempt);
            });
        return result;
    };

    const auto old_proxy = exchange(wire_text(rr::format_error_response(426, "Upgrade Required")));
    check(old_proxy.http_status == 426 && !old_proxy.verified && !old_proxy.reserved && prompts == 0,
          "The client must stop after the older proxy asks for an upgrade");
    const auto denied = exchange(wire_text(rr::format_error_response(422, "Unprocessable Content", v4)));
    check(denied.http_status == 422 && !denied.reserved && prompts == 0, "Invalid profile denial");
    expect_throws([&] { exchange(wire_text(rr::format_profile_denied_response())); },
                  "X-Pyloros-Protocol", "A v4 client accepted a v3 profile denial");
    expect_throws([&] { exchange(wire_text(rr::format_processing_response_v3(2s))); },
                  "X-Pyloros-Protocol", "A v4 client accepted a v3 reservation");
    check(prompts == 0, "An incompatible reservation must not display a prompt");
    expect_throws([&] { exchange(processing + processing); },
                  "Duplicate HTTP 102", "A v4 client accepted a second reservation");
    check(prompts == 1, "The client displayed a second prompt");
    expect_throws([&] { exchange(processing + wire_text(rr::format_proof_response(unbound_proof))); },
                  "X-Pyloros-Protocol", "A v4 client accepted a proof without a version");
    for (const auto& proof : {unbound_proof, other_proof}) {
        const auto result = exchange(processing + wire_text(rr::format_proof_response(proof, v4)));
        check(result.http_status == 200 && result.reserved && !result.verified && prompts == 1,
              "A proof over the nonce or a different operation verified");
    }
}

void test_k1_protocol_framing_and_k6_preauth_cap()
{
    auto ca = make_test_ca("Pyloros K1 CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-k1", "client-k1.home.internal", "clientAuth");
    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials client_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};

    const auto yubikey_evp = generate_p256_key();
    const std::vector<EnrolledKey> keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
    };
    test_protocol_4_client_responses(server_creds, client_creds, yubikey_evp.get(), keys);
    auto format_valid_200 = [&](const Challenge& ch) -> std::string {
        const auto ex = make_piv_exchange(yubikey_evp.get());
        const auto bytes = pyloros::remote_reader::format_proof_response(pyloros::token::sign_challenge(ex, ch));
        return std::string(bytes.begin(), bytes.end());
    };

    auto make_ep = [&](std::uint16_t port, int& prompt_calls, std::optional<ApprovalPrompt>& last_prompt) {
        ClientEndpoint ep;
        ep.connect_host = kLoopback;
        ep.port = port;
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = client_creds;
        ep.on_approval_prompt = [&](const ApprovalPrompt& prompt) {
            ++prompt_calls;
            last_prompt = prompt;
        };
        return ep;
    };

    // 1. Final HTTP 200 without prior HTTP 102 -> protocol error, no prompt!
    {
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) { return std::vector<std::string>{format_valid_200(ch)}; },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
                expect_throws(
                    [&] {
                        static_cast<void>(pyloros::remote_transport::request_remote_proof(
                            make_ep(port, prompts, captured), a));
                    },
                    "without reservation confirmation", "200 OK without 102 was accepted");
                check(prompts == 0, "200 OK without 102 must never invoke approval prompt");
            });
    }

    // 2. Non-102 1xx (100 Continue) -> protocol error, no prompt!
    {
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) {
                return std::vector<std::string>{"HTTP/1.1 100 Continue\r\n\r\n", format_valid_200(ch)};
            },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
                expect_throws(
                    [&] {
                        static_cast<void>(pyloros::remote_transport::request_remote_proof(
                            make_ep(port, prompts, captured), a));
                    },
                    "Unexpected HTTP 1xx", "100 Continue was accepted");
                check(prompts == 0, "100 Continue must never invoke approval prompt");
            });
    }

    // 3. Duplicate 102 Processing -> protocol error!
    {
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        const std::string one_02 =
            "HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 2000\r\n\r\n";
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) {
                return std::vector<std::string>{one_02 + one_02 + format_valid_200(ch)};
            },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
                expect_throws(
                    [&] {
                        static_cast<void>(pyloros::remote_transport::request_remote_proof(
                            make_ep(port, prompts, captured), a));
                    },
                    "Duplicate HTTP 102", "Duplicate 102 Processing was accepted");
                check(prompts == 1, "Duplicate 102 must fail on second 102");
            });
    }

    // 3b. Protocol 5 Windows Hello response framing edge cases (<100 status 099, 100 Continue, duplicate 102).
    {
        const auto server_spki = pyloros::hello::certificate_spki_sha256_pem(server_cert.cert_pem);
        auto make_hello_ep = [&](std::uint16_t port, int& prompt_calls) {
            pyloros::hello_protocol::HelloClientEndpoint hep;
            hep.connect_host = kLoopback;
            hep.port = port;
            hep.server_dns_name = "reader.home.internal";
            hep.host_header = "reader.home.internal:8443";
            hep.credentials = client_creds;
            hep.operation = pyloros::operation::PamOperation{"sudo", "alice", "alice", "/dev/pts/0"};
            hep.on_approval_prompt = [&](const ApprovalPrompt&) { ++prompt_calls; };
            return hep;
        };
        auto make_hello_attempt = [&] {
            return pyloros::hello_protocol::HelloPendingAttempt(
                "reader.home.internal", "alice", 1, server_spki,
                std::string(pyloros::hello::default_rp_id),
                std::string(pyloros::hello::default_origin),
                pyloros::hello::Bytes{0x01, 0x02, 0x03, 0x04},
                pyloros::hello::Bytes{0x10, 0x20, 0x30, 0x40},
                std::get<pyloros::piv::P256PublicKey>(keys.front().public_key),
                pyloros::piv::generate_challenge(),
                5s);
        };

        int prompts = 0;
        run_scripted_mtls_server(
            server_creds,
            [](const Challenge&) {
                return std::vector<std::string>{
                    "HTTP/1.1 099 Weird\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"};
            },
            [&](std::uint16_t port) {
                auto a = make_hello_attempt();
                const auto res = pyloros::hello_protocol::request_remote_hello_auth(make_hello_ep(port, prompts), a);
                check(!res.verified && !res.reserved && res.http_status == 99 && prompts == 0,
                      "Protocol 5 HTTP 099 status must bypass 1xx branch and fail closed");
            });

        run_scripted_mtls_server(
            server_creds,
            [](const Challenge&) { return std::vector<std::string>{"HTTP/1.1 100 Continue\r\n\r\n"}; },
            [&](std::uint16_t port) {
                auto a = make_hello_attempt();
                expect_throws(
                    [&] {
                        static_cast<void>(
                            pyloros::hello_protocol::request_remote_hello_auth(make_hello_ep(port, prompts), a));
                    },
                    "Unexpected HTTP 1xx", "Protocol 5 accepted 100 Continue");
                check(prompts == 0, "Protocol 5 100 Continue must never invoke approval prompt");
            });

        const std::string v5_102 =
            "HTTP/1.1 102 Processing\r\nX-Pyloros-Protocol: 5\r\n"
            "X-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 2000\r\n\r\n";
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge&) { return std::vector<std::string>{v5_102 + v5_102}; },
            [&](std::uint16_t port) {
                auto a = make_hello_attempt();
                expect_throws(
                    [&] {
                        static_cast<void>(
                            pyloros::hello_protocol::request_remote_hello_auth(make_hello_ep(port, prompts), a));
                    },
                    "Duplicate HTTP 102", "Protocol 5 accepted duplicate 102 Processing");
                check(prompts == 1, "Protocol 5 duplicate 102 must fail on second 102");
            });
    }

    // 4. 102 missing X-Pyloros-Reserved: 1 or invalid X-Pyloros-Remaining-Ms -> protocol error, no prompt!
    for (const auto& [bad_102, expected_err] : std::vector<std::pair<std::string, std::string>>{
             {"HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 0\r\nX-Pyloros-Remaining-Ms: 2000\r\n\r\n",
              "reservation confirmation"},
             {"HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\n\r\n",
              "Missing required HTTP header"},
             {"HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: -5\r\n\r\n",
              "Invalid X-Pyloros-Remaining-Ms"},
             {"HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: nope\r\n\r\n",
              "Invalid X-Pyloros-Remaining-Ms"},
         }) {
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) { return std::vector<std::string>{bad_102, format_valid_200(ch)}; },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
                expect_throws(
                    [&] {
                        static_cast<void>(pyloros::remote_transport::request_remote_proof(
                            make_ep(port, prompts, captured), a));
                    },
                    expected_err, "Malformed 102 Processing was accepted");
                check(prompts == 0, "Malformed 102 must never invoke approval prompt");
            });
    }

    // 5. X-Pyloros-Remaining-Ms clamping (min(own, proxy)) + coalesced single-write 102+200 carryover!
    {
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        const std::string huge_remaining_102 =
            "HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 30000\r\n\r\n";
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) { return std::vector<std::string>{huge_remaining_102 + format_valid_200(ch)}; },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 1500ms);
                const auto res = pyloros::remote_transport::request_remote_proof(
                    make_ep(port, prompts, captured), a);
                check(res.verified && res.reserved && res.http_status == 200 && prompts == 1 && captured.has_value(),
                      "Coalesced 102+200 response failed");
                check(captured->remaining <= 1500ms,
                      "Client remaining time must never grow above own attempt lifetime");
            });

        prompts = 0;
        captured.reset();
        const std::string smaller_remaining_102 =
            "HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 750\r\n\r\n";
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) { return std::vector<std::string>{smaller_remaining_102, format_valid_200(ch)}; },
            [&](std::uint16_t port) {
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5000ms);
                const auto res = pyloros::remote_transport::request_remote_proof(
                    make_ep(port, prompts, captured), a);
                check(res.verified && res.reserved && res.http_status == 200 && prompts == 1 && captured.has_value()
                          && captured->remaining == 750ms,
                      "Client prompt remaining time should take smaller proxy X-Pyloros-Remaining-Ms");
            });

        // 5b. Protocol v3 defense-in-depth: a rogue server sending a proof kind outside allowed_token_kinds
        //     must be rejected by the client even after a valid v3 HTTP 102 reservation, and mutating or
        //     clearing endpoint.allowed_token_kinds inside on_approval_prompt cannot alter the in-flight check.
        const auto v3_102_bytes = pyloros::remote_reader::format_processing_response_v3(2000ms);
        const std::string v3_102(v3_102_bytes.begin(), v3_102_bytes.end());
        for (const int mutation_mode : {0, 1, 2}) {
            prompts = 0;
            captured.reset();
            run_scripted_mtls_server(
                server_creds,
                [&](const Challenge& ch) {
                    const auto ex = make_piv_exchange(yubikey_evp.get());
                    const auto resp = pyloros::remote_reader::format_proof_response_v3(
                        pyloros::token::sign_challenge(ex, ch));
                    return std::vector<std::string>{v3_102, std::string(resp.begin(), resp.end())};
                },
                [&](std::uint16_t port) {
                    auto ep = make_ep(port, prompts, captured);
                    ep.allowed_token_kinds = pyloros::remote_reader::token_kind_mask_emv_mastercard_cda;
                    ep.on_approval_prompt = [&](const ApprovalPrompt& prompt) {
                        ++prompts;
                        captured = prompt;
                        if (mutation_mode == 1) {
                            ep.allowed_token_kinds = pyloros::remote_reader::token_kind_mask_all;
                        } else if (mutation_mode == 2) {
                            ep.allowed_token_kinds.reset();
                        }
                    };
                    PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5000ms);
                    expect_throws(
                        [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, a)); },
                        "token kind not permitted",
                        "Client must reject v3 proof outside snapshotted allowed_token_kinds");
                    check(prompts == 1, "Rogue v3 server should trigger 102 prompt before rejecting mismatched 200");
                });
        }

        // 5c. Protocol v3 client must reject a v2 HTTP 102 downgrade response without invoking the prompt.
        prompts = 0;
        captured.reset();
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge& ch) { return std::vector<std::string>{smaller_remaining_102, format_valid_200(ch)}; },
            [&](std::uint16_t port) {
                auto ep = make_ep(port, prompts, captured);
                ep.allowed_token_kinds = pyloros::remote_reader::token_kind_mask_piv_p256;
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5000ms);
                expect_throws(
                    [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, a)); },
                    "X-Pyloros-Protocol",
                    "Protocol v3 client must reject v2 HTTP 102 downgrade");
                check(prompts == 0, "Rejected v2 HTTP 102 downgrade must never invoke approval prompt");
            });
    }

    // 6. Legacy ChallengeHandler returning 200 without 102 is rejected fail-closed by K1 client.
    {
        ClientAllowlist allowlist;
        allowlist.enroll(client_cert.fingerprint, "client-k1");
        ServerConfig legacy_cfg;
        legacy_cfg.listen_host = kLoopback;
        legacy_cfg.listen_port = 0;
        legacy_cfg.expected_host_header = "reader.home.internal:8443";
        legacy_cfg.credentials = server_creds;
        legacy_cfg.accept_poll_interval = 20ms;
        RemoteReaderServer legacy_server(
            legacy_cfg, allowlist,
            [&](const Challenge& ch, std::string_view, pyloros::presentation::TimePoint) -> ProxyResponse {
                const auto ex = make_piv_exchange(yubikey_evp.get());
                return {200, "OK", pyloros::token::sign_challenge(ex, ch)};
            });
        legacy_server.start();
        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        expect_throws(
            [&] {
                static_cast<void>(pyloros::remote_transport::request_remote_proof(
                    make_ep(legacy_server.bound_port(), prompts, captured), a));
            },
            "without reservation confirmation", "Legacy 200 without 102 was accepted");
        check(prompts == 0, "Legacy 200 without 102 must not invoke approval prompt");
        legacy_server.stop();
    }

    // 7. K6 per-peer pre-auth connection cap (max_preauth_connections_per_peer = 2) +
    //    request_deadline starting AFTER SSL_accept + live 102 write failure on expired deadline!
    {
        ClientAllowlist allowlist;
        allowlist.enroll(client_cert.fingerprint, "client-k1");

        ServerConfig k6_cfg;
        k6_cfg.listen_host = kLoopback;
        k6_cfg.listen_port = 0;
        k6_cfg.expected_host_header = "reader.home.internal:8443";
        k6_cfg.credentials = server_creds;
        k6_cfg.max_connections = 8;
        k6_cfg.max_preauth_connections_per_peer = 2;
        k6_cfg.handshake_timeout = 1500ms;
        k6_cfg.request_timeout = 400ms;
        k6_cfg.accept_poll_interval = 20ms;

        RemoteReaderServer k6_server(
            k6_cfg, allowlist, pyloros::remote_transport::with_approval,
            [&](const ApprovalRequest& req) -> ProxyResponse {
                if (!req.on_reserved(400ms)) {
                    return {400, "Bad Request", std::nullopt};
                }
                const auto ex = make_piv_exchange(yubikey_evp.get());
                return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
            });
        k6_server.start();

        auto open_stalled = [&]() {
            TestSocket fd = ::socket(AF_INET, SOCK_STREAM, 0);
            check(fd != kInvalidSocket, "Failed to open stalled pre-auth socket");
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(k6_server.bound_port());
            check(::inet_pton(AF_INET, kLoopback, &addr.sin_addr) == 1, "inet_pton failed");
            check(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0,
                  "Failed to connect stalled pre-auth socket");
            return fd;
        };

        // 2 stalled pre-auth TCP connections from 127.0.0.1 exhaust the per-peer pre-auth cap.
        TestSocket s1 = open_stalled();
        TestSocket s2 = open_stalled();
        std::this_thread::sleep_for(60ms);

        int prompts = 0;
        std::optional<ApprovalPrompt> captured;
        PendingAttempt capped("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 2s);
        expect_throws(
            [&] {
                static_cast<void>(pyloros::remote_transport::request_remote_proof(
                    make_ep(k6_server.bound_port(), prompts, captured), capped));
            },
            "mTLS", "3rd connection from same peer beyond pre-auth cap was not closed");

        // Closing one stalled socket frees one pre-auth slot (exercises count > 1 decrement path!).
        close_test_socket(s1);
        std::this_thread::sleep_for(80ms);
        PendingAttempt ok_after_release("reader.home.internal", "alice", keys,
                                        pyloros::piv::generate_challenge(), 5s);
        const auto res_ok = pyloros::remote_transport::request_remote_proof(
            make_ep(k6_server.bound_port(), prompts, captured), ok_after_release);
        check(res_ok.verified && res_ok.reserved && res_ok.http_status == 200,
              "Client should succeed once a pre-auth slot is released");
        close_test_socket(s2);
        std::this_thread::sleep_for(80ms);

        // request_deadline starts AFTER SSL_accept: delay 260ms before handshake + 180ms after handshake
        // (total 440ms > 400ms request_timeout, yet only 180ms < 400ms after SSL_accept -> succeeds!).
        {
            OpenSslPtr<SSL_CTX, SSL_CTX_free> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
            check(ctx != nullptr && SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1,
                  "Failed to init post-handshake timing client ctx");
            OpenSslPtr<BIO, BIO_free> ca_bio(
                BIO_new_mem_buf(client_creds.ca_pem.data(), static_cast<int>(client_creds.ca_pem.size())), BIO_free);
            OpenSslPtr<X509, X509_free> ca_cert(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), X509_free);
            OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
            check(X509_STORE_add_cert(store.get(), ca_cert.get()) == 1, "Failed to add CA");
            SSL_CTX_set_cert_store(ctx.get(), store.release());
            OpenSslPtr<BIO, BIO_free> cert_bio(
                BIO_new_mem_buf(client_creds.cert_pem.data(), static_cast<int>(client_creds.cert_pem.size())), BIO_free);
            OpenSslPtr<X509, X509_free> leaf(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr), X509_free);
            OpenSslPtr<BIO, BIO_free> key_bio(
                BIO_new_mem_buf(client_creds.key_pem.data(), static_cast<int>(client_creds.key_pem.size())), BIO_free);
            OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(
                PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
            check(SSL_CTX_use_certificate(ctx.get(), leaf.get()) == 1
                      && SSL_CTX_use_PrivateKey(ctx.get(), key.get()) == 1,
                  "Failed to configure timing client credentials");

            TestSocket fd = open_stalled();
            std::this_thread::sleep_for(260ms);
            OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx.get()), SSL_free);
            check(ssl != nullptr && SSL_set_fd(ssl.get(), static_cast<int>(fd)) == 1
                      && SSL_connect(ssl.get()) == 1,
                  "Delayed TLS handshake failed");
            std::this_thread::sleep_for(180ms);
            const auto req = pyloros::remote_reader::format_challenge_request(
                "reader.home.internal:8443", pyloros::piv::generate_challenge());
            check(SSL_write(ssl.get(), req.data(), static_cast<int>(req.size())) == static_cast<int>(req.size()),
                  "Delayed post-handshake write failed");
            std::string reply;
            std::array<char, 512> buf{};
            for (;;) {
                const int rd = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
                if (rd <= 0) {
                    break;
                }
                reply.append(buf.data(), static_cast<std::size_t>(rd));
            }
            static_cast<void>(SSL_shutdown(ssl.get()));
            close_test_socket(fd);
            check(reply.starts_with("HTTP/1.1 102 Processing\r\n")
                      && reply.find("\r\n\r\nHTTP/1.1 200 OK\r\n") != std::string::npos,
                  "request_deadline must start after SSL_accept completes");
        }

        k6_server.stop();

        // Live server 102 write failure (deadline expires before on_reserved runs) -> returns false, 0 card calls!
        ServerConfig exp102_cfg = k6_cfg;
        exp102_cfg.request_timeout = 80ms;
        std::atomic<bool> on_reserved_returned_false{false};
        RemoteReaderServer exp102_server(
            exp102_cfg, allowlist, pyloros::remote_transport::with_approval,
            [&](const ApprovalRequest& req) -> ProxyResponse {
                std::this_thread::sleep_for(120ms);
                if (!req.on_reserved(0ms)) {
                    on_reserved_returned_false.store(true);
                    return {400, "Bad Request", std::nullopt};
                }
                return {500, "Unexpected", std::nullopt};
            });
        exp102_server.start();
        PendingAttempt a_exp102("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
        expect_throws(
            [&] {
                static_cast<void>(pyloros::remote_transport::request_remote_proof(
                    make_ep(exp102_server.bound_port(), prompts, captured), a_exp102));
            },
            "mTLS read",
            "Expired 102 write must tear down connection fail-closed");
        exp102_server.stop();
        check(on_reserved_returned_false.load(),
              "Server on_reserved must return false when request deadline expired before 102 write");

        // 8. B1 accept_loop resilience (invalid_socket, getnameinfo failure, worker launch throw)
        //    + S4 IPv6 /64 and IPv4-mapped IPv6 pre-auth peer bucketing!
        {
            // S4: Pre-auth peer bucket grouping (IPv6 /64, IPv4-mapped IPv6, IPv4, invalid/truncated).
            auto make_in6 = [](const std::array<std::uint8_t, 16>& raw) {
                sockaddr_in6 a{};
                a.sin6_family = AF_INET6;
                std::copy_n(raw.begin(), 16, a.sin6_addr.s6_addr);
                return a;
            };
            const auto v6_a = make_in6({0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x00, 0x12,
                                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01});
            const auto v6_b = make_in6({0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x00, 0x12,
                                        0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78});
            const auto v6_other = make_in6({0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x00, 0x13,
                                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01});
            const auto v6_lo = make_in6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
            const auto v6_almost_mapped = make_in6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0x00, 1, 2, 3, 4});
            const auto v4_mapped_1 = make_in6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1});
            const auto v4_mapped_2 = make_in6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 2});

            using pyloros::remote_transport::detail::peer_preauth_bucket_from_sockaddr;
            check(peer_preauth_bucket_from_sockaddr(&v6_a, sizeof(v6_a))
                      == std::optional<std::string>{"6:20010db8abcd0012"},
                  "IPv6 /64 prefix bucket mismatch for v6_a");
            check(peer_preauth_bucket_from_sockaddr(&v6_b, sizeof(v6_b))
                      == peer_preauth_bucket_from_sockaddr(&v6_a, sizeof(v6_a)),
                  "Two IPv6 hosts in the same /64 must share one pre-auth bucket");
            check(peer_preauth_bucket_from_sockaddr(&v6_other, sizeof(v6_other))
                      == std::optional<std::string>{"6:20010db8abcd0013"},
                  "Different IPv6 /64 must get distinct pre-auth bucket");
            check(peer_preauth_bucket_from_sockaddr(&v6_lo, sizeof(v6_lo))
                      == std::optional<std::string>{"6:0000000000000000"},
                  "IPv6 loopback bucket mismatch");
            check(peer_preauth_bucket_from_sockaddr(&v6_almost_mapped, sizeof(v6_almost_mapped))
                      == std::optional<std::string>{"6:0000000000000000"},
                  "Non-mapped IPv6 prefix bucket mismatch");
            check(peer_preauth_bucket_from_sockaddr(&v4_mapped_1, sizeof(v4_mapped_1))
                      == std::optional<std::string>{"4:c0000201"},
                  "IPv4-mapped IPv6 bucket 1 mismatch");
            check(peer_preauth_bucket_from_sockaddr(&v4_mapped_2, sizeof(v4_mapped_2))
                      == std::optional<std::string>{"4:c0000202"},
                  "IPv4-mapped IPv6 bucket 2 mismatch");
            check(!peer_preauth_bucket_from_sockaddr(&v6_a, sizeof(v6_a) - 1).has_value(),
                  "Truncated sockaddr_in6 must return nullopt");
            sockaddr_storage invalid_addr{};
            check(!peer_preauth_bucket_from_sockaddr(&invalid_addr, 0).has_value(),
                  "AF_UNSPEC sockaddr must return nullopt");
            sockaddr_in v4_addr{};
            v4_addr.sin_family = AF_INET;
            check(::inet_pton(AF_INET, kLoopback, &v4_addr.sin_addr) == 1, "inet_pton failed");
            check(peer_preauth_bucket_from_sockaddr(&v4_addr, sizeof(v4_addr))
                      == std::optional<std::string>{"127.0.0.1"},
                  "IPv4 peer bucket mismatch");

            // B1: Server with max_preauth_connections_per_peer = 1 survives all 3 accept-loop faults
            //     (invalid_socket, bad_peer_address / EAI_FAMILY, throw_in_spawn) without crashing or leaking slots!
            ServerConfig res_cfg = k6_cfg;
            res_cfg.max_preauth_connections_per_peer = 1;
            RemoteReaderServer resilient_server(
                res_cfg, allowlist, pyloros::remote_transport::with_approval,
                [&](const ApprovalRequest& req) -> ProxyResponse {
                    check(req.on_reserved(400ms), "Resilient server 102 write failed");
                    const auto ex = make_piv_exchange(yubikey_evp.get());
                    return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
                });
            resilient_server.start();

            using pyloros::remote_transport::detail::AcceptFault;
            using pyloros::remote_transport::detail::arm_next_accept_fault_for_tests;
            for (const AcceptFault fault : {AcceptFault::invalid_socket,
                                            AcceptFault::bad_peer_address,
                                            AcceptFault::throw_in_spawn}) {
                arm_next_accept_fault_for_tests(fault);
                PendingAttempt fail_a("reader.home.internal", "alice", keys,
                                      pyloros::piv::generate_challenge(), 2s);
                expect_throws(
                    [&] {
                        static_cast<void>(pyloros::remote_transport::request_remote_proof(
                            make_ep(resilient_server.bound_port(), prompts, captured), fail_a));
                    },
                    "mTLS", "Injected accept fault should drop only that connection");

                // Immediately afterward, the server MUST still accept and succeed (0 leaked pre-auth slots)!
                PendingAttempt ok_a("reader.home.internal", "alice", keys,
                                    pyloros::piv::generate_challenge(), 5s);
                const auto ok_r = pyloros::remote_transport::request_remote_proof(
                    make_ep(resilient_server.bound_port(), prompts, captured), ok_a);
                check(ok_r.verified && ok_r.reserved && ok_r.http_status == 200,
                      "Server must continue accepting connections cleanly after accept-loop fault");
            }
            resilient_server.stop();

            // N4: a failed accept pauses the loop for accept_poll_interval instead of spinning.
            // The pause starts after the faulted accept, so the next client cannot finish earlier.
            ServerConfig pause_cfg = k6_cfg;
            pause_cfg.accept_poll_interval = 600ms;
            RemoteReaderServer pausing_server(
                pause_cfg, allowlist, pyloros::remote_transport::with_approval,
                [&](const ApprovalRequest& req) -> ProxyResponse {
                    check(req.on_reserved(400ms), "Pausing server 102 write failed");
                    const auto ex = make_piv_exchange(yubikey_evp.get());
                    return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
                });
            pausing_server.start();
            const auto pause_start = std::chrono::steady_clock::now();
            arm_next_accept_fault_for_tests(AcceptFault::invalid_socket);
            PendingAttempt paused_fail("reader.home.internal", "alice", keys,
                                       pyloros::piv::generate_challenge(), 2s);
            expect_throws(
                [&] {
                    static_cast<void>(pyloros::remote_transport::request_remote_proof(
                        make_ep(pausing_server.bound_port(), prompts, captured), paused_fail));
                },
                "mTLS", "Injected invalid accept should drop only that connection");
            PendingAttempt paused_ok("reader.home.internal", "alice", keys,
                                     pyloros::piv::generate_challenge(), 5s);
            const auto paused_r = pyloros::remote_transport::request_remote_proof(
                make_ep(pausing_server.bound_port(), prompts, captured), paused_ok);
            check(paused_r.verified && paused_r.http_status == 200,
                  "Server must accept again after the post-failure pause");
            check(std::chrono::steady_clock::now() - pause_start >= pause_cfg.accept_poll_interval,
                  "A failed accept must pause the accept loop for accept_poll_interval");
            // stop() during the pause must not wait for the whole interval.
            arm_next_accept_fault_for_tests(AcceptFault::invalid_socket);
            PendingAttempt paused_stop("reader.home.internal", "alice", keys,
                                       pyloros::piv::generate_challenge(), 2s);
            expect_throws(
                [&] {
                    static_cast<void>(pyloros::remote_transport::request_remote_proof(
                        make_ep(pausing_server.bound_port(), prompts, captured), paused_stop));
                },
                "mTLS", "Second injected invalid accept should drop only that connection");
            const auto stop_start = std::chrono::steady_clock::now();
            pausing_server.stop();
            check(std::chrono::steady_clock::now() - stop_start < pause_cfg.accept_poll_interval,
                  "stop() must interrupt the post-failure accept pause");

            // U1: an exception of a non-std type from the handler ends only that request with
            // HTTP 500 before any reservation; the proxy keeps serving.
            std::atomic<bool> throw_foreign{true};
            RemoteReaderServer foreign_server(
                k6_cfg, allowlist, pyloros::remote_transport::with_approval,
                [&](const ApprovalRequest& req) -> ProxyResponse {
                    if (throw_foreign.load()) {
                        throw 42; // Deliberately not derived from std::exception.
                    }
                    check(req.on_reserved(400ms), "Foreign-exception server 102 write failed");
                    const auto ex = make_piv_exchange(yubikey_evp.get());
                    return {200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
                });
            foreign_server.start();
            PendingAttempt foreign_a("reader.home.internal", "alice", keys,
                                     pyloros::piv::generate_challenge(), 2s);
            const auto foreign_r = pyloros::remote_transport::request_remote_proof(
                make_ep(foreign_server.bound_port(), prompts, captured), foreign_a);
            check(!foreign_r.verified && !foreign_r.reserved && foreign_r.http_status == 500,
                  "A non-std handler exception must give HTTP 500 without a reservation");
            throw_foreign.store(false);
            PendingAttempt foreign_ok("reader.home.internal", "alice", keys,
                                      pyloros::piv::generate_challenge(), 5s);
            const auto foreign_ok_r = pyloros::remote_transport::request_remote_proof(
                make_ep(foreign_server.bound_port(), prompts, captured), foreign_ok);
            check(foreign_ok_r.verified && foreign_ok_r.http_status == 200,
                  "Proxy must keep serving after a non-std handler exception");
            foreign_server.stop();

            // Verify ApprovalController propagates FailureCategory and PC/SC status into ApprovalEvent
            // without changing HTTP 502 status or client behavior.
            {
                std::vector<pyloros::remote_transport::ApprovalEvent> events;
                pyloros::pilot_reader::Dependencies fail_deps;
                fail_deps.watch_status = [](const std::string&,
                                            const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
                    int polls = 0;
                    observe([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                        ++polls;
                        return {polls == 1 ? pyloros::ReaderCardState::empty
                                           : pyloros::ReaderCardState::present_usable,
                                false};
                    });
                };
                fail_deps.with_card_session = [](const std::string&,
                                                 const std::function<void(const pyloros::ApduExchange&)>&) {
                    throw pyloros::PcscError(0x8010000bU, pyloros::PcscErrorCategory::card_busy,
                                             "Synthetic exclusive sharing conflict");
                };
                pyloros::pilot_reader::PilotReader fail_pilot("Synthetic ACR1252U PICC", std::move(fail_deps));
                pyloros::remote_transport::ApprovalController fail_controller(
                    fail_pilot,
                    [&](const pyloros::remote_transport::ApprovalEvent& ev) { events.push_back(ev); },
                    pyloros::remote_transport::ApprovalControllerOptions{{}, 0ms});
                ApprovalRequest fail_req;
                fail_req.challenge = pyloros::piv::generate_challenge();
                fail_req.authorized_client_host = "workstation-1";
                fail_req.comparison_code = "ABCD-EFGH";
                fail_req.deadline = std::chrono::steady_clock::now() + 2s;
                const auto resp = fail_controller.handle_request(fail_req);
                check(resp.http_status == 502 && !resp.proof.has_value(),
                      "Signing PcscError must preserve HTTP 502 Bad Gateway");
                check(events.size() == 4 && events[0].kind == ApprovalEventKind::requested
                          && events[1].kind == ApprovalEventKind::tap_again
                          && events[2].kind == ApprovalEventKind::tap_again
                          && events[3].kind == ApprovalEventKind::failed,
                      "Controller did not ask for another tap after each broken exchange");
                for (std::size_t i = 1; i < events.size(); ++i) {
                    check(events[i].failure_category == pyloros::pilot_reader::FailureCategory::card_busy
                              && events[i].pcsc_status == 0x8010000bU && events[i].request_id == events[0].request_id
                              && events[i].comparison_code == "ABCD-EFGH"
                              && events[i].authorized_client_host == "workstation-1" && events[i].remaining > 0ms,
                          "ApprovalEvent must propagate FailureCategory and PC/SC status");
                }

                // The operator can still reject the request while it waits for another tap.
                events.clear();
                pyloros::remote_transport::ApprovalController* rejecting = nullptr;
                pyloros::remote_transport::ApprovalController rejecting_controller(
                    fail_pilot,
                    [&](const pyloros::remote_transport::ApprovalEvent& ev) {
                        events.push_back(ev);
                        if (ev.kind == ApprovalEventKind::tap_again) {
                            check(rejecting->reject_request(ev.request_id), "Waiting request could not be rejected");
                        }
                    },
                    pyloros::remote_transport::ApprovalControllerOptions{{}, 0ms});
                rejecting = &rejecting_controller;
                check(rejecting_controller.handle_request(fail_req).http_status == 403 && events.size() == 3
                          && events[1].kind == ApprovalEventKind::tap_again
                          && events[2].kind == ApprovalEventKind::rejected,
                      "A rejected request accepted another tap");
            }
        }
    }
}

// Two threads reject the same request, as when the proxy stops. Whichever comes second must
// also find the reader stopped, because the reader resumes when the observer returns.
void test_concurrent_rejects_stop_reader()
{
    int polls = 0;
    Dependencies deps;
    deps.watch_status = [&polls](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {ReaderCardState::empty, false};
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));

    ApprovalControllerOptions options;
    options.post_cancel_cooldown = 0ms;
    std::thread other;
    std::atomic<bool> started{false};
    std::atomic<int> accepted{0};
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& event) {
            if (event.kind != ApprovalEventKind::requested) {
                return;
            }
            other = std::thread([&] {
                started.store(true);
                accepted += controller.reject_active() ? 1 : 0;
            });
            while (!started.load()) {
                std::this_thread::yield();
            }
            accepted += controller.reject_request(event.request_id) ? 1 : 0;
        },
        std::move(options));

    for (int round = 0; round < 2000; ++round) {
        polls = 0;
        started.store(false);
        accepted.store(0);
        ApprovalRequest request;
        request.challenge = pyloros::piv::generate_challenge();
        request.allowed_token_kinds = pyloros::remote_reader::token_kind_mask_all;
        request.authorized_client_host = "host-a";
        request.comparison_code = "0000";
        request.deadline = std::chrono::steady_clock::now() + 5s;
        const auto response = controller.handle_request(request);
        other.join();
        check(response.http_status == 403 && accepted.load() == 1, "Concurrent rejects must cancel exactly once");
        check(polls == 1, "A rejected request still polled the reader");
    }
}

void test_remote_client_timeout_vs_disconnect()
{
    auto ca = make_test_ca("Pyloros Timeout CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-to", "client-to.home.internal", "clientAuth");
    const TlsCredentials server_creds{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    const TlsCredentials client_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};

    const auto yubikey_evp = generate_p256_key();
    const std::vector<EnrolledKey> keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
    };
    const std::string one_02 =
        "HTTP/1.1 102 Processing\r\nX-Pyloros-Reserved: 1\r\nX-Pyloros-Remaining-Ms: 5000\r\n\r\n";

    // 1. Clean disconnect after HTTP 102 before deadline throws std::runtime_error, NOT RemoteTimeoutError.
    run_scripted_mtls_server(
        server_creds,
        [&](const Challenge&) { return std::vector<std::string>{one_02}; },
        [&](std::uint16_t port) {
            ClientEndpoint ep;
            ep.connect_host = kLoopback;
            ep.port = port;
            ep.server_dns_name = "reader.home.internal";
            ep.host_header = "reader.home.internal:8443";
            ep.credentials = client_creds;
            PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 5s);
            bool caught_timeout = false;
            bool caught_runtime = false;
            try {
                static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, a));
            } catch (const pyloros::remote_transport::RemoteTimeoutError&) {
                caught_timeout = true;
            } catch (const std::runtime_error&) {
                caught_runtime = true;
            }
            check(!caught_timeout && caught_runtime,
                  "Disconnect before deadline must throw std::runtime_error, not RemoteTimeoutError");
        });

    // 2. Client deadline expiry while waiting for server response throws RemoteTimeoutError.
    {
        std::mutex hold_mutex;
        std::condition_variable hold_cv;
        bool release_hold = false;
        run_scripted_mtls_server(
            server_creds,
            [&](const Challenge&) {
                std::unique_lock lock(hold_mutex);
                hold_cv.wait_for(lock, 5s, [&] { return release_hold; });
                return std::vector<std::string>{};
            },
            [&](std::uint16_t port) {
                struct GateRelease {
                    std::mutex& mu;
                    std::condition_variable& cv;
                    bool& flag;
                    ~GateRelease()
                    {
                        {
                            std::scoped_lock lock(mu);
                            flag = true;
                        }
                        cv.notify_all();
                    }
                };
                const GateRelease release{hold_mutex, hold_cv, release_hold};
                ClientEndpoint ep;
                ep.connect_host = kLoopback;
                ep.port = port;
                ep.server_dns_name = "reader.home.internal";
                ep.host_header = "reader.home.internal:8443";
                ep.credentials = client_creds;
                PendingAttempt a("reader.home.internal", "alice", keys, pyloros::piv::generate_challenge(), 200ms);
                bool caught_timeout = false;
                try {
                    static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, a));
                } catch (const pyloros::remote_transport::RemoteTimeoutError&) {
                    caught_timeout = true;
                }
                check(caught_timeout, "Client deadline expiry during mTLS read must throw RemoteTimeoutError");
            });
    }
}

struct StopBoundsFixture {
    TlsCredentials server_creds;
    TlsCredentials client_creds;
    ClientAllowlist allowlist;
    EVP_PKEY* yubikey_evp{nullptr};
    SyntheticEmvCard mc;
    std::vector<EnrolledKey> keys;
};

struct StopTestJoinThread {
    std::thread thread;
    ~StopTestJoinThread()
    {
        if (thread.joinable()) {
            thread.join();
        }
    }
};

struct StopServerGuard {
    RemoteReaderServer& server;
    ~StopServerGuard() { server.stop(); }
};

struct StopGateRelease {
    std::mutex& m;
    std::condition_variable& c;
    bool& flag;
    ~StopGateRelease()
    {
        {
            std::scoped_lock lock(m);
            flag = true;
        }
        c.notify_all();
    }
};

ServerConfig make_stop_bounds_server_config(const TlsCredentials& server_creds)
{
    ServerConfig cfg;
    cfg.listen_host = kLoopback;
    cfg.listen_port = 0;
    cfg.expected_host_header = "reader.home.internal:8443";
    cfg.credentials = server_creds;
    cfg.request_timeout = 10s;
    cfg.accept_poll_interval = 20ms;
    return cfg;
}

std::thread start_stop_bounds_client(const StopBoundsFixture& fx,
                                     std::uint16_t port,
                                     const pyloros::piv::Challenge& challenge,
                                     std::atomic<bool>& client_succeeded,
                                     std::atomic<bool>& client_finished)
{
    return std::thread([&fx, port, challenge, &client_succeeded, &client_finished] {
        ClientEndpoint ep;
        ep.connect_host = kLoopback;
        ep.port = port;
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = fx.client_creds;
        PendingAttempt attempt("reader.home.internal", "alice", fx.keys, challenge, 10s);
        try {
            const auto res = pyloros::remote_transport::request_remote_proof(ep, attempt);
            client_succeeded.store(res.verified && res.http_status == 200);
        } catch (const std::exception&) {
            client_succeeded.store(false);
        }
        client_finished.store(true);
    });
}

void wait_for_server_stop_flag(const RemoteReaderServer& server, const char* context)
{
    const auto limit = std::chrono::steady_clock::now() + 2s;
    while (server.is_running() && std::chrono::steady_clock::now() < limit) {
        std::this_thread::sleep_for(2ms);
    }
    check(!server.is_running(), context);
}

void test_proxy_stop_during_tap_wait(const StopBoundsFixture& fx)
{
    std::mutex ev_mu;
    std::condition_variable ev_cv;
    bool reserved = false;
    int approved_events = 0;

    Dependencies deps;
    deps.poll_slice = 30ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        bool first = true;
        observe([&first](std::chrono::milliseconds timeout) -> ReaderObservation {
            if (first) {
                first = false;
                return {ReaderCardState::empty, false};
            }
            std::this_thread::sleep_for(timeout);
            return {ReaderCardState::unchanged, true};
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            std::scoped_lock lock(ev_mu);
            if (ev.kind == ApprovalEventKind::requested) {
                reserved = true;
                ev_cv.notify_all();
            } else if (ev.kind == ApprovalEventKind::approved) {
                ++approved_events;
            }
        },
        ApprovalControllerOptions{{}, 0ms});

    RemoteReaderServer server(make_stop_bounds_server_config(fx.server_creds), fx.allowlist,
                              pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_approval_handler(controller));
    server.start();

    std::atomic<bool> client_succeeded{false};
    std::atomic<bool> client_finished{false};
    StopTestJoinThread client{start_stop_bounds_client(
        fx, server.bound_port(), pyloros::piv::generate_challenge(), client_succeeded, client_finished)};
    const StopServerGuard stop_guard{server};

    {
        std::unique_lock lock(ev_mu);
        check(ev_cv.wait_for(lock, 5s, [&] { return reserved; }),
              "Timed out waiting for tap-wait reservation");
    }
    const auto stop_start = std::chrono::steady_clock::now();
    server.stop();
    const auto stop_elapsed = std::chrono::steady_clock::now() - stop_start;
    client.thread.join();

    check(stop_elapsed < 1500ms, "Proxy stop during tap wait exceeded poll_slice budget");
    check(client_finished.load() && !client_succeeded.load() && approved_events == 0,
          "Stopped proxy during tap wait must never approve");
}

void test_proxy_stop_during_delayed_emv_apdu(const StopBoundsFixture& fx)
{
    std::mutex mu;
    std::condition_variable cv;
    bool in_first_apdu = false;
    bool release_first_apdu = false;
    std::atomic<int> apdu_calls{0};
    std::atomic<int> approved_events{0};
    const auto challenge = pyloros::piv::generate_challenge();
    const auto emv_ex = fx.mc.make_mastercard_exchange(challenge);

    Dependencies deps;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
            const int call = apdu_calls.fetch_add(1) + 1;
            if (call == 1) {
                std::unique_lock lock(mu);
                in_first_apdu = true;
                cv.notify_all();
                static_cast<void>(cv.wait_for(lock, 5s, [&] { return release_first_apdu; }));
            } else {
                std::this_thread::sleep_for(400ms);
            }
            return emv_ex(cmd);
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::approved) {
                approved_events.fetch_add(1);
            }
        },
        ApprovalControllerOptions{{}, 0ms});

    RemoteReaderServer server(make_stop_bounds_server_config(fx.server_creds), fx.allowlist,
                              pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_approval_handler(controller));
    server.start();

    std::atomic<bool> client_succeeded{false};
    std::atomic<bool> client_finished{false};
    StopTestJoinThread client{
        start_stop_bounds_client(fx, server.bound_port(), challenge, client_succeeded, client_finished)};
    const StopServerGuard stop_guard{server};
    StopTestJoinThread stopper;
    const StopGateRelease release_guard{mu, cv, release_first_apdu};

    {
        std::unique_lock lock(mu);
        check(cv.wait_for(lock, 5s, [&] { return in_first_apdu; }),
              "Timed out waiting for delayed EMV APDU #1 to start");
    }
    const auto stop_start = std::chrono::steady_clock::now();
    stopper.thread = std::thread([&] { server.stop(); });
    wait_for_server_stop_flag(server, "server.stop() did not flip running flag during EMV APDU #1");
    // Simulate a 100 ms in-flight PC/SC transmit delay before releasing APDU #1.
    std::this_thread::sleep_for(100ms);
    {
        std::scoped_lock lock(mu);
        release_first_apdu = true;
    }
    cv.notify_all();
    stopper.thread.join();
    const auto stop_elapsed = std::chrono::steady_clock::now() - stop_start;
    client.thread.join();

    check(apdu_calls.load() == 1,
          "Proxy stop during EMV APDU #1 must abort before APDU #2 without sending further APDUs");
    check(stop_elapsed >= 80ms && stop_elapsed < 1500ms,
          "Proxy stop must wait for the single in-flight APDU without running remaining delayed APDUs");
    check(client_finished.load() && !client_succeeded.load()
              && approved_events.load() == 0 && pilot.discarded_result_count() == 1,
          "Aborted EMV exchange on stop must not approve and must record one discarded result");
}

void test_proxy_stop_during_final_piv_apdu(const StopBoundsFixture& fx)
{
    std::mutex mu;
    std::condition_variable cv;
    bool in_final_apdu = false;
    bool release_final_apdu = false;
    std::atomic<int> apdu_calls{0};
    std::atomic<int> approved_events{0};
    const auto piv_ex = make_piv_exchange(fx.yubikey_evp);

    Dependencies deps;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
            const int call = apdu_calls.fetch_add(1) + 1;
            if (call == 2) {
                std::unique_lock lock(mu);
                in_final_apdu = true;
                cv.notify_all();
                static_cast<void>(cv.wait_for(lock, 5s, [&] { return release_final_apdu; }));
            }
            return piv_ex(cmd);
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::approved) {
                approved_events.fetch_add(1);
            }
        },
        ApprovalControllerOptions{{}, 0ms});

    RemoteReaderServer server(make_stop_bounds_server_config(fx.server_creds), fx.allowlist,
                              pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_approval_handler(controller));
    server.start();

    std::atomic<bool> client_succeeded{false};
    std::atomic<bool> client_finished{false};
    StopTestJoinThread client{start_stop_bounds_client(
        fx, server.bound_port(), pyloros::piv::generate_challenge(), client_succeeded, client_finished)};
    const StopServerGuard stop_guard{server};
    StopTestJoinThread stopper;
    const StopGateRelease release_guard{mu, cv, release_final_apdu};

    {
        std::unique_lock lock(mu);
        check(cv.wait_for(lock, 5s, [&] { return in_final_apdu; }),
              "Timed out waiting for final PIV APDU to start");
    }
    stopper.thread = std::thread([&] { server.stop(); });
    wait_for_server_stop_flag(server, "server.stop() did not flip running flag promptly");
    {
        std::scoped_lock lock(mu);
        release_final_apdu = true;
    }
    cv.notify_all();
    stopper.thread.join();
    client.thread.join();

    check(apdu_calls.load() == 2 && client_finished.load() && !client_succeeded.load()
              && approved_events.load() == 0 && pilot.discarded_result_count() == 1,
          "Stop during final PIV APDU must discard the late signature and never emit approved");
}

void test_proxy_operator_reject_aborts_delayed_emv_exchange(const StopBoundsFixture& fx)
{
    std::mutex mu;
    std::condition_variable cv;
    bool in_first_apdu = false;
    bool release_first_apdu = false;
    std::atomic<int> apdu_calls{0};
    std::atomic<int> approved_events{0};
    std::atomic<int> rejected_events{0};
    std::mutex observer_mu;
    std::function<bool()> retained_probe;
    bool probe_was_alive_on_request = false;
    bool probe_was_closed_on_terminal = false;
    const auto challenge = pyloros::piv::generate_challenge();
    const auto emv_ex = fx.mc.make_mastercard_exchange(challenge);

    std::mutex clock_mu;
    auto fake_now = std::chrono::steady_clock::now();
    const auto fake_clock = [&] {
        std::scoped_lock lock(clock_mu);
        return fake_now;
    };

    Dependencies deps;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
            const int call = apdu_calls.fetch_add(1) + 1;
            if (call == 1) {
                std::unique_lock lock(mu);
                in_first_apdu = true;
                cv.notify_all();
                static_cast<void>(cv.wait_for(lock, 5s, [&] { return release_first_apdu; }));
            }
            return emv_ex(cmd);
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::requested && ev.check_disconnected) {
                const bool alive = !ev.check_disconnected();
                std::scoped_lock lock(observer_mu);
                retained_probe = ev.check_disconnected;
                probe_was_alive_on_request = alive;
            } else if (ev.kind == ApprovalEventKind::approved) {
                approved_events.fetch_add(1);
            } else if (ev.kind == ApprovalEventKind::rejected) {
                std::function<bool()> probe_copy;
                {
                    std::scoped_lock lock(observer_mu);
                    probe_copy = retained_probe;
                }
                const bool closed = probe_copy && probe_copy();
                {
                    std::scoped_lock lock(observer_mu);
                    probe_was_closed_on_terminal = closed;
                }
                rejected_events.fetch_add(1);
            }
        },
        ApprovalControllerOptions{fake_clock, 500ms});

    RemoteReaderServer server(make_stop_bounds_server_config(fx.server_creds), fx.allowlist,
                              pyloros::remote_transport::with_approval,
                              pyloros::remote_transport::make_approval_handler(controller));
    server.start();

    std::atomic<bool> client_succeeded{false};
    std::atomic<bool> client_finished{false};
    StopTestJoinThread client{
        start_stop_bounds_client(fx, server.bound_port(), challenge, client_succeeded, client_finished)};
    const StopServerGuard stop_guard{server};
    const StopGateRelease release_guard{mu, cv, release_first_apdu};

    {
        std::unique_lock lock(mu);
        check(cv.wait_for(lock, 5s, [&] { return in_first_apdu; }),
              "Timed out waiting for EMV APDU #1 before operator reject");
    }
    check(controller.reject_active(), "Expected reject_active() to succeed during APDU #1");
    {
        std::scoped_lock lock(mu);
        release_first_apdu = true;
    }
    cv.notify_all();
    client.thread.join();

    // Verify deterministic post_cancel_cooldown using injectable fake clock (no wall-clock race).
    ClientEndpoint ep;
    ep.connect_host = kLoopback;
    ep.port = server.bound_port();
    ep.server_dns_name = "reader.home.internal";
    ep.host_header = "reader.home.internal:8443";
    ep.credentials = fx.client_creds;
    PendingAttempt cooldown_attempt("reader.home.internal", "alice", fx.keys, pyloros::piv::generate_challenge(), 5s);
    const auto cooldown_res = pyloros::remote_transport::request_remote_proof(ep, cooldown_attempt);
    server.stop();

    std::scoped_lock lock(observer_mu);
    check(apdu_calls.load() == 1 && client_finished.load() && !client_succeeded.load(),
          "Operator reject during EMV APDU #1 must abort before APDU #2");
    check(approved_events.load() == 0 && rejected_events.load() == 1 && pilot.discarded_result_count() == 1,
          "Operator reject during EMV exchange must emit rejected once and discard result");
    check(probe_was_alive_on_request && probe_was_closed_on_terminal && retained_probe && retained_probe(),
          "Retained requested.check_disconnected probe must report disconnected after attempt close");
    check(cooldown_res.http_status == 409 && !cooldown_res.verified,
          "Post-cancel cooldown must remain armed after operator reject during card exchange");
}

void test_retained_probe_after_request_destroyed(const StopBoundsFixture& fx)
{
    const auto piv_ex = make_piv_exchange(fx.yubikey_evp);
    std::mutex clock_mu;
    auto fake_now = pyloros::presentation::TimePoint{500'000ms};
    const auto fake_clock = [&] {
        std::scoped_lock lock(clock_mu);
        return fake_now;
    };

    Dependencies deps;
    deps.clock = fake_clock;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use(piv_ex);
    };
    PilotReader pilot(std::string(kReader), std::move(deps));

    std::function<bool()> retained_probe;
    bool probe_closed_on_approved = false;
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::requested && ev.check_disconnected) {
                retained_probe = ev.check_disconnected;
                check(!retained_probe(), "Fresh probe should report connected while active");
            } else if (ev.kind == ApprovalEventKind::approved) {
                probe_closed_on_approved = retained_probe && retained_probe();
            }
        },
        ApprovalControllerOptions{fake_clock, 500ms});

    {
        bool live_flag = false;
        ApprovalRequest req;
        req.challenge = pyloros::piv::generate_challenge();
        req.authorized_client_host = "workstation-1";
        req.comparison_code = "ABCD-EFGH";
        req.deadline = fake_clock() + 5s;
        req.check_disconnected = [&live_flag] { return live_flag; };
        const auto resp = controller.handle_request(req);
        check(resp.http_status == 200 && probe_closed_on_approved,
              "Approved attempt must close retained probe before terminal callback");
    }
    // req and live_flag are now destroyed; invoking retained_probe must never touch them.
    check(retained_probe && retained_probe(),
          "Retained probe invoked after ApprovalRequest destruction must safely return true");
}

void test_late_reject_on_final_apdu_suppresses_proof_and_arms_cooldown(const StopBoundsFixture& fx)
{
    const auto piv_ex = make_piv_exchange(fx.yubikey_evp);
    std::mutex clock_mu;
    auto fake_now = pyloros::presentation::TimePoint{600'000ms};
    const auto fake_clock = [&] {
        std::scoped_lock lock(clock_mu);
        return fake_now;
    };

    int apdu_calls = 0;
    int approved_events = 0;
    int rejected_events = 0;
    ApprovalController* controller_ptr = nullptr;

    Dependencies deps;
    deps.clock = fake_clock;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
            ++apdu_calls;
            auto reply = piv_ex(cmd);
            if (apdu_calls == 2) {
                // Reject right after the final PIV APDU has signed on the card, before controller finalization.
                check(controller_ptr->reject_active(), "Expected late reject_active() on final APDU to succeed");
            }
            return reply;
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::approved) {
                ++approved_events;
            } else if (ev.kind == ApprovalEventKind::rejected) {
                ++rejected_events;
            }
        },
        ApprovalControllerOptions{fake_clock, 500ms});
    controller_ptr = &controller;

    ApprovalRequest req;
    req.challenge = pyloros::piv::generate_challenge();
    req.authorized_client_host = "workstation-1";
    req.comparison_code = "WXYZ-1234";
    req.deadline = fake_clock() + 5s;
    req.check_disconnected = [] { return false; };
    const auto resp = controller.handle_request(req);
    check(apdu_calls == 2 && resp.http_status == 403 && !resp.proof.has_value(),
          "Late reject on final APDU must return 403 without a proof");
    check(approved_events == 0 && rejected_events == 1 && pilot.discarded_result_count() == 1,
          "Late reject on final APDU must emit rejected once and discard the late signature");

    // Immediate follow-up request under fake_clock must observe 409 post_cancel_cooldown.
    ApprovalRequest follow_up = req;
    follow_up.challenge = pyloros::piv::generate_challenge();
    const auto cooldown_resp = controller.handle_request(follow_up);
    check(cooldown_resp.http_status == 409 && !cooldown_resp.proof.has_value(),
          "Late reject on final APDU must arm post_cancel_cooldown");
}

void test_late_reject_after_reader_signed_ok_suppresses_proof_and_arms_cooldown(const StopBoundsFixture& fx)
{
    const auto piv_ex = make_piv_exchange(fx.yubikey_evp);
    std::mutex clock_mu;
    auto fake_now = pyloros::presentation::TimePoint{700'000ms};
    ApprovalController* controller_ptr = nullptr;
    const auto fake_clock = [&] {
        // Querying active_request() from the reader clock while PilotReader::mutex_ is held
        // must never invert locks with concurrent reject_active() (non-nested lock design).
        if (controller_ptr != nullptr) {
            static_cast<void>(controller_ptr->active_request());
        }
        std::scoped_lock lock(clock_mu);
        return fake_now;
    };

    int approved_events = 0;
    int rejected_events = 0;
    Dependencies deps;
    deps.clock = fake_clock;
    deps.poll_slice = 20ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use(piv_ex);
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        [&](const ApprovalEvent& ev) {
            if (ev.kind == ApprovalEventKind::approved) {
                ++approved_events;
            } else if (ev.kind == ApprovalEventKind::rejected) {
                ++rejected_events;
            }
        },
        ApprovalControllerOptions{
            [&] {
                std::scoped_lock lock(clock_mu);
                return fake_now;
            },
            500ms,
        });
    controller_ptr = &controller;

    bool hook_ran = false;
    pyloros::remote_transport::detail::set_before_slot_finish_hook_for_tests([&] {
        hook_ran = true;
        // PilotReader has already committed signed_ok and released ownership; reject arrives
        // right before ApprovalController::finish_active_slot().
        check(!pilot.owner().has_value() && pilot.discarded_result_count() == 0,
              "Reader must have already committed signed_ok before before-slot-finish hook");
        check(controller.reject_active(),
              "Expected reject_active() after reader signed_ok and before controller finalization to succeed");
    });

    ApprovalRequest req;
    req.challenge = pyloros::piv::generate_challenge();
    req.authorized_client_host = "workstation-1";
    req.comparison_code = "POST-SIGN";
    req.deadline = fake_now + 5s;
    req.check_disconnected = [] { return false; };
    const auto resp = controller.handle_request(req);
    check(hook_ran && resp.http_status == 403 && !resp.proof.has_value(),
          "Reject accepted after reader signed_ok must still return 403 without a proof");
    check(approved_events == 0 && rejected_events == 1,
          "Reject accepted after reader signed_ok must emit rejected once and never approved");

    // Immediate follow-up request under fake_clock must observe 409 post_cancel_cooldown.
    ApprovalRequest follow_up = req;
    follow_up.challenge = pyloros::piv::generate_challenge();
    const auto cooldown_resp = controller.handle_request(follow_up);
    check(cooldown_resp.http_status == 409 && !cooldown_resp.proof.has_value(),
          "Reject accepted after reader signed_ok must arm post_cancel_cooldown");
}

void test_clock_active_request_overlaps_concurrent_reject_without_deadlock(const StopBoundsFixture& fx)
{
    const auto piv_ex = make_piv_exchange(fx.yubikey_evp);
    std::mutex mu;
    std::condition_variable cv;
    bool in_signing_clock = false;
    bool reject_thread_started = false;
    bool reject_finished = false;
    std::atomic<bool> entered_signing{false};
    ApprovalController* controller_ptr = nullptr;
    const StopGateRelease reject_done_guard{mu, cv, reject_finished};

    std::mutex clock_mu;
    auto fake_now = pyloros::presentation::TimePoint{800'000ms};
    const auto reader_clock = [&] {
        if (entered_signing.exchange(false)) {
            {
                std::scoped_lock lock(mu);
                in_signing_clock = true;
            }
            cv.notify_all();
            {
                std::unique_lock lock(mu);
                check(cv.wait_for(lock, 5s, [&] { return reject_thread_started; }),
                      "Timed out waiting for concurrent reject thread");
            }
            // Give the reject thread time to enter reject_active() and block on PilotReader::mutex_
            // inside reader_.disconnect() while this thread still holds PilotReader::mutex_.
            // If reject_active() held ApprovalController::mutex_ across disconnect(), active_request()
            // below would deterministically invert lock order (caught by TSan and CTest timeout).
            std::this_thread::sleep_for(10ms);
            static_cast<void>(controller_ptr->active_request());
        }
        std::scoped_lock lock(clock_mu);
        return fake_now;
    };

    Dependencies deps;
    deps.clock = reader_clock;
    deps.poll_slice = 20ms;
    deps.watch_status = [&](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            if (polls == 2) {
                entered_signing.store(true);
                return {ReaderCardState::present_usable, false};
            }
            return {ReaderCardState::empty, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        {
            std::unique_lock lock(mu);
            static_cast<void>(cv.wait_for(lock, 5s, [&] { return reject_finished; }));
        }
        use(piv_ex);
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    ApprovalController controller(
        pilot,
        {},
        ApprovalControllerOptions{
            [&] {
                std::scoped_lock lock(clock_mu);
                return fake_now;
            },
            0ms,
        });
    controller_ptr = &controller;

    std::atomic<bool> reject_ok{false};
    StopTestJoinThread rejecter{std::thread([&] {
        {
            std::unique_lock lock(mu);
            check(cv.wait_for(lock, 5s, [&] { return in_signing_clock; }),
                  "Timed out waiting for reader clock under PilotReader::mutex_");
            reject_thread_started = true;
        }
        cv.notify_all();
        reject_ok.store(controller.reject_active());
        {
            std::scoped_lock lock(mu);
            reject_finished = true;
        }
        cv.notify_all();
    })};

    ApprovalRequest req;
    req.challenge = pyloros::piv::generate_challenge();
    req.authorized_client_host = "workstation-1";
    req.comparison_code = "LOCK-FREE";
    req.deadline = fake_now + 5s;
    const auto resp = controller.handle_request(req);
    rejecter.thread.join();
    check(reject_ok.load() && resp.http_status == 403 && !resp.proof.has_value(),
          "Overlapping clock active_request() and concurrent reject_active() must not deadlock");
}

// Measure RemoteReaderServer::stop() against a fake PC/SC reader delaying card exchanges (#145).
void test_proxy_stop_bounds_with_delayed_pcsc()
{
    auto ca = make_test_ca("Pyloros Stop Bounds CA");
    const auto server_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto client_cert = issue_leaf_cert(ca, "client-stop", "client-stop.home.internal", "clientAuth");

    const auto yubikey_evp = generate_p256_key();
    StopBoundsFixture fx;
    fx.server_creds = TlsCredentials{ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    fx.client_creds = TlsCredentials{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
    fx.allowlist.enroll(client_cert.fingerprint, "workstation-1");
    fx.yubikey_evp = yubikey_evp.get();
    fx.keys = {
        pyloros::token::parse_public_key_pem(Kind::piv_p256, write_pubkey_pem(yubikey_evp.get())),
        pyloros::token::parse_public_key_pem(Kind::emv_mastercard_cda,
                                             pyloros::emv::write_public_key(fx.mc.public_key())),
    };

    test_proxy_stop_during_tap_wait(fx);
    test_proxy_stop_during_delayed_emv_apdu(fx);
    test_proxy_stop_during_final_piv_apdu(fx);
    test_proxy_operator_reject_aborts_delayed_emv_exchange(fx);
    test_retained_probe_after_request_destroyed(fx);
    test_late_reject_on_final_apdu_suppresses_proof_and_arms_cooldown(fx);
    test_late_reject_after_reader_signed_ok_suppresses_proof_and_arms_cooldown(fx);
    test_clock_active_request_overlaps_concurrent_reject_without_deadlock(fx);
}

void test_readerless_and_hello_transport_dispatch()
{
    namespace hp = pyloros::hello_protocol;
    namespace hello = pyloros::hello;
    namespace rt = pyloros::remote_transport;
    const auto as_bytes = [](std::string_view s) {
        return Bytes(reinterpret_cast<const std::uint8_t*>(s.data()),
                     reinterpret_cast<const std::uint8_t*>(s.data()) + s.size());
    };

    // 1. Readerless ApprovalController (V6, U6, U10): card requests get 503 without reservation,
    //    Hello requests share the single active slot, cooldown, active_request(), and rejection!
    {
        auto fake_now = pyloros::presentation::TimePoint{10'000ms};
        std::vector<ApprovalEvent> seen;
        ApprovalControllerOptions opts;
        opts.clock = [&fake_now] { return fake_now; };
        opts.post_cancel_cooldown = 2000ms;

        ApprovalController readerless([&seen](const ApprovalEvent& ev) { seen.push_back(ev); }, opts);
        check(!readerless.has_card_reader(), "Readerless ApprovalController must report has_card_reader() == false");

        ApprovalRequest card_req;
        card_req.challenge = pyloros::piv::generate_challenge();
        card_req.authorized_client_host = "host-a";
        card_req.comparison_code = "CARD-NONE";
        card_req.deadline = std::chrono::steady_clock::now() + 5s;
        const auto card_resp = readerless.handle_request(card_req);
        check(card_resp.http_status == 503 && !card_resp.proof.has_value()
                  && seen.size() == 1 && seen[0].kind == ApprovalEventKind::failed
                  && seen[0].failure_category == pyloros::pilot_reader::FailureCategory::reader_unavailable,
              "Readerless card request must return 503 with reader_unavailable (V6)");
        seen.clear();

        // Null callback guard.
        rt::HelloTransportContext ctx;
        ctx.authorized_client_host = "host-a";
        ctx.comparison_code = "HELO-1234";
        ctx.request.purpose = hp::HelloPurpose::auth;
        ctx.deadline = std::chrono::steady_clock::now() + 5s;
        expect_throws([&] { static_cast<void>(readerless.handle_hello_request(ctx, {})); },
                      "callback", "Null HelloSlotCallback accepted");

        // Expired before reservation -> 504 + expired event, no cooldown because not reserved.
        ctx.deadline = std::chrono::steady_clock::now() - 1ms;
        const auto exp_pre = readerless.handle_hello_request(
            ctx, [](const rt::HelloSlotSession&) -> rt::HelloSlotOutcome {
                return {rt::HelloProxyResponse{200, "OK"}, ApprovalEventKind::approved, {}};
            });
        check(exp_pre.http_status == 504 && seen.size() == 1 && seen[0].kind == ApprovalEventKind::expired
                  && seen[0].is_windows_hello,
              "Already-expired Hello request must return 504 before reservation");
        seen.clear();

        // on_reserved returning false -> 502 + failed event + arms 2000ms cooldown.
        ctx.deadline = std::chrono::steady_clock::now() + 5s;
        ctx.on_reserved = [](std::chrono::milliseconds) { return false; };
        const auto res_fail = readerless.handle_hello_request(
            ctx, [](const rt::HelloSlotSession&) -> rt::HelloSlotOutcome {
                return {rt::HelloProxyResponse{200, "OK"}, ApprovalEventKind::approved, {}};
            });
        check(res_fail.http_status == 502 && seen.size() == 1 && seen[0].kind == ApprovalEventKind::failed,
              "Failing 102 write on Hello request must return 502");
        seen.clear();

        // Cooldown blocks BOTH Hello AND card requests with 409 (U10)!
        ctx.on_reserved = {};
        const auto busy_hello = readerless.handle_hello_request(
            ctx, [](const rt::HelloSlotSession&) -> rt::HelloSlotOutcome {
                return {rt::HelloProxyResponse{200, "OK"}, ApprovalEventKind::approved, {}};
            });
        check(busy_hello.http_status == 409 && seen.size() == 1 && seen[0].kind == ApprovalEventKind::busy,
              "Hello request during cooldown must return 409 (U10)");
        seen.clear();
        fake_now += 2000ms;

        // Active Hello request exposes active_request(), rejects concurrent requests with 409,
        // and cancels cleanly via reject_active()!
        bool callback_entered = false;
        std::mutex cb_mu;
        std::condition_variable cb_cv;
        rt::HelloProxyResponse active_res;
        std::thread worker([&] {
            active_res = readerless.handle_hello_request(
                ctx, [&](const rt::HelloSlotSession& session) -> rt::HelloSlotOutcome {
                    {
                        std::scoped_lock lock(cb_mu);
                        callback_entered = true;
                    }
                    cb_cv.notify_all();
                    const auto until = std::chrono::steady_clock::now() + 3s;
                    while (!session.rejected->load() && std::chrono::steady_clock::now() < until) {
                        std::this_thread::sleep_for(5ms);
                    }
                    return {rt::HelloProxyResponse{403, "Forbidden"}, ApprovalEventKind::rejected, {}};
                });
        });
        {
            std::unique_lock lock(cb_mu);
            check(cb_cv.wait_for(lock, 3s, [&] { return callback_entered; }), "Hello callback did not start");
        }
        const auto active_prompt = readerless.active_request();
        check(active_prompt.has_value() && active_prompt->comparison_code == "HELO-1234",
              "active_request() missing during Hello slot");
        check(readerless.handle_request(card_req).http_status == 409,
              "Card request while Hello request is active must return 409 (U10)");
        check(readerless.reject_active(), "reject_active() on Hello slot must return true");
        worker.join();
        check(active_res.http_status == 403 && seen.back().kind == ApprovalEventKind::rejected,
              "Rejected Hello slot must return 403 and emit rejected event");
        seen.clear();
        fake_now += 2000ms;

        // Observer rejecting synchronously during requested event (e.g. U7 op_digest failure) skips callback!
        bool callback_called_after_sync_reject = false;
        ApprovalController* sync_rej_ptr = nullptr;
        ApprovalController sync_rej_ctrl(
            [&sync_rej_ptr](const ApprovalEvent& ev) {
                if (ev.kind == ApprovalEventKind::requested && sync_rej_ptr != nullptr) {
                    static_cast<void>(sync_rej_ptr->reject_request(ev.request_id));
                }
            });
        sync_rej_ptr = &sync_rej_ctrl;
        const auto sync_rej_res = sync_rej_ctrl.handle_hello_request(
            ctx, [&](const rt::HelloSlotSession&) -> rt::HelloSlotOutcome {
                callback_called_after_sync_reject = true;
                return {rt::HelloProxyResponse{200, "OK"}, ApprovalEventKind::approved, {}};
            });
        check(sync_rej_res.http_status == 403 && !callback_called_after_sync_reject,
              "Synchronous observer rejection must skip Hello callback (U7)");
    }

    // 2. RemoteReaderServer Protocol 5 error & confirm edge cases (400 malformed, 500 unreserved/throw,
    //    double on_reserved, malformed Step 2 confirm, reused nonce, wrong account).
    {
        auto ca = make_test_ca("Pyloros Hello Transport CA");
        const auto srv_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
        const auto cli_cert = issue_leaf_cert(ca, "host-a", "host-a.home.internal", "clientAuth");
        const TlsCredentials srv_creds{ca.cert_pem, srv_cert.cert_pem, srv_cert.key_pem};
        const TlsCredentials cli_creds{ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};

        ClientAllowlist allow;
        allow.enroll(cli_cert.fingerprint, "host-a", true);

        std::atomic<int> mode{0};
        // 0 = handler returns 200 without on_reserved -> 500
        // 1 = handler throws -> 500
        // 2 = double on_reserved check + enroll confirm validation
        std::vector<PreReservationRejection> rejections;
        std::mutex rej_mu;
        ServerConfig cfg;
        cfg.listen_host = kLoopback;
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = srv_creds;
        cfg.supports_windows_hello = true;
        cfg.on_pre_reservation_rejection = [&](const PreReservationRejection& r) {
            std::scoped_lock lock(rej_mu);
            rejections.push_back(r);
        };
        cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            const int m = mode.load();
            if (m == 0) {
                return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, {0x01}};
            }
            if (m == 1) {
                throw std::runtime_error("boom");
            }
            check(ctx.on_reserved(5s) && !ctx.on_reserved(5s), "Second on_reserved call must return false");
            const hello::Bytes reg_stub{0x11, 0x22};
            const auto confirm = ctx.exchange_enrollment_confirm(reg_stub);
            if (!confirm.has_value()) {
                return rt::HelloProxyResponse{400, "Bad Request"};
            }
            return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, {0x33}};
        };

        RemoteReaderServer srv(
            std::move(cfg), allow, pyloros::remote_transport::with_approval,
            [](const ApprovalRequest&) -> ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        srv.start();

        // Malformed Protocol 5 request (bad purpose) -> 400 Bad Request + pre-reservation rejection logged.
        const std::string bad_v5 =
            "POST /v1/pyloros/challenge HTTP/1.1\r\n"
            "Host: reader.home.internal:8443\r\n"
            "X-Pyloros-Protocol: 5\r\n"
            "X-Pyloros-Hello-Purpose: invalid\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: 32\r\n\r\n"
            + std::string(32, 'A');
        const auto r400 = raw_mtls_exchange(srv.bound_port(), cli_creds, {bad_v5});
        check(rr::parse_error_response(as_bytes(r400)).status_code == 400,
              "Malformed Protocol 5 request must return HTTP 400");
        {
            std::scoped_lock lock(rej_mu);
            check(!rejections.empty() && rejections.back().http_status == 400
                      && rejections.back().protocol == rr::ProtocolVersion::v5,
                  "Pre-reservation 400 must notify observer with ProtocolVersion::v5");
        }

        // Unreserved 200 & throwing handler -> HTTP 500.
        const auto n1 = pyloros::piv::generate_challenge();
        const auto valid_enroll = hp::format_hello_enroll_request(
            "reader.home.internal:8443", n1, "alice", std::array<std::uint8_t, 4>{1, 2, 3, 4});
        mode.store(0);
        const auto r500_a = raw_mtls_exchange(srv.bound_port(), cli_creds, {wire_text(valid_enroll.bytes)});
        check(rr::parse_error_response(as_bytes(r500_a)).status_code == 500,
              "Unreserved 200 from hello_handler must fail closed with 500");
        mode.store(1);
        const auto r500_b = raw_mtls_exchange(srv.bound_port(), cli_creds, {wire_text(valid_enroll.bytes)});
        check(rr::parse_error_response(as_bytes(r500_b)).status_code == 500,
              "Throwing hello_handler must fail closed with 500");

        // Step 2 confirm with reused nonce n1 or wrong account 'bob' -> rejected with 400!
        mode.store(2);
        const auto reused_nonce_confirm = hp::format_hello_confirm_request(
            "reader.home.internal:8443", n1, "alice", std::array<std::uint8_t, 2>{9, 9});
        const auto r_reused = raw_mtls_exchange(
            srv.bound_port(), cli_creds,
            {wire_text(valid_enroll.bytes), wire_text(reused_nonce_confirm.bytes)});
        check(r_reused.find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 confirm reusing Step 1 nonce must fail with 400");

        auto n2 = n1;
        n2[0] ^= 0xff;
        const auto wrong_user_confirm = hp::format_hello_confirm_request(
            "reader.home.internal:8443", n2, "bob", std::array<std::uint8_t, 2>{9, 9});
        const auto r_wrong_user = raw_mtls_exchange(
            srv.bound_port(), cli_creds,
            {wire_text(valid_enroll.bytes), wire_text(wrong_user_confirm.bytes)});
        check(r_wrong_user.find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 confirm for different account must fail with 400 (R2)");

        // Step 2 sending enroll purpose instead of confirm -> rejected with 400!
        const auto wrong_purpose_step2 = hp::format_hello_enroll_request(
            "reader.home.internal:8443", n2, "alice", std::array<std::uint8_t, 4>{1, 2, 3, 4});
        const auto r_wrong_purpose = raw_mtls_exchange(
            srv.bound_port(), cli_creds,
            {wire_text(valid_enroll.bytes), wire_text(wrong_purpose_step2.bytes)});
        check(r_wrong_purpose.find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 non-confirm purpose must fail with 400");

        // Step 2 with pipelined trailing bytes (!stream.empty()) -> rejected with 400!
        const auto valid_confirm = hp::format_hello_confirm_request(
            "reader.home.internal:8443", n2, "alice", std::array<std::uint8_t, 2>{9, 9});
        const auto r_pipelined = raw_mtls_exchange(
            srv.bound_port(), cli_creds,
            {wire_text(valid_enroll.bytes), wire_text(valid_confirm.bytes) + "EXTRA"});
        check(r_pipelined.find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 pipelined smuggling bytes must fail with 400");

        srv.stop();

        // supports_windows_hello=true without hello_handler returns 426, and expired deadline in on_reserved returns false!
        ServerConfig no_handler_cfg;
        no_handler_cfg.listen_host = kLoopback;
        no_handler_cfg.listen_port = 0;
        no_handler_cfg.expected_host_header = "reader.home.internal:8443";
        no_handler_cfg.credentials = srv_creds;
        no_handler_cfg.supports_windows_hello = true;
        RemoteReaderServer no_handler_srv(
            std::move(no_handler_cfg), allow, pyloros::remote_transport::with_approval,
            [](const ApprovalRequest&) -> ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        no_handler_srv.start();
        const auto r426 = raw_mtls_exchange(no_handler_srv.bound_port(), cli_creds, {wire_text(valid_enroll.bytes)});
        check(rr::parse_error_response(as_bytes(r426)).status_code == 426,
              "supports_windows_hello without hello_handler must return 426");
        no_handler_srv.stop();

        std::atomic<bool> saw_failed_reserve{false};
        ServerConfig timeout_cfg;
        timeout_cfg.listen_host = kLoopback;
        timeout_cfg.listen_port = 0;
        timeout_cfg.expected_host_header = "reader.home.internal:8443";
        timeout_cfg.credentials = srv_creds;
        timeout_cfg.request_timeout = 250ms;
        timeout_cfg.supports_windows_hello = true;
        timeout_cfg.hello_handler = [&saw_failed_reserve](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            std::this_thread::sleep_for(320ms);
            if (!ctx.on_reserved(1s)) {
                saw_failed_reserve.store(true);
            }
            return rt::HelloProxyResponse{504, "Gateway Timeout"};
        };
        RemoteReaderServer timeout_srv(
            std::move(timeout_cfg), allow, pyloros::remote_transport::with_approval,
            [](const ApprovalRequest&) -> ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        timeout_srv.start();
        static_cast<void>(raw_mtls_exchange(timeout_srv.bound_port(), cli_creds, {wire_text(valid_enroll.bytes)}));
        timeout_srv.stop();
        check(saw_failed_reserve.load(), "on_reserved after deadline expiry must catch write error and return false");

        // Readerless ApprovalController without an observer callback exercises silent notify_hello path cleanly.
        ApprovalController silent_controller;
        rt::HelloTransportContext silent_ctx;
        silent_ctx.request = hp::parse_hello_challenge_request(
            valid_enroll.bytes, "reader.home.internal:8443", false);
        silent_ctx.authorized_client_host = "workstation-1";
        silent_ctx.comparison_code = "ABCD-2345";
        silent_ctx.deadline = std::chrono::steady_clock::now() + 2s;
        silent_ctx.check_disconnected = [] { return false; };
        silent_ctx.on_reserved = [](std::chrono::milliseconds) { return true; };
        const auto silent_resp = silent_controller.handle_hello_request(
            silent_ctx, [](const rt::HelloSlotSession&) {
                return rt::HelloSlotOutcome{
                    rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, {0x01}},
                    ApprovalEventKind::approved,
                    {}};
            });
        check(silent_resp.http_status == 200, "Silent ApprovalController handle_hello_request failed");
    }

    // 3. RemoteReaderServer Protocol 6 error & exchange_tpm_activation edge cases (400 malformed,
    //    426 when supports_windows_hello_tpm=false, 422 unauthorized client, 500 unreserved/throw,
    //    Step 2 activate reused nonce / wrong account / wrong purpose / pipelined trailing bytes).
    {
        auto ca = make_test_ca("Pyloros Hello TPM Transport CA");
        const auto srv_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
        const auto cli_cert = issue_leaf_cert(ca, "host-a", "host-a.home.internal", "clientAuth");
        const auto no_hello_cert = issue_leaf_cert(ca, "host-b", "host-b.home.internal", "clientAuth");
        const TlsCredentials srv_creds{ca.cert_pem, srv_cert.cert_pem, srv_cert.key_pem};
        const TlsCredentials cli_creds{ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};
        const TlsCredentials no_hello_creds{ca.cert_pem, no_hello_cert.cert_pem, no_hello_cert.key_pem};

        ClientAllowlist allow;
        allow.enroll(cli_cert.fingerprint, "host-a", true);
        allow.enroll(no_hello_cert.fingerprint, "host-b", false);

        const auto n1 = pyloros::piv::generate_challenge();
        const auto valid_v6_enroll = hp::format_hello_tpm_enroll_request(
            "reader.home.internal:8443", n1, "alice", std::array<std::uint8_t, 4>{1, 2, 3, 4});

        // supports_windows_hello=true but supports_windows_hello_tpm=false -> 426 with ProtocolVersion::v6!
        {
            std::vector<PreReservationRejection> rejections;
            std::mutex rej_mu;
            ServerConfig cfg_no_tpm;
            cfg_no_tpm.listen_host = kLoopback;
            cfg_no_tpm.listen_port = 0;
            cfg_no_tpm.expected_host_header = "reader.home.internal:8443";
            cfg_no_tpm.credentials = srv_creds;
            cfg_no_tpm.supports_windows_hello = true;
            cfg_no_tpm.supports_windows_hello_tpm = false;
            cfg_no_tpm.on_pre_reservation_rejection = [&](const PreReservationRejection& r) {
                std::scoped_lock lock(rej_mu);
                rejections.push_back(r);
            };
            cfg_no_tpm.hello_handler = [](const rt::HelloTransportContext&) -> rt::HelloProxyResponse {
                return {503, "Unexpected"};
            };
            RemoteReaderServer srv_no_tpm(
                std::move(cfg_no_tpm), allow, pyloros::remote_transport::with_approval,
                [](const ApprovalRequest&) -> ProxyResponse { return {503, "Unexpected", std::nullopt}; });
            srv_no_tpm.start();
            const auto r426 = raw_mtls_exchange(
                srv_no_tpm.bound_port(), cli_creds, {wire_text(valid_v6_enroll.bytes)});
            const auto parsed_426 = rr::parse_error_response(as_bytes(r426));
            check(parsed_426.status_code == 426 && parsed_426.protocol_v6_confirmed,
                  "Protocol 6 without supports_windows_hello_tpm must return 426 with X-Pyloros-Protocol: 6");
            srv_no_tpm.stop();
            std::scoped_lock lock(rej_mu);
            check(!rejections.empty() && rejections.back().http_status == 426
                      && rejections.back().protocol == rr::ProtocolVersion::v6,
                  "Expected ProtocolVersion::v6 in 426 pre-reservation rejection");
        }

        std::atomic<int> mode{0};
        std::vector<PreReservationRejection> rejections;
        std::mutex rej_mu;
        ServerConfig cfg;
        cfg.listen_host = kLoopback;
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = srv_creds;
        cfg.supports_windows_hello = true;
        cfg.supports_windows_hello_tpm = true;
        cfg.on_pre_reservation_rejection = [&](const PreReservationRejection& r) {
            std::scoped_lock lock(rej_mu);
            rejections.push_back(r);
        };
        cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            const int m = mode.load();
            if (m == 0) {
                return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, {0x01}};
            }
            if (m == 1) {
                throw std::runtime_error("tpm boom");
            }
            check(ctx.on_reserved(5s), "Protocol 6 on_reserved failed");
            const hello::Bytes offer_stub{0x11, 0x22, 0x33};
            const auto activate = ctx.exchange_tpm_activation(offer_stub);
            if (!activate.has_value()) {
                return rt::HelloProxyResponse{400, "Bad Request"};
            }
            return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, {0x44}};
        };

        RemoteReaderServer srv(
            std::move(cfg), allow, pyloros::remote_transport::with_approval,
            [](const ApprovalRequest&) -> ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        srv.start();

        // Malformed Protocol 6 request -> 400 with X-Pyloros-Protocol: 6
        const std::string bad_v6 =
            "POST /v1/pyloros/challenge HTTP/1.1\r\n"
            "Host: reader.home.internal:8443\r\n"
            "X-Pyloros-Protocol: 6\r\n"
            "X-Pyloros-Hello-Purpose: invalid\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: 32\r\n\r\n"
            + std::string(32, 'B');
        const auto r400 = raw_mtls_exchange(srv.bound_port(), cli_creds, {bad_v6});
        check(rr::parse_error_response(as_bytes(r400)).status_code == 400
                  && rr::parse_error_response(as_bytes(r400)).protocol_v6_confirmed,
              "Malformed Protocol 6 request must return HTTP 400 with X-Pyloros-Protocol: 6");

        // Client without allow_windows_hello -> 422 with X-Pyloros-Protocol: 6
        const auto r422 = raw_mtls_exchange(
            srv.bound_port(), no_hello_creds, {wire_text(valid_v6_enroll.bytes)});
        check(rr::parse_error_response(as_bytes(r422)).status_code == 422
                  && rr::parse_error_response(as_bytes(r422)).protocol_v6_confirmed,
              "Unauthorized Protocol 6 client must receive HTTP 422 with X-Pyloros-Protocol: 6");

        // Unreserved 200 & throwing handler -> 500 with X-Pyloros-Protocol: 6
        mode.store(0);
        check(rr::parse_error_response(
                  as_bytes(raw_mtls_exchange(srv.bound_port(), cli_creds, {wire_text(valid_v6_enroll.bytes)})))
                  .status_code == 500,
              "Unreserved Protocol 6 200 must fail closed with 500");
        mode.store(1);
        check(rr::parse_error_response(
                  as_bytes(raw_mtls_exchange(srv.bound_port(), cli_creds, {wire_text(valid_v6_enroll.bytes)})))
                  .status_code == 500,
              "Throwing Protocol 6 handler must fail closed with 500");

        // Step 2 exchange_tpm_activation edge cases:
        mode.store(2);
        const hello::Bytes blob{0xaa, 0xbb};
        const auto reused_nonce_act = hp::format_hello_tpm_activate_request(
            "reader.home.internal:8443", n1, "alice", std::array<std::uint8_t, 2>{9, 9}, blob);
        check(raw_mtls_exchange(
                  srv.bound_port(), cli_creds,
                  {wire_text(valid_v6_enroll.bytes), wire_text(reused_nonce_act.bytes)})
                  .find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 activate reusing Step 1 nonce must fail with 400");

        auto n2 = n1;
        n2[0] ^= 0xff;
        const auto wrong_user_act = hp::format_hello_tpm_activate_request(
            "reader.home.internal:8443", n2, "bob", std::array<std::uint8_t, 2>{9, 9}, blob);
        check(raw_mtls_exchange(
                  srv.bound_port(), cli_creds,
                  {wire_text(valid_v6_enroll.bytes), wire_text(wrong_user_act.bytes)})
                  .find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 activate for different account must fail with 400");

        const auto wrong_purpose_act = hp::format_hello_tpm_enroll_request(
            "reader.home.internal:8443", n2, "alice", std::array<std::uint8_t, 4>{1, 2, 3, 4});
        check(raw_mtls_exchange(
                  srv.bound_port(), cli_creds,
                  {wire_text(valid_v6_enroll.bytes), wire_text(wrong_purpose_act.bytes)})
                  .find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 non-activate purpose must fail with 400");

        const auto valid_act = hp::format_hello_tpm_activate_request(
            "reader.home.internal:8443", n2, "alice", std::array<std::uint8_t, 2>{9, 9}, blob);
        check(raw_mtls_exchange(
                  srv.bound_port(), cli_creds,
                  {wire_text(valid_v6_enroll.bytes), wire_text(valid_act.bytes) + "EXTRA"})
                  .find("HTTP/1.1 400 Bad Request") != std::string::npos,
              "Step 2 activate pipelined trailing bytes must fail with 400");

        // Valid Step 2 activate succeeds with 200 confirmed:
        check(raw_mtls_exchange(
                  srv.bound_port(), cli_creds,
                  {wire_text(valid_v6_enroll.bytes), wire_text(valid_act.bytes)})
                  .find("X-Pyloros-Hello-Stage: confirmed") != std::string::npos,
              "Valid Step 2 activate must return 200 confirmed");

        srv.stop();
    }
}

void test_require_operation_policy_mtls()
{
    namespace rr = pyloros::remote_reader;
    namespace op = pyloros::operation;

    auto ca = make_test_ca("Pyloros Require-Operation CA");
    const auto srv_cert = issue_leaf_cert(ca, "reader", "reader.home.internal", "serverAuth");
    const auto strict_cert = issue_leaf_cert(ca, "host-strict", "host-strict.home.internal", "clientAuth");
    const auto legacy_cert = issue_leaf_cert(ca, "host-legacy", "host-legacy.home.internal", "clientAuth");
    const auto legacy_renewed =
        issue_leaf_cert(ca, "host-legacy-renewed", "host-legacy.home.internal", "clientAuth");

    const TlsCredentials srv_creds{ca.cert_pem, srv_cert.cert_pem, srv_cert.key_pem};
    const TlsCredentials strict_creds{ca.cert_pem, strict_cert.cert_pem, strict_cert.key_pem};
    const TlsCredentials legacy_creds{ca.cert_pem, legacy_cert.cert_pem, legacy_cert.key_pem};
    const TlsCredentials legacy_renewed_creds{ca.cert_pem, legacy_renewed.cert_pem, legacy_renewed.key_pem};

    ClientAllowlist allow;
    allow.enroll(strict_cert.fingerprint, "host-strict", false, false);
    allow.enroll(legacy_cert.fingerprint, "host-legacy", false, true);
    allow.enroll(legacy_renewed.fingerprint, "host-legacy", false, true);

    std::atomic<int> handler_calls{0};
    std::vector<PreReservationRejection> rejections;
    std::mutex rej_mu;

    ServerConfig cfg;
    cfg.listen_host = kLoopback;
    cfg.listen_port = 0;
    cfg.expected_host_header = "reader.home.internal:8443";
    cfg.credentials = srv_creds;
    cfg.supports_operation_binding = true;
    cfg.require_operation = true;
    cfg.on_pre_reservation_rejection = [&](const PreReservationRejection& r) {
        std::scoped_lock lock(rej_mu);
        rejections.push_back(r);
    };

    RemoteReaderServer server(
        std::move(cfg), allow, pyloros::remote_transport::with_approval,
        [&handler_calls](const ApprovalRequest&) -> ProxyResponse {
            handler_calls.fetch_add(1);
            return ProxyResponse{503, "Service Unavailable", std::nullopt};
        });
    server.start();
    const std::string host_hdr = "reader.home.internal:8443";
    const op::PamOperation sample_op{"sudo", "alice", "alice", "/dev/pts/1"};

    // 1. Strict client sending v2 or v3 -> HTTP 426 before reservation, zero handler calls.
    {
        const auto v2 = rr::format_challenge_request(host_hdr, pyloros::piv::generate_challenge());
        const auto r2 = raw_mtls_exchange(server.bound_port(), strict_creds, {wire_text(v2)});
        check(r2.starts_with("HTTP/1.1 426 ") && r2.find("X-Pyloros-Protocol:") == std::string::npos,
              "Strict mode must refuse v2 with plain HTTP 426");

        const auto v3 = rr::format_challenge_request_v3(
            host_hdr, pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256);
        const auto r3 = raw_mtls_exchange(server.bound_port(), strict_creds, {wire_text(v3)});
        check(r3.starts_with("HTTP/1.1 426 ") && r3.find("X-Pyloros-Protocol: 3\r\n") != std::string::npos,
              "Strict mode must refuse v3 with protocol-3 HTTP 426");
        check(handler_calls.load() == 0, "Refused v2/v3 request must never invoke handler");

        std::scoped_lock lock(rej_mu);
        check(rejections.size() == 2
                  && rejections[0].http_status == 426 && rejections[0].protocol == rr::ProtocolVersion::v2
                  && rejections[0].reason == "Operation description required for this client"
                  && rejections[1].http_status == 426 && rejections[1].protocol == rr::ProtocolVersion::v3
                  && rejections[1].reason == "Operation description required for this client",
              "Pre-reservation observer did not record strict policy rejections");
    }

    // 2. Exempt alias (both initial and renewed certs) sending v2 or v3 -> reaches handler (503, not 426).
    for (const auto* creds : {&legacy_creds, &legacy_renewed_creds}) {
        const int before = handler_calls.load();
        const auto v2 = rr::format_challenge_request(host_hdr, pyloros::piv::generate_challenge());
        const auto r2 = raw_mtls_exchange(server.bound_port(), *creds, {wire_text(v2)});
        check(r2.starts_with("HTTP/1.1 503 "), "Exempt alias v2 request must pass policy check");

        const auto v3 = rr::format_challenge_request_v3(
            host_hdr, pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256);
        const auto r3 = raw_mtls_exchange(server.bound_port(), *creds, {wire_text(v3)});
        check(r3.starts_with("HTTP/1.1 503 "), ("Exempt alias v3 request must pass policy check: " + r3).c_str());
        check(handler_calls.load() == before + 2, "Exempt alias v2/v3 requests must reach handler");
    }

    // 3. Valid v4 passes for both strict and exempt aliases.
    for (const auto* creds : {&strict_creds, &legacy_creds}) {
        const int before = handler_calls.load();
        const auto v4 = rr::format_challenge_request_v4(
            host_hdr, pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256, sample_op);
        const auto r4 = raw_mtls_exchange(server.bound_port(), *creds, {wire_text(v4.bytes)});
        check(r4.starts_with("HTTP/1.1 503 "), "Valid v4 request must pass require_operation");
        check(handler_calls.load() == before + 1, "Valid v4 request must reach handler");
    }

    // 4. Malformed operation from exempt alias still fails closed with HTTP 400.
    {
        const int before = handler_calls.load();
        const std::string bad_v4 =
            "POST /v1/pyloros/challenge HTTP/1.1\r\n"
            "Host: " + host_hdr + "\r\n"
            "X-Pyloros-Protocol: 4\r\n"
            "X-Pyloros-Token-Kinds: piv-p256\r\n"
            "X-Pyloros-Operation: zz\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: 32\r\n\r\n" + std::string(32, 'Q');
        const auto r_bad = raw_mtls_exchange(server.bound_port(), legacy_creds, {bad_v4});
        check(r_bad.starts_with("HTTP/1.1 400 ") && handler_calls.load() == before,
              "Malformed operation must return HTTP 400 even for an exempt alias");
    }

    // 5. Diagnostic probe still returns 426 without invoking handler.
    {
        const int before = handler_calls.load();
        const auto probe = rr::format_probe_request(host_hdr);
        const auto r_probe = raw_mtls_exchange(server.bound_port(), strict_creds, {wire_text(probe)});
        check(r_probe.starts_with("HTTP/1.1 426 ") && handler_calls.load() == before,
              "Diagnostic probe must keep returning HTTP 426");
    }

    server.stop();
}

} // namespace

int main()
{
#ifndef _WIN32
    // raw_mtls_exchange uses SSL_set_fd for malformed/truncated framing tests; ignore SIGPIPE
    // in this test binary so early server disconnect races fail cleanly instead of terminating.
    // Production sockets in src/remote_transport.cpp already enforce MSG_NOSIGNAL / SO_NOSIGPIPE.
    static_cast<void>(std::signal(SIGPIPE, SIG_IGN));
#endif
    test_pilot_result_mapping();
    test_end_to_end_multi_token_pilot_over_mtls_tcp();
    test_security_framing_validation_and_connection_cap();
    test_conscious_request_approval_two_hosts();
    test_concurrent_rejects_stop_reader();
    test_dos_hardening_and_client_disconnect();
    test_k1_protocol_framing_and_k6_preauth_cap();
    test_remote_client_timeout_vs_disconnect();
    test_proxy_stop_bounds_with_delayed_pcsc();
    test_readerless_and_hello_transport_dispatch();
    test_require_operation_policy_mtls();
    std::cout << "Remote transport mTLS tests passed.\n";
    return 0;
}
