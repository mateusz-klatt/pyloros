#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "proxy_cli.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/remote_config.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"
#include "tpm_test_fixture.hpp"
#include "windows_acl_test_helper.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;
using pyloros::emv::Profile;
using pyloros::piv::Bytes;
using pyloros::piv::Challenge;
using pyloros::token::EnrolledKey;
using pyloros::token::Kind;

const std::string kReaderA = "ACS ACR1252 1S CL Reader PICC 0";
const std::string kReaderB = "ACS ACR1252 1S CL Reader PICC 1";

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Operation>
void expect_throws(Operation operation, std::string_view expected_fragment, const char* message)
{
    try {
        static_cast<void>(operation());
    } catch (const std::runtime_error& error) {
        check(std::string_view(error.what()).find(expected_fragment) != std::string_view::npos,
              message);
        return;
    }
    throw std::runtime_error(message);
}

struct TempDir {
    std::filesystem::path path = std::filesystem::temp_directory_path()
        / ("pyloros-proxy-cli-test-" + std::to_string(std::random_device{}()));

    TempDir()
    {
        check(std::filesystem::create_directory(path), "Failed to create temporary directory");
#ifdef _WIN32
        pyloros::test_support::restrict_windows_test_dir(path);
#endif
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    ~TempDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }

    std::string write(std::string_view name, std::string_view contents) const
    {
        const auto file = path / name;
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << contents;
        out.close();
#ifndef _WIN32
        check(::chmod(file.c_str(), 0600) == 0, "Failed to tighten temporary file permissions");
#else
        if (name.ends_with(".key")) {
            pyloros::test_support::restrict_windows_key_file(file);
        }
#endif
        return file.string();
    }
};

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> generate_p256_key()
{
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
    check(key != nullptr, "Failed to generate test P-256 key");
    return key;
}

std::string write_pubkey_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to write pubkey PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty pubkey PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_private_key_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr
              && PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
          "Failed to write private key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty private key PEM");
    return {data, static_cast<std::size_t>(size)};
}

std::string write_cert_pem(X509* cert)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr && PEM_write_bio_X509(bio.get(), cert) == 1, "Failed to write cert PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty cert PEM");
    return {data, static_cast<std::size_t>(size)};
}

void add_ext(X509* issuer, X509* subject, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    check(ext != nullptr && X509_add_ext(subject, ext.get(), -1) == 1, "Failed to add X509 extension");
}

struct TestCa {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key;
    OpenSslPtr<X509, X509_free> cert;
    std::string cert_pem;
    long next_serial = 2;
};

TestCa make_test_ca()
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate CA X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set CA version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1, "Failed to set CA serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "Failed to set CA notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400) != nullptr, "Failed to set CA notAfter");
    check(X509_set_pubkey(cert.get(), key.get()) == 1, "Failed to set CA pubkey");
    OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
    check(name != nullptr
              && X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                            reinterpret_cast<const unsigned char*>("Pyloros Proxy Test CA"),
                                            -1, -1, 0) == 1,
          "Failed to set CA CN");
    check(X509_set_subject_name(cert.get(), name.get()) == 1
              && X509_set_issuer_name(cert.get(), name.get()) == 1,
          "Failed to set CA names");
    add_ext(cert.get(), cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_ext(cert.get(), cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    add_ext(cert.get(), cert.get(), NID_subject_key_identifier, "hash");
    check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "Failed to sign CA cert");
    std::string pem = write_cert_pem(cert.get());
    return TestCa{std::move(key), std::move(cert), std::move(pem)};
}

struct LeafCert {
    std::string cert_pem;
    std::string key_pem;
    rr::Fingerprint fingerprint{};
};

LeafCert issue_leaf(TestCa& ca, const char* cn, const char* dns_san, const char* eku)
{
    auto key = generate_p256_key();
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate leaf X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set leaf version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), ca.next_serial++) == 1, "Failed to set serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "Failed to set leaf notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "Failed to set leaf notAfter");
    check(X509_set_pubkey(cert.get(), key.get()) == 1, "Failed to set leaf pubkey");
    OpenSslPtr<X509_NAME, X509_NAME_free> subject(X509_NAME_new(), X509_NAME_free);
    check(subject != nullptr
              && X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
                                            reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1,
          "Failed to set leaf CN");
    check(X509_set_subject_name(cert.get(), subject.get()) == 1
              && X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.cert.get())) == 1,
          "Failed to set leaf names");
    add_ext(ca.cert.get(), cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_ext(ca.cert.get(), cert.get(), NID_key_usage, "critical,digitalSignature");
    add_ext(ca.cert.get(), cert.get(), NID_ext_key_usage, eku);
    const std::string san = std::string("DNS:") + dns_san;
    add_ext(ca.cert.get(), cert.get(), NID_subject_alt_name, san.c_str());
    add_ext(ca.cert.get(), cert.get(), NID_authority_key_identifier, "keyid:always");
    check(X509_sign(cert.get(), ca.key.get(), EVP_sha256()) > 0, "Failed to sign leaf cert");

    LeafCert leaf;
    leaf.cert_pem = write_cert_pem(cert.get());
    leaf.key_pem = write_private_key_pem(key.get());
    leaf.fingerprint = rr::certificate_sha256_pem(leaf.cert_pem);
    return leaf;
}

Bytes sign_p256_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
              && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
          "Failed to init P-256 signer");
    std::size_t len = 0;
    check(EVP_PKEY_sign(ctx.get(), nullptr, &len, digest.data(), digest.size()) == 1,
          "Failed to measure P-256 signature");
    Bytes sig(len);
    check(EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), digest.size()) == 1,
          "Failed to sign P-256 digest");
    sig.resize(len);
    return sig;
}

Bytes piv_reply(EVP_PKEY* key, std::span<const std::uint8_t> cmd)
{
    if (std::ranges::equal(cmd, pyloros::piv::build_select_command())) {
        return {0x90, 0x00};
    }
    const auto signature = sign_p256_digest(key, cmd.subspan(11, 32));
    Bytes reply{0x7c, static_cast<std::uint8_t>(signature.size() + 2), 0x82,
                static_cast<std::uint8_t>(signature.size())};
    reply.insert(reply.end(), signature.begin(), signature.end());
    reply.insert(reply.end(), {0x90, 0x00});
    return reply;
}

Bytes send_request(const rt::ClientEndpoint& ep, const Bytes& request, bool expect_reservation)
{
    const auto tls = rr::detail::create_mtls_context(ep.credentials, false);
    const std::string address = ep.connect_host + ":" + std::to_string(ep.port);
    OpenSslPtr<SSL, SSL_free> ssl(SSL_new(tls.get()), SSL_free);
    OpenSslPtr<BIO, BIO_free> connection(BIO_new_connect(address.c_str()), BIO_free);
    check(ssl && connection, "Could not create test TLS client");
    BIO* socket = connection.release();
    SSL_set_bio(ssl.get(), socket, socket);
    rr::detail::configure_client_hostname_check(ssl.get(), ep.server_dns_name);
    check(SSL_connect(ssl.get()) == 1, "Could not connect to test proxy");
    rt::detail::write_tls_message(ssl.get(), request);
    rt::detail::TlsHttpStream stream(ssl.get());
    if (expect_reservation) {
        const auto first = stream.read_message();
        check(std::string(first.begin(), first.end()).starts_with("HTTP/1.1 102 "),
              "Missing reservation for a display test");
    }
    return stream.read_message();
}

// Protocol 4 has no shipped client yet. Use the two examples from docs/operation-binding.md.
constexpr std::string_view sudo_description = "010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33";
constexpr std::string_view sshd_description = "01010104737368640204726f6f74";
constexpr std::string_view sudo_digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";
constexpr std::string_view sshd_digest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";

void check_display_request(const rt::ClientEndpoint& ep, int protocol, std::string_view description, int status)
{
    std::string header = "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: " + ep.host_header
        + "\r\nX-Pyloros-Protocol: " + std::to_string(protocol) + "\r\n";
    if (protocol >= 3) {
        header += "X-Pyloros-Token-Kinds: piv-p256\r\n";
    }
    if (protocol == 4) {
        header += "X-Pyloros-Operation: " + std::string(description) + "\r\n";
    }
    header += "Content-Type: application/octet-stream\r\nContent-Length: 32\r\nConnection: close\r\n\r\n";
    Bytes request(header.begin(), header.end());
    const auto nonce = pyloros::piv::generate_challenge();
    request.insert(request.end(), nonce.begin(), nonce.end());
    const auto response = send_request(ep, request, status != 426);
    check(std::string(response.begin(), response.end()).starts_with("HTTP/1.1 " + std::to_string(status) + " "),
          "Unexpected status after displaying a request");
}

struct SyntheticEmvCard {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> rsa_key;
    pyloros::emv::RsaPublicKey public_key;

    SyntheticEmvCard() : rsa_key(EVP_RSA_gen(1024), EVP_PKEY_free)
    {
        check(rsa_key != nullptr, "Failed to generate synthetic RSA key");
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

    std::vector<Bytes> mastercard_replies(const pyloros::emv::Challenge& un) const
    {
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const Bytes context(un.begin(), un.end());
        const auto sig = build_dynamic_signature(0x05, dyn, context);
        auto replies = emv_fixture::replies(Profile::mastercard_cda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                     emv_fixture::tlv("9F4B", sig)})));
        return replies;
    }

    std::vector<Bytes> visa_replies(const pyloros::emv::Challenge& un) const
    {
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        const auto sig = build_dynamic_signature(0x95, dyn, context);
        auto replies = emv_fixture::replies(Profile::visa_fdda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                     emv_fixture::tlv("9F69", card_auth_data)})));
        return replies;
    }
};

struct CliResult {
    int status;
    std::string out;
    std::string err;
};

CliResult run_default(std::initializer_list<std::string_view> args)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_proxy_cli(std::span(args.begin(), args.size()), out, err);
    return {status, out.str(), err.str()};
}

CliResult run_with_runtime(std::initializer_list<std::string_view> args, pyloros::ProxyRuntime runtime)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_proxy_cli(std::span(args.begin(), args.size()), out, err, std::move(runtime));
    return {status, out.str(), err.str()};
}

void expect_usage(std::initializer_list<std::string_view> args)
{
    const auto res = run_default(args);
    check(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n"),
          "Invalid serve-proxy options must return usage error");
}

struct StreamSync {
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<char> queued;
    bool blocking_started{false};
    bool closed{false};
    bool stream_destroyed{false};
};

class SyncStreamBuf : public std::streambuf {
public:
    explicit SyncStreamBuf(std::shared_ptr<StreamSync> sync) : sync_(std::move(sync)) {}

protected:
    int_type underflow() override
    {
        std::unique_lock lock(sync_->mutex);
        sync_->blocking_started = true;
        sync_->cv.notify_all();
        sync_->cv.wait(lock, [&] { return !sync_->queued.empty() || sync_->closed; });
        if (sync_->queued.empty()) {
            return traits_type::eof();
        }
        ch_ = sync_->queued.front();
        sync_->queued.pop_front();
        setg(&ch_, &ch_, &ch_ + 1);
        return traits_type::to_int_type(ch_);
    }

private:
    std::shared_ptr<StreamSync> sync_;
    char ch_{'\0'};
};

class SyncInputStream : public std::istream {
public:
    explicit SyncInputStream(std::shared_ptr<StreamSync> sync)
        : std::istream(&buf_), sync_(std::move(sync)), buf_(sync_)
    {
    }
    ~SyncInputStream() override
    {
        std::scoped_lock lock(sync_->mutex);
        sync_->stream_destroyed = true;
        sync_->cv.notify_all();
    }

private:
    std::shared_ptr<StreamSync> sync_;
    SyncStreamBuf buf_;
};

// Accepts output until blocked, then holds every write like a full pipe.
class GatedStreamBuf : public std::stringbuf {
public:
    void set_blocked(bool blocked)
    {
        {
            std::scoped_lock lock(mutex_);
            blocked_ = blocked;
        }
        cv_.notify_all();
    }

protected:
    std::streamsize xsputn(const char* text, std::streamsize size) override
    {
        std::unique_lock lock(mutex_);
        cv_.wait(lock, [&] { return !blocked_; });
        return std::stringbuf::xsputn(text, size);
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    bool blocked_{false};
};

void push_stream_text(const std::shared_ptr<StreamSync>& sync, std::string_view text)
{
    {
        std::scoped_lock lock(sync->mutex);
        for (const char ch : text) {
            sync->queued.push_back(ch);
        }
    }
    sync->cv.notify_all();
}

void close_stream(const std::shared_ptr<StreamSync>& sync)
{
    {
        std::scoped_lock lock(sync->mutex);
        sync->closed = true;
    }
    sync->cv.notify_all();
}

void test_jsonl_operation_display(std::string_view config, const rr::TlsCredentials& credentials)
{
    struct DisplayCase {
        std::string_view events;
        int protocol;
        std::string_view description;
        std::optional<std::string_view> acknowledgement;
        int status;
    };
    const auto key = generate_p256_key();
    for (const DisplayCase test : {
             DisplayCase{"1", 4, sudo_description, {}, 426},
             DisplayCase{"2", 4, sudo_description, {}, 426},
             DisplayCase{"2", 3, {}, {}, 200},
             DisplayCase{"3", 2, {}, {}, 200},
             DisplayCase{"3", 3, {}, {}, 200},
             DisplayCase{"3", 4, sudo_description, sudo_digest, 200},
             DisplayCase{"3", 4, sshd_description, sshd_digest, 200},
             DisplayCase{"3", 4, sudo_description, {}, 403},
             DisplayCase{"3", 4, sudo_description, sshd_digest, 403},
             DisplayCase{"3", 3, {}, sudo_digest, 403},
             DisplayCase{"3", 2, {}, sudo_digest, 403},
             DisplayCase{"1", 2, {}, "", 403},
         }) {
        const auto commands = std::make_shared<StreamSync>();
        std::atomic<int> polls{0};
        std::atomic<int> sessions{0};
        pyloros::ProxyRuntime runtime;
        runtime.override_listen_port = static_cast<std::uint16_t>(0);
        runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
        runtime.pilot_deps.watch_status =
            [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                use([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                    return {++polls <= 2 ? pyloros::ReaderCardState::empty
                                         : pyloros::ReaderCardState::present_usable, false};
                });
            };
        runtime.pilot_deps.with_card_session =
            [&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
                ++sessions;
                use([&](std::span<const std::uint8_t> cmd) { return piv_reply(key.get(), cmd); });
            };
        runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                      rt::ApprovalController& approval,
                                      pyloros::ProxyConsole& console) {
            rt::ClientEndpoint ep;
            ep.connect_host = "127.0.0.1";
            ep.port = server.bound_port();
            ep.server_dns_name = "reader.home.internal";
            ep.host_header = "reader.home.internal:8443";
            ep.credentials = credentials;
            auto driver = std::async(std::launch::async, [&] {
                try {
                    auto response = std::async(std::launch::async, [&] {
                        check_display_request(ep, test.protocol, test.description, test.status);
                    });
                    if (test.status != 426) {
                        const auto deadline = std::chrono::steady_clock::now() + 2s;
                        for (;;) {
                            {
                                std::scoped_lock lock(*console.output_mutex);
                                const auto& out = static_cast<const std::ostringstream&>(console.out);
                                if (out.str().find(R"({"type":"requested",)") != std::string::npos) {
                                    break;
                                }
                            }
                            check(std::chrono::steady_clock::now() < deadline, "Missing JSONL operation prompt");
                            std::this_thread::sleep_for(2ms);
                        }
                        check(polls.load() == 1 && sessions.load() == 0, "Proxy polled before display check");
                        std::string ack = R"({"type":"displayed","id":1)";
                        if (test.acknowledgement) {
                            ack += R"(,"op_digest":")" + std::string(*test.acknowledgement) + '"';
                        }
                        push_stream_text(commands, R"({"type":"displayed","id":2,"op_digest":"stale"})" "\n"
                                                   R"({"type":"shutdown","op_digest":"invalid"})" "\n" + ack + "}\n");
                    }
                    response.get();
                } catch (...) {
                    close_stream(commands);
                    throw;
                }
                close_stream(commands);
            });
            pyloros::wait_for_proxy_shutdown(server, approval, console, std::make_shared<SyncInputStream>(commands));
            driver.get();
        };
        const auto result = run_with_runtime({"--config", config, "--approval-mode", "jsonl",
                                              "--jsonl-events", test.events}, std::move(runtime));
        check(result.status == 0 && result.err.find("alice") == std::string::npos,
              "Unexpected exit or leaked operation on stderr");
        if (test.status == 426) {
            check(polls.load() == 0 && sessions.load() == 0 && std::ranges::count(result.out, '\n') == 1,
                  "Incompatible JSONL view reserved the reader or saw a request");
            continue;
        }
        std::string suffix;
        if (test.events == "3") {
            suffix = ",\"protocol\":" + std::to_string(test.protocol);
        }
        if (test.description == sudo_description) {
            suffix += R"(,"op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},)"
                      R"("op_digest":")" + std::string(sudo_digest) + '"';
        } else if (test.description == sshd_description) {
            suffix += R"(,"op":{"kind":"pam","service":"sshd","account":"root"},"op_digest":")"
                + std::string(sshd_digest) + '"';
        }
        const bool approved = test.status == 200;
        suffix += approved ? "}\n" R"({"type":"approved","client":"workstation-1","id":1})" "\n"
                           : "}\n" R"({"type":"rejected","client":"workstation-1","id":1})" "\n";
        check(std::ranges::count(result.out, '\n') == 3 && result.out.ends_with(suffix)
                  && (result.out.find("\"protocol\"") != std::string::npos) == (test.events == "3"),
              "JSONL display fields or terminal event did not match the request");
        check(approved ? sessions.load() == 1 && result.err.empty()
                       : sessions.load() == 0 && polls.load() == 1 && result.err == "operation display check failed\n",
              "JSONL display check did not gate the reader");
    }
}

#ifndef _WIN32
class ScopedStdinPipe {
public:
    ScopedStdinPipe()
    {
        check(saved_stdin_ >= 0, "Could not save stdin");
        int fds[2];
        check(::pipe(fds) == 0, "Could not create stdin pipe");
        write_end_ = fds[1];
        const auto result = ::dup2(fds[0], STDIN_FILENO);
        ::close(fds[0]);
        check(result == STDIN_FILENO, "Could not redirect stdin to pipe");
    }
    ScopedStdinPipe(const ScopedStdinPipe&) = delete;
    ScopedStdinPipe& operator=(const ScopedStdinPipe&) = delete;
    ~ScopedStdinPipe()
    {
        ::dup2(saved_stdin_, STDIN_FILENO);
        ::close(saved_stdin_);
        close_writer();
    }

    void write(std::string_view text) const
    {
        check(::write(write_end_, text.data(), text.size()) == static_cast<ssize_t>(text.size()),
              "Could not feed proxy stdin");
    }

    void close_writer()
    {
        if (write_end_ >= 0) {
            ::close(write_end_);
            write_end_ = -1;
        }
    }

private:
    int saved_stdin_ = ::dup(STDIN_FILENO);
    int write_end_ = -1;
};
#endif

} // namespace

int main()
{
    try {
        const TempDir dir;
        auto ca = make_test_ca();
        const auto server_cert = issue_leaf(ca, "reader", "reader.home.internal", "serverAuth");
        const auto client_cert = issue_leaf(ca, "workstation", "ws.home.internal", "clientAuth");
        const auto client2_cert = issue_leaf(ca, "workstation2", "ws2.home.internal", "clientAuth");
        const auto unenrolled_cert = issue_leaf(ca, "stranger", "stranger.home.internal", "clientAuth");

        const auto ca_path = dir.write("ca.pem", ca.cert_pem);
        const auto srv_cert_path = dir.write("server.pem", server_cert.cert_pem);
        const auto srv_key_path = dir.write("server.key", server_cert.key_pem);

        const auto make_proxy_conf = [&](std::string_view name, std::uint16_t port, std::string_view extra) {
            std::string text =
                "listen_host = 127.0.0.1\n"
                "listen_port = " + std::to_string(port) + "\n"
                "expected_host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "server_cert = " + srv_cert_path + "\n"
                "server_key = " + srv_key_path + "\n"
                "allow_client = " + rr::fingerprint_hex(client_cert.fingerprint) + " workstation-1\n";
            text += extra;
            return dir.write(name, text);
        };

        const auto conf_path = make_proxy_conf("proxy.conf", 8443, "");
        const auto conf_with_reader = make_proxy_conf("proxy_reader.conf", 8443, "reader = " + kReaderA + "\n");
        const auto conf_two_hosts = make_proxy_conf(
            "proxy_two_hosts.conf", 8443,
            "allow_client = " + rr::fingerprint_hex(client2_cert.fingerprint) + " workstation-2\n"
            "poll_slice_ms = 20\n"
            "request_timeout_ms = 3000\n");
        const auto conf_short_timeout = make_proxy_conf(
            "proxy_short.conf", 8443,
            "poll_slice_ms = 20\n"
            "request_timeout_ms = 120\n");

        // 1. Option parsing rejections. cli_test covers --help.
        expect_usage({"--help", "extra"});
        expect_usage({});
        expect_usage({"--config"});
        expect_usage({"--config", ""});
        expect_usage({"--config", conf_path, "--config", conf_path});
        expect_usage({"--config", conf_path, "--reader"});
        expect_usage({"--config", conf_path, "--reader", ""});
        expect_usage({"--config", conf_path, "--reader", kReaderA, "--reader", kReaderA});
        expect_usage({"--config", conf_path, "--check-config", "--check-config"});
        expect_usage({"--check-config"});
        expect_usage({"--unknown"});
        expect_usage({"--config", conf_path, "--approval-mode"});
        expect_usage({"--config", conf_path, "--approval-mode", "unknown"});
        expect_usage({"--config", conf_path, "--approval-mode", "console", "--approval-mode", "jsonl"});
        expect_usage({"--config", conf_path, "--approval-mode", "jsonl", "--check-config"});
        expect_usage({"--config", conf_path, "--approval-mode", "jsonl", "--jsonl-events"});
        expect_usage({"--config", conf_path, "--approval-mode", "jsonl", "--jsonl-events", "4"});
        expect_usage({"--config", conf_path, "--approval-mode", "jsonl", "--jsonl-events", "2", "--jsonl-events", "2"});
        expect_usage({"--config", conf_path, "--jsonl-events", "2"});
        expect_usage({"--config", conf_path, "--approval-mode", "console", "--jsonl-events", "1"});

        // 2. --check-config validates config & PEMs without touching PC/SC or binding sockets.
        {
            unsigned int list_calls = 0;
            pyloros::ProxyRuntime rt_check;
            rt_check.list_readers = [&] {
                ++list_calls;
                return std::vector<std::string>{};
            };
            const auto res = run_with_runtime({"--config", conf_path, "--check-config"}, rt_check);
            check(res.status == 0 && list_calls == 0
                      && res.out == "Proxy configuration OK (1 allowed client(s), listen 127.0.0.1:8443).\n"
                      && res.err.empty(),
                  "--check-config failed");

            const auto res_override =
                run_with_runtime(
                    {"--config", conf_with_reader, "--reader", kReaderB, "--approval-mode", "console", "--check-config"},
                    rt_check);
            check(res_override.status == 0 && list_calls == 0, "--check-config with --reader failed");
            const auto bad_profiles = make_proxy_conf(
                "proxy_bad_profiles.conf", 8443, "allowed_token_kinds = emv-visa-fdda,piv-p256\n");
            expect_throws([&] { return run_with_runtime({"--config", bad_profiles, "--check-config"}, rt_check); },
                          "Invalid allowed_token_kinds", "Invalid profile policy passed --check-config");
            check(list_calls == 0, "Invalid profile policy triggered reader access");
#ifndef _WIN32
            check(::chmod(srv_key_path.c_str(), 0644) == 0, "Failed to make test key world-readable");
            expect_throws(
                [&] { return run_with_runtime({"--config", conf_path, "--check-config"}, rt_check); },
                "accessible to other users", "Proxy configuration accepted a world-readable key");
            expect_throws([&] { return run_with_runtime({"--config", conf_path}, rt_check); },
                          "accessible to other users", "Proxy startup accepted a world-readable key");
            check(::chmod(srv_key_path.c_str(), 0640) == 0, "Failed to set test key group-read permission");
            check(run_with_runtime({"--config", conf_path, "--check-config"}, rt_check).status == 0
                      && list_calls == 0,
                  "Group-readable key check failed or used PC/SC");
#else
            const std::wstring me = pyloros::test_support::current_user_sid_string();
            const std::wstring base_aces = L"(A;;GA;;;" + me + L")(A;;GA;;;SY)";
            pyloros::test_support::apply_protected_sddl(srv_key_path, L"D:P" + base_aces + L"(A;;GR;;;BU)");
            expect_throws(
                [&] { return run_with_runtime({"--config", conf_path, "--check-config"}, rt_check); },
                "accessible by other accounts (S-1-5-32-545)",
                "Proxy --check-config accepted a Windows key accessible by BUILTIN\\Users");
            expect_throws([&] { return run_with_runtime({"--config", conf_path}, rt_check); },
                          "accessible by other accounts (S-1-5-32-545)",
                          "Proxy startup accepted a Windows key accessible by BUILTIN\\Users");
            pyloros::test_support::apply_protected_sddl(srv_key_path, L"D:P" + base_aces + L"(A;;GA;;;BA)");
            check(run_with_runtime({"--config", conf_path, "--check-config"}, rt_check).status == 0
                      && list_calls == 0,
                  "Protected user+SY+BA Windows key check failed or used PC/SC");
#endif
        }

        // 3. Missing config fails cleanly.
        expect_throws([&] { return run_default({"--config", (dir.path / "nope.conf").string()}); },
                      "Could not open remote proxy", "Missing proxy config did not throw");

        // 4. Live end-to-end mTLS 1.3 loopback through pylorosctl serve-proxy for ALL 3 token kinds!
        {
            const auto piv_key = generate_p256_key();
            const auto piv_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(piv_key.get()));
            const SyntheticEmvCard walletmor_mc;
            const SyntheticEmvCard old_visa;
            const std::vector<EnrolledKey> account_keys{
                EnrolledKey{Kind::piv_p256, piv_pub},
                EnrolledKey{Kind::emv_mastercard_cda, walletmor_mc.public_key},
                EnrolledKey{Kind::emv_visa_fdda, old_visa.public_key},
            };

            std::atomic<int> active_token{0}; // 0 = PIV, 1 = Walletmor Mastercard, 2 = Old Visa
            std::atomic<unsigned int> card_sessions{0};
            std::atomic<std::int64_t> rejection_time_ms{0};
            Challenge current_challenge{};
            const auto select_piv = pyloros::piv::build_select_command();

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.rejection_log_clock = [&] {
                return pyloros::presentation::TimePoint{} + std::chrono::milliseconds(rejection_time_ms.load());
            };
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA, kReaderB}; };
            runtime.pilot_deps.watch_status =
                [](const std::string& reader, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                    check(reader == kReaderB, "CLI --reader override was not passed to PilotReader");
                    int step = 0;
                    use([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                        ++step;
                        if (step == 1) {
                            return {pyloros::ReaderCardState::empty, false};
                        }
                        return {pyloros::ReaderCardState::present_usable, false};
                    });
                };
            runtime.pilot_deps.with_card_session =
                [&](const std::string& reader, const std::function<void(const pyloros::ApduExchange&)>& use) {
                    check(reader == kReaderB, "Unexpected reader in card session");
                    ++card_sessions;
                    const int token = active_token.load();
                    if (token == 0) {
                        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                            if (std::ranges::equal(cmd, select_piv)) {
                                return {0x90, 0x00};
                            }
                            const auto sig = sign_p256_digest(piv_key.get(), cmd.subspan(11, 32));
                            Bytes reply{0x7c, static_cast<std::uint8_t>(sig.size() + 2), 0x82,
                                        static_cast<std::uint8_t>(sig.size())};
                            reply.insert(reply.end(), sig.begin(), sig.end());
                            reply.push_back(0x90);
                            reply.push_back(0x00);
                            return reply;
                        });
                        return;
                    }
                    const auto emv_un = pyloros::token::derive_emv_challenge(current_challenge);
                    const auto emv_replies = (token == 1) ? walletmor_mc.mastercard_replies(emv_un)
                                                          : old_visa.visa_replies(emv_un);
                    bool saw_piv = false;
                    std::size_t idx = 0;
                    use([&](std::span<const std::uint8_t>) -> Bytes {
                        if (!saw_piv) {
                            saw_piv = true;
                            return {0x6a, 0x82};
                        }
                        return emv_replies.at(idx++);
                    });
                };

            std::thread signal_thread;
            std::vector<std::string> observed_codes;
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                          rt::ApprovalController& approval,
                                          pyloros::ProxyConsole& console) {
                rt::ClientEndpoint endpoint;
                endpoint.connect_host = "127.0.0.1";
                endpoint.port = server.bound_port();
                endpoint.server_dns_name = "reader.home.internal";
                endpoint.host_header = "reader.home.internal:8443";
                endpoint.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                endpoint.on_approval_prompt = [&](const rt::ApprovalPrompt& prompt) {
                    observed_codes.push_back(prompt.comparison_code);
                };

                for (const auto& [mode, expected_kind] :
                     {std::pair{0, Kind::piv_p256}, std::pair{1, Kind::emv_mastercard_cda},
                      std::pair{2, Kind::emv_visa_fdda}}) {
                    active_token.store(mode);
                    current_challenge = pyloros::piv::generate_challenge();
                    rr::PendingAttempt attempt("reader.home.internal", "mateusz", account_keys,
                                               current_challenge, 5s);
                    const auto res = rt::request_remote_proof(endpoint, attempt);
                    check(res.verified && res.http_status == 200 && res.token_kind == expected_kind,
                          "serve-proxy mTLS round-trip failed for enrolled token");
                }

                active_token.store(0);
                check_display_request(endpoint, 3, {}, 200);
                check_display_request(endpoint, 4, sudo_description, 200);
                check_display_request(endpoint, 4, sshd_description, 200);

                // A prompt that cannot be displayed cancels the reservation before any card session.
                const auto sessions_before = card_sessions.load();
                auto hidden_endpoint = endpoint;
                hidden_endpoint.on_approval_prompt = {};
                {
                    std::scoped_lock lock(console.mutex);
                    console.out.setstate(std::ios::badbit);
                }
                rr::PendingAttempt hidden_attempt("reader.home.internal", "mateusz", account_keys,
                                                  pyloros::piv::generate_challenge(), 5s);
                const auto hidden = rt::request_remote_proof(hidden_endpoint, hidden_attempt);
                {
                    std::scoped_lock lock(console.mutex);
                    console.out.clear();
                }
                check(!hidden.verified && hidden.reserved && hidden.http_status == 403
                          && card_sessions.load() == sessions_before,
                      "Failed console output must reject the reservation before contacting the card");

                // Unenrolled client certificate rejected with 403 without touching the reader.
                rt::ClientEndpoint stranger = endpoint;
                stranger.credentials = {ca.cert_pem, unenrolled_cert.cert_pem, unenrolled_cert.key_pem};
                stranger.on_approval_prompt = {};
                for (const int time_ms : {0, 100, 4999, 5000, 5001, 10000}) {
                    rejection_time_ms.store(time_ms);
                    rr::PendingAttempt stranger_attempt("reader.home.internal", "mateusz", account_keys,
                                                        pyloros::piv::generate_challenge(), 5s);
                    const auto denied = rt::request_remote_proof(stranger, stranger_attempt);
                    check(!denied.verified && denied.http_status == 403 && card_sessions.load() == sessions_before,
                          "Unenrolled client was not rejected by serve-proxy");
                }

                // Exercise the real SIGINT shutdown path cleanly while SignalGuard is active.
                signal_thread = std::thread([] {
                    std::this_thread::sleep_for(25ms);
                    std::raise(SIGINT);
                });
                pyloros::wait_for_proxy_shutdown(server, approval, console);
            };

            const auto res = run_with_runtime(
                {"--config", conf_with_reader, "--reader", kReaderB}, std::move(runtime));
            if (signal_thread.joinable()) {
                signal_thread.join();
            }
            const std::string_view forbidden_log =
                "Rejected before reservation: [unidentified client] HTTP 403 (Client certificate not allowlisted).\n";
            const std::string_view forbidden_repeat_prefix =
                "Rejected before reservation: [unidentified client] HTTP 403 (Client certificate not allowlisted)";
            const auto forbidden_line = res.out.find(forbidden_log);
            check(res.status == 0 && card_sessions.load() == 6 && res.err.empty()
                      && observed_codes.size() == 3
                      && res.out.find("Listening on 127.0.0.1:") != std::string::npos
                      && res.out.find("for reader '" + kReaderB + "'") != std::string::npos
                      && res.out.find("Approval requested: [workstation-1] code " + observed_codes[0])
                             != std::string::npos
                      && res.out.find("[protocol v2, profiles piv-p256,emv-mastercard-cda,emv-visa-fdda] "
                                      "[operation not stated] - tap token") != std::string::npos
                      && res.out.find("[protocol v3, profiles piv-p256] [operation not stated] - tap token")
                             != std::string::npos
                      && res.out.find("[protocol v4, profiles piv-p256] "
                                      "[service sudo, account alice, requester alice, tty /dev/pts/3] - tap token")
                             != std::string::npos
                      && res.out.find("[protocol v4, profiles piv-p256] [service sshd, account root] - tap token")
                             != std::string::npos
                      && res.out.find("Approved: [workstation-1] code " + observed_codes[2] + ".\n")
                             != std::string::npos
                      && forbidden_line != std::string::npos && forbidden_line == res.out.rfind(forbidden_log)
                      && res.out.find(std::string(forbidden_repeat_prefix) + " (2 suppressed).\n")
                             != std::string::npos
                      && res.out.find(std::string(forbidden_repeat_prefix) + " (1 suppressed).\n")
                             != std::string::npos
                      && res.out.find("Proxy stopped.\n") != std::string::npos,
                  "Live serve-proxy test output mismatch");
        }

        {
            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.wait_until_stop = [](const auto&, auto&, auto&) {
                throw std::runtime_error("Proxy used unreadable JSONL stdout");
            };
            std::ostringstream closed_out;
            std::ostringstream err;
            closed_out.setstate(std::ios::badbit);
            const std::array<std::string_view, 4> args{"--config", conf_path, "--approval-mode", "jsonl"};
            check(pyloros::run_proxy_cli(args, closed_out, err, runtime) == 1,
                  "JSONL startup continued with unreadable stdout");
            std::filebuf closed_file;
            std::ostream throwing_out(&closed_file);
            throwing_out.exceptions(std::ios::badbit);
            check(pyloros::run_proxy_cli(args, throwing_out, err, runtime) == 1,
                  "JSONL startup continued after stdout threw");
            runtime.wait_until_stop = {};
            const auto closed_stdin = run_with_runtime({"--config", conf_path, "--approval-mode", "jsonl"}, runtime);
            check(closed_stdin.status == 0 && closed_stdin.out.starts_with("{\"type\":\"ready\""),
                  "JSONL startup without stdin did not stop");
            runtime.command_in = std::make_shared<std::istringstream>(std::string(4096, '\n'));
            const auto backlog = run_with_runtime({"--config", conf_path, "--approval-mode", "jsonl"}, runtime);
            check(backlog.status == 0, "Excessive JSONL command backlog did not stop the proxy");
        }

        test_jsonl_operation_display(conf_two_hosts, {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem});

        // A JSONL reservation waits for a matching display acknowledgement,
        // then observes a fresh baseline without accepting a card already held.
        // In the flows "lifted" the first exchange breaks off, in "unreadable" each one does.
        enum class JsonlFlow {
            approve, reject, early_reject, expire, unplug, bad_output, failed, lifted, lifted_with_event, unreadable,
            disconnect
        };
        for (const auto flow : {JsonlFlow::approve, JsonlFlow::reject, JsonlFlow::early_reject, JsonlFlow::expire,
                                JsonlFlow::unplug, JsonlFlow::bad_output, JsonlFlow::failed, JsonlFlow::lifted,
                                JsonlFlow::lifted_with_event, JsonlFlow::unreadable, JsonlFlow::disconnect}) {
            const bool lifted_once = flow == JsonlFlow::lifted || flow == JsonlFlow::lifted_with_event;
            const auto key = generate_p256_key();
            const auto enrolled = pyloros::piv::read_public_key_pem(write_pubkey_pem(key.get()));
            const auto command_stream = std::make_shared<StreamSync>();
            auto command_in = std::make_shared<SyncInputStream>(command_stream);
            std::atomic<int> polls{0};
            std::atomic<int> sessions{0};

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.pilot_deps.watch_status =
                [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                    use([&](std::chrono::milliseconds timeout) -> pyloros::ReaderObservation {
                        const int position = ++polls;
                        if (position % 3 == 1) {
                            return {pyloros::ReaderCardState::empty, false};
                        }
                        if (position == 2) {
                            check(timeout == 0ms, "JSONL acknowledgement did not refresh the baseline");
                            if (flow == JsonlFlow::failed) {
                                return {pyloros::ReaderCardState::unavailable, false};
                            }
                        }
                        return {pyloros::ReaderCardState::present_usable, false};
                    });
                };
            runtime.pilot_deps.with_card_session =
                [&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
                    const int session = ++sessions;
                    check(polls.load() == 2 + 3 * session,
                          "JSONL accepted a tap from before the display acknowledgement or the last exchange");
                    use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                        if (flow == JsonlFlow::unreadable || (lifted_once && session == 1)) {
                            throw pyloros::PcscError(0x80100016U, pyloros::PcscErrorCategory::card_removed,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        return piv_reply(key.get(), cmd);
                    });
                };

            std::future<void> driver;
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                          rt::ApprovalController& approval,
                                          pyloros::ProxyConsole& console) {
                driver = std::async(std::launch::async, [&] {
                    try {
                        rt::ClientEndpoint endpoint;
                        endpoint.connect_host = "127.0.0.1";
                        endpoint.port = server.bound_port();
                        endpoint.server_dns_name = "reader.home.internal";
                        endpoint.host_header = "reader.home.internal:8443";
                        endpoint.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                        rr::PendingAttempt attempt("reader.home.internal", "mateusz",
                                                   std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                                   pyloros::piv::generate_challenge(), 5s);
                        if (flow == JsonlFlow::bad_output) {
                            std::scoped_lock lock(*console.output_mutex);
                            console.out.setstate(std::ios::badbit);
                        }
                        if (flow == JsonlFlow::disconnect) {
                            endpoint.on_approval_prompt = [](const rt::ApprovalPrompt&) {
                                throw std::runtime_error("Closing the client transport");
                            };
                        }
                        if (flow == JsonlFlow::early_reject) {
                            // The state a reject leaves when it arrives before the request is displayed.
                            std::scoped_lock lock(console.mutex);
                            console.rejected_request_id = 1;
                        }
                        const auto started = std::chrono::steady_clock::now();
                        auto response = std::async(std::launch::async, [&] {
                            return rt::request_remote_proof(endpoint, attempt);
                        });
                        if (flow != JsonlFlow::bad_output && flow != JsonlFlow::early_reject) {
                            const auto deadline = std::chrono::steady_clock::now() + 2s;
                            for (;;) {
                                {
                                    std::scoped_lock lock(console.mutex);
                                    if (console.displayed_request_id == 1) {
                                        break;
                                    }
                                }
                                check(std::chrono::steady_clock::now() < deadline, "Missing JSONL request");
                                std::this_thread::sleep_for(2ms);
                            }
                        }
                        if (flow == JsonlFlow::approve) {
                            rr::PendingAttempt contender("reader.home.internal", "mateusz",
                                                         std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                                         pyloros::piv::generate_challenge(), 5s);
                            const auto busy = rt::request_remote_proof(endpoint, contender);
                            check(busy.http_status == 409, "JSONL lost exclusive reservation before ACK");
                            rr::PendingAttempt repeat("reader.home.internal", "mateusz",
                                                      std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                                      pyloros::piv::generate_challenge(), 5s);
                            check(rt::request_remote_proof(endpoint, repeat).http_status == 409,
                                  "JSONL accepted a repeated contender");
                            push_stream_text(command_stream, std::string(4097, 'x') + "\n"
                                             "not-json\n"
                                             R"({"type":"shutdown","id":1})" "\n"
                                             R"({"type":"displayed"})" "\n"
                                             R"({"type":"displayed","id":18446744073709551616})" "\n"
                                             R"({"type":"displayed","id":2})" "\n"
                                             R"({"type":"reject","id":2})" "\n");
                            std::this_thread::sleep_for(75ms);
                            check(polls.load() == 1 && sessions.load() == 0, "Invalid ACK started reader polling");
                            std::scoped_lock lock(console.mutex);
                            check(!console.rejected_request_id.has_value(), "JSONL kept a reject for an inactive request");
                        }
                        if (flow == JsonlFlow::disconnect) {
                            expect_throws([&] { return response.get(); }, "Closing the client transport",
                                          "Closing the client transport did not interrupt the attempt");
                            // No acknowledgement is sent: the proxy must notice the lost client itself.
                            const auto deadline = std::chrono::steady_clock::now() + 2s;
                            for (;;) {
                                {
                                    std::scoped_lock lock(*console.output_mutex);
                                    const auto& output = static_cast<std::ostringstream&>(console.out);
                                    if (output.str().find(R"({"type":"failed","client":"workstation-1","id":1})")
                                            != std::string::npos) {
                                        break;
                                    }
                                }
                                check(std::chrono::steady_clock::now() < deadline, "Missing disconnect event");
                                std::this_thread::sleep_for(2ms);
                            }
                            check(polls.load() == 1, "Closed client transport allowed a reader poll");
                            push_stream_text(command_stream, R"({"type":"shutdown"})" "\n");
                            return;
                        }
                        if (flow == JsonlFlow::approve || flow == JsonlFlow::failed || lifted_once
                            || flow == JsonlFlow::unreadable) {
                            push_stream_text(command_stream, "{ \"type\" : \"displayed\", \"id\":1 }\r\n");
                        } else if (flow == JsonlFlow::reject) {
                            push_stream_text(command_stream, R"({"type":"reject","id":1})" "\n");
                        } else if (flow == JsonlFlow::unplug) {
                            close_stream(command_stream);
                            return; // Server shutdown can close TLS before sending a terminal status.
                        } else if (flow == JsonlFlow::bad_output) {
                            return; // The proxy stops by itself.
                        }
                        const auto result = response.get();
                        if (flow == JsonlFlow::approve) {
                            check(result.verified && polls.load() == 5 && sessions.load() == 1,
                                  "JSONL did not sign the fresh post-ACK tap");
                            auto stranger = endpoint;
                            stranger.credentials = {ca.cert_pem, unenrolled_cert.cert_pem, unenrolled_cert.key_pem};
                            rr::PendingAttempt denied_attempt("reader.home.internal", "mateusz",
                                                              std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                                              pyloros::piv::generate_challenge(), 5s);
                            for (int attempt_number = 0; attempt_number < 2; ++attempt_number) {
                                const auto denied = rt::request_remote_proof(stranger, denied_attempt);
                                check(denied.http_status == 403 && !denied.reserved,
                                      "JSONL changed pre-auth rejection");
                            }
                        } else if (flow == JsonlFlow::expire) {
                            check(result.http_status == 504 && polls.load() == 1,
                                  "JSONL without ACK did not expire before polling");
                        } else if (flow == JsonlFlow::failed) {
                            check(result.http_status == 503 && polls.load() == 2,
                                  "JSONL failed to stop when the reader disappeared after ACK");
                        } else if (lifted_once) {
                            check(result.verified && polls.load() == 8 && sessions.load() == 2,
                                  "JSONL did not accept another tap after the token had left the reader");
                        } else if (flow == JsonlFlow::unreadable) {
                            check(result.http_status == 502 && polls.load() == 11 && sessions.load() == 3,
                                  "JSONL did not end the request after the last allowed tap");
                        } else {
                            check(result.http_status == 403 && polls.load() == 1
                                      && std::chrono::steady_clock::now() - started < 3s,
                                  "JSONL reject did not cancel before polling");
                            std::scoped_lock lock(console.mutex);
                            check(console.rejected_request_id == 1, "JSONL did not record the rejected request");
                        }
                        push_stream_text(command_stream, R"({"type":"shutdown"})" "\n");
                    } catch (...) {
                        close_stream(command_stream);
                        throw;
                    }
                });
                pyloros::wait_for_proxy_shutdown(server, approval, console, command_in);
            };

            const auto res = run_with_runtime(
                {"--config", flow == JsonlFlow::expire ? conf_short_timeout : conf_two_hosts, "--approval-mode",
                 "jsonl", "--jsonl-events", flow == JsonlFlow::lifted_with_event ? "2" : "1"}, std::move(runtime));
            push_stream_text(command_stream, "\n");
            close_stream(command_stream);
            command_in.reset();
            {
                std::unique_lock lock(command_stream->mutex);
                check(command_stream->cv.wait_for(lock, 2s, [&] { return command_stream->stream_destroyed; }),
                      "JSONL reader thread did not exit after shutdown");
            }
            driver.get();
            check(res.status == (flow == JsonlFlow::bad_output ? 1 : 0)
                      && res.out.starts_with("{\"type\":\"ready\",\"listen\":\"127.0.0.1:")
                      && res.out.find("Proxy stopped") == std::string::npos
                      && res.out.find("Rejected before reservation") == std::string::npos,
                  "JSONL stdout was not reserved for protocol events");
            if (flow == JsonlFlow::approve) {
                const auto rejected = res.err.find("Rejected before reservation: [unidentified client] HTTP 403");
                check(rejected != std::string::npos && rejected == res.err.rfind("Rejected before reservation"),
                      "JSONL did not send one throttled pre-reservation diagnostic to stderr");
                check(res.out.find("{\"type\":\"approved\",\"client\":\"workstation-1\",\"id\":1}") != std::string::npos
                          && res.out.find("{\"type\":\"busy\",\"client\":\"workstation-1\"}") != std::string::npos
                          && res.out.find("\"busy\"") == res.out.rfind("\"busy\""),
                      "JSONL approved/busy events incorrect");
            }
            if (flow == JsonlFlow::failed) {
                check(res.out.find(R"({"type":"failed","client":"workstation-1","id":1,"reason":"reader unavailable"})" "\n")
                          != std::string::npos,
                      "JSONL added a PC/SC status to a failure without one");
            }
            if (lifted_once || flow == JsonlFlow::unreadable) {
                // Three lines: ready, requested and the result. A program that does not ask for the
                // second set of events must not see another tap.
                const std::string reason = R"("reason":"card removed during exchange","pcsc":"0x80100016"})" "\n";
                const std::string result_line = lifted_once
                    ? R"({"type":"approved","client":"workstation-1","id":1})" "\n"
                    : R"({"type":"failed","client":"workstation-1","id":1,)" + reason;
                const bool with_event = flow == JsonlFlow::lifted_with_event;
                check(res.out.ends_with(result_line) && std::ranges::count(res.out, '\n') == (with_event ? 4 : 3)
                          && (res.out + res.err).find("SENSITIVE_CARD_DATA_MUST_NOT_LEAK") == std::string::npos,
                      "JSONL did not report the result of the last exchange");
                const auto tap_again = res.out.find(R"({"type":"tap_again","client":"workstation-1","id":1,"remaining_ms":)");
                check(with_event ? tap_again != std::string::npos
                                       && res.out.substr(res.out.find('\n', tap_again) + 1) == result_line
                                       && res.out.substr(0, res.out.find('\n', tap_again) + 1).ends_with("," + reason)
                                 : tap_again == std::string::npos,
                      "JSONL reported another tap at the wrong time or without the reason");
            }
            if (flow == JsonlFlow::unplug || flow == JsonlFlow::bad_output) {
                check(polls.load() == 1 && sessions.load() == 0, "Closed JSONL pipe allowed reader polling");
            }
        }

        // Late commands for an earlier request must not affect the next one, and a reject still
        // works after the display acknowledgement and when it is sent twice.
        {
            const auto key = generate_p256_key();
            const auto enrolled = pyloros::piv::read_public_key_pem(write_pubkey_pem(key.get()));
            const auto command_stream = std::make_shared<StreamSync>();
            auto command_in = std::make_shared<SyncInputStream>(command_stream);
            std::atomic<int> polls{0};
            std::atomic<int> sessions{0};

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.pilot_deps.watch_status =
                [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                    use([&](std::chrono::milliseconds timeout) -> pyloros::ReaderObservation {
                        ++polls;
                        std::this_thread::sleep_for((std::min)(timeout, std::chrono::milliseconds(5)));
                        return {pyloros::ReaderCardState::empty, false};
                    });
                };
            runtime.pilot_deps.with_card_session =
                [&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>&) { ++sessions; };

            std::future<void> driver;
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                          rt::ApprovalController& approval,
                                          pyloros::ProxyConsole& console) {
                driver = std::async(std::launch::async, [&] {
                    try {
                        rt::ClientEndpoint endpoint;
                        endpoint.connect_host = "127.0.0.1";
                        endpoint.port = server.bound_port();
                        endpoint.server_dns_name = "reader.home.internal";
                        endpoint.host_header = "reader.home.internal:8443";
                        endpoint.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                        // The proxy answers 409 for a short time after a rejected request.
                        const auto request = [&] {
                            for (;;) {
                                rr::PendingAttempt attempt("reader.home.internal", "mateusz",
                                                           std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                                           pyloros::piv::generate_challenge(), 5s);
                                const auto status = rt::request_remote_proof(endpoint, attempt).http_status;
                                if (status != 409) {
                                    return status;
                                }
                                std::this_thread::sleep_for(50ms);
                            }
                        };
                        const auto wait_for = [](const std::function<bool()>& done, const char* message) {
                            const auto deadline = std::chrono::steady_clock::now() + 5s;
                            while (!done()) {
                                check(std::chrono::steady_clock::now() < deadline, message);
                                std::this_thread::sleep_for(2ms);
                            }
                        };
                        const auto displayed = [&](std::uint64_t id) {
                            std::scoped_lock lock(console.mutex);
                            return console.displayed_request_id == id;
                        };

                        auto first = std::async(std::launch::async, request);
                        wait_for([&] { return displayed(1); }, "Missing first JSONL request");
                        push_stream_text(command_stream, R"({"type":"displayed","id":1})" "\n");
                        wait_for([&] { return polls.load() >= 3; }, "JSONL acknowledgement did not start polling");
                        push_stream_text(command_stream, R"({"type":"reject","id":1})" "\n"
                                                         R"({"type":"reject","id":1})" "\n");
                        check(first.get() == 403, "JSONL reject after the acknowledgement did not cancel");

                        auto second = std::async(std::launch::async, request);
                        wait_for([&] { return displayed(2); }, "Missing second JSONL request");
                        const int before = polls.load();
                        push_stream_text(command_stream, R"({"type":"displayed","id":1})" "\n"
                                                         R"({"type":"reject","id":1})" "\n");
                        std::this_thread::sleep_for(75ms);
                        check(displayed(2) && polls.load() == before,
                              "A late JSONL command for the first request affected the second");
                        push_stream_text(command_stream, R"({"type":"displayed","id":2})" "\n");
                        wait_for([&] { return polls.load() >= before + 2; }, "JSONL ignored the second acknowledgement");
                        push_stream_text(command_stream, R"({"type":"reject","id":2})" "\n");
                        check(second.get() == 403 && sessions.load() == 0, "JSONL did not reject the second request");
                        push_stream_text(command_stream, R"({"type":"shutdown"})" "\n");
                    } catch (...) {
                        close_stream(command_stream);
                        throw;
                    }
                });
                pyloros::wait_for_proxy_shutdown(server, approval, console, command_in);
            };

            const auto res = run_with_runtime({"--config", conf_two_hosts, "--approval-mode", "jsonl"},
                                              std::move(runtime));
            close_stream(command_stream);
            driver.get();
            check(res.status == 0
                      && res.out.find(R"({"type":"rejected","client":"workstation-1","id":1})") != std::string::npos
                      && res.out.find(R"({"type":"rejected","client":"workstation-1","id":2})") != std::string::npos,
                  "JSONL events for two requests incorrect");
        }

        // A supervisor that stops reading must not hold the proxy: a shutdown command
        // works at once, and without one the write timeout stops the proxy. Events
        // after the timeout are dropped.
        enum class Stall { by_command, by_timeout, after_timeout };
        for (const auto stall : {Stall::by_command, Stall::by_timeout, Stall::after_timeout}) {
            const auto command_stream = std::make_shared<StreamSync>();
            auto command_in = std::make_shared<SyncInputStream>(command_stream);
            const auto key = generate_p256_key();
            const auto enrolled = pyloros::piv::read_public_key_pem(write_pubkey_pem(key.get()));
            GatedStreamBuf gate;
            std::ostream blocked_out(&gate);
            std::ostringstream err;
            std::shared_ptr<std::mutex> output_mutex;
            std::atomic<int> polls{0};
            std::future<void> client;
            std::chrono::steady_clock::duration waited{};
            bool stalled = false;

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.jsonl_write_timeout = stall == Stall::by_command ? 1500ms : 200ms;
            if (stall != Stall::by_timeout) {
                runtime.on_output_stalled = [&](int exit_status) { stalled = exit_status == 1; };
            }
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.pilot_deps.watch_status =
                [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                    use([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                        ++polls;
                        return {pyloros::ReaderCardState::empty, false};
                    });
                };
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                          rt::ApprovalController& approval,
                                          pyloros::ProxyConsole& console) {
                output_mutex = console.output_mutex;
                gate.set_blocked(true);
                const auto request = [&, port = server.bound_port()] {
                    rt::ClientEndpoint endpoint;
                    endpoint.connect_host = "127.0.0.1";
                    endpoint.port = port;
                    endpoint.server_dns_name = "reader.home.internal";
                    endpoint.host_header = "reader.home.internal:8443";
                    endpoint.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    rr::PendingAttempt attempt("reader.home.internal", "mateusz",
                                               std::vector<EnrolledKey>{{Kind::piv_p256, enrolled}},
                                               pyloros::piv::generate_challenge(), 5s);
                    try {
                        check(!rt::request_remote_proof(endpoint, attempt).verified,
                              "Blocked JSONL output approved a request");
                    } catch (const std::runtime_error&) {
                        // Stopping the server can close TLS before a terminal status.
                    }
                };
                client = std::async(std::launch::async, request);
                const auto deadline = std::chrono::steady_clock::now() + 2s;
                for (bool displayed = false; !displayed;) {
                    std::this_thread::sleep_for(2ms);
                    std::scoped_lock lock(console.mutex);
                    displayed = console.displayed_request_id == 1;
                    check(std::chrono::steady_clock::now() < deadline, "Blocked output held the console lock");
                }
                if (stall == Stall::by_command) {
                    push_stream_text(command_stream, R"({"type":"shutdown"})" "\n");
                } else if (stall == Stall::after_timeout) {
                    std::this_thread::sleep_for(250ms);
                    request(); // Reports busy, which the writer no longer accepts.
                }
                const auto started = std::chrono::steady_clock::now();
                pyloros::wait_for_proxy_shutdown(server, approval, console, command_in);
                waited = std::chrono::steady_clock::now() - started;
            };

            const std::array<std::string_view, 4> args{"--config", conf_path, "--approval-mode", "jsonl"};
            const int status = pyloros::run_proxy_cli(args, blocked_out, err, runtime);
            gate.set_blocked(false);
            {
                // The writer holds this lock until its last write returns.
                std::scoped_lock lock(*output_mutex);
            }
            client.get();
            close_stream(command_stream);
            check(status == 1 && stalled == (stall != Stall::by_timeout) && waited < 1s && polls.load() == 1,
                  "Blocked JSONL output delayed shutdown or allowed reader polling");
        }

#ifndef _WIN32
        {
            ScopedStdinPipe pipe;
            pipe.write("not-json\n" R"({"type":"displayed","id":1})");
            pipe.close_writer();
            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.wait_until_stop = pyloros::wait_for_posix_proxy_console;
            const auto res = run_with_runtime({"--config", conf_path, "--approval-mode", "jsonl"}, std::move(runtime));
            check(res.status == 0 && res.out.starts_with("{\"type\":\"ready\"") && res.err.empty(),
                  "POSIX JSONL pipe EOF with partial command failed");
        }
#endif

        // 5. Interactive console approval UX: active Reject via 'reject', busy 2nd host,
        //    unknown command, idle 'R', whitespace trimming, and clean 'q'/'QUIT' shutdown!
        {
            const auto piv_key = generate_p256_key();
            const auto piv_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(piv_key.get()));
            const std::vector<EnrolledKey> account_keys{EnrolledKey{Kind::piv_p256, piv_pub}};

            std::mutex sim_mutex;
            std::condition_variable sim_cv;
            pyloros::ReaderCardState baseline = pyloros::ReaderCardState::unavailable;
            bool allow_tap = false;
            bool in_wait = false;
            std::atomic<std::int64_t> rejection_time_ms{0};

            auto sync = std::make_shared<StreamSync>();
            auto cmd_stream = std::make_shared<SyncInputStream>(sync);
            constexpr std::string_view stale_reject = "The displayed approval request is no longer active.\n";

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
            runtime.rejection_log_clock = [&] {
                return pyloros::presentation::TimePoint{} + std::chrono::milliseconds(rejection_time_ms.load());
            };
            runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            runtime.command_in = cmd_stream;
            runtime.pilot_deps.watch_status =
                [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                    int step = 0;
                    use([&](std::chrono::milliseconds timeout) -> pyloros::ReaderObservation {
                        ++step;
                        std::unique_lock lock(sim_mutex);
                        if (step == 1) {
                            return {baseline, false};
                        }
                        in_wait = true;
                        sim_cv.notify_all();
                        if (!sim_cv.wait_for(lock, timeout, [&] { return allow_tap; })) {
                            return {pyloros::ReaderCardState::unchanged, true};
                        }
                        return {pyloros::ReaderCardState::present_usable, false};
                    });
                };

            std::thread client_driver;
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                          rt::ApprovalController& approval,
                                          pyloros::ProxyConsole& console) {
                client_driver = std::thread([&] {
                    const auto wait_for_console_line = [&](std::string_view expected) {
                        const auto deadline = std::chrono::steady_clock::now() + 2s;
                        for (;;) {
                            {
                                std::scoped_lock lock(console.mutex);
                                const auto& output = static_cast<const std::ostringstream&>(console.out);
                                if (output.str().find(expected) != std::string::npos) {
                                    return;
                                }
                            }
                            check(std::chrono::steady_clock::now() < deadline,
                                  "The console did not acknowledge the command");
                            std::this_thread::sleep_for(10ms);
                        }
                    };
                    // Drive interactive commands while idle: whitespace-only, uppercase R, unknown cmd (includes char < 'A').
                    push_stream_text(sync, "   \r\n \t R \r\n?help\n");
                    wait_for_console_line("Unknown command.");

                    rt::ClientEndpoint ep1;
                    ep1.connect_host = "127.0.0.1";
                    ep1.port = server.bound_port();
                    ep1.server_dns_name = "reader.home.internal";
                    ep1.host_header = "reader.home.internal:8443";
                    ep1.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};

                    rt::ClientEndpoint ep2 = ep1;
                    ep2.credentials = {ca.cert_pem, client2_cert.cert_pem, client2_cert.key_pem};

                    // A v3 failure before reservation still reports the effective profiles.
                    rt::ApprovalRequest unavailable_v3;
                    unavailable_v3.authorized_client_host = "workstation-1";
                    unavailable_v3.comparison_code = "ABCD-5678";
                    unavailable_v3.deadline = std::chrono::steady_clock::now() + 5s;
                    unavailable_v3.protocol = rr::ProtocolVersion::v3;
                    check(approval.handle_request(unavailable_v3).http_status == 503,
                          "Unavailable reader must return 503 for v3");

                    // Exercise reader failure before the console rejection starts the cooldown.
                    rr::PendingAttempt unavailable("reader.home.internal", "mateusz", account_keys,
                                                   pyloros::piv::generate_challenge(), 5s);
                    const auto failed = rt::request_remote_proof(ep1, unavailable);
                    check(!failed.verified && failed.http_status == 503, "Unavailable reader must return 503");

                    // A throwing console must also preserve a failure that occurred before reservation.
                    std::filebuf closed_output;
                    std::streambuf* open_output;
                    {
                        std::scoped_lock lock(console.mutex);
                        open_output = console.out.rdbuf(&closed_output);
                        console.out.exceptions(std::ios::badbit | std::ios::failbit);
                    }
                    rr::PendingAttempt unavailable_with_closed_output("reader.home.internal", "mateusz", account_keys,
                                                                      pyloros::piv::generate_challenge(), 5s);
                    const auto closed = rt::request_remote_proof(ep1, unavailable_with_closed_output);
                    {
                        std::scoped_lock lock(console.mutex);
                        console.out.exceptions(std::ios::goodbit);
                        console.out.rdbuf(open_output);
                    }
                    check(!closed.verified && !closed.reserved && closed.http_status == 503,
                          "Throwing console output changed the failure response");
                    {
                        std::scoped_lock lock(sim_mutex);
                        baseline = pyloros::ReaderCardState::empty;
                    }

                    rr::PendingAttempt a1("reader.home.internal", "mateusz", account_keys,
                                          pyloros::piv::generate_challenge(), 5s);
                    rr::ExchangeResult r1;
                    std::thread t1([&] { r1 = rt::request_remote_proof(ep1, a1); });

                    {
                        std::unique_lock lock(sim_mutex);
                        sim_cv.wait(lock, [&] { return in_wait; });
                    }

                    // Both hosts get 409 while the reader is reserved, with repeats counted per host.
                    for (const int time_ms : {0, 1, 2, 5000}) {
                        rejection_time_ms.store(time_ms);
                        const auto& endpoint = time_ms == 2 ? ep1 : ep2;
                        rr::PendingAttempt contender("reader.home.internal", "mateusz", account_keys,
                                                     pyloros::piv::generate_challenge(), 5s);
                        const auto busy = rt::request_remote_proof(endpoint, contender);
                        check(!busy.verified && busy.http_status == 409, "Contending workstation must get 409");
                    }
                    // Report the effective profiles without exposing a busy request's comparison code.
                    rejection_time_ms.store(10000);
                    rt::ApprovalRequest restricted_busy;
                    restricted_busy.authorized_client_host = "workstation-2";
                    restricted_busy.comparison_code = "ABCD-1234";
                    restricted_busy.deadline = std::chrono::steady_clock::now() + 5s;
                    restricted_busy.protocol = rr::ProtocolVersion::v3;
                    restricted_busy.allowed_token_kinds = rr::token_kind_mask_piv_p256;
                    check(approval.handle_request(restricted_busy).http_status == 409, "Expected busy v3 request");

                    rejection_time_ms.store(15000);
                    restricted_busy.protocol = rr::ProtocolVersion::v2;
                    check(approval.handle_request(restricted_busy).http_status == 409, "Expected restricted busy v2 request");

                    const auto active = approval.active_request();
                    check(active && active->request_id > 1, "Expected the second request to be active");
                    {
                        std::scoped_lock lock(console.mutex);
                        check(console.displayed_request_id == active->request_id,
                              "Busy requests must preserve the displayed approval ID");
                        // Model an operator command for an earlier request being handled after a slot turnover.
                        console.displayed_request_id = active->request_id - 1;
                    }
                    push_stream_text(sync, "r\n");
                    wait_for_console_line(stale_reject);
                    const auto still_active = approval.active_request();
                    check(still_active && still_active->request_id == active->request_id,
                          "Rejecting a stale display must preserve the current approval");
                    {
                        std::scoped_lock lock(console.mutex);
                        console.displayed_request_id = active->request_id;
                    }

                    // Type 'reject' on proxy console -> workstation-1 cancelled with 403!
                    push_stream_text(sync, "reject\n");
                    t1.join();
                    check(!r1.verified && r1.http_status == 403, "Console reject must return 403");

                    // Type 'q' to stop cleanly (joins CommandReaderGuard!).
                    push_stream_text(sync, "q\n");
                });
                pyloros::wait_for_proxy_shutdown(server, approval, console, cmd_stream);
            };

            const auto res = run_with_runtime({"--config", conf_two_hosts}, std::move(runtime));
            if (client_driver.joinable()) {
                client_driver.join();
            }
            const std::string_view busy_log =
                "Busy: refused request from [workstation-2] (reader reserved or in the 2 s pause).\n";
            const auto busy_line = res.out.find(busy_log);
            check(res.status == 0 && res.err.empty()
                      && res.out.find("No active approval request to reject.\n") != std::string::npos
                      && res.out.find("Unknown command.") != std::string::npos
                      && busy_line != std::string::npos && busy_line == res.out.rfind(busy_log)
                      && res.out.find("Busy: refused request from [workstation-2] (reader reserved or in the 2 s pause)"
                                      " (1 suppressed).\n")
                             != std::string::npos
                      && res.out.find("Busy: refused request from [workstation-1] (reader reserved or in the 2 s pause).\n")
                             != std::string::npos
                      && res.out.find("Busy: refused request from [workstation-2] (reader reserved or in the 2 s pause)"
                                      " [protocol v3, profiles piv-p256].\n") != std::string::npos
                      && res.out.find("Busy: refused request from [workstation-2] (reader reserved or in the 2 s pause)"
                                      " [protocol v2, profiles piv-p256].\n") != std::string::npos
                      && res.out.find("Failed: [workstation-1] code ABCD-5678 (reader unavailable)"
                                      " [protocol v3, profiles piv-p256,emv-mastercard-cda,emv-visa-fdda].\n")
                             != std::string::npos
                      && res.out.find("ABCD-1234") == std::string::npos
                      && res.out.find("Rejected: [workstation-1] code ") != std::string::npos
                      && res.out.find("Failed: [workstation-1] code ") != std::string::npos
                      && res.out.find("Proxy stopped.\n") != std::string::npos,
                  "Interactive serve-proxy console output mismatch");
        }

        // 6. Default wait_until_stop path (unset): QUIT command, EOF (systemd /dev/null),
        //    expired request output, and SIGINT while command stream is blocked (detach path).
        {
            const auto piv_key = generate_p256_key();
            const auto piv_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(piv_key.get()));
            const std::vector<EnrolledKey> account_keys{EnrolledKey{Kind::piv_p256, piv_pub}};

            // 6a. Default wait_until_stop with 'QUIT' in an istringstream (exits cleanly without SIGINT).
            {
                pyloros::ProxyRuntime rt_quit;
                rt_quit.override_listen_port = static_cast<std::uint16_t>(0);
                rt_quit.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                rt_quit.command_in = std::make_shared<std::istringstream>("QUIT\n");
                const auto res = run_with_runtime({"--config", conf_path}, std::move(rt_quit));
                check(res.status == 0 && res.out.find("Proxy stopped.\n") != std::string::npos,
                      "Default wait loop did not stop on QUIT");
            }

            // 6b. Headless EOF stream (like systemd /dev/null) + expired request output + SIGINT.
            {
                std::mutex exp_mutex;
                std::condition_variable exp_cv;
                pyloros::ProxyRuntime rt_eof;
                rt_eof.override_listen_port = static_cast<std::uint16_t>(0);
                rt_eof.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                rt_eof.pilot_deps.watch_status =
                    [&](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& use) {
                        int step = 0;
                        use([&](std::chrono::milliseconds timeout) -> pyloros::ReaderObservation {
                            ++step;
                            if (step == 1) {
                                return {pyloros::ReaderCardState::empty, false};
                            }
                            std::unique_lock lock(exp_mutex);
                            exp_cv.wait_for(lock, timeout, [] { return false; });
                            return {pyloros::ReaderCardState::unchanged, true};
                        });
                    };
                std::thread sig_thread;
                rt_eof.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                             rt::ApprovalController& approval,
                                             pyloros::ProxyConsole& console) {
                    rt::ClientEndpoint ep;
                    ep.connect_host = "127.0.0.1";
                    ep.port = server.bound_port();
                    ep.server_dns_name = "reader.home.internal";
                    ep.host_header = "reader.home.internal:8443";
                    ep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    rr::PendingAttempt attempt("reader.home.internal", "mateusz", account_keys,
                                               pyloros::piv::generate_challenge(), 5s);
                    const auto res_exp = rt::request_remote_proof(ep, attempt);
                    check(!res_exp.verified && res_exp.http_status == 504, "Expected 504 expired in serve-proxy");

                    sig_thread = std::thread([] {
                        std::this_thread::sleep_for(25ms);
                        std::raise(SIGINT);
                    });
                    pyloros::wait_for_proxy_shutdown(server, approval, console,
                                                     std::make_shared<std::istringstream>(""));
                };
                const auto res = run_with_runtime({"--config", conf_short_timeout}, std::move(rt_eof));
                if (sig_thread.joinable()) {
                    sig_thread.join();
                }
                check(res.status == 0
                          && res.out.find("Expired: [workstation-1] code ") != std::string::npos
                          && res.out.find("Proxy stopped.\n") != std::string::npos,
                      "Expired/EOF serve-proxy test failed");
            }

            // 6c. SIGINT while interactive command stream is blocked -> detaches cleanly without hanging,
            //     then unblocking with trailing line exits the detached thread cleanly before test exit.
            {
                auto sync = std::make_shared<StreamSync>();
                std::thread sig_thread([sync] {
                    {
                        std::unique_lock lock(sync->mutex);
                        sync->cv.wait(lock, [&] { return sync->blocking_started; });
                    }
                    std::raise(SIGINT);
                });
                {
                    pyloros::ProxyRuntime rt_block;
                    rt_block.override_listen_port = static_cast<std::uint16_t>(0);
                    rt_block.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                    rt_block.command_in = std::make_shared<SyncInputStream>(sync);
                    const auto res = run_with_runtime({"--config", conf_path}, std::move(rt_block));
                    check(res.status == 0 && res.out.find("Proxy stopped.\n") != std::string::npos,
                          "SIGINT with blocked stdin did not exit cleanly");
                }
                sig_thread.join();
                // Unblock the detached reader thread with a trailing line so it hits stop_requested and drops stream.
                push_stream_text(sync, "ignored\n");
                close_stream(sync);
                std::unique_lock lock(sync->mutex);
                sync->cv.wait(lock, [&] { return sync->stream_destroyed; });
            }
        }

#ifndef _WIN32
        // The POSIX CLI reads fd 0 directly. Keep the pipe open across a signal.
        {
            const auto make_runtime = [] {
                pyloros::ProxyRuntime runtime;
                runtime.override_listen_port = static_cast<std::uint16_t>(0);
                runtime.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                return runtime;
            };
            {
                ScopedStdinPipe pipe;
                const int flags = ::fcntl(STDIN_FILENO, F_GETFL);
                check(flags >= 0 && (flags & O_NONBLOCK) == 0, "Regression test requires blocking stdin");
                auto runtime = make_runtime();
                runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                              rt::ApprovalController& approval,
                                              pyloros::ProxyConsole& console) {
                    std::mutex mutex;
                    std::condition_variable cv;
                    bool returned = false;
                    bool needed_input = false;
                    int flags_while_running = -1;
                    auto signal_thread = std::async(std::launch::async, [&] {
                        std::this_thread::sleep_for(50ms);
                        flags_while_running = ::fcntl(STDIN_FILENO, F_GETFL);
                        std::raise(SIGINT);
                        std::unique_lock lock(mutex);
                        if (!cv.wait_for(lock, 2s, [&] { return returned; })) {
                            needed_input = true;
                            pipe.write("q\n");
                        }
                    });
                    pyloros::wait_for_posix_proxy_console(server, approval, console);
                    {
                        std::scoped_lock lock(mutex);
                        returned = true;
                    }
                    cv.notify_one();
                    signal_thread.get();
                    check(!needed_input, "SIGINT required Enter with an open stdin pipe");
                    check(flags_while_running == flags, "Proxy changed inherited stdin flags while running");
                };
                const auto res = run_with_runtime({"--config", conf_path}, std::move(runtime));
                check(res.status == 0 && res.out.find("Proxy stopped.") != std::string::npos,
                      "POSIX stdin SIGINT did not stop the proxy");
                check(::fcntl(STDIN_FILENO, F_GETFL) == flags, "Proxy changed stdin flags after exit");
            }
            for (const std::size_t long_line_size : {0U, 4096U, 4352U}) {
                ScopedStdinPipe pipe;
                const auto prefix = long_line_size == 0 ? std::string()
                                                        : std::string(long_line_size, ' ') + "q\n";
                pipe.write(prefix + "r\nunknown\nQUIT");
                pipe.close_writer();
                auto runtime = make_runtime();
                runtime.wait_until_stop = pyloros::wait_for_posix_proxy_console;
                const auto res = run_with_runtime({"--config", conf_path}, std::move(runtime));
                check(res.status == 0
                          && res.out.find("No active approval request to reject.") != std::string::npos
                          && res.out.find("Unknown command.") != std::string::npos
                          && res.out.find("Proxy stopped.") != std::string::npos,
                      "POSIX stdin did not process complete commands and the final line at EOF");
            }
            enum class StdinState { eof, closed, write_only, directory, oversized_tail };
            const auto write_only_file = dir.write("stdin-write-only", "");
            for (const auto stdin_state : {StdinState::eof, StdinState::closed, StdinState::write_only,
                                           StdinState::directory,
                                           StdinState::oversized_tail}) {
                ScopedStdinPipe pipe;
                if (stdin_state == StdinState::oversized_tail) {
                    pipe.write(std::string(4352, ' ') + "q");
                }
                pipe.close_writer();
                auto runtime = make_runtime();
                runtime.wait_until_stop = [stdin_state, &write_only_file](const rt::RemoteReaderServer& server,
                                                                          rt::ApprovalController& approval,
                                                                          pyloros::ProxyConsole& console) {
                    if (stdin_state == StdinState::closed) {
                        check(::close(STDIN_FILENO) == 0, "Could not close test stdin");
                    } else if (stdin_state == StdinState::write_only || stdin_state == StdinState::directory) {
                        const int input_fd = stdin_state == StdinState::write_only
                            ? ::open(write_only_file.c_str(), O_WRONLY) : ::open(".", O_RDONLY);
                        check(input_fd >= 0, "Could not open unreadable stdin fixture");
                        const auto result = ::dup2(input_fd, STDIN_FILENO);
                        ::close(input_fd);
                        check(result == STDIN_FILENO, "Could not redirect stdin to an unreadable input");
                    }
                    std::atomic<bool> signal_sent = false;
                    bool pipe_drained = false;
                    auto signal_thread = std::async(std::launch::async, [&] {
                        if (stdin_state == StdinState::oversized_tail) {
                            const auto deadline = std::chrono::steady_clock::now() + 2s;
                            do {
                                int remaining = 0;
                                if (::ioctl(STDIN_FILENO, FIONREAD, &remaining) == 0 && remaining == 0) {
                                    pipe_drained = true;
                                    break;
                                }
                                std::this_thread::sleep_for(10ms);
                            } while (std::chrono::steady_clock::now() < deadline);
                        }
                        std::this_thread::sleep_for(50ms);
                        signal_sent = true;
                        std::raise(SIGINT);
                    });
                    pyloros::wait_for_posix_proxy_console(server, approval, console);
                    const bool signaled_before_return = signal_sent;
                    signal_thread.get();
                    check(signaled_before_return, "POSIX stdin stopped before SIGINT on EOF or an oversized command");
                    if (stdin_state == StdinState::oversized_tail) {
                        check(pipe_drained, "POSIX stdin did not consume the oversized command before SIGINT");
                    }
                };
                const auto res = run_with_runtime({"--config", conf_path}, std::move(runtime));
                check(res.status == 0 && res.out.find("Proxy stopped.") != std::string::npos,
                      "POSIX proxy did not stop after stdin reached EOF or was unavailable");
            }
            {
                ScopedStdinPipe pipe;
                check(::close(STDIN_FILENO) == 0, "Could not close stdin before CLI startup");
                const auto res = run_default({"--config", conf_path, "--check-config"});
                check(res.status == 0, "CLI rejected a valid configuration with stdin closed");
            }
        }
#endif

        // 6b. Proxy console Failed: reason categories (all closed categories + hex PC/SC status + none fallback).
        {
            const auto piv_key = generate_p256_key();
            const auto piv_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(piv_key.get()));
            const std::vector<EnrolledKey> account_keys{EnrolledKey{Kind::piv_p256, piv_pub}};
            const auto select_piv = pyloros::piv::build_select_command();

            enum class FailMode {
                busy,
                removed,
                reset,
                exchange_with_code,
                exchange_plain,
                reader_unavail_with_code,
                token_err,
                unsupported,
                profile_denied,
            };
            struct FailExpectation {
                FailMode mode;
                std::string_view expected_suffix;
            };
            const auto emv_only = make_proxy_conf(
                "proxy_emv.conf", 8443, "allowed_token_kinds = emv-mastercard-cda\n");
            const std::array<FailExpectation, 9> five_oh_two_cases{{
                {FailMode::busy, " (card busy in another program, PC/SC 0x8010000b).\n"},
                {FailMode::removed, " (card removed during exchange, PC/SC 0x80100069).\n"},
                {FailMode::reset, " (card reset by another program, PC/SC 0x80100068).\n"},
                {FailMode::exchange_with_code, " (card exchange error, PC/SC 0x0000001f).\n"},
                {FailMode::exchange_plain, " (card exchange error).\n"},
                {FailMode::reader_unavail_with_code, " (reader unavailable, PC/SC 0x80100017).\n"},
                {FailMode::token_err, " (token returned an error).\n"},
                {FailMode::unsupported, " (unsupported token).\n"},
                {FailMode::profile_denied, " (token profile denied) [protocol v2, profiles emv-mastercard-cda].\n"},
            }};

            for (const auto& entry : five_oh_two_cases) {
                std::string seen_code;
                std::atomic<unsigned int> card_commands{0};
                const bool denied = entry.mode == FailMode::profile_denied;
                pyloros::ProxyRuntime rt_fail;
                rt_fail.override_listen_port = static_cast<std::uint16_t>(0);
                rt_fail.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                rt_fail.pilot_deps.watch_status =
                    [](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
                        int polls = 0;
                        observe([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                            ++polls;
                            return {polls == 1 ? pyloros::ReaderCardState::empty
                                               : pyloros::ReaderCardState::present_usable,
                                    false};
                        });
                    };
                rt_fail.pilot_deps.with_card_session =
                    [mode = entry.mode, &select_piv, &card_commands](
                        const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
                        if (mode == FailMode::busy) {
                            throw pyloros::PcscError(0x8010000bU, pyloros::PcscErrorCategory::card_busy,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::removed) {
                            throw pyloros::PcscError(0x80100069U, pyloros::PcscErrorCategory::card_removed,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::reset) {
                            throw pyloros::PcscError(0x80100068U, pyloros::PcscErrorCategory::card_reset,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::exchange_with_code) {
                            // Windows also reports plain system errors, here ERROR_GEN_FAILURE.
                            throw pyloros::PcscError(0x1fU, pyloros::PcscErrorCategory::other,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::exchange_plain) {
                            throw std::runtime_error("SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::reader_unavail_with_code) {
                            throw pyloros::PcscError(0x80100017U, pyloros::PcscErrorCategory::reader_unavailable,
                                                     "SENSITIVE_CARD_DATA_MUST_NOT_LEAK");
                        }
                        if (mode == FailMode::token_err || mode == FailMode::profile_denied) {
                            use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                                ++card_commands;
                                if (cmd.size() == select_piv.size()
                                    && std::equal(cmd.begin(), cmd.end(), select_piv.begin())) {
                                    return {0x90, 0x00};
                                }
                                return {0x6a, 0x88};
                            });
                            return;
                        }
                        use([](std::span<const std::uint8_t>) -> Bytes { return {0x6a, 0x82}; });
                    };
                rt_fail.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                              rt::ApprovalController&,
                                              pyloros::ProxyConsole&) {
                    rt::ClientEndpoint ep;
                    ep.connect_host = "127.0.0.1";
                    ep.port = server.bound_port();
                    ep.server_dns_name = "reader.home.internal";
                    ep.host_header = "reader.home.internal:8443";
                    ep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    if (denied) {
                        const auto request = rr::format_challenge_request_v3(
                            ep.host_header, pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256);
                        check(send_request(ep, request, false) == rr::format_profile_denied_response(),
                              "Disjoint v3 policy must return 422 before reservation");
                        check(card_commands.load() == 0, "Proxy contacted reader for a disjoint v3 policy");
                    }
                    ep.on_approval_prompt = [&](const rt::ApprovalPrompt& prompt) {
                        seen_code = prompt.comparison_code;
                    };
                    rr::PendingAttempt attempt("reader.home.internal", "mateusz", account_keys,
                                               pyloros::piv::generate_challenge(), 5s);
                    const auto r = rt::request_remote_proof(ep, attempt);
                    check(!r.verified && r.reserved && r.http_status == 502,
                          "Signing failure category must still return HTTP 502 after 102");
                };
                const auto res = run_with_runtime({"--config", denied ? emv_only : conf_path}, std::move(rt_fail));
                if (denied) {
                    check(card_commands.load() == 1, "Proxy contacted excluded PIV token after SELECT");
                    check(res.out.find("[protocol v2, profiles emv-mastercard-cda] [operation not stated] - tap token")
                              != std::string::npos,
                          "Proxy prompt omitted the restricted profile list");
                    check(res.out.find("Rejected before reservation: [workstation-1] HTTP 422 (No permitted token profile)"
                                       " [protocol v3, profiles none].\n") != std::string::npos,
                          "Proxy log omitted the empty profile intersection");
                }
                const std::string expected_line =
                    "Failed: [workstation-1] code " + seen_code + std::string(entry.expected_suffix);
                check(res.status == 0 && res.err.empty() && !seen_code.empty()
                          && res.out.find(expected_line) != std::string::npos
                          && res.out.find("SENSITIVE_CARD_DATA_MUST_NOT_LEAK") == std::string::npos,
                      "Proxy console 502 failure category output mismatch");
                // Only a broken exchange asks for another tap, once after each of the first two.
                const auto reason = entry.expected_suffix.substr(0, entry.expected_suffix.find(')') + 1);
                const std::string tap_again = "Tap again: [workstation-1] code " + seen_code + std::string(reason)
                    + " - lift the token, then hold it on the reader (";
                const auto first = res.out.find(tap_again);
                const bool broke_off = entry.mode == FailMode::busy || entry.mode == FailMode::removed
                    || entry.mode == FailMode::reset || entry.mode == FailMode::exchange_with_code
                    || entry.mode == FailMode::exchange_plain;
                check(broke_off ? first != std::string::npos && res.out.find(tap_again, first + 1) != std::string::npos
                                      && res.out.find("s left).\n", first) < res.out.find('\n', first)
                                : res.out.find("Tap again") == std::string::npos,
                      "Proxy console asked for another tap at the wrong time");
            }

            // Cover FailureCategory::none fallback (client disconnects before tap) and verify hex flags reset.
            {
                std::string seen_code;
                pyloros::ProxyRuntime rt_disc;
                rt_disc.override_listen_port = static_cast<std::uint16_t>(0);
                rt_disc.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                rt_disc.pilot_deps.watch_status =
                    [](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
                        int polls = 0;
                        observe([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                            ++polls;
                            return {polls == 1 ? pyloros::ReaderCardState::empty
                                               : pyloros::ReaderCardState::unchanged,
                                    polls > 1};
                        });
                    };
                rt_disc.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                              rt::ApprovalController&,
                                              pyloros::ProxyConsole& console) {
                    rt::ClientEndpoint ep;
                    ep.connect_host = "127.0.0.1";
                    ep.port = server.bound_port();
                    ep.server_dns_name = "reader.home.internal";
                    ep.host_header = "reader.home.internal:8443";
                    ep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    ep.on_approval_prompt = [&](const rt::ApprovalPrompt& prompt) {
                        seen_code = prompt.comparison_code;
                        throw std::runtime_error("Simulated local prompt cancel");
                    };
                    rr::PendingAttempt attempt("reader.home.internal", "mateusz", account_keys,
                                               pyloros::piv::generate_challenge(), 5s);
                    expect_throws([&] { static_cast<void>(rt::request_remote_proof(ep, attempt)); },
                                  "Simulated local prompt cancel",
                                  "Local prompt abort did not interrupt request");
                    const auto deadline = std::chrono::steady_clock::now() + 2s;
                    while (std::chrono::steady_clock::now() < deadline) {
                        {
                            std::scoped_lock lock(console.mutex);
                            const auto& output = static_cast<const std::ostringstream&>(console.out);
                            if (output.str().find("Failed: [workstation-1] code " + seen_code + ".\n")
                                != std::string::npos) {
                                return;
                            }
                        }
                        std::this_thread::sleep_for(10ms);
                    }
                    check(false, "Disconnected client did not emit bare Failed: line");
                };
                const auto res = run_with_runtime({"--config", conf_path}, std::move(rt_disc));
                check(res.status == 0 && res.err.empty() && !seen_code.empty()
                          && res.out.find("Failed: [workstation-1] code " + seen_code + ".\n") != std::string::npos,
                      "Disconnected client Failed: line mismatch");
            }
        }

        // 7. Unwinding ServerStopGuard when wait_until_stop throws + port conflict.
        {
            pyloros::ProxyRuntime rt_throw;
            rt_throw.override_listen_port = static_cast<std::uint16_t>(0);
            rt_throw.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            rt_throw.wait_until_stop = [](const rt::RemoteReaderServer&, rt::ApprovalController&,
                                          pyloros::ProxyConsole&) {
                throw std::runtime_error("Simulated runtime stop failure");
            };
            expect_throws([&] { return run_with_runtime({"--config", conf_path}, std::move(rt_throw)); },
                          "Simulated runtime stop failure", "Exception in wait_until_stop was swallowed");
        }
        {
            // Cover real config.listen_port path (override_listen_port unset) via port conflict.
            rr::ClientAllowlist holder_allowlist;
            holder_allowlist.enroll(client_cert.fingerprint, "workstation-1");
            rt::ServerConfig holder_cfg;
            holder_cfg.listen_host = "127.0.0.1";
            holder_cfg.listen_port = 0;
            holder_cfg.expected_host_header = "reader.home.internal:8443";
            holder_cfg.credentials = {ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
            rt::RemoteReaderServer holder(
                std::move(holder_cfg), holder_allowlist,
                [](const Challenge&, std::string_view, pyloros::presentation::TimePoint) {
                    return rt::ProxyResponse{503, "Service Unavailable", std::nullopt};
                });
            const auto busy_conf = make_proxy_conf("busy_port.conf", holder.bound_port(), "");
            pyloros::ProxyRuntime rt_busy;
            rt_busy.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            expect_throws([&] { return run_with_runtime({"--config", busy_conf}, std::move(rt_busy)); },
                          "Could not bind", "Port conflict did not fail closed");
        }

        // 8. Windows Hello 1.6.0 (JSONL v4, readerless startup V6, V1 card parity, V4 console 426,
        //    U2, U4, U6, U7, L1-L3, R1-R4, E1, E4).
        {
            namespace hello = pyloros::hello;
            namespace hp = pyloros::hello_protocol;
            namespace op = pyloros::operation;

            const auto conf_hello = make_proxy_conf(
                "proxy_hello.conf", 8443,
                "allow_windows_hello = workstation-1\n"
                "poll_slice_ms = 20\n"
                "request_timeout_ms = 5000\n");
            const auto conf_hello_short = make_proxy_conf(
                "proxy_hello_short.conf", 8443,
                "allow_windows_hello = workstation-1\n"
                "poll_slice_ms = 20\n"
                "request_timeout_ms = 180\n");

#ifdef _WIN32
            constexpr std::string_view in_flag = "--hello-in-handle";
            constexpr std::string_view out_flag = "--hello-out-handle";
#else
            constexpr std::string_view in_flag = "--hello-in-fd";
            constexpr std::string_view out_flag = "--hello-out-fd";
#endif
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "5"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", in_flag});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", in_flag, ""});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", out_flag});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", out_flag, ""});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", in_flag, "5"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", out_flag, "6"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4",
                          in_flag, "5", in_flag, "7", out_flag, "6"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4",
                          in_flag, "5", out_flag, "6", out_flag, "8"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "3",
                          in_flag, "5", out_flag, "6"});
            expect_usage({"--config", conf_hello, "--approval-mode", "console", in_flag, "5", out_flag, "6"});
            {
                pyloros::ProxyRuntime both_pipes;
                both_pipes.hello_pipe = pyloros::HelloPipeEndpoints{
                    [](std::uint8_t*, std::size_t) -> std::size_t { return 0; },
                    [](std::span<const std::uint8_t>) {},
                    {},
                };
                const auto r = run_with_runtime(
                    {"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4",
                     in_flag, "5", out_flag, "6"},
                    std::move(both_pipes));
                check(r.status == 2 && r.err.starts_with("Usage:\n"),
                      "Providing both CLI pipe flags and injected runtime.hello_pipe must return usage error");
            }

            // V6 + V4: Readerless startup when allow_windows_hello is set (0 readers, throwing list_readers, 2 readers).
            const auto srv_spki = hello::certificate_spki_sha256_pem(server_cert.cert_pem);
            const auto hello_ec = generate_p256_key();
            const auto hello_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(hello_ec.get()));
            const hello::Bytes cred_id{0x51, 0x52, 0x53, 0x54};
            const hello::Bytes user_handle{0x61, 0x62, 0x63, 0x64};

            const auto sign_hello_w = [&](const hello::Digest& w) {
                hello::Digest rp_hash{};
                unsigned int md_len = 0;
                EVP_Digest(hello::default_rp_id.data(), hello::default_rp_id.size(),
                           rp_hash.data(), &md_len, EVP_sha256(), nullptr);
                hello::Bytes ad(37, 0);
                std::ranges::copy(rp_hash, ad.begin());
                ad[32] = hello::assertion_flags;
                const std::string cd = hello::build_client_data_json(
                    hello::Ceremony::get, w, hello::default_origin);
                hello::Digest ch{};
                EVP_Digest(cd.data(), cd.size(), ch.data(), &md_len, EVP_sha256(), nullptr);
                std::array<std::uint8_t, 69> msg{};
                std::ranges::copy(ad, msg.begin());
                std::ranges::copy(ch, msg.begin() + 37);
                OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
                EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, hello_ec.get());
                std::size_t slen = 0;
                EVP_DigestSign(ctx.get(), nullptr, &slen, msg.data(), msg.size());
                hello::Bytes sig(slen);
                EVP_DigestSign(ctx.get(), sig.data(), &slen, msg.data(), msg.size());
                sig.resize(slen);
                return std::pair{std::move(ad), std::move(sig)};
            };
            const auto build_reg_ad = [&](std::span<const std::uint8_t> cid) {
                hello::Digest rp_hash{};
                unsigned int md_len = 0;
                EVP_Digest(hello::default_rp_id.data(), hello::default_rp_id.size(),
                           rp_hash.data(), &md_len, EVP_sha256(), nullptr);
                hello::Bytes ad;
                ad.insert(ad.end(), rp_hash.begin(), rp_hash.end());
                ad.push_back(hello::registration_flags);
                ad.insert(ad.end(), {0, 0, 0, 1});
                ad.insert(ad.end(), 16, 0);
                ad.push_back(static_cast<std::uint8_t>((cid.size() >> 8U) & 0xffU));
                ad.push_back(static_cast<std::uint8_t>(cid.size() & 0xffU));
                ad.insert(ad.end(), cid.begin(), cid.end());
                constexpr std::array<std::uint8_t, 10> prefix{
                    0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
                constexpr std::array<std::uint8_t, 3> infix{0x22, 0x58, 0x20};
                ad.insert(ad.end(), prefix.begin(), prefix.end());
                ad.insert(ad.end(), hello_pub.begin() + 1, hello_pub.begin() + 33);
                ad.insert(ad.end(), infix.begin(), infix.end());
                ad.insert(ad.end(), hello_pub.begin() + 33, hello_pub.begin() + 65);
                return ad;
            };

            for (const int reader_case : {0, 1, 2}) {
                pyloros::ProxyRuntime rt_no_reader;
                rt_no_reader.override_listen_port = static_cast<std::uint16_t>(0);
                if (reader_case == 0) {
                    rt_no_reader.list_readers = [] { return std::vector<std::string>{}; };
                } else if (reader_case == 1) {
                    rt_no_reader.list_readers = []() -> std::vector<std::string> {
                        throw std::runtime_error("SCARD_E_NO_SERVICE");
                    };
                } else {
                    rt_no_reader.list_readers = [] { return std::vector<std::string>{kReaderA, kReaderB}; };
                }
                rt_no_reader.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                                   rt::ApprovalController& approval,
                                                   pyloros::ProxyConsole&) {
                    check(!approval.has_card_reader(), "Expected readerless ApprovalController (V6)");
                    // V4: Console view returns 426 for Protocol 5 and logs [protocol v5, method hello]!
                    hp::HelloClientEndpoint hep;
                    hep.connect_host = "127.0.0.1";
                    hep.port = server.bound_port();
                    hep.server_dns_name = "reader.home.internal";
                    hep.host_header = "reader.home.internal:8443";
                    hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    hep.operation = op::PamOperation{"sudo", "alice", "alice", "/dev/pts/1"};
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    const auto hres = hp::request_remote_hello_auth(hep, att);
                    check(!hres.verified && !hres.reserved && hres.http_status == 426,
                          "V4: console mode must return 426 on Protocol 5");
                };
                const auto res = run_with_runtime({"--config", conf_hello}, std::move(rt_no_reader));
                check(res.status == 0
                          && res.out.find("without a card reader") != std::string::npos
                          && res.out.find("[protocol v5, method hello]") != std::string::npos,
                      "Readerless console startup / v5 rejection log mismatch");
            }

            // In-memory bidirectional byte pipe helper simulating Pyloros.Tray <-> serve-proxy!
            struct InMemoryDuplexPipe {
                struct Half {
                    std::mutex mu;
                    std::condition_variable cv;
                    std::deque<std::uint8_t> bytes;
                    bool closed{false};

                    void write(std::span<const std::uint8_t> src)
                    {
                        std::scoped_lock lock(mu);
                        if (closed) {
                            throw std::runtime_error("pipe closed");
                        }
                        bytes.insert(bytes.end(), src.begin(), src.end());
                        cv.notify_all();
                    }

                    std::size_t read(std::uint8_t* dst, std::size_t max_bytes)
                    {
                        std::unique_lock lock(mu);
                        cv.wait(lock, [&] { return !bytes.empty() || closed; });
                        if (bytes.empty()) {
                            return 0;
                        }
                        const std::size_t n = (std::min)(max_bytes, bytes.size());
                        for (std::size_t i = 0; i < n; ++i) {
                            dst[i] = bytes.front();
                            bytes.pop_front();
                        }
                        return n;
                    }

                    std::size_t read_timed(std::uint8_t* dst, std::size_t max_bytes)
                    {
                        std::unique_lock lock(mu);
                        if (!cv.wait_for(lock, 5s, [&] { return !bytes.empty() || closed; })) {
                            throw std::runtime_error("Timed out waiting on proxy_to_tray.read_timed");
                        }
                        if (bytes.empty()) {
                            return 0;
                        }
                        const std::size_t n = (std::min)(max_bytes, bytes.size());
                        for (std::size_t i = 0; i < n; ++i) {
                            dst[i] = bytes.front();
                            bytes.pop_front();
                        }
                        return n;
                    }

                    void close() noexcept
                    {
                        std::scoped_lock lock(mu);
                        closed = true;
                        cv.notify_all();
                    }
                };

                Half tray_to_proxy;
                Half proxy_to_tray;

                pyloros::HelloPipeEndpoints proxy_endpoints()
                {
                    return {
                        [this](std::uint8_t* d, std::size_t n) { return tray_to_proxy.read(d, n); },
                        [this](std::span<const std::uint8_t> s) { proxy_to_tray.write(s); },
                        [this]() {
                            tray_to_proxy.close();
                            proxy_to_tray.close();
                        },
                    };
                }

                void tray_send(const hello::PipeFrame& f)
                {
                    const auto raw = hello::encode_pipe_frame(f);
                    tray_to_proxy.write(raw);
                }

                std::optional<hello::PipeFrame> tray_recv()
                {
                    std::array<std::uint8_t, 4> hdr{};
                    std::size_t got = 0;
                    while (got < 4) {
                        const auto n = proxy_to_tray.read_timed(hdr.data() + got, 4 - got);
                        if (n == 0) {
                            return std::nullopt;
                        }
                        got += n;
                    }
                    const std::uint32_t len = static_cast<std::uint32_t>(hdr[0])
                        | (static_cast<std::uint32_t>(hdr[1]) << 8U)
                        | (static_cast<std::uint32_t>(hdr[2]) << 16U)
                        | (static_cast<std::uint32_t>(hdr[3]) << 24U);
                    std::vector<std::uint8_t> body(len);
                    std::size_t bgot = 0;
                    while (bgot < len) {
                        const auto n = proxy_to_tray.read_timed(body.data() + bgot, len - bgot);
                        if (n == 0) {
                            return std::nullopt;
                        }
                        bgot += n;
                    }
                    return hello::decode_pipe_frame_body(body);
                }
            };

            // Thread-safe JSONL output sink (TSan-clean across LineWriter and test threads).
            class ThreadSafeLineStream : private std::streambuf, public std::ostream {
            public:
                ThreadSafeLineStream() : std::ostream(this) {}

                std::string next_line()
                {
                    std::unique_lock lock(mu_);
                    const auto ok = cv_.wait_for(lock, 5s, [&] {
                        return buf_.find('\n', cursor_) != std::string::npos;
                    });
                    if (!ok) {
                        throw std::runtime_error("Timed out waiting for JSONL line; buffer so far: "
                                                 + buf_.substr(cursor_));
                    }
                    const auto nl = buf_.find('\n', cursor_);
                    std::string line = buf_.substr(cursor_, nl - cursor_);
                    cursor_ = nl + 1;
                    return line;
                }

            protected:
                int overflow(int ch) override
                {
                    if (ch != std::char_traits<char>::eof()) {
                        std::scoped_lock lock(mu_);
                        buf_.push_back(static_cast<char>(ch));
                        if (ch == '\n') {
                            cv_.notify_all();
                        }
                    }
                    return ch;
                }

                std::streamsize xsputn(const char* s, std::streamsize count) override
                {
                    if (count > 0) {
                        std::scoped_lock lock(mu_);
                        buf_.append(s, static_cast<std::size_t>(count));
                        cv_.notify_all();
                    }
                    return count;
                }

            private:
                std::mutex mu_;
                std::condition_variable cv_;
                std::string buf_;
                std::size_t cursor_{0};
            };

            // Full live JSONL v4 + HelloPipeBroker orchestration test (V1, V6, U2, U4, U6, U7, L2, R1-R4, E1)!
            {
                auto duplex = std::make_shared<InMemoryDuplexPipe>();
                auto stdin_sync = std::make_shared<StreamSync>();
                ThreadSafeLineStream jsonl_out;
                ThreadSafeLineStream jsonl_err;

                std::atomic<int> card_sessions{0};
                const auto piv_key = generate_p256_key();
                const auto piv_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(piv_key.get()));
                const std::vector<EnrolledKey> card_keys{EnrolledKey{Kind::piv_p256, piv_pub}};

                pyloros::ProxyRuntime rt_v4;
                rt_v4.override_listen_port = static_cast<std::uint16_t>(0);
                // 1 reader attached with a card sitting on it (for U6 & V1!):
                rt_v4.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                rt_v4.pilot_deps.watch_status =
                    [](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
                        int step = 0;
                        observe([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
                            ++step;
                            return {step <= 2 ? pyloros::ReaderCardState::empty
                                              : pyloros::ReaderCardState::present_usable,
                                    false};
                        });
                    };
                rt_v4.pilot_deps.with_card_session =
                    [&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
                        ++card_sessions;
                        use([&](std::span<const std::uint8_t> cmd) { return piv_reply(piv_key.get(), cmd); });
                    };
                rt_v4.command_in = std::make_shared<SyncInputStream>(stdin_sync);
                rt_v4.hello_pipe = duplex->proxy_endpoints();

                std::atomic<std::uint16_t> live_port{0};
                std::thread proxy_thread([&] {
                    const std::array<std::string_view, 6> args{
                        "--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4"};
                    const int st = pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_v4));
                    check(st == 0, "serve-proxy JSONL v4 exited non-zero");
                });
                struct ProxyJoinGuard {
                    std::shared_ptr<StreamSync> sync;
                    std::shared_ptr<InMemoryDuplexPipe> pipe;
                    std::thread& thread;
                    ~ProxyJoinGuard() noexcept
                    {
                        try {
                            push_stream_text(sync, "{\"type\":\"shutdown\"}\n");
                            close_stream(sync);
                            pipe->tray_to_proxy.close();
                            pipe->proxy_to_tray.close();
                        } catch (...) {
                        }
                        if (thread.joinable()) {
                            thread.join();
                        }
                    }
                } join_guard{stdin_sync, duplex, proxy_thread};

                const auto next_jsonl_line = [&]() { return jsonl_out.next_line(); };

                const std::string ready_line = next_jsonl_line();
                const auto colon = ready_line.rfind(':');
                const auto quote = ready_line.find('"', colon);
                check(colon != std::string::npos && quote != std::string::npos, "Malformed ready JSONL");
                live_port.store(static_cast<std::uint16_t>(
                    std::stoi(ready_line.substr(colon + 1, quote - colon - 1))));

                const auto extract_id_and_digest = [](const std::string& line) {
                    const auto id_pos = line.find("\"id\":");
                    check(id_pos != std::string::npos, "Missing id in requested JSONL");
                    const std::uint64_t id = std::stoull(line.substr(id_pos + 5));
                    std::string digest_hex;
                    const auto dg_pos = line.find("\"op_digest\":\"");
                    if (dg_pos != std::string::npos) {
                        digest_hex = line.substr(dg_pos + 13, 64);
                    }
                    return std::pair{id, digest_hex};
                };
                const auto hex_to_digest = [](std::string_view h) {
                    const auto fp = rr::parse_fingerprint_hex(h);
                    hello::Digest d{};
                    std::ranges::copy(fp, d.begin());
                    return d;
                };

                const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/3"};

                // (A) V1: Card Protocol 4 request under --jsonl-events 4 produces exact v3-style JSONL
                //     (NO "method" or "purpose" fields) and succeeds!
                {
                    rt::ClientEndpoint cep;
                    cep.connect_host = "127.0.0.1";
                    cep.port = live_port.load();
                    cep.server_dns_name = "reader.home.internal";
                    cep.host_header = "reader.home.internal:8443";
                    cep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    cep.operation = pam_op;
                    cep.allowed_token_kinds = rr::token_kind_mask_piv_p256;
                    rr::PendingAttempt card_att("reader.home.internal", "alice", card_keys,
                                                pyloros::piv::generate_challenge(), 5s);
                    std::future<rr::ExchangeResult> fut = std::async(std::launch::async, [&] {
                        return rt::request_remote_proof(cep, card_att);
                    });
                    const std::string req_line = next_jsonl_line();
                    check(req_line.find("\"protocol\":4") != std::string::npos
                              && req_line.find("\"method\"") == std::string::npos
                              && req_line.find("\"purpose\"") == std::string::npos,
                          "V1: card requested JSONL under v=4 must not add method/purpose fields");
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    const auto cres = fut.get();
                    const std::string app_line = next_jsonl_line();
                    check(cres.verified && cres.http_status == 200
                              && app_line.find("\"type\":\"approved\"") != std::string::npos,
                          "V1: card login under --jsonl-events 4 failed");
                }

                // (B) Hello Auth happy path + U6 (card_sessions does NOT increment during Hello!):
                const int cards_before_hello = card_sessions.load();
                hp::HelloClientEndpoint hep;
                hep.connect_host = "127.0.0.1";
                hep.port = live_port.load();
                hep.server_dns_name = "reader.home.internal";
                hep.host_header = "reader.home.internal:8443";
                hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                hep.operation = pam_op;
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    check(req_line.find("\"protocol\":5,\"method\":\"hello\",\"purpose\":\"auth\"")
                              != std::string::npos,
                          "Hello auth requested JSONL missing method/purpose");
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto get_frame = duplex->tray_recv();
                    check(get_frame.has_value() && get_frame->request_id == id, "Missing PipeGetAssertion");
                    const auto& get_req = std::get<hello::PipeGetAssertion>(get_frame->payload);
                    const auto [ad, sig] = sign_hello_w(get_req.challenge_w);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::ok, cred_id, {}, ad, sig},
                    });
                    const auto hres = fut.get();
                    const std::string app_line = next_jsonl_line();
                    check(hres.verified && hres.http_status == 200
                              && app_line.find("\"type\":\"approved\"") != std::string::npos
                              && card_sessions.load() == cards_before_hello,
                          "Hello auth happy path or U6 card isolation failed");
                }

                // (C) U7: JSONL displayed digest mismatch -> 403, ZERO pipe challenge frames sent!
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, _] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + std::string(64, '0') + "\"}\n");
                    const auto hres = fut.get();
                    const std::string rej_line = next_jsonl_line();
                    check(!hres.verified && hres.http_status == 403
                              && rej_line.find("\"type\":\"rejected\"") != std::string::npos,
                          "U7: mismatched displayed op_digest must reject with 403");
                    std::this_thread::sleep_for(2100ms);
                }

                // (D1) U2: JSONL reject before Approve click -> 403 + JSONL rejected, NO challenge sent on pipe!
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n"
                                     "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    const auto hres = fut.get();
                    const std::string rej_line = next_jsonl_line();
                    check(!hres.verified && hres.http_status == 403
                              && rej_line.find("\"type\":\"rejected\"") != std::string::npos,
                          "U2: operator reject before Approve must return 403");
                    // Drain any optional PipeCancel if callback raced before reject, ensuring clean pipe state:
                    {
                        std::scoped_lock lock(duplex->proxy_to_tray.mu);
                        duplex->proxy_to_tray.bytes.clear();
                    }
                    std::this_thread::sleep_for(2100ms);
                }

                // (D2) U4: Reject while Windows Hello prompt is open (after PipeGetAssertion) -> PipeCancel(rejected) + 403!
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto get_frame = duplex->tray_recv();
                    check(get_frame.has_value()
                              && std::holds_alternative<hello::PipeGetAssertion>(get_frame->payload),
                          "Expected PipeGetAssertion before prompt cancel");
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    const auto cancel_frame = duplex->tray_recv();
                    check(cancel_frame.has_value()
                              && std::get<hello::PipeCancel>(cancel_frame->payload).reason
                                     == hello::PipeCancelReason::rejected,
                          "U4: reject while prompt open must emit PipeCancel(rejected)");
                    const auto hres = fut.get();
                    const std::string rej_line = next_jsonl_line();
                    check(!hres.verified && hres.http_status == 403
                              && rej_line.find("\"type\":\"rejected\"") != std::string::npos,
                          "U4: reject while prompt open must return 403");
                    std::this_thread::sleep_for(2100ms);
                }

                // (E) PipeApprove with wrong op_digest -> PipeCancel(protocol_error) + 403!
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    hello::Digest wrong_d{};
                    wrong_d.fill(0xee);
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{wrong_d}});
                    const auto cancel_frame = duplex->tray_recv();
                    check(cancel_frame.has_value()
                              && std::get<hello::PipeCancel>(cancel_frame->payload).reason
                                     == hello::PipeCancelReason::rejected,
                          "Mismatched PipeApprove digest must emit PipeCancel(rejected)");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Mismatched PipeApprove digest must return 403");
                    std::this_thread::sleep_for(2100ms);
                }

                // (F) All non-OK PipeResultStatus mappings (user_cancelled/session_locked->403, timeout->504,
                //     no_credential_or_unsupported->503, error->502) + unexpected pipe frame types!
                for (const auto& [pipe_status, expected_http, expected_ev] :
                     std::vector<std::tuple<hello::PipeResultStatus, int, const char*>>{
                         {hello::PipeResultStatus::user_cancelled, 403, "\"rejected\""},
                         {hello::PipeResultStatus::session_locked, 403, "\"rejected\""},
                         {hello::PipeResultStatus::timeout, 504, "\"expired\""},
                         {hello::PipeResultStatus::no_credential_or_unsupported, 503, "\"failed\""},
                         {hello::PipeResultStatus::error, 502, "\"failed\""},
                     }) {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeGetAssertion");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{pipe_status, {}, {}, {}, {}},
                    });
                    const auto hres = fut.get();
                    const std::string term_line = next_jsonl_line();
                    check(!hres.verified && hres.http_status == expected_http
                              && term_line.find(expected_ev) != std::string::npos,
                          "PipeResultStatus HTTP/JSONL mapping mismatch");
                    std::this_thread::sleep_for(2100ms);
                }

                // (F2) Protocol error frame sequences (non-Approve first frame -> 403; wrong result frame -> 502)
                //      + client TCP disconnect while Hello prompt is open -> PipeCancel(client_disconnected)!
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on unexpected pre-Approve frame");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Unexpected pre-Approve frame must reject with 403");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeGetAssertion");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::user_cancelled, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on wrong result frame type");
                    check(fut.get().http_status == 502 && next_jsonl_line().find("protocol error") != std::string::npos,
                          "PipeCredentialResult during auth must return 502 protocol error");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    // Raw mTLS client disconnects after 102 + PipeGetAssertion -> PipeCancel(client_disconnected)!
                    const auto formatted_auth = hp::format_hello_auth_request(
                        "reader.home.internal:8443", pyloros::piv::generate_challenge(), pam_op, cred_id);
                    const rr::TlsCredentials raw_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    std::optional<rt::detail::ProxyConnection> raw_conn;
                    raw_conn.emplace(
                        raw_creds, "127.0.0.1", live_port.load(), std::chrono::steady_clock::now() + 5s);
                    raw_conn->handshake("reader.home.internal");
                    rt::detail::write_tls_message(raw_conn->session(), formatted_auth.bytes);
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeGetAssertion before client disconnect");
                    raw_conn.reset();
                    const auto cancel_frame = duplex->tray_recv();
                    const std::string fail_line = next_jsonl_line();
                    check(cancel_frame.has_value()
                              && std::get<hello::PipeCancel>(cancel_frame->payload).reason
                                     == hello::PipeCancelReason::client_disconnected
                              && fail_line.find("client disconnected") != std::string::npos,
                          "U4: client TCP disconnect must emit PipeCancel(client_disconnected) + JSONL failed");
                    std::this_thread::sleep_for(2100ms);
                }

                // (G) Full 2-step Enrollment over serve-proxy (R1-R4, E1) + Step 1 client abort (E4)!
                hp::HelloEnrollEndpoint eep;
                eep.connect_host = "127.0.0.1";
                eep.port = live_port.load();
                eep.server_dns_name = "reader.home.internal";
                eep.host_header = "reader.home.internal:8443";
                eep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                eep.account = "alice";
                eep.user_handle = user_handle;
                eep.registration_nonce = pyloros::piv::generate_challenge();
                eep.confirmation_nonce = pyloros::piv::generate_challenge();
                eep.timeout = 5s;
                {
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_enrollment(eep);
                    });
                    const std::string req_line = next_jsonl_line();
                    check(req_line.find("\"protocol\":5,\"method\":\"hello\",\"purpose\":\"enroll\"")
                              != std::string::npos
                              && req_line.find("\"op\":{\"kind\":\"enroll\",\"account\":\"alice\"}")
                                     != std::string::npos,
                          "Hello enroll requested JSONL mismatch");
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});

                    // Step 1: MakeCredential
                    const auto make_frame = duplex->tray_recv();
                    check(make_frame.has_value()
                              && std::holds_alternative<hello::PipeMakeCredential>(make_frame->payload),
                          "Expected PipeMakeCredential");
                    const auto reg_ad = build_reg_ad(cred_id);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, reg_ad},
                    });

                    // Step 2: GetAssertion possession check on same request_id!
                    const auto pos_frame = duplex->tray_recv();
                    check(pos_frame.has_value() && pos_frame->request_id == id
                              && std::holds_alternative<hello::PipeGetAssertion>(pos_frame->payload),
                          "Expected Step 2 PipeGetAssertion");
                    const auto& pos_req = std::get<hello::PipeGetAssertion>(pos_frame->payload);
                    const auto [ad2, sig2] = sign_hello_w(pos_req.challenge_w);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::ok, cred_id, user_handle, ad2, sig2},
                    });

                    const auto eres = fut.get();
                    const std::string app_line = next_jsonl_line();
                    check(eres.completed && eres.http_status == 200
                              && eres.credential_id == cred_id
                              && eres.public_key == hello_pub
                              && app_line.find("\"type\":\"approved\"") != std::string::npos,
                          "Full 2-step Hello enrollment over serve-proxy failed");
                }

                // Step 1 client precheck abort (E4) -> proxy sends PipeCancel(disconnected) and emits JSONL failed
                // (never approved!) so Tray deletes the orphan credential!
                {
                    hp::HelloEnrollEndpoint abort_ep = eep;
                    abort_ep.registration_nonce = pyloros::piv::generate_challenge();
                    abort_ep.confirmation_nonce = pyloros::piv::generate_challenge();
                    abort_ep.on_registered_precheck = [](const hello::VerifiedRegistration&) {
                        throw std::runtime_error("duplicate cred");
                    };
                    auto fut = std::async(std::launch::async, [&] {
                        expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(abort_ep)); },
                                      "duplicate cred", "Expected precheck throw");
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeMakeCredential");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, build_reg_ad(cred_id)},
                    });
                    fut.get();
                    const auto cancel_frame = duplex->tray_recv();
                    const std::string fail_line = next_jsonl_line();
                    check(cancel_frame.has_value()
                              && std::holds_alternative<hello::PipeCancel>(cancel_frame->payload)
                              && fail_line.find("\"type\":\"failed\"") != std::string::npos,
                          "Client abort after Step 1 must emit PipeCancel + JSONL failed for orphan cleanup");
                    std::this_thread::sleep_for(2100ms);
                }

                // (G2) Enrollment negative cases:
                //   1) Reject while Step 1 MakeCredential prompt is open -> PipeCancel(rejected) + 403
                //   2) Wrong pipe frame on Step 1 -> PipeCancel(rejected) + 502
                //   3) Step 1 user_cancelled -> 403
                //   4) Step 1 malformed authenticator_data -> catch(...) -> PipeCancel(rejected) + 502
                //   5) Step 2 raw mTLS confirm with wrong credential_id -> PipeCancel(client_disconnected) + 400
                //   6) Step 2 PipeAssertionResult with user_cancelled (403) and mismatched credential_id (502)
                auto start_enroll_to_make_cred = [&]() {
                    hp::HelloEnrollEndpoint ep_case = eep;
                    ep_case.registration_nonce = pyloros::piv::generate_challenge();
                    ep_case.confirmation_nonce = pyloros::piv::generate_challenge();
                    auto fut = std::async(std::launch::async, [ep_case] {
                        return hp::request_remote_hello_enrollment(ep_case);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeMakeCredential");
                    return std::pair{std::move(fut), id};
                };
                {
                    auto [fut, id] = start_enroll_to_make_cred();
                    push_stream_text(stdin_sync, "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on Step 1 reject");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Step 1 reject must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    auto [fut, id] = start_enroll_to_make_cred();
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on Step 1 wrong frame");
                    check(fut.get().http_status == 502 && next_jsonl_line().find("protocol error") != std::string::npos,
                          "Step 1 wrong frame must return 502");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    auto [fut, id] = start_enroll_to_make_cred();
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::user_cancelled, {}, {}},
                    });
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Step 1 user_cancelled must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    // Valid-size registration auth_data with corrupted RP ID hash passes pipe framing and
                    // throws in parse_registration_authenticator_data -> execute_hello_ceremony catch(...)!
                    auto [fut, id] = start_enroll_to_make_cred();
                    hello::Bytes bad_ad = build_reg_ad(cred_id);
                    bad_ad[0] ^= 0xff;
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, bad_ad},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel from catch(...)");
                    check(fut.get().http_status == 502
                              && next_jsonl_line().find("Windows Hello exchange failed") != std::string::npos,
                          "Malformed Step 1 authenticator_data must fail closed with 502");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    // Raw mTLS Step 2 confirm sending a DIFFERENT credential_id than Step 1 registered -> 400!
                    const auto n1 = pyloros::piv::generate_challenge();
                    auto n2 = n1;
                    n2[0] ^= 0x55;
                    const auto step1_raw = hp::format_hello_enroll_request(
                        "reader.home.internal:8443", n1, "alice", user_handle);
                    const auto wrong_step2_raw = hp::format_hello_confirm_request(
                        "reader.home.internal:8443", n2, "alice", hello::Bytes{0xfe, 0xed});
                    const rr::TlsCredentials raw_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    std::optional<rt::detail::ProxyConnection> raw_conn;
                    raw_conn.emplace(
                        raw_creds, "127.0.0.1", live_port.load(), std::chrono::steady_clock::now() + 5s);
                    raw_conn->handshake("reader.home.internal");
                    rt::detail::write_tls_message(raw_conn->session(), step1_raw.bytes);
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeMakeCredential");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, build_reg_ad(cred_id)},
                    });
                    rt::detail::TlsHttpStream raw_stream(raw_conn->session());
                    // Read 102 Processing + 200 registered:
                    const auto r102 = rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context());
                    check(rt::detail::extract_http_status_code(r102) == 102, "Expected 102");
                    const auto r200 = rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context());
                    check(rt::detail::extract_http_status_code(r200) == 200, "Expected 200 registered");
                    rt::detail::write_tls_message(raw_conn->session(), wrong_step2_raw.bytes);
                    const auto r400 = rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context());
                    check(rt::detail::extract_http_status_code(r400) == 400,
                          "Mismatched Step 2 confirm credential_id must return 400");
                    check(duplex->tray_recv().has_value()
                              && next_jsonl_line().find("enrollment confirmation failed") != std::string::npos,
                          "Expected PipeCancel + JSONL failed on mismatched Step 2 confirm credential_id");
                    raw_conn.reset();
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    // Step 2 PipeAssertionResult non-OK (user_cancelled -> 403) and mismatched credential_id (-> 502):
                    auto [fut1, id1] = start_enroll_to_make_cred();
                    duplex->tray_send(hello::PipeFrame{
                        id1,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, build_reg_ad(cred_id)},
                    });
                    check(duplex->tray_recv().has_value(), "Expected Step 2 PipeGetAssertion");
                    duplex->tray_send(hello::PipeFrame{
                        id1,
                        hello::PipeAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}},
                    });
                    check(fut1.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Step 2 user_cancelled must return 403");
                    std::this_thread::sleep_for(2100ms);

                    auto [fut2, id2] = start_enroll_to_make_cred();
                    duplex->tray_send(hello::PipeFrame{
                        id2,
                        hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, build_reg_ad(cred_id)},
                    });
                    const auto pos_frame = duplex->tray_recv();
                    check(pos_frame.has_value(), "Expected Step 2 PipeGetAssertion");
                    const auto& pos_req = std::get<hello::PipeGetAssertion>(pos_frame->payload);
                    const auto [ad2, sig2] = sign_hello_w(pos_req.challenge_w);
                    duplex->tray_send(hello::PipeFrame{
                        id2,
                        hello::PipeAssertionResult{
                            hello::PipeResultStatus::ok, hello::Bytes{0x12, 0x34}, user_handle, ad2, sig2},
                    });
                    check(fut2.get().http_status == 502
                              && next_jsonl_line().find("credential mismatch") != std::string::npos,
                          "Step 2 mismatched PipeAssertionResult credential_id must return 502");
                    std::this_thread::sleep_for(2100ms);
                }

                // (H) L3: Outbound pipe broken during prompt cancel (try_send_pipe_cancel catch(...))
                //     followed by Tray input pipe EOF mid-request ending fail-closed with 502!
                {
                    hp::HelloPendingAttempt att_broken_out(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut_out = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att_broken_out);
                    });
                    const std::string req_out = next_jsonl_line();
                    const auto [id_out, dg_out] = extract_id_and_digest(req_out);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id_out)
                                         + ",\"op_digest\":\"" + dg_out + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id_out, hello::PipeApprove{hex_to_digest(dg_out)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeGetAssertion before closing proxy_to_tray");
                    duplex->proxy_to_tray.close();
                    push_stream_text(stdin_sync, "{\"type\":\"reject\",\"id\":" + std::to_string(id_out) + "}\n");
                    check(fut_out.get().http_status == 403
                              && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "Reject when outbound pipe is already closed must still return 403");
                    std::this_thread::sleep_for(2100ms);

                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_to_proxy.close();
                    const auto hres = fut.get();
                    const std::string fail_line = next_jsonl_line();
                    check(!hres.verified && hres.http_status == 502
                              && fail_line.find("Windows Hello channel closed") != std::string::npos,
                          "L3: pipe EOF mid-request must return 502 and report closed channel");
                }

                push_stream_text(stdin_sync, "{\"type\":\"shutdown\"}\n");
                close_stream(stdin_sync);
                proxy_thread.join();
            }

            // (I) U4: Short request_timeout_ms expiry while waiting for Hello prompt sends PipeCancel(deadline) + 504
            //     AND exercises real OS pipe descriptors/handles (--hello-in-fd/--hello-out-fd on POSIX,
            //     --hello-in-handle/--hello-out-handle on Windows)!
#ifdef _WIN32
            {
                HANDLE in_r = INVALID_HANDLE_VALUE;
                HANDLE in_w = INVALID_HANDLE_VALUE;
                HANDLE out_r = INVALID_HANDLE_VALUE;
                HANDLE out_w = INVALID_HANDLE_VALUE;
                check(::CreatePipe(&in_r, &in_w, nullptr, 0) != 0
                          && ::CreatePipe(&out_r, &out_w, nullptr, 0) != 0,
                      "CreatePipe failed");
                auto stdin_sync = std::make_shared<StreamSync>();
                ThreadSafeLineStream jsonl_out;
                ThreadSafeLineStream jsonl_err;

                pyloros::ProxyRuntime rt_win;
                rt_win.override_listen_port = static_cast<std::uint16_t>(0);
                rt_win.list_readers = [] { return std::vector<std::string>{}; };
                rt_win.command_in = std::make_shared<SyncInputStream>(stdin_sync);

                const std::string in_h_str = std::to_string(reinterpret_cast<std::uintptr_t>(in_r));
                const std::string out_h_str = std::to_string(reinterpret_cast<std::uintptr_t>(out_w));
                std::thread proxy_thread([&] {
                    const std::array<std::string_view, 10> args{
                        "--config", conf_hello_short, "--approval-mode", "jsonl", "--jsonl-events", "4",
                        "--hello-in-handle", in_h_str, "--hello-out-handle", out_h_str};
                    check(pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_win)) == 0,
                          "serve-proxy with --hello-in-handle/--hello-out-handle failed");
                });
                struct WinJoinGuard {
                    std::shared_ptr<StreamSync> sync;
                    HANDLE& writer_h;
                    HANDLE& reader_h;
                    std::thread& thread;
                    ~WinJoinGuard() noexcept
                    {
                        try {
                            if (writer_h != INVALID_HANDLE_VALUE) {
                                ::CloseHandle(writer_h);
                                writer_h = INVALID_HANDLE_VALUE;
                            }
                            push_stream_text(sync, "{\"type\":\"shutdown\"}\n");
                            close_stream(sync);
                        } catch (...) {
                        }
                        if (thread.joinable()) {
                            thread.join();
                        }
                        if (reader_h != INVALID_HANDLE_VALUE) {
                            ::CloseHandle(reader_h);
                            reader_h = INVALID_HANDLE_VALUE;
                        }
                    }
                } win_guard{stdin_sync, in_w, out_r, proxy_thread};

                const std::string ready_line = jsonl_out.next_line();
                const auto colon = ready_line.rfind(':');
                const auto quote = ready_line.find('"', colon);
                const auto port = static_cast<std::uint16_t>(
                    std::stoi(ready_line.substr(colon + 1, quote - colon - 1)));

                hp::HelloClientEndpoint hep;
                hep.connect_host = "127.0.0.1";
                hep.port = port;
                hep.server_dns_name = "reader.home.internal";
                hep.host_header = "reader.home.internal:8443";
                hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                hep.operation = op::PamOperation{"sudo", "alice", "alice", "/dev/pts/1"};
                hp::HelloPendingAttempt att(
                    "reader.home.internal", "alice", 1, srv_spki,
                    std::string(hello::default_rp_id), std::string(hello::default_origin),
                    cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                auto fut = std::async(std::launch::async, [&] {
                    return hp::request_remote_hello_auth(hep, att);
                });
                const std::string req_line = jsonl_out.next_line();
                const std::uint64_t id = std::stoull(req_line.substr(req_line.find("\"id\":") + 5));
                const std::string dg = req_line.substr(req_line.find("\"op_digest\":\"") + 13, 64);
                push_stream_text(stdin_sync,
                                 "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                     + ",\"op_digest\":\"" + dg + "\"}\n");
                const auto hres = fut.get();
                const std::string exp_line = jsonl_out.next_line();
                std::array<std::uint8_t, 15> cancel_raw{};
                DWORD rd = 0;
                check(::ReadFile(out_r, cancel_raw.data(), 15, &rd, nullptr) != 0 && rd == 15,
                      "Expected 15-byte PipeCancel(deadline) frame on --hello-out-handle");
                const auto cancel_parsed = hello::decode_pipe_frame(cancel_raw);
                check(!hres.verified && hres.http_status == 504
                          && exp_line.find("\"type\":\"expired\"") != std::string::npos
                          && std::get<hello::PipeCancel>(cancel_parsed.payload).reason
                                 == hello::PipeCancelReason::deadline_expired,
                      "U4: deadline expiry on --hello-out-handle must emit PipeCancel(deadline_expired) + 504");
            }
#else
            {
                int in_pipe[2]{-1, -1};
                int out_pipe[2]{-1, -1};
                check(::pipe(in_pipe) == 0 && ::pipe(out_pipe) == 0, "pipe() failed");
                auto stdin_sync = std::make_shared<StreamSync>();
                ThreadSafeLineStream jsonl_out;
                ThreadSafeLineStream jsonl_err;

                pyloros::ProxyRuntime rt_fd;
                rt_fd.override_listen_port = static_cast<std::uint16_t>(0);
                rt_fd.list_readers = [] { return std::vector<std::string>{}; };
                rt_fd.command_in = std::make_shared<SyncInputStream>(stdin_sync);

                const std::string in_fd_str = std::to_string(in_pipe[0]);
                const std::string out_fd_str = std::to_string(out_pipe[1]);
                std::thread proxy_thread([&] {
                    const std::array<std::string_view, 10> args{
                        "--config", conf_hello_short, "--approval-mode", "jsonl", "--jsonl-events", "4",
                        "--hello-in-fd", in_fd_str, "--hello-out-fd", out_fd_str};
                    check(pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_fd)) == 0,
                          "serve-proxy with --hello-in-fd/--hello-out-fd failed");
                });
                struct FdJoinGuard {
                    std::shared_ptr<StreamSync> sync;
                    int& writer_fd;
                    int& reader_fd;
                    std::thread& thread;
                    ~FdJoinGuard() noexcept
                    {
                        try {
                            if (writer_fd >= 0) {
                                ::close(writer_fd);
                                writer_fd = -1;
                            }
                            push_stream_text(sync, "{\"type\":\"shutdown\"}\n");
                            close_stream(sync);
                        } catch (...) {
                        }
                        if (thread.joinable()) {
                            thread.join();
                        }
                        if (reader_fd >= 0) {
                            ::close(reader_fd);
                            reader_fd = -1;
                        }
                    }
                } fd_guard{stdin_sync, in_pipe[1], out_pipe[0], proxy_thread};

                const auto next_line = [&]() { return jsonl_out.next_line(); };
                const std::string ready_line = next_line();
                const auto colon = ready_line.rfind(':');
                const auto quote = ready_line.find('"', colon);
                const auto port = static_cast<std::uint16_t>(
                    std::stoi(ready_line.substr(colon + 1, quote - colon - 1)));

                hp::HelloClientEndpoint hep;
                hep.connect_host = "127.0.0.1";
                hep.port = port;
                hep.server_dns_name = "reader.home.internal";
                hep.host_header = "reader.home.internal:8443";
                hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                hep.operation = op::PamOperation{"sudo", "alice", "alice", "/dev/pts/1"};
                hp::HelloPendingAttempt att(
                    "reader.home.internal", "alice", 1, srv_spki,
                    std::string(hello::default_rp_id), std::string(hello::default_origin),
                    cred_id, user_handle, hello_pub, pyloros::piv::generate_challenge(), 5s);
                auto fut = std::async(std::launch::async, [&] {
                    return hp::request_remote_hello_auth(hep, att);
                });
                const std::string req_line = next_line();
                const auto id_pos = req_line.find("\"id\":");
                const std::uint64_t id = std::stoull(req_line.substr(id_pos + 5));
                const std::string dg = req_line.substr(req_line.find("\"op_digest\":\"") + 13, 64);
                push_stream_text(stdin_sync,
                                 "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                     + ",\"op_digest\":\"" + dg + "\"}\n");
                // Do NOT send PipeApprove; let 180ms request_timeout_ms expire (U4)!
                const auto hres = fut.get();
                const std::string exp_line = next_line();
                std::array<std::uint8_t, 15> cancel_raw{};
                pollfd pfd{out_pipe[0], POLLIN, 0};
                check(::poll(&pfd, 1, 3000) > 0, "Timed out polling --hello-out-fd for PipeCancel");
                check(::read(out_pipe[0], cancel_raw.data(), cancel_raw.size()) == 15,
                      "Expected 15-byte PipeCancel(deadline) frame on --hello-out-fd");
                const auto cancel_parsed = hello::decode_pipe_frame(cancel_raw);
                check(!hres.verified && hres.http_status == 504
                          && exp_line.find("\"type\":\"expired\"") != std::string::npos
                          && std::get<hello::PipeCancel>(cancel_parsed.payload).reason
                                 == hello::PipeCancelReason::deadline_expired,
                      "U4: deadline expiry on --hello-out-fd must emit PipeCancel(deadline_expired) + 504");

                ::close(in_pipe[1]);
                in_pipe[1] = -1;
                push_stream_text(stdin_sync, "{\"type\":\"shutdown\"}\n");
                close_stream(stdin_sync);
                proxy_thread.join();
                ::close(out_pipe[0]);
                out_pipe[0] = -1;
            }
#endif

            // 9. PYL-6 step 6a (#171): require_operation = yes startup checks.
            {
                const auto conf_req_op = make_proxy_conf(
                    "proxy_require_op.conf", 8443,
                    "require_operation = yes\n"
                    "allow_unstated_operation = workstation-1\n");
                for (const auto& extra : std::vector<std::vector<std::string_view>>{
                         {"--approval-mode", "jsonl"},
                         {"--approval-mode", "jsonl", "--jsonl-events", "1"},
                         {"--approval-mode", "jsonl", "--jsonl-events", "2"},
                     }) {
                    std::vector<std::string_view> argv{"--config", conf_req_op};
                    argv.insert(argv.end(), extra.begin(), extra.end());
                    std::ostringstream dummy_out;
                    std::ostringstream dummy_err;
                    pyloros::ProxyRuntime rt_req;
                    rt_req.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                    expect_throws(
                        [&] { return pyloros::run_proxy_cli(argv, dummy_out, dummy_err, std::move(rt_req)); },
                        "requires --jsonl-events 3 or 4",
                        "require_operation = yes accepted JSONL display without operations");
                }
                {
                    const auto check_res = run_with_runtime({"--config", conf_req_op, "--check-config"}, {});
                    check(check_res.status == 0
                              && check_res.out.find("Proxy configuration OK") != std::string::npos,
                          "--check-config rejected valid require_operation = yes config");
                }
                {
                    auto stdin_sync = std::make_shared<StreamSync>();
                    ThreadSafeLineStream jsonl_out;
                    ThreadSafeLineStream jsonl_err;
                    pyloros::ProxyRuntime rt_v3;
                    rt_v3.override_listen_port = static_cast<std::uint16_t>(0);
                    rt_v3.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                    rt_v3.command_in = std::make_shared<SyncInputStream>(stdin_sync);
                    std::thread proxy_thread([&] {
                        const std::array<std::string_view, 6> args{
                            "--config", conf_req_op, "--approval-mode", "jsonl", "--jsonl-events", "3"};
                        check(pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_v3)) == 0,
                              "serve-proxy with require_operation = yes and --jsonl-events 3 failed");
                    });
                    check(jsonl_out.next_line().find("\"type\":\"ready\"") != std::string::npos,
                          "Expected ready event for require_operation = yes with --jsonl-events 3");
                    push_stream_text(stdin_sync, "{\"type\":\"shutdown\"}\n");
                    close_stream(stdin_sync);
                    proxy_thread.join();
                }
                {
                    auto stdin_sync = std::make_shared<StreamSync>();
                    ThreadSafeLineStream console_out;
                    ThreadSafeLineStream console_err;
                    pyloros::ProxyRuntime rt_con;
                    rt_con.override_listen_port = static_cast<std::uint16_t>(0);
                    rt_con.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                    rt_con.command_in = std::make_shared<SyncInputStream>(stdin_sync);
                    std::thread proxy_thread([&] {
                        const std::array<std::string_view, 4> args{
                            "--config", conf_req_op, "--approval-mode", "console"};
                        check(pyloros::run_proxy_cli(args, console_out, console_err, std::move(rt_con)) == 0,
                              "serve-proxy with require_operation = yes and console mode failed");
                    });
                    check(console_out.next_line().find("Listening on ") != std::string::npos,
                          "Expected Listening banner for require_operation = yes in console mode");
                    push_stream_text(stdin_sync, "q\n");
                    close_stream(stdin_sync);
                    proxy_thread.join();
                }
                {
                    auto stdin_sync = std::make_shared<StreamSync>();
                    ThreadSafeLineStream jsonl_out;
                    ThreadSafeLineStream jsonl_err;
                    pyloros::ProxyRuntime rt_v4;
                    rt_v4.override_listen_port = static_cast<std::uint16_t>(0);
                    rt_v4.list_readers = [] { return std::vector<std::string>{kReaderA}; };
                    rt_v4.command_in = std::make_shared<SyncInputStream>(stdin_sync);
                    rt_v4.hello_pipe = pyloros::HelloPipeEndpoints{
                        [](std::uint8_t*, std::size_t) -> std::size_t { return 0; },
                        [](std::span<const std::uint8_t>) {},
                        {},
                    };
                    std::thread proxy_thread([&] {
                        const std::array<std::string_view, 6> args{
                            "--config", conf_req_op, "--approval-mode", "jsonl", "--jsonl-events", "4"};
                        check(pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_v4)) == 0,
                              "serve-proxy with require_operation = yes and --jsonl-events 4 failed");
                    });
                    check(jsonl_out.next_line().find("\"type\":\"ready\"") != std::string::npos,
                          "Expected ready event for require_operation = yes with --jsonl-events 4");
                    push_stream_text(stdin_sync, "{\"type\":\"shutdown\"}\n");
                    close_stream(stdin_sync);
                    proxy_thread.join();
                }
            }

            // (J) Protocol 6 (--hello-tpm): CLI option validation, console-mode [protocol v6, method hello-tpm]
            //     rejection logging (K14), and full live JSONL v4 + 0x07..0x0c TPM auth & 2-step TPM activation
            //     enrollment orchestration!
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "3", "--hello-tpm"});
            expect_usage({"--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4",
                          in_flag, "5", out_flag, "6", "--hello-tpm", "--hello-tpm"});

            const pyloros::test_support::SimulatedTpm2 sim_tpm;
            {
                pyloros::ProxyRuntime rt_v6_console;
                rt_v6_console.override_listen_port = static_cast<std::uint16_t>(0);
                rt_v6_console.list_readers = [] { return std::vector<std::string>{}; };
                rt_v6_console.wait_until_stop = [&](const rt::RemoteReaderServer& server,
                                                    rt::ApprovalController&,
                                                    pyloros::ProxyConsole&) {
                    hp::HelloClientEndpoint hep;
                    hep.connect_host = "127.0.0.1";
                    hep.port = server.bound_port();
                    hep.server_dns_name = "reader.home.internal";
                    hep.host_header = "reader.home.internal:8443";
                    hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    hep.operation = op::PamOperation{"sudo", "alice", "alice", "/dev/pts/1"};
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, sim_tpm.tpm_public_key,
                        pyloros::piv::generate_challenge(), 5s);
                    const auto hres = hp::request_remote_hello_tpm_auth(hep, att);
                    check(!hres.verified && !hres.reserved && hres.http_status == 426,
                          "K14: console mode without --hello-tpm must return 426 on Protocol 6");
                };
                const auto res = run_with_runtime({"--config", conf_hello}, std::move(rt_v6_console));
                check(res.status == 0
                          && res.out.find("[protocol v6, method hello-tpm]") != std::string::npos,
                      "Expected [protocol v6, method hello-tpm] in pre-reservation rejection log");
            }

            {
                auto duplex = std::make_shared<InMemoryDuplexPipe>();
                auto stdin_sync = std::make_shared<StreamSync>();
                ThreadSafeLineStream jsonl_out;
                ThreadSafeLineStream jsonl_err;

                pyloros::ProxyRuntime rt_tpm;
                rt_tpm.override_listen_port = static_cast<std::uint16_t>(0);
                rt_tpm.list_readers = [] { return std::vector<std::string>{}; };
                rt_tpm.command_in = std::make_shared<SyncInputStream>(stdin_sync);
                rt_tpm.hello_pipe = duplex->proxy_endpoints();

                std::thread proxy_thread([&] {
                    const std::array<std::string_view, 7> args{
                        "--config", conf_hello, "--approval-mode", "jsonl", "--jsonl-events", "4", "--hello-tpm"};
                    check(pyloros::run_proxy_cli(args, jsonl_out, jsonl_err, std::move(rt_tpm)) == 0,
                          "serve-proxy --hello-tpm exited non-zero");
                });
                struct TpmProxyJoinGuard {
                    std::shared_ptr<StreamSync> sync;
                    std::shared_ptr<InMemoryDuplexPipe> pipe;
                    std::thread& thread;
                    ~TpmProxyJoinGuard() noexcept
                    {
                        try {
                            push_stream_text(sync, "{\"type\":\"shutdown\"}\n");
                            close_stream(sync);
                            pipe->tray_to_proxy.close();
                            pipe->proxy_to_tray.close();
                        } catch (...) {
                        }
                        if (thread.joinable()) {
                            thread.join();
                        }
                    }
                } join_guard{stdin_sync, duplex, proxy_thread};

                const auto next_jsonl_line = [&]() { return jsonl_out.next_line(); };
                const std::string ready_line = next_jsonl_line();
                const auto colon = ready_line.rfind(':');
                const auto quote = ready_line.find('"', colon);
                const auto live_port = static_cast<std::uint16_t>(
                    std::stoi(ready_line.substr(colon + 1, quote - colon - 1)));

                const auto extract_id_and_digest = [](const std::string& line) {
                    const auto id_pos = line.find("\"id\":");
                    check(id_pos != std::string::npos, "Missing id in TPM requested JSONL");
                    const std::uint64_t id = std::stoull(line.substr(id_pos + 5));
                    const auto dg_pos = line.find("\"op_digest\":\"");
                    check(dg_pos != std::string::npos, "Missing op_digest in TPM requested JSONL");
                    return std::pair{id, line.substr(dg_pos + 13, 64)};
                };
                const auto hex_to_digest = [](std::string_view h) {
                    const auto fp = rr::parse_fingerprint_hex(h);
                    hello::Digest d{};
                    std::ranges::copy(fp, d.begin());
                    return d;
                };

                const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/4"};
                hp::HelloClientEndpoint hep;
                hep.connect_host = "127.0.0.1";
                hep.port = live_port;
                hep.server_dns_name = "reader.home.internal";
                hep.host_header = "reader.home.internal:8443";
                hep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                hep.operation = pam_op;

                // 1) Protocol 6 TPM Auth happy path (K11-K13):
                {
                    hp::HelloPendingAttempt att(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, sim_tpm.tpm_public_key,
                        pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_tpm_auth(hep, att);
                    });
                    const std::string req_line = next_jsonl_line();
                    check(req_line.find("\"protocol\":6,\"method\":\"hello-tpm\",\"purpose\":\"auth\"")
                              != std::string::npos,
                          "TPM auth requested JSONL missing protocol 6 / hello-tpm");
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto get_frame = duplex->tray_recv();
                    check(get_frame.has_value()
                              && std::holds_alternative<hello::PipeTpmGetAssertion>(get_frame->payload),
                          "Expected PipeTpmGetAssertion (0x07)");
                    const auto& get_req = std::get<hello::PipeTpmGetAssertion>(get_frame->payload);
                    const auto [ad, hsig] = sign_hello_w(get_req.challenge_w);
                    const auto tsig = sim_tpm.sign_tpm_challenge(get_req.tpm_challenge);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmAssertionResult{
                            hello::PipeResultStatus::ok, cred_id, {}, ad, hsig, tsig},
                    });
                    const auto hres = fut.get();
                    const std::string app_line = next_jsonl_line();
                    check(hres.verified && hres.http_status == 200
                              && app_line.find("\"type\":\"approved\"") != std::string::npos,
                          "TPM auth happy path over serve-proxy --hello-tpm failed");
                }

                // 2) Protocol 6 TPM Auth negative cases (reject during prompt, wrong frame, user_cancelled):
                auto start_tpm_auth = [&]() {
                    auto att = std::make_shared<hp::HelloPendingAttempt>(
                        "reader.home.internal", "alice", 1, srv_spki,
                        std::string(hello::default_rp_id), std::string(hello::default_origin),
                        cred_id, user_handle, hello_pub, sim_tpm.tpm_public_key,
                        pyloros::piv::generate_challenge(), 5s);
                    auto fut = std::async(std::launch::async, [hep, att] {
                        return hp::request_remote_hello_tpm_auth(hep, *att);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    check(duplex->tray_recv().has_value(), "Expected PipeTpmGetAssertion");
                    return std::pair{std::move(fut), id};
                };
                {
                    auto [fut, id] = start_tpm_auth();
                    push_stream_text(stdin_sync, "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on TPM auth reject");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM auth reject must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    auto [fut, id] = start_tpm_auth();
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeCredentialResult{hello::PipeResultStatus::user_cancelled, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on wrong TPM auth frame");
                    check(fut.get().http_status == 502 && next_jsonl_line().find("protocol error") != std::string::npos,
                          "Wrong frame during TPM auth must return 502");
                    std::this_thread::sleep_for(2100ms);
                }
                {
                    auto [fut, id] = start_tpm_auth();
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}, {}},
                    });
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM auth user_cancelled must return 403");
                    std::this_thread::sleep_for(2100ms);
                }

                // 3) Protocol 6 2-step TPM Activation Enrollment happy path (K1-K10, R3-R4):
                hp::HelloTpmEnrollEndpoint teep;
                teep.connect_host = "127.0.0.1";
                teep.port = live_port;
                teep.server_dns_name = "reader.home.internal";
                teep.host_header = "reader.home.internal:8443";
                teep.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                teep.account = "alice";
                teep.user_handle = user_handle;
                teep.confirmed_ek_spki_sha256 = sim_tpm.ek_spki_sha256;
                teep.trusted_ek_root_certs_der = {sim_tpm.ek_root_ca_der};
                teep.registration_nonce = pyloros::piv::generate_challenge();
                teep.confirmation_nonce = pyloros::piv::generate_challenge();
                teep.timeout = 5s;
                {
                    auto fut = std::async(std::launch::async, [&] {
                        return hp::request_remote_hello_tpm_enrollment(teep);
                    });
                    const std::string req_line = next_jsonl_line();
                    check(req_line.find("\"protocol\":6,\"method\":\"hello-tpm\",\"purpose\":\"enroll\"")
                              != std::string::npos,
                          "TPM enroll requested JSONL missing protocol 6 / hello-tpm");
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});

                    const auto make_frame = duplex->tray_recv();
                    check(make_frame.has_value()
                              && std::holds_alternative<hello::PipeTpmMakeCredential>(make_frame->payload),
                          "Expected PipeTpmMakeCredential (0x09)");
                    const auto& make_req = std::get<hello::PipeTpmMakeCredential>(make_frame->payload);
                    const auto [cert_info, cert_sig] = sim_tpm.certify_key(make_req.certify_challenge);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmCredentialResult{
                            hello::PipeResultStatus::ok,
                            cred_id,
                            build_reg_ad(cred_id),
                            sim_tpm.ek_spki_der,
                            {sim_tpm.ek_leaf_cert_der, sim_tpm.ek_issuer_cert_der},
                            sim_tpm.aik_public_area,
                            sim_tpm.tpm_public_area,
                            cert_info,
                            cert_sig,
                        },
                    });

                    const auto act_frame = duplex->tray_recv();
                    check(act_frame.has_value() && act_frame->request_id == id
                              && std::holds_alternative<hello::PipeTpmActivateConfirm>(act_frame->payload),
                          "Expected PipeTpmActivateConfirm (0x0b)");
                    const auto& act_req = std::get<hello::PipeTpmActivateConfirm>(act_frame->payload);
                    const auto recovered_secret = sim_tpm.activate_credential(act_req.activation_blob);
                    const auto [ad2, hsig2] = sign_hello_w(act_req.challenge_w);
                    const auto tsig2 = sim_tpm.sign_tpm_challenge(act_req.tpm_confirm_challenge);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmActivateResult{
                            hello::PipeResultStatus::ok,
                            recovered_secret,
                            cred_id,
                            user_handle,
                            ad2,
                            hsig2,
                            tsig2,
                        },
                    });

                    const auto eres = fut.get();
                    const std::string app_line = next_jsonl_line();
                    check(eres.completed && eres.http_status == 200
                              && eres.credential_id == cred_id
                              && eres.public_key == hello_pub
                              && eres.tpm_public_key == sim_tpm.tpm_public_key
                              && eres.ek_spki_sha256 == sim_tpm.ek_spki_sha256
                              && app_line.find("\"type\":\"approved\"") != std::string::npos,
                          "Full 2-step TPM activation enrollment over serve-proxy --hello-tpm failed");
                }

                // 4) Protocol 6 TPM Enrollment negative cases covering every branch of execute_hello_tpm_enroll_ceremony:
                auto start_tpm_enroll_step1 = [&](hp::HelloTpmEnrollEndpoint ep_case) {
                    ep_case.registration_nonce = pyloros::piv::generate_challenge();
                    ep_case.confirmation_nonce = pyloros::piv::generate_challenge();
                    auto fut = std::async(std::launch::async, [ep_case] {
                        return hp::request_remote_hello_tpm_enrollment(ep_case);
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto make_frame = duplex->tray_recv();
                    check(make_frame.has_value()
                              && std::holds_alternative<hello::PipeTpmMakeCredential>(make_frame->payload),
                          "Expected PipeTpmMakeCredential");
                    return std::tuple{std::move(fut), id, std::get<hello::PipeTpmMakeCredential>(make_frame->payload)};
                };
                const auto send_valid_step1_tpm_cred = [&](std::uint64_t id,
                                                           const hello::PipeTpmMakeCredential& make_req) {
                    const auto [cert_info, cert_sig] = sim_tpm.certify_key(make_req.certify_challenge);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmCredentialResult{
                            hello::PipeResultStatus::ok,
                            cred_id,
                            build_reg_ad(cred_id),
                            sim_tpm.ek_spki_der,
                            {sim_tpm.ek_leaf_cert_der, sim_tpm.ek_issuer_cert_der},
                            sim_tpm.aik_public_area,
                            sim_tpm.tpm_public_area,
                            cert_info,
                            cert_sig,
                        },
                    });
                };

                // 4a) Step 1 reject while MakeCredential prompt open -> 403
                {
                    auto [fut, id, _] = start_tpm_enroll_step1(teep);
                    push_stream_text(stdin_sync, "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on TPM enroll Step 1 reject");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM enroll Step 1 reject must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4b) Step 1 wrong frame -> 502
                {
                    auto [fut, id, _] = start_tpm_enroll_step1(teep);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on TPM enroll Step 1 wrong frame");
                    check(fut.get().http_status == 502 && next_jsonl_line().find("protocol error") != std::string::npos,
                          "TPM enroll Step 1 wrong frame must return 502");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4c) Step 1 user_cancelled -> 403
                {
                    auto [fut, id, _] = start_tpm_enroll_step1(teep);
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeTpmCredentialResult{
                            hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}, {}, {}, {}, {}},
                    });
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM enroll Step 1 user_cancelled must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4d) Step 1 unconfirmed EK (K2) -> client aborts TLS -> !activate_req.has_value() -> PipeCancel + JSONL failed!
                {
                    hp::HelloTpmEnrollEndpoint unconfirmed_ep = teep;
                    unconfirmed_ep.confirmed_ek_spki_sha256.reset();
                    unconfirmed_ep.registration_nonce = pyloros::piv::generate_challenge();
                    unconfirmed_ep.confirmation_nonce = pyloros::piv::generate_challenge();
                    auto fut = std::async(std::launch::async, [unconfirmed_ep] {
                        expect_throws(
                            [&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(unconfirmed_ep)); },
                            "not confirmed", "Expected UntrustedEndorsementKeyError");
                    });
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto make_frame = duplex->tray_recv();
                    check(make_frame.has_value(), "Expected PipeTpmMakeCredential");
                    send_valid_step1_tpm_cred(id, std::get<hello::PipeTpmMakeCredential>(make_frame->payload));
                    fut.get();
                    const auto cancel_frame = duplex->tray_recv();
                    const std::string fail_line = next_jsonl_line();
                    check(cancel_frame.has_value()
                              && std::holds_alternative<hello::PipeCancel>(cancel_frame->payload)
                              && fail_line.find("enrollment activation failed") != std::string::npos,
                          "K2 abort after Step 1 must emit PipeCancel + JSONL failed");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4e) Raw mTLS Step 2 activate with wrong credential_id -> activate_req->credential_id != verified_reg.credential_id -> 400!
                {
                    const auto n1 = pyloros::piv::generate_challenge();
                    auto n2 = n1;
                    n2[0] ^= 0x33;
                    const auto step1_raw = hp::format_hello_tpm_enroll_request(
                        "reader.home.internal:8443", n1, "alice", user_handle);
                    const auto wrong_act_raw = hp::format_hello_tpm_activate_request(
                        "reader.home.internal:8443", n2, "alice", hello::Bytes{0xde, 0xad},
                        hello::Bytes{0x01, 0x02, 0x03, 0x04});
                    const rr::TlsCredentials raw_creds{ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};
                    std::optional<rt::detail::ProxyConnection> raw_conn;
                    raw_conn.emplace(raw_creds, "127.0.0.1", live_port, std::chrono::steady_clock::now() + 5s);
                    raw_conn->handshake("reader.home.internal");
                    rt::detail::write_tls_message(raw_conn->session(), step1_raw.bytes);
                    const std::string req_line = next_jsonl_line();
                    const auto [id, dg] = extract_id_and_digest(req_line);
                    push_stream_text(stdin_sync,
                                     "{\"type\":\"displayed\",\"id\":" + std::to_string(id)
                                         + ",\"op_digest\":\"" + dg + "\"}\n");
                    duplex->tray_send(hello::PipeFrame{id, hello::PipeApprove{hex_to_digest(dg)}});
                    const auto make_frame = duplex->tray_recv();
                    check(make_frame.has_value(), "Expected PipeTpmMakeCredential");
                    send_valid_step1_tpm_cred(id, std::get<hello::PipeTpmMakeCredential>(make_frame->payload));
                    rt::detail::TlsHttpStream raw_stream(
                        raw_conn->session(), hp::max_hello_tpm_http_message_size);
                    check(rt::detail::extract_http_status_code(
                              rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context())) == 102,
                          "Expected 102");
                    check(rt::detail::extract_http_status_code(
                              rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context())) == 200,
                          "Expected 200 tpm-attested");
                    rt::detail::write_tls_message(
                        raw_conn->session(), wrong_act_raw.bytes, hp::max_hello_tpm_http_message_size);
                    check(rt::detail::extract_http_status_code(
                              rt::detail::read_http_response_message(raw_stream, raw_conn->bio_context())) == 400,
                          "Mismatched Step 2 activate credential_id must return 400");
                    check(duplex->tray_recv().has_value()
                              && next_jsonl_line().find("enrollment activation failed") != std::string::npos,
                          "Expected PipeCancel + JSONL failed on mismatched activate credential_id");
                    raw_conn.reset();
                    std::this_thread::sleep_for(2100ms);
                }
                // 4f) Step 2 reject while PipeTpmActivateConfirm is open -> 403
                {
                    auto [fut, id, make_req] = start_tpm_enroll_step1(teep);
                    send_valid_step1_tpm_cred(id, make_req);
                    check(duplex->tray_recv().has_value(), "Expected PipeTpmActivateConfirm");
                    push_stream_text(stdin_sync, "{\"type\":\"reject\",\"id\":" + std::to_string(id) + "}\n");
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on Step 2 reject");
                    check(fut.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM enroll Step 2 reject must return 403");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4g) Step 2 wrong frame -> 502
                {
                    auto [fut, id, make_req] = start_tpm_enroll_step1(teep);
                    send_valid_step1_tpm_cred(id, make_req);
                    check(duplex->tray_recv().has_value(), "Expected PipeTpmActivateConfirm");
                    duplex->tray_send(hello::PipeFrame{
                        id,
                        hello::PipeAssertionResult{hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}},
                    });
                    check(duplex->tray_recv().has_value(), "Expected PipeCancel on Step 2 wrong frame");
                    check(fut.get().http_status == 502 && next_jsonl_line().find("protocol error") != std::string::npos,
                          "TPM enroll Step 2 wrong frame must return 502");
                    std::this_thread::sleep_for(2100ms);
                }
                // 4h) Step 2 user_cancelled -> 403, and mismatched credential_id -> 502
                {
                    auto [fut1, id1, make_req1] = start_tpm_enroll_step1(teep);
                    send_valid_step1_tpm_cred(id1, make_req1);
                    check(duplex->tray_recv().has_value(), "Expected PipeTpmActivateConfirm");
                    duplex->tray_send(hello::PipeFrame{
                        id1,
                        hello::PipeTpmActivateResult{
                            hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}, {}, {}},
                    });
                    check(fut1.get().http_status == 403 && next_jsonl_line().find("\"rejected\"") != std::string::npos,
                          "TPM enroll Step 2 user_cancelled must return 403");
                    std::this_thread::sleep_for(2100ms);

                    auto [fut2, id2, make_req2] = start_tpm_enroll_step1(teep);
                    send_valid_step1_tpm_cred(id2, make_req2);
                    const auto act_frame = duplex->tray_recv();
                    check(act_frame.has_value(), "Expected PipeTpmActivateConfirm");
                    const auto& act_req = std::get<hello::PipeTpmActivateConfirm>(act_frame->payload);
                    const auto recovered_secret = sim_tpm.activate_credential(act_req.activation_blob);
                    const auto [ad2, hsig2] = sign_hello_w(act_req.challenge_w);
                    const auto tsig2 = sim_tpm.sign_tpm_challenge(act_req.tpm_confirm_challenge);
                    duplex->tray_send(hello::PipeFrame{
                        id2,
                        hello::PipeTpmActivateResult{
                            hello::PipeResultStatus::ok,
                            recovered_secret,
                            hello::Bytes{0xaa, 0xbb},
                            user_handle,
                            ad2,
                            hsig2,
                            tsig2,
                        },
                    });
                    check(fut2.get().http_status == 502
                              && next_jsonl_line().find("credential mismatch") != std::string::npos,
                          "TPM enroll Step 2 mismatched credential_id must return 502");
                    std::this_thread::sleep_for(2100ms);
                }

                push_stream_text(stdin_sync, "{\"type\":\"shutdown\"}\n");
                close_stream(stdin_sync);
                proxy_thread.join();
            }
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
