#include "doctor_cli.hpp"
#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"
#include "pyloros/token.hpp"
#include "remote_cli.hpp"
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
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

using namespace std::chrono_literals;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;
using pyloros::emv::Profile;
using pyloros::piv::Bytes;
using pyloros::piv::Challenge;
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
        / ("pyloros-remote-cli-test-" + std::to_string(std::random_device{}()));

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
                                            reinterpret_cast<const unsigned char*>("Pyloros Remote CLI Test CA"),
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

Bytes sign_piv_challenge(EVP_PKEY* key, const Challenge& challenge)
{
    const auto message = pyloros::piv::authentication_message(challenge);
    std::array<std::uint8_t, 32> digest{};
    check(EVP_Q_digest(nullptr, "SHA256", nullptr, message.data(), message.size(), digest.data(), nullptr) == 1,
          "SHA-256 failed");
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

struct SyntheticEmvCard {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> rsa_key;
    std::string pubkey_pem;
    pyloros::emv::RsaPublicKey public_key;

    SyntheticEmvCard() : rsa_key(EVP_RSA_gen(1024), EVP_PKEY_free)
    {
        check(rsa_key != nullptr, "Failed to generate synthetic RSA key");
        pubkey_pem = write_pubkey_pem(rsa_key.get());
        public_key = pyloros::emv::read_public_key(pubkey_pem);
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

    Proof mastercard_proof(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const Bytes context(un.begin(), un.end());
        return Proof{Kind::emv_mastercard_cda, build_dynamic_signature(0x05, dyn, context), {}};
    }

    Proof visa_proof(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        return Proof{Kind::emv_visa_fdda, build_dynamic_signature(0x95, dyn, context), card_auth_data};
    }
};

struct CliResult {
    int status;
    std::string out;
    std::string err;
};

CliResult run_vec(const std::vector<std::string_view>& args)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_remote_cli(args, out, err);
    return {status, out.str(), err.str()};
}

CliResult run(std::initializer_list<std::string_view> args)
{
    return run_vec({args.begin(), args.end()});
}

void expect_usage(std::initializer_list<std::string_view> args)
{
    const auto res = run(args);
    check(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n"),
          "Invalid remote options must return usage error");
}

// The connection line of doctor --connect. All other lines are offline checks with their own tests.
void expect_connection(const std::string& config_path, int status, std::string_view line, const char* message)
{
    std::ostringstream out;
    std::ostringstream err;
    const std::array<std::string_view, 3> args{"--remote-config", config_path, "--connect"};
    const int actual = pyloros::run_doctor_cli(args, out, err);
    if (actual != status || !err.str().empty() || out.str().find(line) == std::string::npos) {
        throw std::runtime_error(std::string(message) + ", exit status " + std::to_string(actual) + ":\n" + out.str());
    }
}

struct ConnectConfig {
    std::uint16_t port;
    std::string server_dns_name{"reader.home.internal"};
    std::string host_header{"reader.home.internal:8443"};
    int timeout_ms = 5000;
};

void test_doctor_connect(const TempDir& dir, TestCa& ca, const LeafCert& server_cert)
{
    constexpr std::string_view handshake_advice =
        ". Check that the proxy is running, then ca_cert, server_dns_name, port and the certificate of the proxy.\n";
    const auto known = issue_leaf(ca, "doctor", "doctor.home.internal", "clientAuth");
    const auto unknown = issue_leaf(ca, "guest", "guest.home.internal", "clientAuth");
    auto other_ca = make_test_ca();
    const auto foreign = issue_leaf(other_ca, "foreign", "foreign.home.internal", "clientAuth");

    rr::ClientAllowlist allowlist;
    allowlist.enroll(known.fingerprint, "workstation-2");
    std::atomic<int> reservations{0};
    std::mutex rejections_mutex;
    std::vector<rt::PreReservationRejection> rejections;
    rt::ServerConfig server_config;
    server_config.listen_host = "127.0.0.1";
    server_config.expected_host_header = "reader.home.internal:8443";
    server_config.credentials = {ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
    server_config.accept_poll_interval = 20ms;
    server_config.on_pre_reservation_rejection = [&](const rt::PreReservationRejection& rejection) {
        std::scoped_lock lock(rejections_mutex);
        rejections.push_back(rejection);
    };
    const auto make_server = [&] {
        return std::make_unique<rt::RemoteReaderServer>(
            server_config, allowlist, rt::with_approval, [&](const rt::ApprovalRequest&) -> rt::ProxyResponse {
                ++reservations;
                return {503, "Service Unavailable", std::nullopt};
            });
    };
    const auto ca_path = dir.write("doctor-ca.pem", ca.cert_pem);
    const auto write_conf = [&](const LeafCert& client, const ConnectConfig& config) {
        return dir.write("doctor.conf",
                         "connect_host = 127.0.0.1\nport = " + std::to_string(config.port)
                             + "\nserver_dns_name = " + config.server_dns_name
                             + "\nhost_header = " + config.host_header
                             + "\nca_cert = " + ca_path
                             + "\nclient_cert = " + dir.write("doctor.pem", client.cert_pem)
                             + "\nclient_key = " + dir.write("doctor.key", client.key_pem)
                             + "\ntimeout_ms = " + std::to_string(config.timeout_ms) + "\n");
    };

    auto server = make_server();
    // Before start() the port is open but nothing answers, so the handshake times out.
    expect_connection(write_conf(known, {.port = server->bound_port(), .timeout_ms = 1000}), 1,
                      "[FAIL] Remote connection: mTLS client handshake timed out" + std::string(handshake_advice),
                      "A proxy that does not answer must fail the handshake");

    server->start();
    const auto port = server->bound_port();
    expect_connection(write_conf(known, {port}), 0,
                      "[OK]   Remote connection: the proxy accepts this host (its reader and version were not "
                      "checked)\n",
                      "A known client must pass the connection check");
    {
        std::scoped_lock lock(rejections_mutex);
        check(rejections.size() == 1 && rejections.front().http_status == 426
                  && rejections.front().authorized_client_host == "workstation-2",
              "The proxy must refuse the check once, with HTTP 426 and after it has identified the client");
    }
    expect_connection(write_conf(unknown, {port}), 1,
                      "[FAIL] Remote connection: the proxy does not allow this host's certificate (HTTP 403). "
                      "Add allow_client = <client fingerprint above> <name of this host> to the proxy "
                      "configuration and restart the proxy.\n",
                      "A client that is not on the allowlist must fail");
    expect_connection(write_conf(known, {port, "reader.home.internal", "reader.home.internal:9443"}), 1,
                      "[FAIL] Remote connection: the proxy does not accept the Host header (HTTP 400). Make "
                      "host_header the same as expected_host_header in the proxy configuration.\n",
                      "A wrong Host header must fail");
    expect_connection(write_conf(known, {port, "other.home.internal", "other.home.internal:8443"}), 1,
                      std::string("[FAIL] Remote connection: mTLS client handshake failed: ")
                          + X509_verify_cert_error_string(X509_V_ERR_HOSTNAME_MISMATCH) + std::string(handshake_advice),
                      "A proxy with another name must fail");
    expect_connection(write_conf(foreign, {port}), 1,
                      ". The proxy may have refused this host's certificate. Check its allow_client line, that "
                      "the CA of the proxy issued it, and that it has not expired.\n",
                      "A client certificate from another CA must fail");

    server.reset();
    expect_connection(write_conf(known, {port}), 1,
                      "[FAIL] Remote connection: Could not connect to remote reader. Check connect_host, port and "
                      "the firewall, and that the proxy is running.\n",
                      "A stopped proxy must fail");
    check(reservations.load() == 0, "A connection check must not reserve the reader");
}

} // namespace

int main()
{
    try {
        const TempDir dir;
        auto ca = make_test_ca();
        const auto server_cert = issue_leaf(ca, "reader", "reader.home.internal", "serverAuth");
        const auto client_cert = issue_leaf(ca, "workstation", "ws.home.internal", "clientAuth");
        const auto unenrolled_cert = issue_leaf(ca, "stranger", "stranger.home.internal", "clientAuth");

        const auto ca_path = dir.write("ca.pem", ca.cert_pem);
        const auto cli_cert_path = dir.write("client.pem", client_cert.cert_pem);
        const auto cli_key_path = dir.write("client.key", client_cert.key_pem);
        const auto stranger_cert_path = dir.write("stranger.pem", unenrolled_cert.cert_pem);
        const auto stranger_key_path = dir.write("stranger.key", unenrolled_cert.key_pem);

        const auto piv_key = generate_p256_key();
        const auto piv_pem_path = dir.write("piv.pem", write_pubkey_pem(piv_key.get()));
        const SyntheticEmvCard walletmor_mc;
        const auto mc_pem_path = dir.write("mc.pem", walletmor_mc.pubkey_pem);
        const SyntheticEmvCard old_visa;
        const auto visa_pem_path = dir.write("visa.pem", old_visa.pubkey_pem);
        const SyntheticEmvCard rogue_mc;

        const auto oversized_pem_path = dir.write("huge.pem", std::string(4097, 'A'));
        const auto bad_pem_path = dir.write("bad.pem", "not-a-valid-pem");

        const std::string piv_spec = "piv-p256:" + piv_pem_path;
        const std::string mc_spec = "emv-mastercard-cda:" + mc_pem_path;
        const std::string visa_spec = "emv-visa-fdda:" + visa_pem_path;

        // Spin up a real loopback mTLS 1.3 RemoteReaderServer.
        std::atomic<int> mode{0}; // 0=PIV, 1=Mastercard, 2=Visa, 3=Rogue MC, 4=HTTP 503
        std::mutex server_code_mutex;
        std::string last_server_code;
        bool last_protocol_v3 = false;
        rr::TokenKindMask last_allowed_kinds = 0;
        const auto server_code = [&] {
            std::scoped_lock lock(server_code_mutex);
            return last_server_code;
        };
        const auto server_protocol_v3 = [&] {
            std::scoped_lock lock(server_code_mutex);
            return last_protocol_v3;
        };
        const auto server_allowed_kinds = [&] {
            std::scoped_lock lock(server_code_mutex);
            return last_allowed_kinds;
        };
        rr::ClientAllowlist allowlist;
        allowlist.enroll(client_cert.fingerprint, "workstation-1");
        rt::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.listen_port = 0;
        srv_cfg.expected_host_header = "reader.home.internal:8443";
        srv_cfg.credentials = {ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
        srv_cfg.accept_poll_interval = 20ms;

        rt::RemoteReaderServer server(
            std::move(srv_cfg), allowlist, rt::with_approval,
            [&](const rt::ApprovalRequest& request) -> rt::ProxyResponse {
                const int m = mode.load();
                {
                    std::scoped_lock lock(server_code_mutex);
                    last_protocol_v3 = request.protocol == rr::ProtocolVersion::v3;
                    last_allowed_kinds = request.allowed_token_kinds;
                }
                if (m == 4) {
                    return {503, "Service Unavailable", std::nullopt};
                }
                {
                    std::scoped_lock lock(server_code_mutex);
                    last_server_code = request.comparison_code;
                }
                const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                    request.deadline - std::chrono::steady_clock::now());
                check(remaining > 0ms && request.on_reserved(remaining), "Could not confirm reservation");
                if (m == 0) {
                    return {200, "OK", Proof{Kind::piv_p256, sign_piv_challenge(piv_key.get(), request.challenge), {}}};
                }
                if (m == 1) {
                    return {200, "OK", walletmor_mc.mastercard_proof(request.challenge)};
                }
                if (m == 2) {
                    return {200, "OK", old_visa.visa_proof(request.challenge)};
                }
                if (m == 3) {
                    return {200, "OK", rogue_mc.mastercard_proof(request.challenge)};
                }
                throw std::logic_error("Unknown remote CLI test mode");
            });
        server.start();

        const auto write_client_conf = [&](std::string_view name, const std::string& cert_p,
                                           const std::string& key_p) {
            const std::string text =
                "connect_host = 127.0.0.1\n"
                "port = " + std::to_string(server.bound_port()) + "\n"
                "server_dns_name = reader.home.internal\n"
                "host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "client_cert = " + cert_p + "\n"
                "client_key = " + key_p + "\n"
                "timeout_ms = 5000\n";
            return dir.write(name, text);
        };

        const auto conf_path = write_client_conf("remote.conf", cli_cert_path, cli_key_path);
        const auto stranger_conf_path = write_client_conf("stranger.conf", stranger_cert_path, stranger_key_path);
        const auto relative_conf_path = write_client_conf("relative.conf", cli_cert_path, "client.key");

        // 1. Option parsing and usage rejections.
        expect_usage({});
        expect_usage({"unknown"});
        expect_usage({"check-config"});
        expect_usage({"check-config", "--config"});
        expect_usage({"check-config", "--config", ""});
        expect_usage({"check-config", "--other", conf_path});
        expect_usage({"check-config", "--config", conf_path, "extra"});
        expect_usage({"verify"});
        expect_usage({"verify", "--config"});
        expect_usage({"verify", "--config", ""});
        expect_usage({"verify", "--config", conf_path});
        expect_usage({"verify", "--key", piv_spec});
        expect_usage({"verify", "--config", conf_path, "--config", conf_path, "--key", piv_spec});
        expect_usage({"verify", "--config", conf_path, "--key", "missing-colon"});
        expect_usage({"verify", "--config", conf_path, "--key", ":no-kind"});
        expect_usage({"verify", "--config", conf_path, "--key", "piv-p256:"});
        expect_usage({"verify", "--config", conf_path, "--key", piv_spec, "--user", "a", "--user", "b"});
        expect_usage({"verify", "--config", conf_path, "--key", piv_spec, "--unknown", "x"});
        {
            // More than max_enrolled_keys (16) must return usage error.
            std::vector<std::string_view> too_many{"verify", "--config", conf_path};
            for (std::size_t i = 0; i <= rr::max_enrolled_keys; ++i) {
                too_many.push_back("--key");
                too_many.push_back(piv_spec);
            }
            const auto res = run_vec(too_many);
            check(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n"),
                  "17 --key arguments should be rejected");
        }

        // 2. check-config offline validation.
        {
            const auto ok = run({"check-config", "--config", conf_path});
            check(ok.status == 0 && ok.err.empty()
                      && ok.out == "Remote client configuration OK (connect 127.0.0.1:"
                                       + std::to_string(server.bound_port())
                                       + ", server reader.home.internal, timeout 5000 ms).\n",
                  "check-config valid output mismatch");
            expect_throws([&] { return run({"check-config", "--config", (dir.path / "nope.conf").string()}); },
                          "Could not open remote client configuration file: "
                              + std::generic_category().message(ENOENT),
                          "Missing remote.conf did not throw");
            expect_throws([&] { return run({"check-config", "--config", relative_conf_path}); },
                          "Remote client_key path must be absolute", "Relative client key accepted");
            expect_throws([&] { return run({"verify", "--config", relative_conf_path, "--key", piv_spec}); },
                          "Remote client_key path must be absolute", "Relative client key accepted in verify");
#ifndef _WIN32
            const auto group_key_path = dir.write("group-client.key", client_cert.key_pem);
            check(::chmod(group_key_path.c_str(), 0640) == 0, "Failed to make test key group-readable");
            const auto group_conf_path = write_client_conf("group.conf", cli_cert_path, group_key_path);
            expect_throws([&] { return run({"check-config", "--config", group_conf_path}); },
                          "readable only by its owner", "Group-readable private key accepted");
            expect_throws([&] { return run({"verify", "--config", group_conf_path, "--key", piv_spec}); },
                          "readable only by its owner", "Group-readable private key accepted in verify");
#else
            const auto permissive_key_path = dir.write("permissive-client.key", client_cert.key_pem);
            const std::wstring me = pyloros::test_support::current_user_sid_string();
            pyloros::test_support::apply_protected_sddl(
                permissive_key_path, L"D:P(A;;GA;;;" + me + L")(A;;GA;;;SY)(A;;GR;;;BU)");
            const auto permissive_conf_path = write_client_conf("permissive.conf", cli_cert_path, permissive_key_path);
            expect_throws([&] { return run({"check-config", "--config", permissive_conf_path}); },
                          "accessible by other accounts (S-1-5-32-545)",
                          "Permissive Windows client key accepted in check-config");
            expect_throws([&] { return run({"verify", "--config", permissive_conf_path, "--key", piv_spec}); },
                          "accessible by other accounts (S-1-5-32-545)",
                          "Permissive Windows client key accepted in verify");
#endif
        }

        // 3. Key file and PEM loading errors.
        {
            const std::string missing_spec = "piv-p256:" + (dir.path / "no-such-key.pem").string();
            expect_throws([&] { return run({"verify", "--config", conf_path, "--key", missing_spec}); },
                          "Could not open public key file: " + std::generic_category().message(ENOENT),
                          "Missing key file did not throw");
            const std::string huge_spec = "piv-p256:" + oversized_pem_path;
            expect_throws([&] { return run({"verify", "--config", conf_path, "--key", huge_spec}); },
                          "exceeds 4096 bytes", "Oversized key file did not throw");
            const std::string bad_kind_spec = "unknown-kind:" + piv_pem_path;
            expect_throws([&] { return run({"verify", "--config", conf_path, "--key", bad_kind_spec}); },
                          "Unsupported token credential kind", "Unknown token kind did not throw");
            const std::string bad_pem_spec = "piv-p256:" + bad_pem_path;
            expect_throws([&] { return run({"verify", "--config", conf_path, "--key", bad_pem_spec}); },
                          "public key", "Malformed PEM did not throw");
        }

        // 4. End-to-end live mTLS 1.3 verification across all 3 token kinds + matching approval code + negative cases.
        {
            mode.store(0);
            const auto res_piv = run({"verify", "--config", conf_path, "--key", piv_spec,
                                      "--key", mc_spec, "--key", visa_spec, "--user", "mateusz"});
            check(res_piv.status == 0 && res_piv.err.empty()
                      && res_piv.out.find("Approval code " + server_code()
                                          + " for reader.home.internal (") != std::string::npos
                      && res_piv.out.find("Compare your host alias and this code at the proxy.")
                             != std::string::npos
                      && res_piv.out.find("tap token to approve") == std::string::npos
                      && res_piv.out.ends_with("Remote proof verified (piv-p256).\n")
                      && server_protocol_v3() && server_allowed_kinds() == rr::token_kind_mask_all,
                  "Live remote verify failed for PIV P-256");

            // Single-kind --key must advertise only that kind via Protocol v3.
            const auto res_piv_only = run({"verify", "--config", conf_path, "--key", piv_spec});
            check(res_piv_only.status == 0 && res_piv_only.err.empty()
                      && server_protocol_v3() && server_allowed_kinds() == rr::token_kind_mask_piv_p256,
                  "Single-key remote verify must negotiate only its own token kind over v3");

            // Proxy handler producing a token kind outside the v3 requested mask must be denied with HTTP 422.
            const auto res_mismatch = run({"verify", "--config", conf_path, "--key", mc_spec});
            check(res_mismatch.status == 1
                      && res_mismatch.out.find("Approval code " + server_code()) != std::string::npos
                      && res_mismatch.err
                             == "pylorosctl: Remote reader refused the requested token profile (HTTP 422).\n",
                  "Mismatched handler token kind must be denied with HTTP 422 under v3");

            mode.store(1);
            const auto res_mc = run({"verify", "--config", conf_path, "--key", piv_spec,
                                     "--key", mc_spec, "--key", visa_spec});
            check(res_mc.status == 0 && res_mc.err.empty()
                      && res_mc.out.find("Approval code " + server_code()
                                         + " for reader.home.internal (") != std::string::npos
                      && res_mc.out.ends_with("Remote proof verified (emv-mastercard-cda).\n"),
                  "Live remote verify failed for Walletmor Mastercard CDA");

            mode.store(2);
            const auto res_visa = run({"verify", "--config", conf_path, "--key", piv_spec,
                                       "--key", mc_spec, "--key", visa_spec});
            check(res_visa.status == 0 && res_visa.err.empty()
                      && res_visa.out.find("Approval code " + server_code()
                                           + " for reader.home.internal (") != std::string::npos
                      && res_visa.out.ends_with("Remote proof verified (emv-visa-fdda).\n"),
                  "Live remote verify failed for Visa fDDA");

            // Unenrolled foreign Mastercard -> HTTP 200 but local cryptographic verification fails!
            mode.store(3);
            const auto res_rogue = run({"verify", "--config", conf_path, "--key", mc_spec});
            check(res_rogue.status == 1
                      && res_rogue.out.find("Approval code " + server_code()) != std::string::npos
                      && res_rogue.err == "pylorosctl: Remote token signature verification failed.\n",
                  "Rogue Mastercard must fail local verification");

            // An unavailable reader returns 503 before confirming a reservation.
            mode.store(4);
            const auto res_503 = run({"verify", "--config", conf_path, "--key", mc_spec});
            check(res_503.status == 1
                      && res_503.out.empty()
                      && res_503.err == "pylorosctl: Remote reader returned HTTP 503.\n",
                  "HTTP 503 should return exit 1");

            // Unenrolled client cert -> HTTP 403 Forbidden.
            mode.store(0);
            const auto res_403 = run({"verify", "--config", stranger_conf_path, "--key", piv_spec});
            check(res_403.status == 1 && res_403.out.empty()
                      && res_403.err == "pylorosctl: Remote reader returned HTTP 403.\n",
                  "HTTP 403 should return exit 1");

            // Proxy restricting allowed_token_kinds denies mismatched --key with HTTP 422 before reservation.
            std::atomic<int> scoped_calls{0};
            rt::ServerConfig piv_only_cfg;
            piv_only_cfg.listen_host = "127.0.0.1";
            piv_only_cfg.listen_port = 0;
            piv_only_cfg.expected_host_header = "reader.home.internal:8443";
            piv_only_cfg.allowed_token_kinds = rr::token_kind_mask_piv_p256;
            piv_only_cfg.credentials = {ca.cert_pem, server_cert.cert_pem, server_cert.key_pem};
            piv_only_cfg.accept_poll_interval = 20ms;
            rt::RemoteReaderServer piv_only_server(
                std::move(piv_only_cfg), allowlist, rt::with_approval,
                [&](const rt::ApprovalRequest&) -> rt::ProxyResponse {
                    ++scoped_calls;
                    return {503, "Unexpected", std::nullopt};
                });
            piv_only_server.start();
            // Resolve a loopback hostname to exercise the production DNS worker.
            const std::string piv_only_conf = dir.write(
                "piv_only.conf",
                "connect_host = localhost\n"
                "port = " + std::to_string(piv_only_server.bound_port()) + "\n"
                "server_dns_name = reader.home.internal\n"
                "host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "client_cert = " + cli_cert_path + "\n"
                "client_key = " + cli_key_path + "\n"
                "timeout_ms = 5000\n");
            const auto res_422 = run({"verify", "--config", piv_only_conf, "--key", mc_spec});
            piv_only_server.stop();
            check(res_422.status == 1 && res_422.out.empty() && scoped_calls.load() == 0
                      && res_422.err == "pylorosctl: Remote reader refused the requested token profile (HTTP 422).\n",
                  "HTTP 422 profile refusal should return clear error before reservation");

            // V7: remote verify fails closed when windows_hello = required, and stays on Protocol 3 when optional.
            const std::string hello_opt_conf = dir.write(
                "hello_opt.conf",
                "connect_host = 127.0.0.1\n"
                "port = " + std::to_string(server.bound_port()) + "\n"
                "server_dns_name = reader.home.internal\n"
                "host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "client_cert = " + cli_cert_path + "\n"
                "client_key = " + cli_key_path + "\n"
                "timeout_ms = 5000\n"
                "windows_hello = optional\n");
            mode.store(0);
            const auto res_hello_opt = run({"verify", "--config", hello_opt_conf, "--key", piv_spec});
            check(res_hello_opt.status == 0 && server_protocol_v3(),
                  "remote verify with windows_hello = optional must use Protocol 3");

            const std::string hello_req_conf = dir.write(
                "hello_req.conf",
                "connect_host = 127.0.0.1\n"
                "port = " + std::to_string(server.bound_port()) + "\n"
                "server_dns_name = reader.home.internal\n"
                "host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "client_cert = " + cli_cert_path + "\n"
                "client_key = " + cli_key_path + "\n"
                "timeout_ms = 45000\n"
                "windows_hello = required\n");
            expect_throws(
                [&] { return run({"verify", "--config", hello_req_conf, "--key", piv_spec}); },
                "windows_hello = required disables card verification",
                "remote verify accepted windows_hello = required");
        }

        server.stop();
        test_doctor_connect(dir, ca, server_cert);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
