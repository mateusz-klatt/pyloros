#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "proxy_cli.hpp"
#include "pyloros/remote_config.hpp"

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
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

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

        // 1. CLI option parsing rejections (also covers default 3-arg overload + default ProxyRuntime).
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
                run_with_runtime({"--config", conf_with_reader, "--reader", kReaderB, "--check-config"}, rt_check);
            check(res_override.status == 0 && list_calls == 0, "--check-config with --reader failed");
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
            Challenge current_challenge{};
            const auto select_piv = pyloros::piv::build_select_command();

            pyloros::ProxyRuntime runtime;
            runtime.override_listen_port = static_cast<std::uint16_t>(0);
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
            runtime.wait_until_stop = [&](const rt::RemoteReaderServer& server) {
                rt::ClientEndpoint endpoint;
                endpoint.connect_host = "127.0.0.1";
                endpoint.port = server.bound_port();
                endpoint.server_dns_name = "reader.home.internal";
                endpoint.host_header = "reader.home.internal:8443";
                endpoint.credentials = {ca.cert_pem, client_cert.cert_pem, client_cert.key_pem};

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

                // Unenrolled client certificate rejected with 403 without touching the reader.
                const auto sessions_before = card_sessions.load();
                rt::ClientEndpoint stranger = endpoint;
                stranger.credentials = {ca.cert_pem, unenrolled_cert.cert_pem, unenrolled_cert.key_pem};
                rr::PendingAttempt stranger_attempt("reader.home.internal", "mateusz", account_keys,
                                                    pyloros::piv::generate_challenge(), 5s);
                const auto denied = rt::request_remote_proof(stranger, stranger_attempt);
                check(!denied.verified && denied.http_status == 403 && card_sessions.load() == sessions_before,
                      "Unenrolled client was not rejected by serve-proxy");

                // Exercise the real SIGINT shutdown path cleanly while SignalGuard is active.
                signal_thread = std::thread([] {
                    std::this_thread::sleep_for(25ms);
                    std::raise(SIGINT);
                });
                pyloros::wait_for_proxy_shutdown(server);
            };

            const auto res = run_with_runtime(
                {"--config", conf_with_reader, "--reader", kReaderB}, std::move(runtime));
            if (signal_thread.joinable()) {
                signal_thread.join();
            }
            check(res.status == 0 && card_sessions.load() == 3 && res.err.empty()
                      && res.out.find("Listening on 127.0.0.1:") != std::string::npos
                      && res.out.find("for reader '" + kReaderB + "'") != std::string::npos
                      && res.out.find("Proxy stopped.\n") != std::string::npos,
                  "Live serve-proxy test output mismatch");
        }

        // 5. Unwinding ServerStopGuard when wait_until_stop throws + missing reader + port conflict.
        {
            pyloros::ProxyRuntime rt_throw;
            rt_throw.override_listen_port = static_cast<std::uint16_t>(0);
            rt_throw.list_readers = [] { return std::vector<std::string>{kReaderA}; };
            rt_throw.wait_until_stop = [](const rt::RemoteReaderServer&) {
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

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
