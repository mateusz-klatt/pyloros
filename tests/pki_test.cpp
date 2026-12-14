#include "pki_cli.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/token.hpp"

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <chrono>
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
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

using namespace std::chrono_literals;
namespace fs = std::filesystem;
namespace pki = pyloros::pki;
namespace rr = pyloros::remote_reader;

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
        operation();
    } catch (const std::runtime_error& error) {
        check(std::string_view(error.what()).find(expected_fragment) != std::string_view::npos, message);
        return;
    }
    throw std::runtime_error(message);
}

struct TempDir {
    fs::path path = fs::temp_directory_path() / ("pyloros-pki-test-" + std::to_string(std::random_device{}()));

    TempDir() { check(fs::create_directories(path), "Failed to create temporary PKI test directory"); }
    ~TempDir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

struct CliResult {
    int status;
    std::string out;
    std::string err;
};

CliResult run_pki(std::initializer_list<std::string_view> args)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_pki_cli(std::span(args.begin(), args.size()), out, err);
    return {status, out.str(), err.str()};
}

void expect_usage(std::initializer_list<std::string_view> args, const char* message)
{
    const auto res = run_pki(args);
    check(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n"), message);
}

std::string write_pubkey_pem(EVP_PKEY* key)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr, "Failed to allocate test public key BIO");
    check(PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to serialize test public key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty test public key PEM");
    return {data, static_cast<std::size_t>(size)};
}

pyloros::piv::Bytes sign_piv_challenge(EVP_PKEY* token_key, const pyloros::piv::Challenge& challenge)
{
    const auto message = pyloros::piv::authentication_message(challenge);
    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(ctx != nullptr, "Failed to allocate test signing context");
    check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, token_key) == 1,
          "Failed to initialize test signing");
    std::size_t length = 0;
    check(EVP_DigestSign(ctx.get(), nullptr, &length, message.data(), message.size()) == 1,
          "Failed to query test signature length");
    pyloros::piv::Bytes sig(length);
    check(EVP_DigestSign(ctx.get(), sig.data(), &length, message.data(), message.size()) == 1,
          "Failed to sign test PIV challenge");
    sig.resize(length);
    return sig;
}

void test_pki_library()
{
    const auto ca = pki::generate_ca();
    const auto ca2 = pki::generate_ca("Pyloros-Test_01 CA", 30);
    check(!ca.cert_pem.empty() && !ca.key_pem.empty(), "Generated CA PEMs must not be empty");
    check(ca.fingerprint != ca2.fingerprint, "Two freshly generated CAs must have distinct fingerprints");
    check(rr::certificate_sha256_pem(ca.cert_pem) == ca.fingerprint, "CA fingerprint mismatch");

    // Invalid CA parameters.
    expect_throws([] { static_cast<void>(pki::generate_ca("")); }, "Invalid CA common name",
                  "Empty CA CN accepted");
    expect_throws([] { static_cast<void>(pki::generate_ca(std::string(65, 'A'))); }, "Invalid CA common name",
                  "Oversized CA CN accepted");
    expect_throws([] { static_cast<void>(pki::generate_ca("Bad\nCA")); }, "Invalid CA common name",
                  "Control char in CA CN accepted");
    expect_throws([] { static_cast<void>(pki::generate_ca("Bad\x7f" "CA")); }, "Invalid CA common name",
                  "DEL char in CA CN accepted");
    expect_throws([] { static_cast<void>(pki::generate_ca("Valid CA", 0)); }, "at least 1 day",
                  "Zero CA validity accepted");
    expect_throws([] { static_cast<void>(pki::generate_ca("Valid CA", 3651)); }, "3650 days",
                  "Excessive CA validity accepted");

    // Server and client certificate issuance (including digits, uppercase, lowercase, hyphens, underscores, dots).
    const auto server = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader-01.Home.Internal", 90);
    const auto single_label = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "localhost", 1);
    const auto client = pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "Workstation-01_a.local", 90);
    check(rr::certificate_sha256_pem(server.cert_pem) == server.fingerprint, "Server fingerprint mismatch");
    check(rr::certificate_sha256_pem(single_label.cert_pem) == single_label.fingerprint, "Localhost fingerprint mismatch");
    check(rr::certificate_sha256_pem(client.cert_pem) == client.fingerprint, "Client fingerprint mismatch");

    // Invalid server DNS names (including wildcard and character-range boundaries).
    for (const std::string& bad_dns : {std::string{},
                                       std::string(254, 'a'),
                                       std::string(64, 'a') + ".local",
                                       std::string(".leading.local"),
                                       std::string("trailing.local."),
                                       std::string("double..dot"),
                                       std::string("-bad.local"),
                                       std::string("bad-.local"),
                                       std::string("*.home.internal"),
                                       std::string("bad_underscore.local"),
                                       std::string("bad/slash.local"),
                                       std::string("bad:8443"),
                                       std::string("bad[bracket"),
                                       std::string("bad~tilde")}) {
        expect_throws([&] { static_cast<void>(pki::issue_server_certificate(ca.cert_pem, ca.key_pem, bad_dns)); },
                      "Invalid server DNS name", "Invalid server DNS name was accepted");
    }

    // Invalid client host names.
    for (const std::string& bad_host : {std::string{},
                                        std::string(65, 'h'),
                                        std::string("bad host"),
                                        std::string("bad/host"),
                                        std::string("bad:host"),
                                        std::string("bad[host"),
                                        std::string("bad~host")}) {
        expect_throws([&] { static_cast<void>(pki::issue_client_certificate(ca.cert_pem, ca.key_pem, bad_host)); },
                      "Invalid client host name", "Invalid client host name was accepted");
    }

    // Invalid CA credentials & validity for leaf issuance.
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate("", ca.key_pem, "reader.local")); },
                  "CA certificate PEM is empty", "Empty CA cert accepted");
    expect_throws(
        [&] {
            static_cast<void>(pki::issue_server_certificate(
                std::string(rr::max_pem_size + 1, 'A'), ca.key_pem, "reader.local"));
        },
        "too large", "Oversized CA cert accepted");
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate("not-a-pem", ca.key_pem, "reader.local")); },
                  "parse CA certificate", "Malformed CA cert accepted");
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate(ca.cert_pem, "", "reader.local")); },
                  "CA private key PEM is empty", "Empty CA key accepted");
    expect_throws(
        [&] {
            static_cast<void>(pki::issue_server_certificate(
                ca.cert_pem, std::string(rr::max_pem_size + 1, 'K'), "reader.local"));
        },
        "too large", "Oversized CA key accepted");
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate(ca.cert_pem, "not-a-key", "reader.local")); },
                  "parse CA private key", "Malformed CA key accepted");
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate(server.cert_pem, server.key_pem, "a.local")); },
                  "not a valid CA", "Non-CA leaf cert accepted as signing CA");
    expect_throws([&] { static_cast<void>(pki::issue_server_certificate(ca.cert_pem, ca2.key_pem, "a.local")); },
                  "does not match", "Mismatched CA cert and key accepted");
    expect_throws([&] { static_cast<void>(pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "host", 0)); },
                  "at least 1 day", "Zero leaf validity accepted");
    expect_throws([&] { static_cast<void>(pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "host", 3651)); },
                  "3650 days", "Excessive leaf validity accepted");

    // Real mTLS 1.3 proof exchange using certs generated by pyloros::pki.
    const rr::TlsCredentials server_creds{ca.cert_pem, server.cert_pem, server.key_pem};
    const rr::TlsCredentials client_creds{ca.cert_pem, client.cert_pem, client.key_pem};
    rr::ClientAllowlist allowlist;
    allowlist.enroll(client.fingerprint, "workstation-1");

    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> token_key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
    check(token_key != nullptr, "Failed to generate P-256 test token key");
    const auto enrolled_pub = pyloros::piv::read_public_key_pem(write_pubkey_pem(token_key.get()));
    const auto challenge = pyloros::piv::generate_challenge();
    const auto base = std::chrono::steady_clock::time_point{100s};
    auto fixed_clock = [&] { return base; };

    const auto signer = [&](const pyloros::piv::Challenge& ch) {
        return pyloros::token::Proof{pyloros::token::Kind::piv_p256, sign_piv_challenge(token_key.get(), ch), {}};
    };
    rr::PendingAttempt attempt("reader-01.Home.Internal", "alice", enrolled_pub, challenge, 5s, fixed_clock);
    const auto res = rr::exchange_proof_over_mtls_pair(
        client_creds, server_creds, "reader-01.Home.Internal", "reader-01.Home.Internal:8443",
        allowlist, signer, attempt);
    check(res.verified && res.http_status == 200 && res.authorized_client_host == "workstation-1",
          "mTLS 1.3 handshake failed with pyloros::pki certificates");

    // Verify exact DNS SAN and EKU enforcement on issued certificates.
    rr::PendingAttempt wrong_dns("other.Home.Internal", "alice", enrolled_pub, challenge, 5s, fixed_clock);
    expect_throws(
        [&] {
            static_cast<void>(rr::exchange_proof_over_mtls_pair(
                client_creds, server_creds, "other.Home.Internal", "other.Home.Internal:8443",
                allowlist, signer, wrong_dns));
        },
        "mTLS client handshake failed", "Issued server cert accepted for mismatched DNS SAN");

    const rr::TlsCredentials swapped_client_as_server{ca.cert_pem, client.cert_pem, client.key_pem};
    rr::PendingAttempt wrong_eku("Workstation-01_a.local", "alice", enrolled_pub, challenge, 5s, fixed_clock);
    expect_throws(
        [&] {
            static_cast<void>(rr::exchange_proof_over_mtls_pair(
                client_creds, swapped_client_as_server, "Workstation-01_a.local", "Workstation-01_a.local:8443",
                allowlist, signer, wrong_eku));
        },
        "mTLS client handshake failed", "Issued clientAuth cert accepted as server certificate");
}

void test_pki_cli()
{
    const TempDir temp;
    const auto ca_dir = temp.path / "nested" / "ca";
    const auto ca_cert = ca_dir / "ca.pem";
    const auto ca_key = ca_dir / "ca.key";
    const auto srv_cert = ca_dir / "server.pem";
    const auto srv_key = ca_dir / "server.key";
    const auto cli_cert = ca_dir / "client.pem";
    const auto cli_key = ca_dir / "client.key";

    // Usage & option validation errors.
    expect_usage({}, "Missing pki subcommand did not show usage");
    expect_usage({"unknown"}, "Unknown pki subcommand did not show usage");
    expect_usage({"init-ca"}, "init-ca without --out-dir accepted");
    expect_usage({"init-ca", "--out-dir"}, "init-ca with missing --out-dir value accepted");
    expect_usage({"init-ca", "--out-dir", ""}, "init-ca with empty --out-dir value accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--out-dir", ca_dir.string()},
                 "Duplicate --out-dir accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--unknown"}, "Unknown flag in init-ca accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--days"}, "Missing --days value accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--days", ""}, "Empty --days value accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--days", "abc"}, "Non-numeric --days accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--days", "10x"}, "Trailing chars in --days accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--days", "10", "--days", "20"},
                 "Duplicate --days accepted");
    expect_usage({"init-ca", "--out-dir", ca_dir.string(), "--force", "--force"},
                 "Duplicate --force accepted");

    // init-ca happy path.
    const auto init_ok = run_pki({"init-ca", "--out-dir", ca_dir.string()});
    check(init_ok.status == 0 && init_ok.err.empty()
              && init_ok.out.find("CA certificate written:") != std::string::npos
              && init_ok.out.find("CA private key written:") != std::string::npos
              && init_ok.out.find("CA fingerprint (SHA-256):") != std::string::npos,
          "init-ca happy path failed");
    check(fs::exists(ca_cert) && fs::exists(ca_key), "init-ca did not create ca.pem and ca.key");
#ifndef _WIN32
    struct stat key_stat{};
    check(::stat(ca_key.c_str(), &key_stat) == 0 && (key_stat.st_mode & 0777) == 0600,
          "CA private key does not have 0600 permissions");
    struct stat cert_stat{};
    check(::stat(ca_cert.c_str(), &cert_stat) == 0 && (cert_stat.st_mode & 0777) == 0644,
          "CA certificate does not have 0644 permissions");
#endif

    // Refuses overwrite without --force (cert exists, and only key exists).
    expect_throws([&] { static_cast<void>(run_pki({"init-ca", "--out-dir", ca_dir.string()})); },
                  "already exists", "init-ca overwrote existing ca.pem without --force");
    fs::remove(ca_cert);
    expect_throws([&] { static_cast<void>(run_pki({"init-ca", "--out-dir", ca_dir.string()})); },
                  "already exists", "init-ca overwrote existing ca.key without --force");

    // Overwrites cleanly with --force, custom --cn and --days.
    const auto init_force = run_pki(
        {"init-ca", "--out-dir", ca_dir.string(), "--cn", "Custom Root CA", "--days", "30", "--force"});
    check(init_force.status == 0 && init_force.err.empty(), "init-ca --force failed");

    // Uncreatable directory (regular file occupying path).
    const auto blocking_file = temp.path / "file-not-dir";
    {
        std::ofstream f(blocking_file, std::ios::binary);
        f << "block";
    }
    expect_throws([&] { static_cast<void>(run_pki({"init-ca", "--out-dir", blocking_file.string()})); },
                  "Could not create CA output directory", "init-ca succeeded on non-directory path");

    // issue-server and issue-client missing-option matrix.
    expect_usage({"issue-server"}, "issue-server with no options accepted");
    expect_usage({"issue-server", "--ca-cert", ca_cert.string()}, "issue-server missing --ca-key accepted");
    expect_usage({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string()},
                 "issue-server missing --dns accepted");
    expect_usage({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                  "--dns", "reader.home.internal"},
                 "issue-server missing --out-cert accepted");
    expect_usage({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                  "--dns", "reader.home.internal", "--out-cert", srv_cert.string()},
                 "issue-server missing --out-key accepted");
    expect_usage({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                  "--dns", "reader.home.internal", "--out-cert", srv_cert.string(),
                  "--out-key", srv_key.string(), "--bogus"},
                 "issue-server unknown option accepted");

    // issue-server happy path, overwrite refusal, and --force overwrite.
    const auto srv_ok = run_pki({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                 "--dns", "reader.home.internal", "--out-cert", srv_cert.string(),
                                 "--out-key", srv_key.string(), "--days", "90"});
    check(srv_ok.status == 0 && srv_ok.err.empty()
              && srv_ok.out.find("Server certificate written:") != std::string::npos
              && srv_ok.out.find("Server DNS SAN: reader.home.internal\n") != std::string::npos
              && srv_ok.out.find("Server fingerprint (SHA-256):") != std::string::npos,
          "issue-server happy path failed");

    expect_throws(
        [&] {
            static_cast<void>(run_pki({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                       "--dns", "reader.home.internal", "--out-cert", srv_cert.string(),
                                       "--out-key", srv_key.string()}));
        },
        "already exists", "issue-server overwrote existing cert without --force");
    fs::remove(srv_cert);
    expect_throws(
        [&] {
            static_cast<void>(run_pki({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                       "--dns", "reader.home.internal", "--out-cert", srv_cert.string(),
                                       "--out-key", srv_key.string()}));
        },
        "already exists", "issue-server overwrote existing key without --force");
    const auto srv_force = run_pki({"issue-server", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                    "--dns", "reader.home.internal", "--out-cert", srv_cert.string(),
                                    "--out-key", srv_key.string(), "--force"});
    check(srv_force.status == 0 && srv_force.err.empty(), "issue-server --force failed");

    // issue-client happy path + allow_client line matching pki fingerprint.
    const auto cli_ok = run_pki({"issue-client", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                 "--name", "holzera", "--out-cert", cli_cert.string(),
                                 "--out-key", cli_key.string()});
    check(cli_ok.status == 0 && cli_ok.err.empty()
              && cli_ok.out.find("Client certificate written:") != std::string::npos
              && cli_ok.out.find("allow_client = ") != std::string::npos,
          "issue-client happy path failed");

    const auto fp_res = run_pki({"fingerprint", cli_cert.string()});
    check(fp_res.status == 0 && fp_res.err.empty() && fp_res.out.size() == 65 && fp_res.out.back() == '\n',
          "pki fingerprint output invalid");
    const auto expected_allow = "allow_client = " + fp_res.out.substr(0, 64) + " holzera\n";
    check(cli_ok.out.find(expected_allow) != std::string::npos,
          "issue-client allow_client line did not match pki fingerprint");

    // fingerprint usage & file error cases.
    expect_usage({"fingerprint"}, "fingerprint without path accepted");
    expect_usage({"fingerprint", cli_cert.string(), "extra"}, "fingerprint with extra arg accepted");
    expect_usage({"fingerprint", ""}, "fingerprint with empty path accepted");
    expect_usage({"fingerprint", "--help"}, "fingerprint with flag accepted");
    expect_throws([&] { static_cast<void>(run_pki({"fingerprint", (temp.path / "missing.pem").string()})); },
                  "Could not open", "Missing fingerprint file did not fail");

    const auto huge_file = temp.path / "huge.pem";
    {
        std::ofstream f(huge_file, std::ios::binary);
        f << std::string(rr::max_pem_size + 1, 'X');
    }
    expect_throws([&] { static_cast<void>(run_pki({"fingerprint", huge_file.string()})); },
                  "exceeds maximum size", "Oversized PEM file did not fail");

    // Unwritable output target (non-existent parent directory).
    const auto missing_parent = temp.path / "no-such-dir" / "out.pem";
    const auto missing_parent_key = temp.path / "no-such-dir" / "out.key";
    expect_throws(
        [&] {
            static_cast<void>(run_pki({"issue-client", "--ca-cert", ca_cert.string(), "--ca-key", ca_key.string(),
                                       "--name", "holzera", "--out-cert", missing_parent.string(),
                                       "--out-key", missing_parent_key.string()}));
        },
        "Could not", "Issuing into missing parent directory succeeded");
}

} // namespace

int main()
{
    try {
        test_pki_library();
        test_pki_cli();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
