#include "doctor_cli.hpp"
#include "remote_config_internal.hpp"
#include "windows_acl_test_helper.hpp"

#include "pyloros/pcsc.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <ctime>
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

namespace fs = std::filesystem;
namespace pki = pyloros::pki;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;

const std::string picc = "ACS ACR1252 1S CL Reader PICC 0";
const std::string compatible = "Test Contactless Reader 0";
std::vector<std::string> stub_readers;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct TempDir {
    fs::path path = fs::temp_directory_path() / ("pyloros-doctor-test-" + std::to_string(std::random_device{}()));

    TempDir()
    {
        check(fs::create_directories(path), "Could not create temp doctor directory");
#ifdef _WIN32
        pyloros::test_support::restrict_windows_test_dir(path);
#endif
    }
    ~TempDir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }

    fs::path write(std::string_view name, std::string_view content) const
    {
        const auto file_path = path / name;
        std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
        check(out.is_open(), "Could not create test file");
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        check(static_cast<bool>(out), "Could not write test file");
        out.close();
#ifndef _WIN32
        const mode_t mode = name.ends_with(".key") ? 0600 : 0644;
        check(::chmod(file_path.c_str(), mode) == 0, "Could not set test file permissions");
#else
        if (name.ends_with(".key")) {
            pyloros::test_support::restrict_windows_key_file(file_path);
        }
#endif
        return file_path;
    }
};

struct CliResult {
    int status;
    std::string out;
    std::string err;
};

CliResult run_doctor(std::initializer_list<std::string_view> args, const pyloros::DoctorRuntime& runtime)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_doctor_cli(std::span(args.begin(), args.size()), out, err, runtime);
    return {status, out.str(), err.str()};
}

void expect_usage(std::initializer_list<std::string_view> args)
{
    const auto res = run_doctor(args, {});
    check(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n"),
          "Expected doctor usage error");
}

pki::KeyPairPem make_server_cert(const pki::KeyPairPem& issuer,
                                 const char* subject_alt_name,
                                 bool use_empty_issuer_name = false)
{
    auto read_bio = [](std::string_view pem) {
        return std::unique_ptr<BIO, decltype(&BIO_free)>(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    };
    const auto ca_bio = read_bio(issuer.cert_pem);
    const auto key_bio = read_bio(issuer.key_pem);
    std::unique_ptr<X509, decltype(&X509_free)> ca(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), &X509_free);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ca_key(
        PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> leaf_key(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
    check(ca && ca_key && leaf_key && cert, "Failed to allocate test server cert");
    check(X509_set_version(cert.get(), 2) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 42) == 1
              && X509_time_adj_ex(X509_getm_notBefore(cert.get()), 0, -60, nullptr) != nullptr
              && X509_time_adj_ex(X509_getm_notAfter(cert.get()), 90, 0, nullptr) != nullptr
              && X509_set_pubkey(cert.get(), leaf_key.get()) == 1,
          "Failed to populate test server cert");
    if (!use_empty_issuer_name) {
        check(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.get())) == 1,
              "Failed to set test server cert issuer name");
    }
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, ca.get(), cert.get(), nullptr, nullptr, 0);
    for (const auto& [nid, val] : std::initializer_list<std::pair<int, const char*>>{
             {NID_ext_key_usage, "serverAuth"}, {NID_subject_alt_name, subject_alt_name}}) {
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
            X509V3_EXT_conf_nid(nullptr, &ctx, nid, val), &X509_EXTENSION_free);
        check(ext && X509_add_ext(cert.get(), ext.get(), -1) == 1, "Failed to add test cert extension");
    }
    check(X509_sign(cert.get(), ca_key.get(), EVP_sha256()) > 0, "Failed to sign test server cert");

    auto to_pem = [](auto fn, auto* obj) {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
        check(bio && fn(bio.get(), obj) == 1, "Failed to write PEM");
        const char* data = nullptr;
        const auto len = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(len));
    };
    const auto cert_pem = to_pem(&PEM_write_bio_X509, cert.get());
    const auto key_pem = to_pem([](BIO* b, EVP_PKEY* k) {
        return PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr);
    }, leaf_key.get());
    return {cert_pem, key_pem, rr::certificate_sha256_pem(cert_pem)};
}

std::string encrypt_test_key(std::string_view pem)
{
    const std::unique_ptr<BIO, decltype(&BIO_free)> input(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    check(input != nullptr, "Failed to allocate test key input BIO");
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(input.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    const std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), &BIO_free);
    std::string password = "doctor-test-passphrase";
    check(key && output && PEM_write_bio_PKCS8PrivateKey(output.get(), key.get(), EVP_aes_256_cbc(),
                                                        password.data(), static_cast<int>(password.size()),
                                                        nullptr, nullptr) == 1,
          "Failed to encrypt test key");
    const char* data = nullptr;
    const auto length = BIO_get_mem_data(output.get(), &data);
    return std::string(data, static_cast<std::size_t>(length));
}

} // namespace

namespace pyloros {

std::vector<std::string> list_readers()
{
    return stub_readers;
}

} // namespace pyloros

int main()
{
    try {
        // Usage validation.
        expect_usage({"--unknown"});
        expect_usage({"--proxy-config"});
        expect_usage({"--proxy-config", ""});
        expect_usage({"--proxy-config", "a", "--proxy-config", "b"});
        expect_usage({"--remote-config"});
        expect_usage({"--remote-config", "a", "--remote-config", "b"});
        expect_usage({"--reader"});
        expect_usage({"--reader", ""});
        expect_usage({"--reader", "a", "--reader", "b"});
        expect_usage({"--connect"});
        expect_usage({"--proxy-config", "a", "--connect"});
        expect_usage({"--remote-config", "a", "--connect", "--connect"});

        // Default 3-arg overload with stubbed list_readers, default version and default clock.
        stub_readers = {picc};
        {
            std::ostringstream out;
            std::ostringstream err;
            const int status = pyloros::run_doctor_cli({}, out, err);
            check(status == 0 && err.str().empty()
                      && out.str().find("[OK]   PC/SC reader:") != std::string::npos
                      && out.str().find("Doctor OK (0 warning(s)).") != std::string::npos,
                  "Default doctor overload failed");
        }

        const std::time_t now = std::time(nullptr);
        const pyloros::DoctorRuntime ok_rt{
            [] { return std::vector<std::string>{picc}; },
            [now] { return now; },
            "1.0.0-test",
        };

        // Reader warning / failure cases.
        {
            const pyloros::DoctorRuntime empty_rt{[] { return std::vector<std::string>{}; }, [now] { return now; }, "1.0.0"};
            const auto res = run_doctor({}, empty_rt);
            check(res.status == 0 && res.out.find("[WARN] PC/SC readers: none detected") != std::string::npos
                      && res.out.find("Doctor OK (1 warning(s)).") != std::string::npos,
                  "Empty reader list should warn and exit 0");
        }
        {
            const pyloros::DoctorRuntime throw_rt{
                []() -> std::vector<std::string> { throw std::runtime_error("SCardSvr stopped"); },
                [now] { return now; },
                "1.0.0",
            };
            const auto res = run_doctor({}, throw_rt);
            check(res.status == 1 && res.out.find("[FAIL] PC/SC reader: SCardSvr stopped") != std::string::npos,
                  "Throwing list_readers must fail doctor");
        }
        {
            const pyloros::DoctorRuntime multi_rt{
                [] { return std::vector<std::string>{compatible, "Second Reader 1"}; },
                [now] { return now; },
                "1.0.0",
            };
            const auto fail_res = run_doctor({}, multi_rt);
            check(fail_res.status == 1 && fail_res.out.find("[FAIL] PC/SC reader:") != std::string::npos,
                  "Ambiguous readers without --reader must fail");
            const auto pick_res = run_doctor({"--reader", compatible}, multi_rt);
            check(pick_res.status == 0 && pick_res.out.find("[OK]   PC/SC reader: '" + compatible + "'") != std::string::npos,
                  "Explicit --reader selection failed");
        }

        // Build real PKI certificates for proxy & remote config checks.
        const TempDir temp;
        const auto ca = pki::generate_ca("Doctor Test CA", 365);
        const auto other_ca = pki::generate_ca("Other CA", 365);
        const auto server = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.home.internal", 90);
        const auto short_server = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.home.internal", 10);
        const auto wrong_ca_server = pki::issue_server_certificate(other_ca.cert_pem, other_ca.key_pem, "reader.home.internal", 90);
        const auto wrong_dns_server = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "other.home.internal", 90);
        const auto client = pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "workstation", 90);

        const auto ca_pem = temp.write("ca.pem", ca.cert_pem);
        const auto srv_pem = temp.write("server.pem", server.cert_pem);
        const auto srv_key = temp.write("server.key", server.key_pem);
        const auto short_pem = temp.write("short.pem", short_server.cert_pem);
        const auto short_key = temp.write("short.key", short_server.key_pem);
        const auto wrong_ca_pem = temp.write("wrong_ca.pem", wrong_ca_server.cert_pem);
        const auto wrong_ca_key = temp.write("wrong_ca.key", wrong_ca_server.key_pem);
        const auto wrong_dns_pem = temp.write("wrong_dns.pem", wrong_dns_server.cert_pem);
        const auto wrong_dns_key = temp.write("wrong_dns.key", wrong_dns_server.key_pem);
        const auto cli_pem = temp.write("client.pem", client.cert_pem);
        const auto cli_key = temp.write("client.key", client.key_pem);
        const auto cli_fp = rr::fingerprint_hex(client.fingerprint);

        auto write_proxy = [&](std::string_view name,
                               std::string_view listen_host,
                               std::string_view host_hdr,
                               const fs::path& ca_path,
                               const fs::path& cert_path,
                               const fs::path& key_path,
                               std::string_view reader_line = {}) {
            std::ostringstream cfg;
            cfg << "listen_host = " << listen_host << '\n';
            cfg << "listen_port = 8443\n";
            cfg << "expected_host_header = " << host_hdr << '\n';
            cfg << "ca_cert = " << ca_path.string() << '\n';
            cfg << "server_cert = " << cert_path.string() << '\n';
            cfg << "server_key = " << key_path.string() << '\n';
            cfg << "allow_client = " << cli_fp << " workstation\n";
            if (!reader_line.empty()) {
                cfg << "reader = " << reader_line << '\n';
            }
            return temp.write(name, cfg.str());
        };

        // 1. Happy path loopback 127.0.0.1 + remote config together.
        const auto proxy_ok_cfg = write_proxy("proxy_ok.conf", "127.0.0.1", "reader.home.internal:8443", ca_pem, srv_pem, srv_key);
        const auto remote_ok_cfg = temp.write(
            "remote_ok.conf",
            "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
            "host_header = reader.home.internal:8443\nca_cert = "
                + ca_pem.string() + "\nclient_cert = " + cli_pem.string() + "\nclient_key = " + cli_key.string() + "\n");
        {
            const auto res = run_doctor({"--proxy-config", proxy_ok_cfg.string(), "--remote-config", remote_ok_cfg.string()}, ok_rt);
            check(res.status == 0
                      && res.out.find("pylorosctl 1.0.0-test") != std::string::npos
                      && res.out.find("[OK]   Proxy config:") != std::string::npos
                      && res.out.find("[OK]   Proxy DNS SAN: matches 'reader.home.internal'") != std::string::npos
                      && res.out.find("[OK]   Remote client fingerprint: " + cli_fp) != std::string::npos
                      && res.out.find("[INFO]") == std::string::npos
                      && res.out.find("Doctor OK (0 warning(s)).") != std::string::npos,
                  "Combined happy-path doctor check failed");
        }
        {
            std::size_t reader_calls = 0;
            const pyloros::DoctorRuntime remote_rt{
                [&]() -> std::vector<std::string> {
                    ++reader_calls;
                    throw std::runtime_error("No local PC/SC service");
                },
                [now] { return now; },
                "1.0.0-test",
            };
            const auto remote_only = run_doctor({"--remote-config", remote_ok_cfg.string()}, remote_rt);
            check(remote_only.status == 0 && reader_calls == 0
                      && remote_only.out.find("[OK]   Remote config:") != std::string::npos,
                  "Remote-only doctor should not query PC/SC");
            const auto explicit_reader = run_doctor(
                {"--remote-config", remote_ok_cfg.string(), "--reader", picc}, remote_rt);
            check(explicit_reader.status == 1 && reader_calls == 1
                      && explicit_reader.out.find("[FAIL] PC/SC reader:") != std::string::npos,
                  "Doctor should still check an explicit reader");
        }
        // --connect hands the loaded configuration to the check, and only when asked to.
        {
            std::size_t probe_calls = 0;
            int answer = 503;
            pyloros::DoctorRuntime connect_rt = ok_rt;
            connect_rt.probe_remote = [&](const rt::ClientEndpoint& endpoint, std::chrono::milliseconds timeout,
                                          rt::ProbeStep&) {
                ++probe_calls;
                check(endpoint.connect_host == "127.0.0.1" && endpoint.port == 8443
                          && endpoint.server_dns_name == "reader.home.internal"
                          && endpoint.host_header == "reader.home.internal:8443"
                          && endpoint.credentials.ca_pem == ca.cert_pem
                          && endpoint.credentials.cert_pem == client.cert_pem
                          && endpoint.credentials.key_pem == client.key_pem
                          && timeout == pyloros::remote_config::default_client_timeout,
                      "Doctor passed a different configuration to the connection check");
                return answer;
            };
            const auto offline = run_doctor({"--remote-config", remote_ok_cfg.string()}, connect_rt);
            check(offline.status == 0 && probe_calls == 0
                      && offline.out.find("Remote connection") == std::string::npos,
                  "Doctor must stay offline without --connect");
            // Only a refusal of the version is good news. A proxy that accepts the check is not one of ours.
            for (const int status : {102, 200, 503}) {
                answer = status;
                probe_calls = 0;
                const auto unexpected =
                    run_doctor({"--connect", "--remote-config", remote_ok_cfg.string()}, connect_rt);
                check(unexpected.status == 1 && probe_calls == 1
                          && unexpected.out.find(
                                 "[FAIL] Remote connection: unexpected answer (HTTP " + std::to_string(status)
                                 + "). Check that connect_host and port belong to pylorosctl serve-proxy.\n"
                                   "Doctor found 1 error(s)") != std::string::npos,
                      "An unknown answer must fail the connection check");
            }
            pyloros::DoctorRuntime silent_rt = ok_rt;
            silent_rt.probe_remote = [](const rt::ClientEndpoint&, std::chrono::milliseconds, rt::ProbeStep&) -> int {
                throw rt::RemoteTimeoutError("Remote reader operation timed out");
            };
            const auto silent = run_doctor({"--connect", "--remote-config", remote_ok_cfg.string()}, silent_rt);
            check(silent.status == 1
                      && silent.out.find(
                             "[FAIL] Remote connection: the proxy accepted the connection but did not answer in time. "
                             "It may be paused, for example by selected text in its console window, or busy. Try "
                             "again, then restart it.\nDoctor found 1 error(s)") != std::string::npos,
                  "A proxy that does not answer must not be blamed on the certificate");
            probe_calls = 0;
            const auto broken = run_doctor(
                {"--remote-config", (temp.path / "missing-remote.conf").string(), "--connect"}, connect_rt);
            check(broken.status == 1 && probe_calls == 0
                      && broken.out.find("[FAIL] Remote config:") != std::string::npos,
                  "Doctor must not connect with a configuration that it cannot load");
        }
        const auto remote_relative_key = temp.write(
            "remote_relative.conf",
            "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\nca_cert = "
                + ca_pem.string() + "\nclient_cert = " + cli_pem.string() + "\nclient_key = client.key\n");
        {
            const auto res = run_doctor({"--remote-config", remote_relative_key.string()}, ok_rt);
            check(res.status == 1
                      && res.out.find("Remote client_key path must be absolute") != std::string::npos,
                  "Doctor accepted a relative client key path");
        }

        // 2. IPv6 loopback ::1 + host header without port (and mixed-case DNS SAN match).
        const auto proxy_v6 = write_proxy("proxy_v6.conf", "::1", "Reader.Home.Internal", ca_pem, srv_pem, srv_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_v6.string()}, ok_rt);
            check(res.status == 0 && res.out.find("[INFO]") == std::string::npos
                      && res.out.find("[OK]   Proxy DNS SAN: matches 'Reader.Home.Internal'") != std::string::npos,
                  "IPv6 loopback proxy check failed");
        }

        // 3. Network-bound listen_host + reader from config (and --reader overriding config).
        const auto proxy_net = write_proxy("proxy_net.conf", "192.0.2.10", "reader.home.internal:8443",
                                           ca_pem, srv_pem, srv_key, compatible);
        {
            const pyloros::DoctorRuntime two_rt{
                [] { return std::vector<std::string>{picc, compatible}; },
                [now] { return now; },
                "1.0.0",
            };
            const auto from_cfg = run_doctor({"--proxy-config", proxy_net.string()}, two_rt);
            check(from_cfg.status == 0
                      && from_cfg.out.find("[INFO] Proxy listen_host '192.0.2.10'") != std::string::npos
                      && from_cfg.out.find("[OK]   PC/SC reader: '" + compatible + "'") != std::string::npos,
                  "Network-bound proxy config reader fallback failed");
            const auto cli_override = run_doctor({"--proxy-config", proxy_net.string(), "--reader", picc}, two_rt);
            check(cli_override.status == 0
                      && cli_override.out.find("[OK]   PC/SC reader: '" + picc + "'") != std::string::npos,
                  "CLI --reader did not override proxy config reader");
        }

        // 4. Expiring soon (< 30 days), expired, and not-yet-valid checks.
        const auto proxy_short = write_proxy("proxy_short.conf", "127.0.0.1", "reader.home.internal:8443",
                                             ca_pem, short_pem, short_key);
        {
            const auto warn_res = run_doctor({"--proxy-config", proxy_short.string()}, ok_rt);
            check(warn_res.status == 0
                      && warn_res.out.find("[WARN] Proxy leaf certificate: expires in") != std::string::npos
                      && warn_res.out.find("Doctor OK (1 warning(s)).") != std::string::npos,
                  "Soon-expiring leaf certificate must warn");
        }
        // The warning starts when less than 30 days are left.
        for (const auto& [left, expected] : {
                 std::pair<std::chrono::seconds, const char*>{
                     std::chrono::days(30), "[OK]   Proxy leaf certificate: valid (30 day(s) remaining)\n"},
                 std::pair<std::chrono::seconds, const char*>{
                     std::chrono::days(30) - std::chrono::seconds(1),
                     "[WARN] Proxy leaf certificate: expires in 29 day(s)\n"},
             }) {
            const auto then = std::chrono::system_clock::to_time_t(rr::certificate_not_after(server.cert_pem) - left);
            const pyloros::DoctorRuntime later_rt{
                [] { return std::vector<std::string>{picc}; },
                [then] { return then; },
                "1.0.0",
            };
            const auto later_res = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, later_rt);
            check(later_res.status == 0 && later_res.out.find(expected) != std::string::npos,
                  "The warning must start 30 days before the end");
        }
        {
            const pyloros::DoctorRuntime future_rt{
                [] { return std::vector<std::string>{picc}; },
                [now] { return now + static_cast<std::time_t>(400) * 86400; },
                "1.0.0",
            };
            const auto exp_res = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, future_rt);
            check(exp_res.status == 1 && exp_res.out.find(": expired\n") != std::string::npos,
                  "Expired certificates must fail doctor");
        }
        {
            const pyloros::DoctorRuntime past_rt{
                [] { return std::vector<std::string>{picc}; },
                [now] { return now - static_cast<std::time_t>(10) * 86400; },
                "1.0.0",
            };
            const auto early_res = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, past_rt);
            check(early_res.status == 1 && early_res.out.find(": not yet valid\n") != std::string::npos,
                  "Not-yet-valid certificates must fail doctor");
        }

        // 5. Non-CA cert as CA, wrong CA signature, mismatched DNS SAN, missing configs.
        const auto proxy_non_ca = write_proxy("proxy_non_ca.conf", "127.0.0.1", "reader.home.internal:8443",
                                              cli_pem, srv_pem, srv_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_non_ca.string()}, ok_rt);
            check(res.status == 1
                      && res.out.find("missing CA basic constraints") != std::string::npos
                      && res.out.find("[FAIL] Proxy certificate chain:") != std::string::npos,
                  "Non-CA anchor must fail CA and chain checks");
        }
        const auto proxy_wrong_ca = write_proxy("proxy_wrong_ca.conf", "127.0.0.1", "reader.home.internal:8443",
                                                ca_pem, wrong_ca_pem, wrong_ca_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_wrong_ca.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy certificate chain:") != std::string::npos,
                  "Wrong-CA server cert must fail chain verification");
        }
        const auto wrong_issuer = make_server_cert(ca, "DNS:reader.home.internal", true);
        const auto wrong_issuer_cfg = write_proxy("proxy_wrong_issuer.conf", "127.0.0.1", "reader.home.internal:8443",
                                                   ca_pem, temp.write("wrong_issuer.pem", wrong_issuer.cert_pem),
                                                   temp.write("wrong_issuer.key", wrong_issuer.key_pem));
        {
            const auto res = run_doctor({"--proxy-config", wrong_issuer_cfg.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy certificate chain:") != std::string::npos,
                  "A valid signature with the wrong issuer name must fail chain verification");
        }
        const auto proxy_wrong_key = write_proxy("proxy_wrong_key.conf", "127.0.0.1", "reader.home.internal:8443",
                                                 ca_pem, srv_pem, cli_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_wrong_key.string()}, ok_rt);
            check(res.status == 1 && res.out.find("Host certificate and private key mismatch") != std::string::npos,
                  "Mismatched TLS private key must fail doctor");
        }
        const auto encrypted_key = temp.write("encrypted_server.key", encrypt_test_key(server.key_pem));
        const auto proxy_encrypted_key = write_proxy("proxy_encrypted_key.conf", "127.0.0.1", "reader.home.internal:8443",
                                                     ca_pem, srv_pem, encrypted_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_encrypted_key.string()}, ok_rt);
            check(res.status == 1 && res.out.find("Could not parse private key PEM") != std::string::npos,
                  "Encrypted TLS private key must fail doctor without a passphrase");
        }
        const auto proxy_wrong_dns = write_proxy("proxy_wrong_dns.conf", "127.0.0.1", "reader.home.internal:8443",
                                                 ca_pem, wrong_dns_pem, wrong_dns_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_wrong_dns.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy DNS SAN:") != std::string::npos,
                  "Mismatched server DNS SAN (different length) must fail");
        }
        const auto proxy_same_len_dns = write_proxy("proxy_same_len_dns.conf", "127.0.0.1", "xeader.home.internal:8443",
                                                    ca_pem, srv_pem, srv_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_same_len_dns.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy DNS SAN:") != std::string::npos,
                  "Mismatched server DNS SAN (same length) must fail");
        }
        const auto ip_san = make_server_cert(ca, "IP:127.0.0.1");
        const auto ip_san_pem = temp.write("ip_san.pem", ip_san.cert_pem);
        const auto ip_san_key = temp.write("ip_san.key", ip_san.key_pem);
        const auto proxy_ip_san = write_proxy("proxy_ip_san.conf", "127.0.0.1", "reader.home.internal:8443",
                                              ca_pem, ip_san_pem, ip_san_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_ip_san.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy DNS SAN:") != std::string::npos,
                  "IP-only SAN cert must not match DNS hostname");
        }
        const auto proxy_wrong_eku = write_proxy("proxy_wrong_eku.conf", "127.0.0.1", "reader.home.internal:8443",
                                                 ca_pem, cli_pem, cli_key);
        {
            const auto res = run_doctor({"--proxy-config", proxy_wrong_eku.string()}, ok_rt);
            check(res.status == 1 && res.out.find("[FAIL] Proxy EKU: leaf certificate missing serverAuth") != std::string::npos,
                  "Client cert used as server cert must fail EKU check");
        }
        const auto remote_wrong_host = temp.write(
            "remote_wrong_host.conf",
            "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
            "host_header = mismatch.home.internal:8443\nca_cert = "
                + ca_pem.string() + "\nclient_cert = " + cli_pem.string() + "\nclient_key = " + cli_key.string() + "\n");
        {
            const auto res = run_doctor({"--remote-config", remote_wrong_host.string()}, ok_rt);
            check(res.status == 1
                      && res.out.find("Remote host_header host does not match server_dns_name") != std::string::npos,
                  "Mismatched remote host_header must fail doctor");
        }
        {
            const auto res = run_doctor({"--proxy-config", (temp.path / "missing-proxy.conf").string(),
                                         "--remote-config", (temp.path / "missing-remote.conf").string()},
                                        ok_rt);
            check(res.status == 1
                      && res.out.find("[FAIL] Proxy config:") != std::string::npos
                      && res.out.find("[FAIL] Remote config:") != std::string::npos,
                  "Missing proxy and remote configs must both report [FAIL]");
        }
        // U14: Windows Hello timeout budget warnings in doctor (< 40000 ms client, < 30000 ms proxy).
        {
            const auto remote_hello_short = temp.write(
                "remote_hello_short.conf",
                "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
                "ca_cert = " + ca_pem.string() + "\nclient_cert = " + cli_pem.string()
                    + "\nclient_key = " + cli_key.string() + "\ntimeout_ms = 15000\nwindows_hello = optional\n");
            const auto warn_cli = run_doctor({"--remote-config", remote_hello_short.string()}, ok_rt);
            check(warn_cli.status == 0
                      && warn_cli.out.find("[WARN] Remote timeout_ms: 15000 ms is short for Windows Hello prompts")
                             != std::string::npos
                      && warn_cli.out.find("Doctor OK (1 warning(s)).") != std::string::npos,
                  "Doctor must warn when windows_hello is enabled with timeout_ms < 40000");

            const auto remote_hello_ok = temp.write(
                "remote_hello_ok.conf",
                "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
                "ca_cert = " + ca_pem.string() + "\nclient_cert = " + cli_pem.string()
                    + "\nclient_key = " + cli_key.string() + "\ntimeout_ms = 45000\nwindows_hello = required\n");
            const auto ok_cli = run_doctor({"--remote-config", remote_hello_ok.string()}, ok_rt);
            check(ok_cli.status == 0 && ok_cli.out.find("is short for Windows Hello prompts") == std::string::npos,
                  "Doctor must not warn when windows_hello timeout_ms >= 40000");

            const std::string fp_hex = rr::fingerprint_hex(client.fingerprint);
            const auto proxy_hello_short = temp.write(
                "proxy_hello_short.conf",
                "listen_host = 127.0.0.1\nlisten_port = 8443\nexpected_host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_pem.string() + "\nserver_cert = " + srv_pem.string()
                    + "\nserver_key = " + srv_key.string() + "\nrequest_timeout_ms = 10000\n"
                    + "allow_client = " + fp_hex + " workstation-1\nallow_windows_hello = workstation-1\n");
            const auto warn_prx = run_doctor({"--proxy-config", proxy_hello_short.string()}, ok_rt);
            check(warn_prx.status == 0
                      && warn_prx.out.find("[WARN] Proxy request_timeout_ms: 10000 ms is short for Windows Hello prompts")
                             != std::string::npos
                      && warn_prx.out.find("Doctor OK (1 warning(s)).") != std::string::npos,
                  "Doctor must warn when allow_windows_hello is active with request_timeout_ms < 30000");

            const auto proxy_hello_ok = temp.write(
                "proxy_hello_ok.conf",
                "listen_host = 127.0.0.1\nlisten_port = 8443\nexpected_host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_pem.string() + "\nserver_cert = " + srv_pem.string()
                    + "\nserver_key = " + srv_key.string() + "\nrequest_timeout_ms = 35000\n"
                    + "allow_client = " + fp_hex + " workstation-1\nallow_windows_hello = workstation-1\n");
            const auto ok_prx = run_doctor({"--proxy-config", proxy_hello_ok.string()}, ok_rt);
            check(ok_prx.status == 0 && ok_prx.out.find("is short for Windows Hello prompts") == std::string::npos,
                  "Doctor must not warn when request_timeout_ms >= 30000");

            // 1.7.0 TPM EK CA bundle check in doctor (K3/K4): valid bundle, expiry warning, expired, non-CA.
            const auto ek_bundle = temp.write("tpm-ek-bundle.pem", ca.cert_pem + "\n" + other_ca.cert_pem);
            const auto remote_tpm_ok = temp.write(
                "remote_tpm_ok.conf",
                "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
                "ca_cert = " + ca_pem.string() + "\nclient_cert = " + cli_pem.string()
                    + "\nclient_key = " + cli_key.string() + "\ntimeout_ms = 45000\n"
                    + "windows_hello = required\nwindows_hello_tpm = required\n"
                    + "tpm_ek_ca_cert = " + ek_bundle.string() + "\n");
            const auto tpm_doc_ok = run_doctor({"--remote-config", remote_tpm_ok.string()}, ok_rt);
            check(tpm_doc_ok.status == 0
                      && tpm_doc_ok.out.find("[OK]   Remote TPM EK CA bundle: 2 root certificate(s)\n")
                             != std::string::npos
                      && tpm_doc_ok.out.find("[OK]   Remote TPM EK CA certificate: valid") != std::string::npos,
                  "Doctor must validate configured tpm_ek_ca_cert root bundle");

            const pyloros::DoctorRuntime tpm_exp_rt{
                [] { return std::vector<std::string>{picc}; },
                [now] { return now + static_cast<std::time_t>(400) * 86400; },
                "1.6.0",
            };
            const auto tpm_doc_exp = run_doctor({"--remote-config", remote_tpm_ok.string()}, tpm_exp_rt);
            check(tpm_doc_exp.status == 1
                      && tpm_doc_exp.out.find("[FAIL] Remote TPM EK CA certificate: expired\n") != std::string::npos,
                  "Doctor must fail when a configured TPM EK root CA is expired");

            const auto remote_tpm_non_ca = temp.write(
                "remote_tpm_non_ca.conf",
                "connect_host = 127.0.0.1\nport = 8443\nserver_dns_name = reader.home.internal\n"
                "ca_cert = " + ca_pem.string() + "\nclient_cert = " + cli_pem.string()
                    + "\nclient_key = " + cli_key.string() + "\ntimeout_ms = 45000\n"
                    + "windows_hello = optional\ntpm_ek_ca_cert = " + cli_pem.string() + "\n");
            const auto tpm_doc_bad = run_doctor({"--remote-config", remote_tpm_non_ca.string()}, ok_rt);
            check(tpm_doc_bad.status == 1
                      && tpm_doc_bad.out.find("TPM EK CA certificate missing CA basic constraints")
                             != std::string::npos,
                  "Doctor must reject non-CA certificate in tpm_ek_ca_cert");
        }
#ifdef _WIN32
        // 6. Windows key-file ACL enforcement in doctor (fail-closed: status 1 on violation).
        {
            using pyloros::test_support::apply_null_dacl;
            using pyloros::test_support::apply_protected_sddl;
            using pyloros::test_support::current_user_sid_string;

            const std::wstring me = current_user_sid_string();
            const std::wstring base_aces = L"(A;;GA;;;" + me + L")(A;;GA;;;SY)";

            // Protected user+SY+BA -> 0 warnings, exit 0.
            apply_protected_sddl(srv_key, L"D:P" + base_aces + L"(A;;GA;;;BA)");
            const auto ok_ba = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, ok_rt);
            check(ok_ba.status == 0 && ok_ba.out.find("Doctor OK (0 warning(s)).") != std::string::npos,
                  "user+SY+BA proxy key must pass doctor with 0 warnings");

            // Proxy server key readable by BUILTIN\Users (S-1-5-32-545) -> [FAIL], exit 1.
            apply_protected_sddl(srv_key, L"D:P" + base_aces + L"(A;;GR;;;BU)");
            const auto users_fail = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, ok_rt);
            check(users_fail.status == 1
                      && users_fail.out.find("[FAIL] Proxy config: Private key file is accessible by other accounts (S-1-5-32-545);")
                          != std::string::npos,
                  "Proxy key accessible by BUILTIN\\Users must fail doctor");

            // Remote client key readable by Everyone (S-1-1-0) -> [FAIL], exit 1.
            apply_protected_sddl(cli_key, L"D:P" + base_aces + L"(A;;GR;;;WD)");
            const auto cli_fail = run_doctor({"--remote-config", remote_ok_cfg.string()}, ok_rt);
            check(cli_fail.status == 1
                      && cli_fail.out.find("[FAIL] Remote config: Private key file is accessible by other accounts (S-1-1-0);")
                          != std::string::npos,
                  "Remote client key accessible by Everyone must fail doctor");

            // Deny ACE for an outside account (S-1-5-7) does not cancel its Allow read ACE -> [FAIL], exit 1.
            apply_protected_sddl(cli_key, L"D:P(D;;GR;;;AN)" + base_aces + L"(A;;GR;;;AN)");
            const auto deny_fail = run_doctor({"--remote-config", remote_ok_cfg.string()}, ok_rt);
            check(deny_fail.status == 1
                      && deny_fail.out.find("[FAIL] Remote config: Private key file is accessible by other accounts (S-1-5-7);")
                          != std::string::npos,
                  "Deny ACE must not cancel outside access failure in doctor");
            apply_protected_sddl(cli_key, L"D:P" + base_aces);

            // Inherited ACE for BUILTIN\Users on proxy server key -> [FAIL], exit 1.
            const auto inh_dir = temp.path / "inh-proxy";
            check(fs::create_directory(inh_dir), "Could not create inherited proxy directory");
            apply_protected_sddl(inh_dir,
                                 L"D:P(A;OICI;GA;;;" + me + L")(A;OICI;GA;;;SY)(A;OICI;GR;;;BU)");
            const auto inh_key = inh_dir / "server.key";
            {
                std::ofstream out(inh_key, std::ios::binary | std::ios::trunc);
                out << server.key_pem;
            }
            const auto inh_cfg = write_proxy("proxy_inh.conf", "127.0.0.1", "reader.home.internal:8443",
                                             ca_pem, srv_pem, inh_key);
            const auto inh_fail = run_doctor({"--proxy-config", inh_cfg.string()}, ok_rt);
            check(inh_fail.status == 1
                      && inh_fail.out.find("[FAIL] Proxy config: Private key file is accessible by other accounts (S-1-5-32-545);")
                          != std::string::npos,
                  "Inherited BUILTIN\\Users ACE must fail doctor");

            // NULL DACL -> [FAIL], exit 1.
            apply_null_dacl(srv_key);
            const auto null_fail = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, ok_rt);
            check(null_fail.status == 1
                      && null_fail.out.find("[FAIL] Proxy config: Private key file has an unrestricted (null) DACL;")
                          != std::string::npos,
                  "NULL DACL must fail doctor");
            apply_protected_sddl(srv_key, L"D:P" + base_aces);

            // Reparse point (file symlink) -> [FAIL], exit 1.
            const auto link_key = temp.path / "server-link.key";
            check(::CreateSymbolicLinkW(link_key.c_str(), srv_key.c_str(),
                                        SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0
                      || ::CreateSymbolicLinkW(link_key.c_str(), srv_key.c_str(), 0) != 0,
                  "Could not create test key symlink");
            const auto link_cfg = write_proxy("proxy_link.conf", "127.0.0.1", "reader.home.internal:8443",
                                              ca_pem, srv_pem, link_key);
            const auto link_fail = run_doctor({"--proxy-config", link_cfg.string()}, ok_rt);
            check(link_fail.status == 1
                      && link_fail.out.find("[FAIL] Proxy config: Refusing to follow reparse point for private key file")
                          != std::string::npos,
                  "Reparse point key must fail doctor");

            // Untrusted owner via test seam -> [FAIL], exit 1.
            pyloros::remote_config::detail::arm_next_windows_acl_fault_for_tests(
                pyloros::remote_config::detail::WindowsAclFault::untrusted_owner_sid);
            const auto owner_fail = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, ok_rt);
            check(owner_fail.status == 1
                      && owner_fail.out.find("[FAIL] Proxy config: Private key file owner must be the current user, SYSTEM, or Administrators")
                          != std::string::npos,
                  "Untrusted key owner must fail doctor");

            // Failing GetSecurityInfo via test seam -> [FAIL], exit 1.
            pyloros::remote_config::detail::arm_next_windows_acl_fault_for_tests(
                pyloros::remote_config::detail::WindowsAclFault::get_security_info_failed);
            const auto fail_acl = run_doctor({"--proxy-config", proxy_ok_cfg.string()}, ok_rt);
            check(fail_acl.status == 1
                      && fail_acl.out.find("[FAIL] Proxy config: Could not verify private key file ACL")
                          != std::string::npos,
                  "Failing ACL inspection must fail doctor");
        }
#endif
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
