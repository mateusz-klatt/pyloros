#include "../src/remote_config_internal.hpp"
#include "windows_acl_test_helper.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

using namespace std::chrono_literals;
namespace rc = pyloros::remote_config;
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
void expect_rejection(Operation operation, std::string_view expected_fragment, const char* message)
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
        / ("pyloros-remote-config-test-" + std::to_string(std::random_device{}()));

    TempDir()
    {
        check(std::filesystem::create_directory(path), "Failed to create temporary test directory");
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

    std::filesystem::path write(std::string_view name, std::string_view contents) const
    {
        const auto file = path / name;
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << contents;
        out.close();
#ifndef _WIN32
        check(::chmod(file.c_str(), 0600) == 0, "Failed to restrict temporary config or credential permissions");
#else
        if (name.ends_with(".key")) {
            pyloros::test_support::restrict_windows_key_file(file);
        }
#endif
        return file;
    }
};

std::pair<std::string, std::string> make_self_signed_cert_and_key()
{
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
    check(key != nullptr, "Failed to generate test P-256 key");
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate test X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set X509 version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1, "Failed to set X509 serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "Failed to set notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "Failed to set notAfter");
    check(X509_set_pubkey(cert.get(), key.get()) == 1, "Failed to set public key");
    check(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "Failed to sign test certificate");

    OpenSslPtr<BIO, BIO_free> cert_bio(BIO_new(BIO_s_mem()), BIO_free);
    check(cert_bio != nullptr && PEM_write_bio_X509(cert_bio.get(), cert.get()) == 1,
          "Failed to write test certificate PEM");
    const char* cert_data = nullptr;
    const auto cert_len = BIO_get_mem_data(cert_bio.get(), &cert_data);
    check(cert_len > 0, "Empty test certificate PEM");

    OpenSslPtr<BIO, BIO_free> key_bio(BIO_new(BIO_s_mem()), BIO_free);
    check(key_bio != nullptr
              && PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
          "Failed to write test private key PEM");
    const char* key_data = nullptr;
    const auto key_len = BIO_get_mem_data(key_bio.get(), &key_data);
    check(key_len > 0, "Empty test private key PEM");

    return {{cert_data, static_cast<std::size_t>(cert_len)},
            {key_data, static_cast<std::size_t>(key_len)}};
}

void test_client_config(const TempDir& dir)
{
    // Minimal valid client config (CRLF, comments, tabs, default host_header and timeout).
    const std::string minimal =
        "# Remote PAM client configuration\r\n"
        "\r\n"
        "  connect_host\t=\t192.168.1.50  \r\n"
        "port = 8443\r\n"
        "server_dns_name = reader.home.internal\r\n"
        "ca_cert = /etc/security/pyloros/ca.pem\r\n"
        "client_cert = /etc/security/pyloros/client.pem\r\n"
        "client_key = /etc/security/pyloros/client.key";
    const auto parsed = rc::parse_client_config(minimal);
    check(parsed.connect_host == "192.168.1.50", "Wrong connect_host");
    check(parsed.port == 8443, "Wrong port");
    check(parsed.server_dns_name == "reader.home.internal", "Wrong server_dns_name");
    check(parsed.host_header == "reader.home.internal:8443", "Wrong default host_header");
    check(parsed.ca_cert_path == "/etc/security/pyloros/ca.pem", "Wrong ca_cert_path");
    check(parsed.client_cert_path == "/etc/security/pyloros/client.pem", "Wrong client_cert_path");
    check(parsed.client_key_path == "/etc/security/pyloros/client.key", "Wrong client_key_path");
    check(parsed.timeout == rc::default_client_timeout, "Wrong default client timeout");

    // Explicit host_header + custom timeout loaded from file.
    const auto full_path = dir.write(
        "remote.conf",
        "connect_host = reader.home.internal\n"
        "port = 443\n"
        "server_dns_name = reader.home.internal\n"
        "host_header = reader.home.internal\n"
        "ca_cert = /path/with space/ca.pem\n"
        "client_cert = /path/client.pem\n"
        "client_key = /path/client.key\n"
        "timeout_ms = 7500\n");
    const auto loaded = rc::load_client_config(full_path);
    check(loaded.host_header == "reader.home.internal", "Explicit host_header ignored");
    check(loaded.ca_cert_path == "/path/with space/ca.pem", "Path with space truncated");
    check(loaded.timeout == 7500ms, "Custom timeout_ms ignored");

    // File loading errors (missing and oversized).
    expect_rejection([&] { return rc::load_client_config(dir.path / "missing.conf"); },
                     "Could not open remote client configuration file: " + std::generic_category().message(ENOENT),
                     "Missing client config loaded");
    const auto huge = dir.write("huge_client.conf", std::string(rc::max_config_size + 1, '#'));
    expect_rejection([&] { return rc::load_client_config(huge); },
                     "exceeds maximum size", "Oversized client config file loaded");
    const auto invalid_client_file = dir.write("bad_client.conf", "unknown_key = 1\n");
    expect_rejection([&] { return rc::load_client_config(invalid_client_file); },
                     "Unknown client configuration key", "Invalid client config file loaded");
    expect_rejection([] { return rc::parse_client_config(std::string(rc::max_config_size + 1, 'a')); },
                     "exceeds maximum size", "Oversized client config text parsed");

    // General line-grammar rejections.
    expect_rejection([] { return rc::parse_client_config("connect_host = bad\x01host\n"); },
                     "control characters", "Low control char accepted");
    expect_rejection([] { return rc::parse_client_config("connect_host = bad\x7fhost\n"); },
                     "control characters", "DEL control char accepted");
    expect_rejection([] { return rc::parse_client_config("no_equals_here\n"); },
                     "missing '='", "Line without '=' accepted");
    expect_rejection([] { return rc::parse_client_config(" = value\n"); },
                     "Invalid configuration key", "Empty key accepted");
    expect_rejection([] { return rc::parse_client_config("bad key = value\n"); },
                     "Invalid configuration key", "Key with space accepted");
    expect_rejection([] { return rc::parse_client_config("connect_host =   \n"); },
                     "must not be empty", "Empty value accepted");

    // Client key & field validation rejections.
    expect_rejection([&] { return rc::parse_client_config(minimal + "\nport = 8443\n"); },
                     "Duplicate configuration key", "Duplicate client key accepted");
    expect_rejection([] { return rc::parse_client_config("unknown_key = 1\n"); },
                     "Unknown client configuration key", "Unknown client key accepted");
    expect_rejection([&] { return rc::parse_client_config(minimal + "\nallowed_token_kinds = piv-p256\n"); },
                     "Unknown client configuration key", "Proxy profile policy accepted in client config");
    expect_rejection([] { return rc::parse_client_config("connect_host = a b\n"); },
                     "Invalid connect_host", "Space in connect_host accepted");
    expect_rejection([] { return rc::parse_client_config("server_dns_name = a\tb\n"); },
                     "Invalid server_dns_name", "Tab in server_dns_name accepted");
    const std::string long_label(64, 'a');
    const std::string long_name = std::string(63, 'a') + "." + std::string(63, 'b')
        + "." + std::string(63, 'c') + "." + std::string(62, 'd');
    for (const auto name : {std::string_view("*.home.internal"), std::string_view("-reader.home"),
                            std::string_view("reader-.home"), std::string_view("reader..home"),
                            std::string_view(".reader.home"), std::string_view("reader.home."), std::string_view(long_label),
                            std::string_view(long_name)}) {
        expect_rejection([&] { return rc::parse_client_config("server_dns_name = " + std::string(name) + "\n"); },
                         "Invalid server_dns_name", "Invalid DNS name accepted");
    }
    expect_rejection([] { return rc::parse_client_config("host_header = a b\n"); },
                     "Invalid host_header", "Space in host_header accepted");
    expect_rejection([] { return rc::parse_client_config("port = abc\n"); },
                     "Invalid TCP port", "Non-numeric port accepted");
    expect_rejection([] { return rc::parse_client_config("port = 80x\n"); },
                     "Invalid TCP port", "Trailing junk in port accepted");
    expect_rejection([] { return rc::parse_client_config("port = 0\n"); },
                     "out of range", "Port 0 accepted");
    expect_rejection([] { return rc::parse_client_config("port = 65536\n"); },
                     "out of range", "Port 65536 accepted");
    expect_rejection([] { return rc::parse_client_config("timeout_ms = 99\n"); },
                     "Invalid client timeout_ms", "Too-small timeout accepted");
    expect_rejection([] { return rc::parse_client_config("timeout_ms = 60001\n"); },
                     "Invalid client timeout_ms", "Too-large timeout accepted");

    // Required-field omissions.
    expect_rejection([] { return rc::parse_client_config("port = 8443\n"); },
                     "Missing required connect_host", "Missing connect_host accepted");
    expect_rejection([] { return rc::parse_client_config("connect_host = h\n"); },
                     "Missing required port", "Missing port accepted");
    expect_rejection([] { return rc::parse_client_config("connect_host = h\nport = 8443\n"); },
                     "Missing required server_dns_name", "Missing server_dns_name accepted");
    expect_rejection(
        [] { return rc::parse_client_config("connect_host = h\nport = 8443\nserver_dns_name = d\n"); },
        "Missing required ca_cert", "Missing ca_cert accepted");
    expect_rejection(
        [] {
            return rc::parse_client_config(
                "connect_host = h\nport = 8443\nserver_dns_name = d\nca_cert = c\n");
        },
        "Missing required client_cert", "Missing client_cert accepted");
    expect_rejection(
        [] {
            return rc::parse_client_config(
                "connect_host = h\nport = 8443\nserver_dns_name = d\nca_cert = c\nclient_cert = cc\n");
        },
        "Missing required client_key", "Missing client_key accepted");

    // Absolute-path enforcement helper (for PAM remote= hardening).
    rc::ClientConfig abs_cfg = loaded;
    abs_cfg.ca_cert_path = (dir.path / "ca.pem").string();
    abs_cfg.client_cert_path = (dir.path / "client.pem").string();
    abs_cfg.client_key_path = (dir.path / "client.key").string();
    rc::require_absolute_client_paths(abs_cfg);
    {
        rc::ClientConfig rel_ca = abs_cfg;
        rel_ca.ca_cert_path = "relative/ca.pem";
        expect_rejection([&] { rc::require_absolute_client_paths(rel_ca); return 0; },
                         "ca_cert path must be absolute", "Relative ca_cert accepted");
        rc::ClientConfig rel_cert = abs_cfg;
        rel_cert.client_cert_path = "relative/client.pem";
        expect_rejection([&] { rc::require_absolute_client_paths(rel_cert); return 0; },
                         "client_cert path must be absolute", "Relative client_cert accepted");
        rc::ClientConfig rel_key = abs_cfg;
        rel_key.client_key_path = "relative/client.key";
        expect_rejection([&] { rc::require_absolute_client_paths(rel_key); return 0; },
                         "client_key path must be absolute", "Relative client_key accepted");
        rc::ClientConfig abs_ek = abs_cfg;
        abs_ek.tpm_ek_ca_cert_path = (dir.path / "tpm-ek-ca.pem").string();
        rc::require_absolute_client_paths(abs_ek);
        rc::ClientConfig rel_ek = abs_cfg;
        rel_ek.tpm_ek_ca_cert_path = "relative/tpm-ek-ca.pem";
        expect_rejection([&] { rc::require_absolute_client_paths(rel_ek); return 0; },
                         "tpm_ek_ca_cert path must be absolute", "Relative tpm_ek_ca_cert accepted");
    }
}

void test_windows_path_shapes()
{
    for (const char* path : {"C:\\ProgramData\\Pyloros\\ca.pem", "c:/ProgramData/ca.pem", "Z:\\x"}) {
        check(rc::detail::is_windows_drive_absolute_path(path), "Drive-absolute path not recognised");
        check(!rc::detail::is_windows_unc_or_device_path(path), "Drive-absolute path seen as UNC");
    }
    for (const char* path : {"\\\\server\\share\\ca.pem", "//server/share/ca.pem", "\\/server/ca.pem",
                             "/\\server\\ca.pem", "\\\\?\\C:\\ca.pem", "\\\\.\\C:\\ca.pem", "//?/C:/ca.pem",
                             "\\\\?\\UNC\\server\\share\\ca.pem", "\\??\\C:\\x", "\\??\\UNC\\server\\share\\x",
                             "/?" "?/C:/x"}) { // split: ??/ is a trigraph spelling
        check(rc::detail::is_windows_unc_or_device_path(path), "UNC or device path not recognised");
        check(!rc::detail::is_windows_drive_absolute_path(path), "UNC or device path seen as drive-absolute");
    }
    for (const char* path : {"", "C", "C:", "C:ca.pem", "\\ca.pem", "/ca.pem", "ca.pem", "1:\\ca.pem", "_:\\ca.pem", "~:\\ca.pem",
                             "relative\\ca.pem"}) {
        check(!rc::detail::is_windows_drive_absolute_path(path), "Non drive-absolute path accepted");
    }
    for (const char* path : {"", "\\", "/", "\\ca.pem", "/ca.pem", "C:\\ca.pem", "ca.pem", "\\?", "\\??",
                             "\\??x", "\\?x\\", "\\x?\\", "?\\x"}) {
        check(!rc::detail::is_windows_unc_or_device_path(path), "Single-separator path seen as UNC");
    }
}

#ifdef _WIN32
void test_windows_credential_path_rules(const TempDir& dir)
{
    rc::ClientConfig base;
    base.ca_cert_path = (dir.path / "ca.pem").string();
    base.client_cert_path = (dir.path / "client.pem").string();
    base.client_key_path = (dir.path / "client.key").string();
    rc::require_absolute_client_paths(base);
    rc::ClientConfig forward = base;
    forward.ca_cert_path = "C:/ProgramData/Pyloros/ca.pem";
    rc::require_absolute_client_paths(forward);

    struct Case {
        std::string rc::ClientConfig::*field;
        const char* name;
    };
    for (const auto& item : {Case{&rc::ClientConfig::ca_cert_path, "ca_cert"},
                             Case{&rc::ClientConfig::client_cert_path, "client_cert"},
                             Case{&rc::ClientConfig::client_key_path, "client_key"},
                             Case{&rc::ClientConfig::tpm_ek_ca_cert_path, "tpm_ek_ca_cert"}}) {
        const std::string unc_message = std::string(item.name) + " path must not be a UNC or device path";
        for (const char* path : {"\\\\server\\share\\file.pem", "//server/share/file.pem",
                                 "\\\\?\\C:\\file.pem", "\\\\.\\C:\\file.pem",
                                 "\\\\?\\UNC\\server\\share\\file.pem"}) {
            rc::ClientConfig cfg = base;
            cfg.*item.field = path;
            // std::filesystem accepts all of these as absolute on Windows; the rule must not.
            expect_rejection([&] { rc::require_absolute_client_paths(cfg); return 0; },
                             unc_message.c_str(), "UNC or device credential path accepted");
        }
        const std::string drive_message = std::string(item.name) + " path must be absolute and start with a drive letter";
        for (const char* path : {"\\ProgramData\\file.pem", "/ProgramData/file.pem", "C:file.pem", "file.pem"}) {
            rc::ClientConfig cfg = base;
            cfg.*item.field = path;
            expect_rejection([&] { rc::require_absolute_client_paths(cfg); return 0; },
                             drive_message.c_str(), "Non drive-absolute credential path accepted");
        }
    }

    const std::string fp(64, 'a');
    const auto proxy_text = [&](const std::string& ca, const std::string& cert, const std::string& key) {
        return "listen_port = 8443\nexpected_host_header = reader.example:8443\nca_cert = " + ca
            + "\nserver_cert = " + cert + "\nserver_key = " + key + "\nallow_client = " + fp + " workstation-a\n";
    };
    // Relative and drive-absolute proxy paths still load as in 1.0.x.
    static_cast<void>(rc::parse_proxy_config(proxy_text("ca.pem", "certs\\server.pem", "C:\\ProgramData\\server.key")));
    expect_rejection([&] { return rc::parse_proxy_config(proxy_text("\\\\server\\share\\ca.pem", "s.pem", "s.key")); },
                     "Proxy ca_cert path must not be a UNC or device path", "UNC proxy ca_cert accepted");
    expect_rejection([&] { return rc::parse_proxy_config(proxy_text("ca.pem", "//server/share/s.pem", "s.key")); },
                     "Proxy server_cert path must not be a UNC or device path", "UNC proxy server_cert accepted");
    expect_rejection([&] { return rc::parse_proxy_config(proxy_text("ca.pem", "s.pem", "\\\\?\\C:\\s.key")); },
                     "Proxy server_key path must not be a UNC or device path", "Device proxy server_key accepted");
    expect_rejection([&] { return rc::parse_proxy_config(proxy_text("\\??\\UNC\\server\\share\\ca.pem", "s.pem", "s.key")); },
                     "Proxy ca_cert path must not be a UNC or device path", "NT-prefix proxy ca_cert accepted");
}
#endif

void test_proxy_config_and_allowlist(const TempDir& dir)
{
    const std::string fp1(64, 'a');
    const std::string fp2(64, 'b');
    const std::string fp1_upper(64, 'A');

    // Minimal valid proxy config (defaults for listen_host, reader, max_connections, timeouts, poll_slice).
    const std::string minimal =
        "listen_port = 8443\n"
        "expected_host_header = reader.home.internal:8443\n"
        "ca_cert = /etc/pyloros/ca.pem\n"
        "server_cert = /etc/pyloros/server.pem\n"
        "server_key = /etc/pyloros/server.key\n"
        "allow_client = " + fp1 + " workstation-a\n";
    const auto parsed = rc::parse_proxy_config(minimal);
    check(parsed.listen_host == "127.0.0.1", "Wrong default listen_host");
    check(parsed.listen_port == 8443, "Wrong listen_port");
    check(!parsed.reader.has_value(), "Default reader should be nullopt");
    check(parsed.max_connections == rc::default_max_connections, "Wrong default max_connections");
    check(parsed.handshake_timeout == rc::default_handshake_timeout, "Wrong default handshake_timeout");
    check(parsed.request_timeout == rc::default_request_timeout, "Wrong default request_timeout");
    check(parsed.poll_slice == rc::default_poll_slice, "Wrong default poll_slice");
    check(parsed.allowed_token_kinds == rr::token_kind_mask_all, "Default proxy policy must allow all profiles");
    check(parsed.allowed_clients.size() == 1 && parsed.allowed_clients[0].host_name == "workstation-a",
          "Wrong allowed_clients entry");

    // Full proxy config loaded from disk with multiple allow_client entries and optional fields.
    const auto full_path = dir.write(
        "proxy.conf",
        "listen_host = 0.0.0.0\n"
        "listen_port = 9443\n"
        "expected_host_header = reader.home.internal:9443\n"
        "reader = ACS ACR1252 1S CL Reader PICC 0\n"
        "ca_cert = /etc/pyloros/ca.pem\n"
        "server_cert = /etc/pyloros/server.pem\n"
        "server_key = /etc/pyloros/server.key\n"
        "max_connections = 16\n"
        "handshake_timeout_ms = 3000\n"
        "request_timeout_ms = 10000\n"
        "poll_slice_ms = 100\n"
        "allowed_token_kinds = piv-p256,emv-visa-fdda\n"
        "allow_client = " + fp1 + "\tworkstation-a\n"
        "allow_client = " + fp2 + "  workstation-b\n");
    const auto loaded = rc::load_proxy_config(full_path);
    check(loaded.listen_host == "0.0.0.0" && loaded.listen_port == 9443, "Wrong listen address/port");
    check(loaded.reader == std::optional<std::string>{"ACS ACR1252 1S CL Reader PICC 0"},
          "Wrong exact reader name");
    check(loaded.max_connections == 16 && loaded.handshake_timeout == 3000ms
              && loaded.request_timeout == 10000ms && loaded.poll_slice == 100ms,
          "Wrong proxy limits/timeouts");
    check(loaded.allowed_clients.size() == 2, "Expected 2 allowed clients");
    check(loaded.allowed_token_kinds == (rr::token_kind_mask_piv_p256 | rr::token_kind_mask_emv_visa_fdda),
          "Wrong effective profile list in loaded proxy config");

    const auto policy = minimal + "allowed_token_kinds = ";
    for (rr::TokenKindMask mask = 1; mask <= rr::token_kind_mask_all; ++mask) {
        const auto text = policy + rr::format_token_kinds_header(mask) + "\r\n";
        check(rc::parse_proxy_config(text).allowed_token_kinds == mask, "Canonical token profile list rejected");
    }
    expect_rejection([&] { return rc::parse_proxy_config(policy + "  \n"); },
                     "must not be empty", "Empty token profile list accepted");
    expect_rejection([&] { return rc::parse_proxy_config(policy + "piv-p256\nallowed_token_kinds = piv-p256\n"); },
                     "Duplicate configuration key", "Repeated token profile list accepted");
    for (const auto* invalid : {"all", "PIV-P256", "piv-p256,unknown", "piv-p256,", ",piv-p256",
                                "piv-p256,,emv-visa-fdda", "piv-p256, emv-visa-fdda", "piv-p256,piv-p256",
                                "emv-mastercard-cda,piv-p256"}) {
        expect_rejection([&] { return rc::parse_proxy_config(policy + invalid + "\n"); },
                         "Invalid allowed_token_kinds", "Malformed token profile policy accepted");
    }

    rr::ClientAllowlist allowlist;
    rc::populate_client_allowlist(loaded, allowlist);
    check(allowlist.lookup(rr::parse_fingerprint_hex(fp1)) == std::optional<std::string>{"workstation-a"},
          "Allowlist missing workstation-a");
    check(allowlist.lookup(rr::parse_fingerprint_hex(fp2)) == std::optional<std::string>{"workstation-b"},
          "Allowlist missing workstation-b");

    // populate_client_allowlist rejections (empty list and invalid empty host_name).
    rc::ProxyConfig empty_clients;
    expect_rejection(
        [&] {
            rr::ClientAllowlist target;
            rc::populate_client_allowlist(empty_clients, target);
            return 0;
        },
        "At least one allow_client", "Empty allow_client list populated");
    rc::ProxyConfig bad_host_client;
    bad_host_client.allowed_clients.push_back({rr::parse_fingerprint_hex(fp1), ""});
    expect_rejection(
        [&] {
            rr::ClientAllowlist target;
            rc::populate_client_allowlist(bad_host_client, target);
            return 0;
        },
        "must not be empty", "Empty allow_client host enrolled");

    // Proxy file loading & syntax rejections.
    expect_rejection([&] { return rc::load_proxy_config(dir.path / "missing_proxy.conf"); },
                     "Could not open remote proxy", "Missing proxy config loaded");
    const auto huge = dir.write("huge_proxy.conf", std::string(rc::max_config_size + 1, '#'));
    expect_rejection([&] { return rc::load_proxy_config(huge); },
                     "exceeds maximum size", "Oversized proxy config loaded");
    const auto invalid_proxy_file = dir.write("bad_proxy.conf", "unknown_proxy_key = 1\n");
    expect_rejection([&] { return rc::load_proxy_config(invalid_proxy_file); },
                     "Unknown proxy configuration key", "Invalid proxy config file loaded");

    expect_rejection([&] { return rc::parse_proxy_config(minimal + "listen_port = 8443\n"); },
                     "Duplicate configuration key", "Duplicate proxy key accepted");
    expect_rejection([] { return rc::parse_proxy_config("unknown_proxy_key = 1\n"); },
                     "Unknown proxy configuration key", "Unknown proxy key accepted");
    expect_rejection([] { return rc::parse_proxy_config("listen_host = bad host\n"); },
                     "Invalid listen_host", "Space in listen_host accepted");
    expect_rejection([] { return rc::parse_proxy_config("expected_host_header = bad host\n"); },
                     "Invalid expected_host_header", "Space in expected_host_header accepted");
    expect_rejection([] { return rc::parse_proxy_config("max_connections = 0\n"); },
                     "max_connections out of range", "max_connections=0 accepted");
    expect_rejection([] { return rc::parse_proxy_config("max_connections = 65\n"); },
                     "max_connections out of range", "max_connections=65 accepted");
    expect_rejection([] { return rc::parse_proxy_config("handshake_timeout_ms = 50\n"); },
                     "Invalid handshake_timeout_ms", "Low handshake_timeout_ms accepted");
    expect_rejection([] { return rc::parse_proxy_config("request_timeout_ms = 99999\n"); },
                     "Invalid request_timeout_ms", "High request_timeout_ms accepted");
    expect_rejection([] { return rc::parse_proxy_config("poll_slice_ms = 5\n"); },
                     "Invalid poll_slice_ms", "Low poll_slice_ms accepted");
    expect_rejection([] { return rc::parse_proxy_config("poll_slice_ms = 5001\n"); },
                     "Invalid poll_slice_ms", "High poll_slice_ms accepted");

    // allow_client rejections: missing host, space in host, duplicate (case-insensitive), too many.
    expect_rejection([&] { return rc::parse_proxy_config("allow_client = " + fp1 + "\n"); },
                     "allow_client requires", "allow_client without host accepted");
    expect_rejection([&] { return rc::parse_proxy_config("allow_client = " + fp1 + " bad host\n"); },
                     "Invalid allow_client host", "allow_client with spaces in host accepted");
    expect_rejection([&] { return rc::parse_proxy_config("allow_client = " + fp1 + " bad/host\n"); },
                     "Invalid allow_client host", "allow_client with punctuation in host accepted");
    expect_rejection([&] { return rc::parse_proxy_config("allow_client = " + fp1 + " " + std::string(65, 'a')); },
                     "Invalid allow_client host", "allow_client with oversized alias accepted");
    expect_rejection([&] { return rc::parse_proxy_config(minimal + "allow_client = " + fp1_upper + " dup\n"); },
                     "Duplicate allow_client fingerprint", "Duplicate fingerprint accepted");

    std::string too_many;
    for (std::size_t i = 0; i <= rc::max_allowed_clients; ++i) {
        rr::Fingerprint fp{};
        fp[0] = static_cast<std::uint8_t>(i);
        too_many += "allow_client = " + rr::fingerprint_hex(fp) + " host-" + std::to_string(i) + "\n";
    }
    expect_rejection([&] { return rc::parse_proxy_config(too_many); },
                     "Too many allow_client", "Over-limit allow_client entries accepted");

    // Required proxy field omissions.
    expect_rejection([] { return rc::parse_proxy_config("listen_host = 127.0.0.1\n"); },
                     "Missing required listen_port", "Missing listen_port accepted");
    expect_rejection([] { return rc::parse_proxy_config("listen_port = 8443\n"); },
                     "Missing required expected_host_header", "Missing expected_host_header accepted");
    expect_rejection(
        [] { return rc::parse_proxy_config("listen_port = 8443\nexpected_host_header = h:8443\n"); },
        "Missing required ca_cert", "Missing ca_cert accepted");
    expect_rejection(
        [] {
            return rc::parse_proxy_config(
                "listen_port = 8443\nexpected_host_header = h:8443\nca_cert = c\n");
        },
        "Missing required server_cert", "Missing server_cert accepted");
    expect_rejection(
        [] {
            return rc::parse_proxy_config(
                "listen_port = 8443\nexpected_host_header = h:8443\nca_cert = c\nserver_cert = s\n");
        },
        "Missing required server_key", "Missing server_key accepted");
    expect_rejection(
        [] {
            return rc::parse_proxy_config(
                "listen_port = 8443\nexpected_host_header = h:8443\nca_cert = c\n"
                "server_cert = s\nserver_key = k\n");
        },
        "At least one allow_client", "Missing allow_client accepted");
}

void test_load_tls_credentials(const TempDir& dir)
{
    const auto [cert_pem, key_pem] = make_self_signed_cert_and_key();
    const auto [other_cert_pem, other_key_pem] = make_self_signed_cert_and_key();
    const auto ca_path = dir.write("ca.pem", cert_pem);
    const auto leaf_path = dir.write("leaf.pem", cert_pem);
    const auto key_path = dir.write("leaf.key", key_pem);
    const auto other_key_path = dir.write("other.key", other_key_pem);
    const auto empty_path = dir.write("empty.pem", "");
    const auto bad_pem = dir.write("bad.pem", "not a pem\n");
    const auto huge_pem = dir.write("huge.pem", std::string(rr::max_pem_size + 1, 'A'));
    const auto missing = dir.path / "nope.pem";
    static_cast<void>(other_cert_pem);

    const auto creds = rc::load_tls_credentials(ca_path, leaf_path, key_path);
    check(creds.ca_pem == cert_pem && creds.cert_pem == cert_pem && creds.key_pem == key_pem,
          "Loaded TLS credentials mismatch");

    expect_rejection([&] { return rc::load_tls_credentials(missing, leaf_path, key_path); },
                     "Could not open CA", "Missing CA PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(huge_pem, leaf_path, key_path); },
                     "CA certificate PEM file exceeds", "Oversized CA PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, missing, key_path); },
                     "Could not open host certificate", "Missing host cert PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, huge_pem, key_path); },
                     "Host certificate PEM file exceeds", "Oversized host cert PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, leaf_path, missing); },
                     "Could not open host private key PEM file: " + std::generic_category().message(ENOENT),
                     "Missing host key PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, leaf_path, huge_pem); },
                     "Host private key PEM file exceeds", "Oversized host key PEM loaded");
    expect_rejection([&] { return rc::load_tls_credentials(bad_pem, leaf_path, key_path); },
                     "parse X.509", "Malformed CA PEM accepted");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, bad_pem, key_path); },
                     "parse X.509", "Malformed host cert PEM accepted");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, leaf_path, empty_path); },
                     "private key PEM file is empty", "Empty host key PEM accepted");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, leaf_path, bad_pem); },
                     "parse private key PEM", "Malformed host key PEM accepted");
    expect_rejection([&] { return rc::load_tls_credentials(ca_path, leaf_path, other_key_path); },
                     "private key mismatch", "Mismatched host cert/key pair accepted");

#ifndef _WIN32
    // Check cross-UID ownership deterministically without privileged chown.
    constexpr uid_t caller = 1000;
    struct stat status{};
    status.st_mode = S_IFREG | 0600;
    status.st_uid = 0;
    rc::detail::validate_posix_file(status, rc::KeyFilePolicy::owner_only, caller);
    status.st_uid = caller;
    rc::detail::validate_posix_file(status, rc::KeyFilePolicy::owner_only, caller);
    status.st_uid = 1001;
    expect_rejection(
        [&] { rc::detail::validate_posix_file(status, rc::KeyFilePolicy::owner_only, caller); },
        "owned by root or the current user", "Accepted a credential owned by another user");

    // POSIX file-type, symlink, and permission checks (H-2).
    const auto symlink_path = dir.path / "ca-link.pem";
    std::filesystem::create_symlink(ca_path, symlink_path);
    expect_rejection([&] { return rc::load_tls_credentials(symlink_path, leaf_path, key_path); },
                     "symbolic link", "Symlink PEM file followed");
    expect_rejection([&] { return rc::load_client_config(dir.path); },
                     "must be a regular file", "Directory accepted as config file");

    const auto group_writable = dir.write("gw.conf", "port = 8443\n");
    check(::chmod(group_writable.c_str(), 0664) == 0, "chmod 0664 failed");
    expect_rejection([&] { return rc::load_client_config(group_writable); },
                     "group- or world-writable", "Group-writable config accepted");

    const auto key_0644 = dir.write("k644.key", key_pem);
    check(::chmod(key_0644.c_str(), 0644) == 0, "chmod 0644 failed");
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, key_0644, rc::KeyFilePolicy::owner_or_group_read); },
        "accessible to other users", "World-readable key accepted under owner_or_group_read");
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, key_0644, rc::KeyFilePolicy::owner_only); },
        "readable only by its owner", "World-readable key accepted under owner_only");

    const auto key_0640 = dir.write("k640.key", key_pem);
    check(::chmod(key_0640.c_str(), 0640) == 0, "chmod 0640 failed");
    const auto grp_ok = rc::load_tls_credentials(ca_path, leaf_path, key_0640, rc::KeyFilePolicy::owner_or_group_read);
    check(grp_ok.key_pem == key_pem, "0640 key rejected under owner_or_group_read");
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, key_0640, rc::KeyFilePolicy::owner_only); },
        "readable only by its owner", "Group-readable key accepted under owner_only");

    const auto key_0600 = dir.write("k600.key", key_pem);
    check(::chmod(key_0600.c_str(), 0600) == 0, "chmod 0600 failed");
    const auto own_ok = rc::load_tls_credentials(ca_path, leaf_path, key_0600, rc::KeyFilePolicy::owner_only);
    check(own_ok.key_pem == key_pem, "0600 key rejected under owner_only");
#else
    using pyloros::test_support::apply_null_dacl;
    using pyloros::test_support::apply_protected_sddl;
    using pyloros::test_support::current_user_sid_string;
    using pyloros::test_support::restrict_windows_key_file;

    const std::wstring me = current_user_sid_string();
    const std::wstring base_aces = L"(A;;GA;;;" + me + L")(A;;GA;;;SY)";
    using Kind = rc::detail::WindowsKeyAclFindingKind;

    // 1. Protected user+SY and user+SY+BA -> 0 findings and accepted under both key policies.
    const auto acl_key = dir.write("acl.key", key_pem);
    apply_protected_sddl(acl_key, L"D:P" + base_aces);
    check(rc::detail::inspect_windows_key_acl(acl_key).empty(), "user+SY DACL should produce 0 findings");
    check(rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only).key_pem == key_pem,
          "user+SY key rejected under owner_only");
    check(rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_or_group_read).key_pem
              == key_pem,
          "user+SY key rejected under owner_or_group_read");
    apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(A;;GA;;;BA)");
    check(rc::detail::inspect_windows_key_acl(acl_key).empty(), "user+SY+BA DACL should produce 0 findings");
    check(rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only).key_pem == key_pem,
          "user+SY+BA key rejected under owner_only");

    // 2. Non-read ACE on file and genuine INHERIT_ONLY_ACE on a directory -> 0 findings.
    apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(A;;0x00100100;;;WD)");
    check(rc::detail::inspect_windows_key_acl(acl_key).empty(),
          "Non-read ACE should produce 0 findings");
    check(rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only).key_pem == key_pem,
          "Key with non-read ACE rejected under owner_only");
    const auto io_dir = dir.path / "inherit-only-dir";
    check(std::filesystem::create_directory(io_dir), "Failed to create inherit-only dir");
    apply_protected_sddl(
        io_dir, L"D:P(A;OICI;GA;;;" + me + L")(A;OICI;GA;;;SY)(A;OICIIO;GR;;;WD)");
    check(rc::detail::inspect_windows_key_acl(io_dir).empty(),
          "Inherit-only ACE on directory should produce 0 findings");
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, io_dir, rc::KeyFilePolicy::owner_only); },
        "must be a regular file", "Directory accepted as private key under owner_only");

    // 3. BUILTIN\Users read, Everyone read, Deny+Allow (conservative: deny does not cancel),
    //    and foreign non-read forbidden rights (FILE_WRITE_DATA, FILE_APPEND_DATA, DELETE, WRITE_DAC, WRITE_OWNER).
    apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(A;;GR;;;BU)");
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-5-32-545",
              "BUILTIN\\Users read ACE must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_or_group_read); },
            "accessible by other accounts (S-1-5-32-545)",
            "BUILTIN\\Users readable key accepted under owner_or_group_read");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "accessible by other accounts (S-1-5-32-545)",
            "BUILTIN\\Users readable key accepted under owner_only");
    }
    apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(A;;GR;;;WD)");
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-1-0",
              "Everyone read ACE must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "accessible by other accounts (S-1-1-0)",
            "Everyone readable key accepted under owner_only");
    }
    apply_protected_sddl(acl_key, L"D:P(D;;GR;;;AN)" + base_aces + L"(A;;GR;;;AN)");
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-5-7",
              "Deny ACE must not cancel outside access finding");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "accessible by other accounts (S-1-5-7)",
            "Deny+Allow outside access key accepted under owner_only");
    }
    for (const auto* forbidden_mask : {L"0x00000002", L"0x00000004", L"0x00010000", L"0x00040000", L"0x00080000"}) {
        apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(A;;" + forbidden_mask + L";;;BU)");
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-5-32-545",
              "Foreign write/append/delete/WRITE_DAC/WRITE_OWNER ACE without read must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "accessible by other accounts (S-1-5-32-545)",
            "Foreign write/append/delete/WRITE_DAC/WRITE_OWNER key accepted under owner_only");
    }
    // 3b. Conditional ACE (ACCESS_ALLOWED_CALLBACK_ACE_TYPE) -> closed-set fail closed (inspect_failed).
    apply_protected_sddl(acl_key, L"D:P" + base_aces + L"(XA;;GR;;;WD;(Member_of {SID(WD)}))");
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::inspect_failed,
              "Conditional ACE must fail closed as inspect_failed");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "Could not verify private key file ACL",
            "Key with conditional ACE accepted under owner_only");
    }
    apply_protected_sddl(acl_key, L"D:P" + base_aces);

    // 4. Inherited ACE for BUILTIN\Users from parent directory.
    const auto inherited_dir = dir.path / "inherited-users";
    check(std::filesystem::create_directory(inherited_dir), "Failed to create inherited dir");
    apply_protected_sddl(inherited_dir,
                         L"D:P(A;OICI;GA;;;" + me + L")(A;OICI;GA;;;SY)(A;OICI;GR;;;BU)");
    const auto inherited_key = inherited_dir / "inherited.key";
    {
        std::ofstream out(inherited_key, std::ios::binary);
        out << key_pem;
    }
    {
        const auto findings = rc::detail::inspect_windows_key_acl(inherited_key);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-5-32-545",
              "Inherited BUILTIN\\Users ACE must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, inherited_key, rc::KeyFilePolicy::owner_or_group_read); },
            "accessible by other accounts (S-1-5-32-545)",
            "Inherited BUILTIN\\Users key accepted under owner_or_group_read");
    }

    // 5. NULL DACL.
    {
        apply_null_dacl(acl_key);
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::null_dacl,
              "NULL DACL must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
            "unrestricted (null) DACL",
            "NULL DACL key accepted under owner_only");
        apply_protected_sddl(acl_key, L"D:P" + base_aces);
    }

    // 6. Reparse point (file symlink).
    const auto symlink_key = dir.path / "acl-link.key";
    const DWORD symlink_flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    check(::CreateSymbolicLinkW(symlink_key.c_str(), acl_key.c_str(), symlink_flags) != 0
              || ::CreateSymbolicLinkW(symlink_key.c_str(), acl_key.c_str(), 0) != 0,
          "CreateSymbolicLinkW failed");
    {
        const auto findings = rc::detail::inspect_windows_key_acl(symlink_key);
        check(findings.size() == 1 && findings[0].kind == Kind::reparse_point,
              "Reparse point must be reported");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, symlink_key, rc::KeyFilePolicy::owner_only); },
            "reparse point",
            "Reparse point key accepted under owner_only");
    }

    // 7. Untrusted owner & failing GetSecurityInfo via test seams + missing & oversized key files.
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::untrusted_owner,
              "Untrusted owner must be reported");
    }
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
        "owner must be the current user, SYSTEM, or Administrators",
        "Untrusted owner key accepted under owner_only");

    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::get_security_info_failed);
    {
        const auto findings = rc::detail::inspect_windows_key_acl(acl_key);
        check(findings.size() == 1 && findings[0].kind == Kind::inspect_failed,
              "Failing GetSecurityInfo must report inspect_failed");
    }
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::get_security_info_failed);
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, acl_key, rc::KeyFilePolicy::owner_only); },
        "Could not verify private key file ACL",
        "Key with failing ACL check accepted under owner_only");

    {
        const auto findings = rc::detail::inspect_windows_key_acl(missing);
        check(findings.size() == 1 && findings[0].kind == Kind::inspect_failed,
              "Missing key path must report inspect_failed");
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, missing, rc::KeyFilePolicy::owner_only); },
            "Could not open host private key",
            "Missing key path accepted under owner_only");
    }
    {
        const auto huge_key = dir.write("huge.key", std::string(rr::max_pem_size + 1, 'A'));
        restrict_windows_key_file(huge_key);
        expect_rejection(
            [&] { return rc::load_tls_credentials(ca_path, leaf_path, huge_key, rc::KeyFilePolicy::owner_only); },
            "Host private key PEM file exceeds",
            "Oversized key accepted under owner_only");
    }
#endif
}

void test_config_paths_are_ascii()
{
    // Configuration text is ASCII-only, so a configured path is the same in every Windows ANSI
    // code page. A non-ASCII path (here "zażółć" as UTF-8) is refused instead of being
    // reinterpreted in the local code page.
    const std::string config =
        "connect_host = 192.168.1.50\nport = 8443\nserver_dns_name = reader.home.internal\n"
        "ca_cert = /etc/pyloros/za\xC5\xBC\xC3\xB3\xC5\x82\xC4\x87/ca.pem\n"
        "client_cert = /etc/pyloros/client.pem\nclient_key = /etc/pyloros/client.key\n";
    expect_rejection([&] { return rc::parse_client_config(config); },
                     "non-ASCII characters; values, including paths, must be ASCII",
                     "Non-ASCII configured path accepted");
    expect_rejection([] { return rc::parse_proxy_config("server_key = C:/Pyloros/\xC3\xA9.key\n"); },
                     "non-ASCII characters", "Non-ASCII proxy path accepted");
}

#ifdef _WIN32
void test_windows_public_file_integrity(const TempDir& dir)
{
    using pyloros::test_support::apply_null_dacl;
    using pyloros::test_support::apply_protected_sddl;
    using pyloros::test_support::current_user_sid_string;
    using Kind = rc::detail::WindowsKeyAclFindingKind;

    const auto [cert_pem, key_pem] = make_self_signed_cert_and_key();
    const auto ca_path = dir.write("public-ca.pem", cert_pem);
    const auto leaf_path = dir.write("public-leaf.pem", cert_pem);
    const auto key_path = dir.write("public-leaf.key", key_pem);
    const std::string config_text =
        "connect_host = 192.168.1.50\nport = 8443\nserver_dns_name = reader.home.internal\n"
        "ca_cert = C:/pyloros/ca.pem\nclient_cert = C:/pyloros/client.pem\n"
        "client_key = C:/pyloros/client.key\n";
    const auto config_path = dir.write("public-remote.conf", config_text);
    const std::wstring me = current_user_sid_string();
    const std::wstring base_aces = L"(A;;GA;;;" + me + L")(A;;GA;;;SY)";
    const auto load_all = [&] { return rc::load_tls_credentials(ca_path, leaf_path, key_path); };

    // 1. Read access for other accounts is fine on public files; only the key must stay private.
    for (const auto& file : {ca_path, leaf_path, config_path}) {
        apply_protected_sddl(file, L"D:P" + base_aces + L"(A;;GR;;;BU)(A;;GR;;;WD)");
    }
    check(rc::detail::inspect_windows_file_acl(ca_path, false).empty(),
          "Users read on a public file must produce 0 findings");
    check(load_all().ca_pem == cert_pem, "World-readable CA and certificate rejected");
    check(rc::load_client_config(config_path).port == 8443, "World-readable configuration rejected");
    {
        const auto findings = rc::detail::inspect_windows_file_acl(ca_path, true);
        check(findings.size() == 2 && findings[0].kind == Kind::accessible_by_other,
              "The private-key rules must still reject read access by other accounts");
    }

    // 2. Every foreign write, append, delete, WRITE_DAC and WRITE_OWNER right is rejected,
    //    with and without read access, on the CA, the certificate and the configuration.
    for (const auto* forbidden_mask :
         {L"0x00000002", L"0x00000004", L"0x00010000", L"0x00040000", L"0x00080000", L"GW", L"GA"}) {
        const std::wstring bad_dacl = L"D:P" + base_aces + L"(A;;GR;;;WD)(A;;" + forbidden_mask + L";;;BU)";
        apply_protected_sddl(ca_path, bad_dacl);
        const auto findings = rc::detail::inspect_windows_file_acl(ca_path, false);
        check(findings.size() == 1 && findings[0].kind == Kind::accessible_by_other
                  && findings[0].detail == "S-1-5-32-545",
              "Foreign write/append/delete/WRITE_DAC/WRITE_OWNER on a public file must be reported");
        expect_rejection(load_all, "CA certificate PEM file is writable by other accounts (S-1-5-32-545)",
                         "Writable CA anchor accepted");
        apply_protected_sddl(ca_path, L"D:P" + base_aces);

        apply_protected_sddl(leaf_path, bad_dacl);
        expect_rejection(load_all, "Host certificate PEM file is writable by other accounts (S-1-5-32-545)",
                         "Writable certificate accepted");
        apply_protected_sddl(leaf_path, L"D:P" + base_aces);

        apply_protected_sddl(config_path, bad_dacl);
        expect_rejection([&] { return rc::load_client_config(config_path); },
                         "Remote client configuration file is writable by other accounts (S-1-5-32-545)",
                         "Writable client configuration accepted");
        expect_rejection([&] { return rc::load_proxy_config(config_path); },
                         "Remote proxy configuration file is writable by other accounts",
                         "Writable proxy configuration accepted");
        apply_protected_sddl(config_path, L"D:P" + base_aces);
    }

    // 3. Only ACEs that apply to the file count. An inherit-only ACE on the file itself does
    //    not grant access to it, and the right to create files in the parent directory is not
    //    write access to an existing file; a right inherited by new files is.
    apply_protected_sddl(ca_path, L"D:P" + base_aces + L"(A;OIIO;GA;;;BU)");
    check(rc::detail::inspect_windows_file_acl(ca_path, false).empty(),
          "Inherit-only ACE on the file itself must be ignored");
    check(load_all().ca_pem == cert_pem, "CA with an inherit-only Users ACE rejected");
    apply_protected_sddl(ca_path, L"D:P" + base_aces);

    const auto create_dir = dir.path / "users-may-create";
    check(std::filesystem::create_directory(create_dir), "Failed to create directory for create-right test");
    apply_protected_sddl(create_dir, L"D:P(A;OICI;GA;;;" + me + L")(A;OICI;GA;;;SY)(A;OICI;GR;;;BU)"
                                     L"(A;;0x00000002;;;BU)(A;CIIO;GA;;;BU)");
    const auto created_ca = create_dir / "ca.pem";
    {
        std::ofstream out(created_ca, std::ios::binary);
        out << cert_pem;
    }
    check(rc::detail::inspect_windows_file_acl(created_ca, false).empty(),
          "Directory create-file right must not count as write access to the file");
    check(rc::load_tls_credentials(created_ca, leaf_path, key_path).ca_pem == cert_pem,
          "CA in a directory where Users may create files rejected");

    const auto inherit_dir = dir.path / "users-may-write-new-files";
    check(std::filesystem::create_directory(inherit_dir), "Failed to create directory for inheritance test");
    apply_protected_sddl(inherit_dir, L"D:P(A;OICI;GA;;;" + me + L")(A;OICI;GA;;;SY)(A;OIIO;GW;;;BU)");
    const auto inherited_ca = inherit_dir / "ca.pem";
    {
        std::ofstream out(inherited_ca, std::ios::binary);
        out << cert_pem;
    }
    expect_rejection([&] { return rc::load_tls_credentials(inherited_ca, leaf_path, key_path); },
                     "CA certificate PEM file is writable by other accounts (S-1-5-32-545)",
                     "CA with an inherited Users write right accepted");

    // 4. NULL DACL, unsupported ACE type, reparse point, directory and fault seams.
    apply_null_dacl(leaf_path);
    expect_rejection(load_all, "Host certificate PEM file has an unrestricted (null) DACL",
                     "Certificate with a NULL DACL accepted");
    apply_protected_sddl(leaf_path, L"D:P" + base_aces);
    apply_protected_sddl(config_path, L"D:P" + base_aces + L"(XA;;GR;;;WD;(Member_of {SID(WD)}))");
    expect_rejection([&] { return rc::load_client_config(config_path); },
                     "Remote client configuration file ACL could not be verified",
                     "Configuration with a conditional ACE accepted");
    apply_protected_sddl(config_path, L"D:P" + base_aces);

    const auto ca_link = dir.path / "public-ca-link.pem";
    const DWORD symlink_flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    check(::CreateSymbolicLinkW(ca_link.c_str(), ca_path.c_str(), symlink_flags) != 0
              || ::CreateSymbolicLinkW(ca_link.c_str(), ca_path.c_str(), 0) != 0,
          "CreateSymbolicLinkW failed");
    expect_rejection([&] { return rc::load_tls_credentials(ca_link, leaf_path, key_path); },
                     "CA certificate PEM file is a reparse point", "Reparse point CA followed");
    expect_rejection([&] { return rc::load_client_config(dir.path); },
                     "Remote client configuration file path must be a regular file",
                     "Directory accepted as configuration file");

    rc::detail::arm_next_windows_public_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    expect_rejection([&] { return rc::load_client_config(config_path); },
                     "Remote client configuration file owner must be the current user, SYSTEM, or Administrators",
                     "Configuration with an untrusted owner accepted");
    rc::detail::arm_next_windows_public_acl_fault_for_tests(rc::detail::WindowsAclFault::get_security_info_failed);
    expect_rejection(load_all, "CA certificate PEM file ACL could not be verified",
                     "CA with a failing ACL check accepted");
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    {
        const auto findings = rc::detail::inspect_windows_file_acl(config_path, false);
        check(findings.size() == 1 && findings[0].kind == Kind::untrusted_owner,
              "Untrusted owner of a public file must be reported");
    }
    check(load_all().ca_pem == cert_pem, "Fault seams must not leak into the next read");

    // 5. OWNER RIGHTS (S-1-3-4), as Python 3.13+ puts on mkdtemp() directories, grants rights to
    //    the file's owner. With a trusted owner it is accepted on public files and on the key;
    //    with an untrusted owner it is rejected, and it never hides another account's right.
    const std::wstring owner_rights_dacl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";
    apply_protected_sddl(ca_path, owner_rights_dacl);
    apply_protected_sddl(key_path, owner_rights_dacl);
    check(rc::detail::inspect_windows_file_acl(ca_path, false).empty(),
          "OWNER RIGHTS with a trusted owner must produce 0 findings");
    check(rc::detail::inspect_windows_key_acl(key_path).empty(),
          "OWNER RIGHTS on a key with a trusted owner must produce 0 findings");
    check(rc::load_tls_credentials(ca_path, leaf_path, key_path, rc::KeyFilePolicy::owner_only).key_pem
              == key_pem,
          "Key and CA with OWNER RIGHTS and a trusted owner rejected");
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    {
        const auto findings = rc::detail::inspect_windows_file_acl(ca_path, false);
        check(findings.size() == 2 && findings[0].kind == Kind::untrusted_owner
                  && findings[1].kind == Kind::accessible_by_other && findings[1].detail == "S-1-3-4",
              "OWNER RIGHTS with an untrusted owner must be reported");
    }
    rc::detail::arm_next_windows_acl_fault_for_tests(rc::detail::WindowsAclFault::untrusted_owner_sid);
    expect_rejection(
        [&] { return rc::load_tls_credentials(ca_path, leaf_path, key_path, rc::KeyFilePolicy::owner_only); },
        "owner must be the current user, SYSTEM, or Administrators",
        "Key with OWNER RIGHTS and an untrusted owner accepted");
    apply_protected_sddl(ca_path, owner_rights_dacl + L"(A;;GW;;;BU)");
    expect_rejection(load_all, "CA certificate PEM file is writable by other accounts (S-1-5-32-545)",
                     "OWNER RIGHTS hid another account's write right");
    apply_protected_sddl(ca_path, L"D:P" + base_aces);
    apply_protected_sddl(key_path, L"D:P" + base_aces);
}

void test_windows_share_mode_and_rotation(const TempDir& dir)
{
    const auto [cert_pem, key_pem] = make_self_signed_cert_and_key();
    const auto [new_cert_pem, new_key_pem] = make_self_signed_cert_and_key();
    static_cast<void>(new_key_pem);
    const auto live = dir.write("rotate-ca.pem", cert_pem);
    const auto leaf_path = dir.write("rotate-leaf.pem", cert_pem);
    const auto key_path = dir.write("rotate-leaf.key", key_pem);
    const auto staged = dir.write("rotate-ca.pem.tmp", new_cert_pem);
    const auto read_text = [](const std::filesystem::path& file) {
        std::ifstream in(file, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    };

    // 1. A process holding the file open for writing makes the read fail plainly, without a
    //    retry that would allow concurrent writes.
    {
        const HANDLE writer = ::CreateFileW(live.c_str(), GENERIC_WRITE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        check(writer != INVALID_HANDLE_VALUE, "Failed to open test writer");
        expect_rejection([&] { return rc::load_tls_credentials(live, leaf_path, key_path); },
                         "CA certificate PEM file is open for writing or locked by another process",
                         "Read proceeded while another process held the file open for writing");
        ::CloseHandle(writer);
    }

    // 2. While the product holds its read handle, an in-place writer is refused and a rename
    //    over the file (MoveFileExW REPLACE_EXISTING, as pylorosctl pki does) fails without
    //    damaging either file. After the handle closes, the rotation succeeds and a fresh read
    //    sees the new content.
    {
        const auto handle = rc::detail::open_windows_file_for_read(live, "CA certificate PEM file",
                                                                   "Could not open CA certificate PEM file");
        const HANDLE writer = ::CreateFileW(live.c_str(), GENERIC_WRITE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        const DWORD writer_error = ::GetLastError();
        check(writer == INVALID_HANDLE_VALUE && writer_error == ERROR_SHARING_VIOLATION,
              "In-place writer was not refused while the file was being read");
        check(::MoveFileExW(staged.c_str(), live.c_str(), MOVEFILE_REPLACE_EXISTING) == 0,
              "Rename over a file being read was expected to fail");
        check(read_text(live) == cert_pem && read_text(staged) == new_cert_pem,
              "A failed rotation changed the live or the staged file");
    }
    check(::MoveFileExW(staged.c_str(), live.c_str(), MOVEFILE_REPLACE_EXISTING) != 0,
          "Rotation by rename failed after the read handle was closed");
    check(rc::load_tls_credentials(live, leaf_path, key_path).ca_pem == new_cert_pem,
          "A fresh read did not see the rotated file");
    expect_rejection(
        [&] { return rc::detail::open_windows_file_for_read(dir.path / "missing.pem", "CA certificate PEM file",
                                                            "Could not open CA certificate PEM file"); },
        "Could not open CA certificate PEM file", "Missing file opened");
}
#endif

} // namespace

void test_windows_hello_config(const TempDir& dir)
{
    const std::string base_client =
        "connect_host = 127.0.0.1\n"
        "port = 8443\n"
        "server_dns_name = reader.home.internal\n"
        "ca_cert = /etc/pyloros/ca.pem\n"
        "client_cert = /etc/pyloros/client.pem\n"
        "client_key = /etc/pyloros/client.key\n";

    check(rc::load_client_config(dir.write("hello-default.conf", base_client)).windows_hello
              == rc::WindowsHelloPolicy::off,
          "windows_hello default must be off");
    check(rc::load_client_config(dir.write("hello-off.conf", base_client + "windows_hello = off\n")).windows_hello
              == rc::WindowsHelloPolicy::off,
          "windows_hello = off parse failed");
    check(rc::load_client_config(dir.write("hello-opt.conf", base_client + "windows_hello = optional\n")).windows_hello
              == rc::WindowsHelloPolicy::optional,
          "windows_hello = optional parse failed");
    check(rc::load_client_config(dir.write("hello-req.conf", base_client + "windows_hello = required\n")).windows_hello
              == rc::WindowsHelloPolicy::required,
          "windows_hello = required parse failed");
    expect_rejection(
        [&] { return rc::load_client_config(dir.write("hello-bad.conf", base_client + "windows_hello = always\n")); },
        "expected off, optional, or required", "Invalid windows_hello value accepted");
    expect_rejection(
        [&] {
            return rc::load_client_config(
                dir.write("hello-dup.conf", base_client + "windows_hello = off\nwindows_hello = optional\n"));
        },
        "Duplicate configuration key", "Duplicate windows_hello key accepted");

    // 1.7.0 windows_hello_tpm and tpm_ek_ca_cert client configuration + load_tpm_ek_root_certificates (K3/K4).
    check(!rc::load_client_config(dir.write("tpm-def.conf", base_client)).windows_hello_tpm_required,
          "windows_hello_tpm default must be false");
    check(!rc::load_client_config(dir.write("tpm-off.conf", base_client + "windows_hello_tpm = off\n"))
               .windows_hello_tpm_required,
          "windows_hello_tpm = off must parse even when windows_hello is off");
    {
        const auto tpm_opt = rc::load_client_config(
            dir.write("tpm-opt.conf",
                      base_client + "windows_hello = optional\nwindows_hello_tpm = required\n"
                                    "tpm_ek_ca_cert = /etc/pyloros/tpm-ek-ca.pem\n"));
        check(tpm_opt.windows_hello_tpm_required
                  && tpm_opt.tpm_ek_ca_cert_path == "/etc/pyloros/tpm-ek-ca.pem",
              "windows_hello_tpm = required + tpm_ek_ca_cert parse failed");
    }
    check(rc::load_client_config(
              dir.write("tpm-req.conf", base_client + "windows_hello = required\nwindows_hello_tpm = required\n"))
              .windows_hello_tpm_required,
          "windows_hello = required + windows_hello_tpm = required parse failed");
    expect_rejection(
        [&] {
            return rc::load_client_config(
                dir.write("tpm-without-hello.conf", base_client + "windows_hello_tpm = required\n"));
        },
        "requires windows_hello = optional or required",
        "windows_hello_tpm = required accepted with windows_hello = off");
    expect_rejection(
        [&] {
            return rc::load_client_config(
                dir.write("tpm-bad-val.conf", base_client + "windows_hello = optional\nwindows_hello_tpm = optional\n"));
        },
        "expected off or required", "Invalid windows_hello_tpm value accepted");
    expect_rejection(
        [&] {
            return rc::load_client_config(
                dir.write("tpm-dup.conf",
                          base_client + "windows_hello = optional\nwindows_hello_tpm = off\nwindows_hello_tpm = required\n"));
        },
        "Duplicate configuration key", "Duplicate windows_hello_tpm accepted");
    expect_rejection(
        [&] {
            return rc::load_client_config(
                dir.write("ek-ca-dup.conf",
                          base_client + "tpm_ek_ca_cert = /a.pem\ntpm_ek_ca_cert = /b.pem\n"));
        },
        "Duplicate configuration key", "Duplicate tpm_ek_ca_cert accepted");

    {
        auto make_ca_or_leaf_pem = [](bool is_ca) {
            OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
            OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
            check(key != nullptr && cert != nullptr, "Failed to allocate test X509 for EK CA test");
            check(X509_set_version(cert.get(), 2) == 1, "X509_set_version failed");
            check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 9) == 1, "ASN1_INTEGER_set failed");
            check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "notBefore failed");
            check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "notAfter failed");
            OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
            check(name != nullptr
                      && X509_NAME_add_entry_by_txt(
                             name.get(), "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Test EK CA"), -1, -1, 0)
                             == 1
                      && X509_set_subject_name(cert.get(), name.get()) == 1
                      && X509_set_issuer_name(cert.get(), name.get()) == 1
                      && X509_set_pubkey(cert.get(), key.get()) == 1,
                  "X509 subject/issuer/pubkey failed");
            X509V3_CTX v3{};
            X509V3_set_ctx_nodb(&v3);
            X509V3_set_ctx(&v3, cert.get(), cert.get(), nullptr, nullptr, 0);
            OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> bc(
                X509V3_EXT_conf_nid(nullptr, &v3, NID_basic_constraints,
                                    is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE"),
                X509_EXTENSION_free);
            OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ku(
                X509V3_EXT_conf_nid(nullptr, &v3, NID_key_usage,
                                    is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature"),
                X509_EXTENSION_free);
            check(bc != nullptr && ku != nullptr
                      && X509_add_ext(cert.get(), bc.get(), -1) == 1
                      && X509_add_ext(cert.get(), ku.get(), -1) == 1
                      && X509_sign(cert.get(), key.get(), EVP_sha256()) > 0,
                  "X509 EK CA sign failed");
            OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
            check(bio != nullptr && PEM_write_bio_X509(bio.get(), cert.get()) == 1, "PEM_write_bio_X509 failed");
            const char* data = nullptr;
            const auto len = BIO_get_mem_data(bio.get(), &data);
            return std::string(data, static_cast<std::size_t>(len));
        };

        const std::string ca1_pem = make_ca_or_leaf_pem(true);
        const std::string ca2_pem = make_ca_or_leaf_pem(true);
        const std::string leaf_pem = make_ca_or_leaf_pem(false);

        const auto bundle_ok = rc::load_tpm_ek_root_certificates(
            dir.write("ek-roots-ok.pem", " \r\n\t" + ca1_pem + "\r\n  " + ca2_pem + "\t\n "));
        check(bundle_ok.size() == 2 && !bundle_ok[0].empty() && !bundle_ok[1].empty(),
              "Expected 2 DER certificates from valid TPM EK CA bundle");

        expect_rejection([&] { return rc::load_tpm_ek_root_certificates(dir.path / "missing-ek.pem"); },
                         "Could not open TPM EK CA", "Missing TPM EK CA file accepted");
        expect_rejection([&] { return rc::load_tpm_ek_root_certificates(dir.write("ek-empty.pem", "  \t\r\n ")); },
                         "is empty", "Whitespace-only TPM EK CA file accepted");
        expect_rejection(
            [&] {
                return rc::load_tpm_ek_root_certificates(
                    dir.write("ek-huge.pem", std::string(rr::max_pem_size + 1, 'A')));
            },
            "exceeds maximum size", "Oversized TPM EK CA file accepted");
        expect_rejection([&] { return rc::load_tpm_ek_root_certificates(dir.write("ek-junk.pem", "not-pem\n")); },
                         "Invalid TPM EK CA certificate PEM block", "Garbage prefix accepted in TPM EK CA");
        expect_rejection(
            [&] {
                return rc::load_tpm_ek_root_certificates(
                    dir.write("ek-trail.pem", ca1_pem + "\ntrailing-garbage\n"));
            },
            "Invalid TPM EK CA certificate PEM block", "Trailing garbage accepted in TPM EK CA");
        expect_rejection(
            [&] {
                return rc::load_tpm_ek_root_certificates(
                    dir.write("ek-unterm.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n"));
            },
            "Unterminated TPM EK CA certificate PEM block", "Unterminated PEM block accepted");
        expect_rejection(
            [&] {
                return rc::load_tpm_ek_root_certificates(
                    dir.write("ek-corrupt.pem",
                              "-----BEGIN CERTIFICATE-----\nnot*valid*base64\n-----END CERTIFICATE-----\n"));
            },
            "Could not parse TPM EK CA certificate PEM", "Corrupt PEM body accepted");
        expect_rejection([&] { return rc::load_tpm_ek_root_certificates(dir.write("ek-leaf.pem", leaf_pem)); },
                         "missing CA basic constraints", "Non-CA certificate accepted in TPM EK CA bundle");

        std::string seventeen;
        for (std::size_t i = 0; i <= rc::max_tpm_ek_ca_certs; ++i) {
            seventeen += ca1_pem;
        }
        expect_rejection([&] { return rc::load_tpm_ek_root_certificates(dir.write("ek-17.pem", seventeen)); },
                         "Too many certificates", "17th TPM EK CA certificate accepted");
    }

    const std::string fp1(64, 'a');
    const std::string fp2(64, 'b');
    const std::string base_proxy =
        "listen_host = 127.0.0.1\n"
        "listen_port = 8443\n"
        "expected_host_header = reader.home.internal:8443\n"
        "ca_cert = /etc/pyloros/ca.pem\n"
        "server_cert = /etc/pyloros/server.pem\n"
        "server_key = /etc/pyloros/server.key\n"
        "allow_client = " + fp1 + " host-one\n"
        "allow_client = " + fp2 + " host-two\n";

    const auto p_default = rc::load_proxy_config(dir.write("proxy-hello-def.conf", base_proxy));
    check(!rc::any_windows_hello_allowed(p_default), "Default proxy config must not allow Windows Hello");

    const auto p_one = rc::load_proxy_config(
        dir.write("proxy-hello-one.conf", base_proxy + "allow_windows_hello = host-two\n"));
    check(rc::any_windows_hello_allowed(p_one), "any_windows_hello_allowed should return true");
    check(!p_one.allowed_clients[0].allow_windows_hello && p_one.allowed_clients[1].allow_windows_hello,
          "allow_windows_hello did not match exact host alias");

    rr::ClientAllowlist allowlist;
    rc::populate_client_allowlist(p_one, allowlist);
    check(!allowlist.allows_windows_hello(p_one.allowed_clients[0].fingerprint)
              && allowlist.allows_windows_hello(p_one.allowed_clients[1].fingerprint),
          "populate_client_allowlist did not propagate allow_windows_hello");

    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-hello-unknown.conf", base_proxy + "allow_windows_hello = ghost-host\n"));
        },
        "unknown allow_client host", "Unknown allow_windows_hello alias accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-hello-dup.conf",
                          base_proxy + "allow_windows_hello = host-one\nallow_windows_hello = host-one\n"));
        },
        "Duplicate allow_windows_hello", "Duplicate allow_windows_hello alias accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-hello-ws.conf", base_proxy + "allow_windows_hello = host one\n"));
        },
        "Invalid allow_windows_hello host name", "Multi-token allow_windows_hello accepted");
}

void test_require_operation_policy_config(const TempDir& dir)
{
    const std::string fp1(64, 'a');
    const std::string fp2(64, 'b');
    const std::string fp3(64, 'c');
    const std::string fp4(64, 'd');
    const std::string base_proxy =
        "listen_host = 127.0.0.1\n"
        "listen_port = 8443\n"
        "expected_host_header = reader.home.internal:8443\n"
        "ca_cert = /etc/pyloros/ca.pem\n"
        "server_cert = /etc/pyloros/server.pem\n"
        "server_key = /etc/pyloros/server.key\n"
        "allow_client = " + fp1 + " host-strict\n"
        "allow_client = " + fp2 + " host-legacy\n";

    const auto p_default = rc::load_proxy_config(dir.write("proxy-reqop-def.conf", base_proxy));
    check(!p_default.require_operation, "Default require_operation must be false");
    check(!p_default.allowed_clients[0].allow_unstated_operation
              && !p_default.allowed_clients[1].allow_unstated_operation,
          "Default allow_unstated_operation must be false");

    const auto p_no = rc::load_proxy_config(
        dir.write("proxy-reqop-no.conf", base_proxy + "require_operation = no\n"));
    check(!p_no.require_operation, "require_operation = no parse failed");

    // Renewal (second cert for same alias) shares the exception; newly appended alias starts strict.
    const std::string strict_with_renewal_and_new =
        base_proxy
        + "allow_client = " + fp3 + " host-legacy\n"
        + "require_operation = yes\n"
        + "allow_unstated_operation = host-legacy\n"
        + "allow_client = " + fp4 + " host-new\n";
    const auto p_yes = rc::load_proxy_config(
        dir.write("proxy-reqop-yes.conf", strict_with_renewal_and_new));
    check(p_yes.require_operation, "require_operation = yes parse failed");
    check(!p_yes.allowed_clients[0].allow_unstated_operation
              && p_yes.allowed_clients[1].allow_unstated_operation
              && p_yes.allowed_clients[2].allow_unstated_operation
              && !p_yes.allowed_clients[3].allow_unstated_operation,
          "allow_unstated_operation must apply to all certs sharing the alias and keep new aliases strict");

    rr::ClientAllowlist allowlist;
    rc::populate_client_allowlist(p_yes, allowlist);
    check(!allowlist.allows_unstated_operation(p_yes.allowed_clients[0].fingerprint)
              && allowlist.allows_unstated_operation(p_yes.allowed_clients[1].fingerprint)
              && allowlist.allows_unstated_operation(p_yes.allowed_clients[2].fingerprint)
              && !allowlist.allows_unstated_operation(p_yes.allowed_clients[3].fingerprint),
          "populate_client_allowlist did not propagate allow_unstated_operation");

    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-bad.conf", base_proxy + "require_operation = maybe\n"));
        },
        "expected yes or no", "Invalid require_operation value accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-dup.conf",
                          base_proxy + "require_operation = yes\nrequire_operation = no\n"));
        },
        "Duplicate configuration key", "Duplicate require_operation key accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-exempt-default.conf",
                          base_proxy + "allow_unstated_operation = host-legacy\n"));
        },
        "requires require_operation = yes", "Exception accepted when require_operation omitted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-exempt-no.conf",
                          base_proxy + "require_operation = no\nallow_unstated_operation = host-legacy\n"));
        },
        "requires require_operation = yes", "Exception accepted when require_operation = no");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-exempt-dup.conf",
                          base_proxy + "require_operation = yes\n"
                          "allow_unstated_operation = host-legacy\n"
                          "allow_unstated_operation = host-legacy\n"));
        },
        "Duplicate allow_unstated_operation", "Duplicate allow_unstated_operation accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-exempt-ws.conf",
                          base_proxy + "require_operation = yes\nallow_unstated_operation = host legacy\n"));
        },
        "Invalid allow_unstated_operation host name", "Multi-token allow_unstated_operation accepted");
    expect_rejection(
        [&] {
            return rc::load_proxy_config(
                dir.write("proxy-reqop-exempt-unknown.conf",
                          base_proxy + "require_operation = yes\nallow_unstated_operation = removed-host\n"));
        },
        "unknown allow_client host", "Unknown or removed allow_unstated_operation alias accepted");
}

int main()
{
    try {
        const TempDir dir;
        test_client_config(dir);
        test_proxy_config_and_allowlist(dir);
        test_windows_hello_config(dir);
        test_require_operation_policy_config(dir);
        test_load_tls_credentials(dir);
        test_config_paths_are_ascii();
        test_windows_path_shapes();
#ifdef _WIN32
        test_windows_credential_path_rules(dir);
        test_windows_public_file_integrity(dir);
        test_windows_share_mode_and_rotation(dir);
#endif
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
