#include "doctor_cli.hpp"
#include "remote_config_internal.hpp"
#include "tls_credentials_guard.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <memory>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {
namespace {

#ifndef PYLOROS_VERSION
#define PYLOROS_VERSION "0.0.0"
#endif

constexpr int expiry_warning_days = 30;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

struct DoctorOptions {
    std::optional<std::string> proxy_config;
    std::optional<std::string> remote_config;
    std::optional<std::string> reader;
};

struct CheckCounters {
    std::size_t errors = 0;
    std::size_t warnings = 0;
};

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

int doctor_help(std::ostream& err)
{
    err << "Usage:\n" << doctor_usage;
    return 2;
}

bool take_option(std::span<const std::string_view>& args,
                 std::string_view flag,
                 std::optional<std::string>& target)
{
    if (args.front() != flag) {
        return false;
    }
    if (target.has_value() || args.size() < 2 || args[1].empty()) {
        return false;
    }
    target = std::string(args[1]);
    args = args.subspan(2);
    return true;
}

bool parse_doctor_options(std::span<const std::string_view> args, DoctorOptions& opts)
{
    while (!args.empty()) {
        if (!take_option(args, "--proxy-config", opts.proxy_config)
            && !take_option(args, "--remote-config", opts.remote_config)
            && !take_option(args, "--reader", opts.reader)) {
            return false;
        }
    }
    return true;
}

OpenSslPtr<X509, X509_free> parse_x509_pem(std::string_view pem, const char* label)
{
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate certificate reader");
    X509* raw = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    require(raw != nullptr, label);
    return OpenSslPtr<X509, X509_free>(raw, X509_free);
}

unsigned char ascii_lower(unsigned char ch) noexcept
{
    return (ch >= 'A' && ch <= 'Z') ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
}

bool ascii_iequals(std::string_view left, std::string_view right) noexcept
{
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (ascii_lower(static_cast<unsigned char>(left[i]))
            != ascii_lower(static_cast<unsigned char>(right[i]))) {
            return false;
        }
    }
    return true;
}

bool cert_matches_dns_san(X509* cert, std::string_view expected_dns)
{
    OpenSslPtr<GENERAL_NAMES, GENERAL_NAMES_free> names(
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr)),
        GENERAL_NAMES_free);
    if (!names) {
        return false;
    }
    const int count = sk_GENERAL_NAME_num(names.get());
    for (int i = 0; i < count; ++i) {
        const GENERAL_NAME* entry = sk_GENERAL_NAME_value(names.get(), i);
        require(entry != nullptr, "Null SAN entry in certificate");
        if (entry->type != GEN_DNS) {
            continue;
        }
        require(entry->d.dNSName != nullptr, "Null DNS SAN entry in certificate");
        const auto* data = ASN1_STRING_get0_data(entry->d.dNSName);
        require(data != nullptr, "Null DNS SAN bytes in certificate");
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
        const std::size_t length = ASN1_STRING_get_length(entry->d.dNSName);
#else
        const int raw_length = ASN1_STRING_length(entry->d.dNSName);
        require(raw_length >= 0, "Invalid DNS SAN length in certificate");
        const auto length = static_cast<std::size_t>(raw_length);
#endif
        const auto* chars = static_cast<const char*>(static_cast<const void*>(data));
        if (ascii_iequals({chars, length}, expected_dns)) {
            return true;
        }
    }
    return false;
}

std::string_view host_from_header(std::string_view host_header) noexcept
{
    if (const auto colon = host_header.rfind(':'); colon != std::string_view::npos) {
        return host_header.substr(0, colon);
    }
    return host_header;
}

void check_certificate_window(X509* cert,
                              std::string_view label,
                              std::time_t now_ts,
                              std::ostream& out,
                              CheckCounters& counts)
{
    OpenSslPtr<ASN1_TIME, ASN1_TIME_free> ref(ASN1_TIME_set(nullptr, now_ts), ASN1_TIME_free);
    require(ref != nullptr, "Could not convert current timestamp");

    int before_days = 0;
    int before_secs = 0;
    require(ASN1_TIME_diff(&before_days, &before_secs, X509_get0_notBefore(cert), ref.get()) == 1,
            "Could not evaluate certificate notBefore");
    const std::int64_t since_start = static_cast<std::int64_t>(before_days) * 86400 + before_secs;
    if (since_start < 0) {
        out << "[FAIL] " << label << ": not yet valid\n";
        ++counts.errors;
        return;
    }

    int after_days = 0;
    int after_secs = 0;
    require(ASN1_TIME_diff(&after_days, &after_secs, ref.get(), X509_get0_notAfter(cert)) == 1,
            "Could not evaluate certificate notAfter");
    const std::int64_t until_end = static_cast<std::int64_t>(after_days) * 86400 + after_secs;
    if (until_end < 0) {
        out << "[FAIL] " << label << ": expired\n";
        ++counts.errors;
        return;
    }
    if (after_days < expiry_warning_days) {
        out << "[WARN] " << label << ": expires in " << after_days << " day(s)\n";
        ++counts.warnings;
        return;
    }
    out << "[OK]   " << label << ": valid (" << after_days << " day(s) remaining)\n";
}

void check_certificate_chain(X509* ca,
                             X509* leaf,
                             std::string_view role_prefix,
                             std::time_t now_ts,
                             std::ostream& out,
                             CheckCounters& counts)
{
    const OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
    require(store != nullptr, "Could not allocate certificate trust store");
    const OpenSslPtr<X509_STORE_CTX, X509_STORE_CTX_free> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    require(ctx != nullptr, "Could not allocate certificate verifier");
    require(X509_STORE_add_cert(store.get(), ca) == 1, "Could not configure trusted CA");
    require(X509_STORE_CTX_init(ctx.get(), store.get(), leaf, nullptr) == 1,
            "Could not initialize certificate verifier");
    X509_STORE_CTX_set_time(ctx.get(), 0, now_ts);
    if (X509_verify_cert(ctx.get()) == 1) {
        out << "[OK]   " << role_prefix << " certificate chain: verified under configured CA\n";
        return;
    }
    out << "[FAIL] " << role_prefix << " certificate chain: "
        << X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get())) << '\n';
    ++counts.errors;
}

void check_ca_and_leaf(const remote_reader::TlsCredentials& creds,
                       std::string_view role_prefix,
                       bool is_server,
                       std::optional<std::string_view> expected_dns,
                       std::time_t now_ts,
                       std::ostream& out,
                       CheckCounters& counts)
{
    const auto ca = parse_x509_pem(creds.ca_pem, "Could not parse CA certificate");
    const auto leaf = parse_x509_pem(creds.cert_pem, "Could not parse leaf certificate");

    if (X509_check_ca(ca.get()) < 1) {
        out << "[FAIL] " << role_prefix << " CA certificate: missing CA basic constraints\n";
        ++counts.errors;
    } else {
        check_certificate_window(ca.get(), std::string(role_prefix) + " CA certificate", now_ts, out, counts);
    }

    check_certificate_window(leaf.get(), std::string(role_prefix) + " leaf certificate", now_ts, out, counts);

    check_certificate_chain(ca.get(), leaf.get(), role_prefix, now_ts, out, counts);

    const std::uint32_t required_eku = is_server ? XKU_SSL_SERVER : XKU_SSL_CLIENT;
    const char* eku_label = is_server ? "serverAuth" : "clientAuth";
    if ((X509_get_extended_key_usage(leaf.get()) & required_eku) == 0) {
        out << "[FAIL] " << role_prefix << " EKU: leaf certificate missing " << eku_label << '\n';
        ++counts.errors;
    } else {
        out << "[OK]   " << role_prefix << " EKU: includes " << eku_label << '\n';
    }

    if (expected_dns.has_value()) {
        const auto dns = *expected_dns;
        if (!cert_matches_dns_san(leaf.get(), dns)) {
            out << "[FAIL] " << role_prefix << " DNS SAN: leaf does not match '" << dns << "'\n";
            ++counts.errors;
        } else {
            out << "[OK]   " << role_prefix << " DNS SAN: matches '" << dns << "'\n";
        }
    }
}

void check_readers(const std::function<std::vector<std::string>()>& reader_lister,
                   const std::optional<std::string>& requested_reader,
                   std::ostream& out,
                   CheckCounters& counts)
{
    try {
        const auto readers = reader_lister();
        if (readers.empty()) {
            out << "[WARN] PC/SC readers: none detected\n";
            ++counts.warnings;
            return;
        }
        const auto selected = select_reader(readers, requested_reader);
        out << "[OK]   PC/SC reader: '" << selected << "' (" << readers.size() << " total)\n";
    } catch (const std::exception& error) {
        out << "[FAIL] PC/SC reader: " << error.what() << '\n';
        ++counts.errors;
    }
}

#ifdef _WIN32
void check_windows_key_acl(const std::string& key_path,
                           std::string_view key_label,
                           std::string_view account_label,
                           std::ostream& out,
                           CheckCounters& counts)
{
    const auto findings = remote_config::detail::inspect_windows_key_acl(std::filesystem::path(key_path));
    if (findings.empty()) {
        return;
    }
    const auto& first = findings.front();
    using Kind = remote_config::detail::WindowsKeyAclFindingKind;
    switch (first.kind) {
    case Kind::readable_by_other:
        out << "[WARN] " << key_label << " ACL: readable by other accounts (" << first.detail
            << "); restrict to the " << account_label
            << ", SYSTEM and Administrators (see examples/windows/README.md)\n";
        break;
    case Kind::null_dacl:
        out << "[WARN] " << key_label << " ACL: unrestricted (null DACL); restrict to the "
            << account_label << ", SYSTEM and Administrators (see examples/windows/README.md)\n";
        break;
    case Kind::reparse_point:
        out << "[WARN] " << key_label << " ACL: is a reparse point; restrict to the "
            << account_label << ", SYSTEM and Administrators (see examples/windows/README.md)\n";
        break;
    case Kind::untrusted_owner:
        out << "[WARN] " << key_label
            << " ACL: owner is not the current user, SYSTEM or Administrators\n";
        break;
    case Kind::inspect_failed:
        out << "[WARN] " << key_label << " ACL: could not check ACL\n";
        break;
    }
    ++counts.warnings;
}
#endif

std::optional<std::string> check_proxy_config(const std::string& path,
                                              std::time_t now_ts,
                                              std::ostream& out,
                                              CheckCounters& counts)
{
    try {
        const auto config = remote_config::load_proxy_config(path);
        auto creds = remote_config::load_tls_credentials(
            config.ca_cert_path, config.server_cert_path, config.server_key_path,
            remote_config::KeyFilePolicy::owner_or_group_read);
        const detail::TlsCredentialsGuard wipe_key{creds};
        out << "[OK]   Proxy config: listen " << config.listen_host << ':' << config.listen_port
            << ", " << config.allowed_clients.size() << " allowed client(s)\n";
        if (config.listen_host != "127.0.0.1" && config.listen_host != "::1") {
            out << "[INFO] Proxy listen_host '" << config.listen_host
                << "' is network-bound; restrict access to a private LAN or VPN.\n";
        }
#ifdef _WIN32
        check_windows_key_acl(config.server_key_path, "Proxy server key", "proxy account", out, counts);
#endif
        const auto expected_dns = host_from_header(config.expected_host_header);
        check_ca_and_leaf(creds, "Proxy", true, expected_dns, now_ts, out, counts);
        return config.reader;
    } catch (const std::exception& error) {
        out << "[FAIL] Proxy config: " << error.what() << '\n';
        ++counts.errors;
        return std::nullopt;
    }
}

void check_remote_config(const std::string& path,
                         std::time_t now_ts,
                         std::ostream& out,
                         CheckCounters& counts)
{
    try {
        const auto config = remote_config::load_client_config(path);
        remote_config::require_absolute_client_paths(config);
        auto creds = remote_config::load_tls_credentials(
            config.ca_cert_path, config.client_cert_path, config.client_key_path,
            remote_config::KeyFilePolicy::owner_only);
        const detail::TlsCredentialsGuard wipe_key{creds};
        require(host_from_header(config.host_header) == config.server_dns_name,
                "Remote host_header host does not match server_dns_name");
        const auto fp = remote_reader::fingerprint_hex(remote_reader::certificate_sha256_pem(creds.cert_pem));
        out << "[OK]   Remote config: connect " << config.connect_host << ':' << config.port
            << " (server " << config.server_dns_name << ")\n";
        out << "[OK]   Remote client fingerprint: " << fp << '\n';
#ifdef _WIN32
        check_windows_key_acl(config.client_key_path, "Remote client key", "client account", out, counts);
#endif
        check_ca_and_leaf(creds, "Remote", false, std::nullopt, now_ts, out, counts);
    } catch (const std::exception& error) {
        out << "[FAIL] Remote config: " << error.what() << '\n';
        ++counts.errors;
    }
}

} // namespace

int run_doctor_cli(std::span<const std::string_view> args,
                   std::ostream& out,
                   std::ostream& err,
                   const DoctorRuntime& runtime)
{
    DoctorOptions opts;
    if (!parse_doctor_options(args, opts)) {
        return doctor_help(err);
    }

    const auto version = runtime.version.empty() ? std::string_view(PYLOROS_VERSION) : runtime.version;
    const auto now_ts = runtime.now ? runtime.now() : std::time(nullptr);
    const auto reader_lister = runtime.list_readers ? runtime.list_readers : pyloros::list_readers;

    out << "pylorosctl " << version << " (" << OpenSSL_version(OPENSSL_VERSION) << ")\n";

    CheckCounters counts;
    std::optional<std::string> effective_reader = opts.reader;
    if (opts.proxy_config.has_value()) {
        const auto config_reader = check_proxy_config(*opts.proxy_config, now_ts, out, counts);
        if (!effective_reader.has_value()) {
            effective_reader = config_reader;
        }
    }
    if (opts.remote_config.has_value()) {
        check_remote_config(*opts.remote_config, now_ts, out, counts);
    }
    if (!opts.remote_config.has_value() || opts.proxy_config.has_value() || opts.reader.has_value()) {
        check_readers(reader_lister, effective_reader, out, counts);
    }

    if (counts.errors > 0) {
        out << "Doctor found " << counts.errors << " error(s) and " << counts.warnings << " warning(s).\n";
        return 1;
    }
    out << "Doctor OK (" << counts.warnings << " warning(s)).\n";
    return 0;
}

int run_doctor_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    return run_doctor_cli(args, out, err, DoctorRuntime{});
}

} // namespace pyloros
