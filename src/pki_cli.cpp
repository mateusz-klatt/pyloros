#include "pki_cli.hpp"

#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"

#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#endif

namespace pyloros {
namespace {

constexpr const char* overwrite_error = "Output file already exists (pass --force to overwrite)";

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

int pki_help(std::ostream& err)
{
    err << "Usage:\n" << pki_usage;
    return 2;
}

std::string read_bounded_pem_file(const std::filesystem::path& path, const char* label)
{
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) {
        throw std::runtime_error(std::string("Could not open ") + label);
    }
    std::array<char, remote_reader::max_pem_size + 1> buffer{};
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (!input.eof()) {
        throw std::runtime_error(std::string("PEM file exceeds maximum size: ") + label);
    }
    return {buffer.data(), static_cast<std::size_t>(input.gcount())};
}

#ifndef _WIN32
struct FileCloser {
    void operator()(std::FILE* file) const noexcept
    {
        std::fclose(file);
    }
};
#endif

void write_pem_file(const std::filesystem::path& path, std::string_view content, bool secret, bool force)
{
    if (!force) {
        require(!std::filesystem::exists(path), overwrite_error);
    }
#ifdef _WIN32
    static_cast<void>(secret);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require(out.is_open(), "Could not open output PEM file");
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    require(static_cast<bool>(out), "Could not write output PEM file");
#else
    const int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | (force ? O_TRUNC : O_EXCL);
    const mode_t mode = secret ? 0600 : 0644;
    const int fd = ::open(path.c_str(), flags, mode);
    require(fd >= 0, "Could not create output PEM file");
    std::unique_ptr<std::FILE, FileCloser> file(::fdopen(fd, "wb"));
    require(file != nullptr, "Could not open output PEM stream");
    require(::fchmod(fd, mode) == 0, "Could not set output PEM permissions");
    require(std::fwrite(content.data(), 1, content.size(), file.get()) == content.size(),
            "Could not write output PEM file");
    require(std::fflush(file.get()) == 0, "Could not flush output PEM file");
#endif
}

bool parse_days_value(std::string_view text, std::optional<std::uint32_t>& target)
{
    if (target.has_value() || text.empty()) {
        return false;
    }
    std::uint32_t value = 0;
    const auto* begin = text.data();
    const auto* end = begin + text.size();
    if (const auto [ptr, ec] = std::from_chars(begin, end, value); ec != std::errc{} || ptr != end) {
        return false;
    }
    target = value;
    return true;
}

bool take_value_option(std::span<const std::string_view>& args,
                       std::string_view expected_flag,
                       std::optional<std::string>& target)
{
    if (args.front() != expected_flag) {
        return false;
    }
    if (target.has_value() || args.size() < 2 || args[1].empty()) {
        return false;
    }
    target = std::string(args[1]);
    args = args.subspan(2);
    return true;
}

bool consume_common_option(std::span<const std::string_view>& args,
                           std::optional<std::uint32_t>& days,
                           bool& force)
{
    if (args.front() == "--days") {
        if (args.size() < 2 || !parse_days_value(args[1], days)) {
            return false;
        }
        args = args.subspan(2);
        return true;
    }
    if (args.front() == "--force" && !force) {
        force = true;
        args = args.subspan(1);
        return true;
    }
    return false;
}

int run_init_ca(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    std::optional<std::string> out_dir;
    std::optional<std::string> common_name;
    std::optional<std::uint32_t> days;
    bool force = false;

    while (!args.empty()) {
        if (!take_value_option(args, "--out-dir", out_dir)
            && !take_value_option(args, "--cn", common_name)
            && !consume_common_option(args, days, force)) {
            return pki_help(err);
        }
    }
    if (!out_dir.has_value()) {
        return pki_help(err);
    }

    const auto dir = std::filesystem::path(*out_dir);
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    require(!ec, "Could not create CA output directory");

    const auto cert_path = dir / "ca.pem";
    const auto key_path = dir / "ca.key";
    if (!force) {
        require(!std::filesystem::exists(cert_path), overwrite_error);
        require(!std::filesystem::exists(key_path), overwrite_error);
    }

    const auto ca = pki::generate_ca(
        common_name.value_or(std::string(pki::default_ca_common_name)),
        days.value_or(pki::default_ca_validity_days));
    write_pem_file(key_path, ca.key_pem, true, force);
    write_pem_file(cert_path, ca.cert_pem, false, force);

    out << "CA certificate written: " << cert_path.string() << '\n';
    out << "CA private key written: " << key_path.string() << '\n';
    out << "CA fingerprint (SHA-256): " << remote_reader::fingerprint_hex(ca.fingerprint) << '\n';
    return 0;
}

struct IssueOptions {
    std::optional<std::string> ca_cert;
    std::optional<std::string> ca_key;
    std::optional<std::string> identity;
    std::optional<std::string> out_cert;
    std::optional<std::string> out_key;
    std::optional<std::uint32_t> days;
    bool force = false;
};

bool parse_issue_options(std::span<const std::string_view> args,
                         std::string_view identity_flag,
                         IssueOptions& opts)
{
    while (!args.empty()) {
        if (!take_value_option(args, "--ca-cert", opts.ca_cert)
            && !take_value_option(args, "--ca-key", opts.ca_key)
            && !take_value_option(args, identity_flag, opts.identity)
            && !take_value_option(args, "--out-cert", opts.out_cert)
            && !take_value_option(args, "--out-key", opts.out_key)
            && !consume_common_option(args, opts.days, opts.force)) {
            return false;
        }
    }
    return opts.ca_cert.has_value() && opts.ca_key.has_value() && opts.identity.has_value()
           && opts.out_cert.has_value() && opts.out_key.has_value();
}

int run_issue_leaf(bool is_server, std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    IssueOptions opts;
    if (!parse_issue_options(args, is_server ? "--dns" : "--name", opts)) {
        return pki_help(err);
    }

    const auto cert_path = std::filesystem::path(*opts.out_cert);
    const auto key_path = std::filesystem::path(*opts.out_key);
    if (!opts.force) {
        require(!std::filesystem::exists(cert_path), overwrite_error);
        require(!std::filesystem::exists(key_path), overwrite_error);
    }

    const auto ca_cert_pem = read_bounded_pem_file(*opts.ca_cert, "CA certificate file");
    const auto ca_key_pem = read_bounded_pem_file(*opts.ca_key, "CA private key file");
    const auto validity = opts.days.value_or(pki::default_leaf_validity_days);
    const auto issued = is_server
        ? pki::issue_server_certificate(ca_cert_pem, ca_key_pem, *opts.identity, validity)
        : pki::issue_client_certificate(ca_cert_pem, ca_key_pem, *opts.identity, validity);

    write_pem_file(key_path, issued.key_pem, true, opts.force);
    write_pem_file(cert_path, issued.cert_pem, false, opts.force);

    const auto hex = remote_reader::fingerprint_hex(issued.fingerprint);
    if (is_server) {
        out << "Server certificate written: " << cert_path.string() << '\n';
        out << "Server DNS SAN: " << *opts.identity << '\n';
        out << "Server fingerprint (SHA-256): " << hex << '\n';
    } else {
        out << "Client certificate written: " << cert_path.string() << '\n';
        out << "allow_client = " << hex << ' ' << *opts.identity << '\n';
    }
    return 0;
}

int run_fingerprint(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.size() != 1 || args.front().empty() || args.front().starts_with('-')) {
        return pki_help(err);
    }
    const auto cert_pem = read_bounded_pem_file(std::filesystem::path(args.front()), "certificate file");
    const auto fp = remote_reader::certificate_sha256_pem(cert_pem);
    out << remote_reader::fingerprint_hex(fp) << '\n';
    return 0;
}

} // namespace

int run_pki_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.empty()) {
        return pki_help(err);
    }
    const auto sub = args.front();
    const auto rest = args.subspan(1);
    if (sub == "init-ca") {
        return run_init_ca(rest, out, err);
    }
    if (sub == "issue-server") {
        return run_issue_leaf(true, rest, out, err);
    }
    if (sub == "issue-client") {
        return run_issue_leaf(false, rest, out, err);
    }
    if (sub == "fingerprint") {
        return run_fingerprint(rest, out, err);
    }
    return pki_help(err);
}

} // namespace pyloros
