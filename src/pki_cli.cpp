#include "pki_cli.hpp"
#include "file_error.hpp"

#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <array>
#include <cerrno>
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
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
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

struct SecretBufferGuard {
    char* data;
    std::size_t size;
    SecretBufferGuard(char* ptr, std::size_t len) noexcept : data(ptr), size(len) {}
    ~SecretBufferGuard() noexcept
    {
        OPENSSL_cleanse(data, size);
    }
    SecretBufferGuard(const SecretBufferGuard&) = delete;
    SecretBufferGuard& operator=(const SecretBufferGuard&) = delete;
    SecretBufferGuard(SecretBufferGuard&&) = delete;
    SecretBufferGuard& operator=(SecretBufferGuard&&) = delete;
};

struct SecretStringGuard {
    std::string& value;
    explicit SecretStringGuard(std::string& target) noexcept : value(target) {}
    ~SecretStringGuard() noexcept
    {
        OPENSSL_cleanse(value.data(), value.size());
        value.clear();
    }
    SecretStringGuard(const SecretStringGuard&) = delete;
    SecretStringGuard& operator=(const SecretStringGuard&) = delete;
    SecretStringGuard(SecretStringGuard&&) = delete;
    SecretStringGuard& operator=(SecretStringGuard&&) = delete;
};

#ifdef _WIN32
struct WinHandleCloser {
    void operator()(HANDLE handle) const noexcept
    {
        ::CloseHandle(handle);
    }
};

struct LocalFreeDeleter {
    void operator()(void* ptr) const noexcept
    {
        ::LocalFree(ptr);
    }
};

using WinHandle = std::unique_ptr<void, WinHandleCloser>;
using LocalMemory = std::unique_ptr<void, LocalFreeDeleter>;

LocalMemory build_owner_only_security_descriptor()
{
    HANDLE raw_token = nullptr;
    require(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token) != 0,
            "Could not open current process token for key ACL");
    const WinHandle token(raw_token);

    DWORD needed = 0;
    static_cast<void>(::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed));
    require(needed > 0, "Could not query token user size for key ACL");

    std::vector<std::uint8_t> token_buf(needed);
    require(::GetTokenInformation(token.get(), TokenUser, token_buf.data(), needed, &needed) != 0,
            "Could not query token user for key ACL");

    const auto* user = reinterpret_cast<const TOKEN_USER*>(token_buf.data());
    LPWSTR raw_sid = nullptr;
    require(::ConvertSidToStringSidW(user->User.Sid, &raw_sid) != 0,
            "Could not format current user SID for key ACL");
    const LocalMemory sid_guard(raw_sid);

    // Protected DACL (no inherited ACEs): Full Control exclusively for current user + LocalSystem (SY).
    const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;") + raw_sid + L")(A;;GA;;;SY)";
    PSECURITY_DESCRIPTOR raw_sd = nullptr;
    require(::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.c_str(), SDDL_REVISION_1, &raw_sd, nullptr) != 0,
            "Could not construct protected key DACL");
    return LocalMemory(raw_sd);
}
#else
struct FileCloser {
    void operator()(std::FILE* file) const noexcept
    {
        std::fclose(file);
    }
};
#endif

std::string read_bounded_pem_file(const std::filesystem::path& path, const char* label, bool secret)
{
    std::array<char, remote_reader::max_pem_size + 1> buffer{};
    const SecretBufferGuard wipe_buf{buffer.data(), buffer.size()};
#ifdef _WIN32
    static_cast<void>(secret);
    errno = 0;
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) {
        const std::error_code reason{errno, std::generic_category()};
        throw std::runtime_error(detail::with_reason(std::string("Could not open ") + label, reason));
    }
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (!input.eof()) {
        throw std::runtime_error(std::string("PEM file exceeds maximum size: ") + label);
    }
    return {buffer.data(), static_cast<std::size_t>(input.gcount())};
#else
    const int open_flags = O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | (secret ? O_NOFOLLOW : 0);
    const int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) {
        const std::error_code reason{errno, std::generic_category()};
        require(!secret || reason.value() != ELOOP, "Refusing to follow symbolic link for the CA private key file");
        throw std::runtime_error(detail::with_reason(std::string("Could not open ") + label, reason));
    }
    std::unique_ptr<std::FILE, FileCloser> file(::fdopen(fd, "rb"));
    require(file != nullptr, "Could not open PEM input stream");
    struct stat st{};
    require(::fstat(fd, &st) == 0, "Could not stat PEM input file");
    require(S_ISREG(st.st_mode), "PEM input path must be a regular file");
    if (secret) {
        require((st.st_mode & 0077) == 0, "CA private key file must be readable only by its owner");
    }
    const std::size_t count = std::fread(buffer.data(), 1, buffer.size(), file.get());
    require(std::ferror(file.get()) == 0, "Could not read PEM input file");
    if (count > remote_reader::max_pem_size) {
        throw std::runtime_error(std::string("PEM file exceeds maximum size: ") + label);
    }
    return {buffer.data(), count};
#endif
}

std::string normalized_path_key(const std::filesystem::path& path)
{
    std::string text = path.lexically_normal().string();
#ifdef _WIN32
    for (char& ch : text) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
#endif
    return text;
}

bool same_output_path(const std::filesystem::path& first, const std::filesystem::path& second)
{
    if (normalized_path_key(first) == normalized_path_key(second)) {
        return true;
    }
    std::error_code ec;
    return std::filesystem::equivalent(first, second, ec);
}

std::filesystem::path make_sibling_temp_path(const std::filesystem::path& target)
{
    std::array<unsigned char, 8> raw{};
    require(RAND_bytes(raw.data(), static_cast<int>(raw.size())) == 1,
            "Could not generate temporary output filename");
    constexpr std::string_view hex = "0123456789abcdef";
    std::string suffix;
    suffix.reserve(raw.size() * 2);
    for (unsigned char byte : raw) {
        suffix.push_back(hex[byte >> 4]);
        suffix.push_back(hex[byte & 0x0fu]);
    }
    return target.parent_path() / (target.filename().string() + ".tmp." + suffix);
}

struct StagedPemFile {
    std::filesystem::path temp_path;
    bool committed = false;

    explicit StagedPemFile(std::filesystem::path staged) noexcept : temp_path(std::move(staged)) {}
    ~StagedPemFile() noexcept
    {
        if (!committed) {
            std::error_code ec;
            std::filesystem::remove(temp_path, ec);
        }
    }
    StagedPemFile(const StagedPemFile&) = delete;
    StagedPemFile& operator=(const StagedPemFile&) = delete;
    StagedPemFile(StagedPemFile&&) = delete;
    StagedPemFile& operator=(StagedPemFile&&) = delete;
};

void validate_output_destination(const std::filesystem::path& dest, bool force)
{
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(dest.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        require(force, overwrite_error);
        require((attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0,
                "Refusing directory or reparse point output PEM destination");
    }
#else
    struct stat st{};
    if (::lstat(dest.c_str(), &st) == 0) {
        require(force, overwrite_error);
        require(S_ISREG(st.st_mode), "Refusing non-regular output PEM destination");
    }
#endif
}

void write_staged_file(const std::filesystem::path& temp_path, std::string_view content, bool secret)
{
#ifdef _WIN32
    LocalMemory sd;
    SECURITY_ATTRIBUTES sa{};
    SECURITY_ATTRIBUTES* sa_ptr = nullptr;
    if (secret) {
        sd = build_owner_only_security_descriptor();
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd.get();
        sa.bInheritHandle = FALSE;
        sa_ptr = &sa;
    }
    const HANDLE raw_handle = ::CreateFileW(
        temp_path.c_str(), GENERIC_WRITE, 0, sa_ptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw_handle == INVALID_HANDLE_VALUE) {
        const std::error_code reason{static_cast<int>(::GetLastError()), std::system_category()};
        throw std::runtime_error(detail::with_reason("Could not create output PEM file", reason));
    }
    const WinHandle handle(raw_handle);
    DWORD written = 0;
    const auto size = static_cast<DWORD>(content.size());
    require(::WriteFile(handle.get(), content.data(), size, &written, nullptr) != 0,
            "Could not write output PEM file");
    require(written == size, "Incomplete write to output PEM file");
    require(::FlushFileBuffers(handle.get()) != 0, "Could not flush output PEM file");
#else
    const mode_t mode = secret ? 0600 : 0644;
    const int fd = ::open(temp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        const std::error_code reason{errno, std::generic_category()};
        throw std::runtime_error(detail::with_reason("Could not create output PEM file", reason));
    }
    std::unique_ptr<std::FILE, FileCloser> file(::fdopen(fd, "wb"));
    require(file != nullptr, "Could not open output PEM stream");
    require(::fchmod(fd, mode) == 0, "Could not set output PEM permissions");
    require(std::fwrite(content.data(), 1, content.size(), file.get()) == content.size(),
            "Could not write output PEM file");
    require(std::fflush(file.get()) == 0, "Could not flush output PEM file");
    require(::fsync(fd) == 0, "Could not sync output PEM file");
#endif
}

void commit_staged_file(StagedPemFile& staged, const std::filesystem::path& dest, bool force)
{
#ifdef _WIN32
    const DWORD flags = force ? MOVEFILE_REPLACE_EXISTING : 0;
    require(::MoveFileExW(staged.temp_path.c_str(), dest.c_str(), flags) != 0,
            "Could not commit output PEM file");
#else
    if (force) {
        require(::rename(staged.temp_path.c_str(), dest.c_str()) == 0,
                "Could not commit output PEM file");
    } else {
        require(::link(staged.temp_path.c_str(), dest.c_str()) == 0,
                "Could not commit output PEM file");
        static_cast<void>(::unlink(staged.temp_path.c_str()));
    }
#endif
    staged.committed = true;
}

void write_pem_pair(const std::filesystem::path& key_path,
                    std::string_view key_pem,
                    const std::filesystem::path& cert_path,
                    std::string_view cert_pem,
                    bool force)
{
    require(!same_output_path(key_path, cert_path),
            "Output certificate and private key paths must be distinct");
    validate_output_destination(cert_path, force);
    validate_output_destination(key_path, force);

    StagedPemFile staged_key(make_sibling_temp_path(key_path));
    write_staged_file(staged_key.temp_path, key_pem, true);

    StagedPemFile staged_cert(make_sibling_temp_path(cert_path));
    write_staged_file(staged_cert.temp_path, cert_pem, false);

    // Both files are fully staged and synced before committing either destination.
    // Note: POSIX/Win32 lack a single atomic two-file rename syscall, so staging failures roll back
    // cleanly without touching existing files, while a rare second commit failure remains a narrow
    // same-directory rename window.
    commit_staged_file(staged_key, key_path, force);
    commit_staged_file(staged_cert, cert_path, force);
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
    std::error_code exists_ec;
    const bool dir_existed = std::filesystem::exists(dir, exists_ec);
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        throw std::runtime_error(detail::with_reason("Could not create CA output directory", ec));
    }
#ifndef _WIN32
    if (!dir_existed) {
        require(::chmod(dir.c_str(), 0700) == 0, "Could not set CA output directory permissions");
    }
#else
    static_cast<void>(dir_existed);
#endif

    const auto cert_path = dir / "ca.pem";
    const auto key_path = dir / "ca.key";
    validate_output_destination(cert_path, force);
    validate_output_destination(key_path, force);

    auto ca = pki::generate_ca(
        common_name.value_or(std::string(pki::default_ca_common_name)),
        days.value_or(pki::default_ca_validity_days));
    const SecretStringGuard wipe_ca_key{ca.key_pem};
    write_pem_pair(key_path, ca.key_pem, cert_path, ca.cert_pem, force);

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
    require(!same_output_path(key_path, cert_path),
            "Output certificate and private key paths must be distinct");
    validate_output_destination(cert_path, opts.force);
    validate_output_destination(key_path, opts.force);

    const auto ca_cert_pem = read_bounded_pem_file(*opts.ca_cert, "CA certificate file", false);
    auto ca_key_pem = read_bounded_pem_file(*opts.ca_key, "CA private key file", true);
    const SecretStringGuard wipe_ca_key{ca_key_pem};
    const auto validity = opts.days.value_or(pki::default_leaf_validity_days);
    auto issued = is_server
        ? pki::issue_server_certificate(ca_cert_pem, ca_key_pem, *opts.identity, validity)
        : pki::issue_client_certificate(ca_cert_pem, ca_key_pem, *opts.identity, validity);
    const SecretStringGuard wipe_issued_key{issued.key_pem};

    write_pem_pair(key_path, issued.key_pem, cert_path, issued.cert_pem, opts.force);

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
    const auto cert_pem = read_bounded_pem_file(std::filesystem::path(args.front()), "certificate file", false);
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
