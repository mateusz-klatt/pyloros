#include "remote_config_internal.hpp"
#include "file_error.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <functional>
#include <memory>
#include <stdexcept>
#include <unordered_set>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <atomic>
#include <fstream>
#include <memory>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace pyloros::remote_config {
namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void free_x509_der(unsigned char* ptr) noexcept
{
    OPENSSL_free(ptr);
}

std::string_view trim_ascii_whitespace(std::string_view text) noexcept
{
    constexpr std::string_view ws{" \t\r\n"};
    const auto first = text.find_first_not_of(ws);
    if (first == std::string_view::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(ws);
    return text.substr(first, last - first + 1);
}

std::string_view trim_spaces(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) {
        text.remove_suffix(1);
    }
    return text;
}

bool is_clean_printable(std::string_view text) noexcept
{
    for (unsigned char ch : text) {
        if (ch != '\t' && (ch < 0x20 || ch >= 0x7f)) {
            return false;
        }
    }
    return true;
}

bool is_clean_token(std::string_view text) noexcept
{
    return !text.empty() && text.find_first_of(" \t") == std::string_view::npos;
}

constexpr std::string_view dns_label_characters =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";

bool is_dns_name(std::string_view name) noexcept
{
    if (name.size() > 253) {
        return false;
    }
    for (;;) {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63) {
            return false;
        }
        if (label.front() == '-' || label.back() == '-'
            || label.find_first_not_of(dns_label_characters) != std::string_view::npos) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return true;
        }
        name.remove_prefix(dot + 1);
    }
}

bool is_host_alias(std::string_view name) noexcept
{
    constexpr std::string_view alias_characters =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    return name.size() <= 64 && name.find_first_not_of(alias_characters) == std::string_view::npos;
}

std::uint64_t parse_decimal(std::string_view text, const char* error_message)
{
    std::uint64_t value = 0;
    const auto* begin = text.data();
    const auto* end = begin + text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    require(ec == std::errc{}, error_message);
    require(ptr == end, error_message);
    return value;
}

std::uint16_t parse_port(std::string_view text)
{
    const auto value = parse_decimal(text, "Invalid TCP port number");
    require(value >= 1 && value <= 65535, "TCP port number out of range");
    return static_cast<std::uint16_t>(value);
}

std::chrono::milliseconds parse_bounded_ms(std::string_view text,
                                           std::chrono::milliseconds min_value,
                                           std::chrono::milliseconds max_value,
                                           const char* error_message)
{
    const auto value = parse_decimal(text, error_message);
    require(value >= static_cast<std::uint64_t>(min_value.count()), error_message);
    require(value <= static_cast<std::uint64_t>(max_value.count()), error_message);
    return std::chrono::milliseconds(static_cast<std::int64_t>(value));
}

#ifndef _WIN32
struct ScopedFd {
    int fd{-1};

    explicit ScopedFd(int descriptor) noexcept
        : fd(descriptor)
    {
    }

    ~ScopedFd()
    {
        if (fd >= 0) {
            ::close(fd);
        }
    }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&&) = delete;
    ScopedFd& operator=(ScopedFd&&) = delete;
};

void read_bounded_file(const std::filesystem::path& path,
                       std::size_t max_bytes,
                       const char* open_error,
                       const char* size_error,
                       std::string& out,
                       [[maybe_unused]] const char* label,
                       KeyFilePolicy policy = KeyFilePolicy::standard)
{
    const ScopedFd file{::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.fd < 0) {
        const std::error_code reason{errno, std::generic_category()};
        require(reason.value() != ELOOP, "Refusing to follow symbolic link");
        throw std::runtime_error(pyloros::detail::with_reason(open_error, reason));
    }
    struct stat st{};
    require(::fstat(file.fd, &st) == 0, open_error);
    detail::validate_posix_file(st, policy, ::geteuid());

    out.clear();
    std::array<char, 4096> chunk{};
    while (true) {
        const ssize_t count = ::read(file.fd, chunk.data(), chunk.size());
        require(count >= 0, open_error);
        if (count == 0) {
            break;
        }
        const auto bytes = static_cast<std::size_t>(count);
        require(bytes <= max_bytes - out.size(), size_error);
        out.append(chunk.data(), bytes);
    }
}
#else
void read_bounded_windows_file(const std::filesystem::path& path,
                               std::size_t max_bytes,
                               const char* open_error,
                               const char* size_error,
                               std::string& out,
                               const char* label,
                               bool private_key);

void read_bounded_file(const std::filesystem::path& path,
                       std::size_t max_bytes,
                       const char* open_error,
                       const char* size_error,
                       std::string& out,
                       const char* label,
                       KeyFilePolicy policy = KeyFilePolicy::standard)
{
    read_bounded_windows_file(path, max_bytes, open_error, size_error, out, label,
                              policy != KeyFilePolicy::standard);
}
#endif

struct KeyCleanserGuard {
    remote_reader::TlsCredentials& creds;
    bool armed{true};

    explicit KeyCleanserGuard(remote_reader::TlsCredentials& target) noexcept
        : creds(target)
    {
    }

    ~KeyCleanserGuard()
    {
        if (armed) {
            remote_reader::cleanse_credentials(creds);
        }
    }

    KeyCleanserGuard(const KeyCleanserGuard&) = delete;
    KeyCleanserGuard& operator=(const KeyCleanserGuard&) = delete;
    KeyCleanserGuard(KeyCleanserGuard&&) = delete;
    KeyCleanserGuard& operator=(KeyCleanserGuard&&) = delete;
};

void for_each_config_entry(std::string_view text,
                           const std::function<void(std::string_view, std::string_view)>& on_entry)
{
    require(text.size() <= max_config_size, "Configuration text exceeds maximum size");
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const auto nl = text.find('\n', pos);
        auto line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        line = trim_spaces(line);
        if (!line.empty() && line.front() != '#') {
            require(std::ranges::none_of(line, [](unsigned char ch) { return ch >= 0x80; }),
                    "Configuration contains non-ASCII characters; values, including paths, must be ASCII");
            require(is_clean_printable(line), "Configuration contains invalid control characters");
            const auto eq = line.find('=');
            require(eq != std::string_view::npos, "Configuration line missing '=' separator");
            const auto key = trim_spaces(line.substr(0, eq));
            const auto value = trim_spaces(line.substr(eq + 1));
            require(is_clean_token(key), "Invalid configuration key");
            require(!value.empty(), "Configuration value must not be empty");
            on_entry(key, value);
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
}

void mark_unique_key(std::unordered_set<std::string>& seen, std::string_view key)
{
    require(seen.emplace(key).second, "Duplicate configuration key");
}

void apply_client_entry(std::string_view key,
                        std::string_view value,
                        std::unordered_set<std::string>& seen,
                        ClientConfig& config)
{
    mark_unique_key(seen, key);
    if (key == "connect_host") {
        require(is_clean_token(value), "Invalid connect_host value");
        config.connect_host = std::string(value);
        return;
    }
    if (key == "port") {
        config.port = parse_port(value);
        return;
    }
    if (key == "server_dns_name") {
        require(is_dns_name(value), "Invalid server_dns_name value");
        config.server_dns_name = std::string(value);
        return;
    }
    if (key == "host_header") {
        require(is_clean_token(value), "Invalid host_header value");
        config.host_header = std::string(value);
        return;
    }
    if (key == "ca_cert") {
        config.ca_cert_path = std::string(value);
        return;
    }
    if (key == "client_cert") {
        config.client_cert_path = std::string(value);
        return;
    }
    if (key == "client_key") {
        config.client_key_path = std::string(value);
        return;
    }
    if (key == "timeout_ms") {
        config.timeout = parse_bounded_ms(value, min_timeout, max_timeout, "Invalid client timeout_ms");
        return;
    }
    if (key == "windows_hello") {
        if (value == "off") {
            config.windows_hello = WindowsHelloPolicy::off;
            return;
        }
        if (value == "optional") {
            config.windows_hello = WindowsHelloPolicy::optional;
            return;
        }
        if (value == "required") {
            config.windows_hello = WindowsHelloPolicy::required;
            return;
        }
        throw std::runtime_error("Invalid windows_hello value, expected off, optional, or required");
    }
    if (key == "windows_hello_tpm") {
        if (value == "off") {
            config.windows_hello_tpm_required = false;
            return;
        }
        if (value == "required") {
            config.windows_hello_tpm_required = true;
            return;
        }
        throw std::runtime_error("Invalid windows_hello_tpm value, expected off or required");
    }
    if (key == "tpm_ek_ca_cert") {
        config.tpm_ek_ca_cert_path = std::string(value);
        return;
    }
    throw std::runtime_error("Unknown client configuration key");
}

void parse_allow_client_entry(std::string_view value,
                              std::unordered_set<std::string>& seen_fingerprints,
                              ProxyConfig& config)
{
    require(config.allowed_clients.size() < max_allowed_clients, "Too many allow_client entries");
    const auto sep = value.find_first_of(" \t");
    require(sep != std::string_view::npos, "allow_client requires '<sha256_hex> <host_name>'");
    const auto fp_text = value.substr(0, sep);
    const auto host_name = trim_spaces(value.substr(sep + 1));
    require(is_host_alias(host_name), "Invalid allow_client host name");
    const auto fingerprint = remote_reader::parse_fingerprint_hex(fp_text);
    const auto canonical = remote_reader::fingerprint_hex(fingerprint);
    require(seen_fingerprints.emplace(canonical).second, "Duplicate allow_client fingerprint");
    config.allowed_clients.push_back(AllowedClient{fingerprint, std::string(host_name)});
}

bool apply_proxy_network_entry(std::string_view key, std::string_view value, ProxyConfig& config)
{
    if (key == "listen_host") {
        require(is_clean_token(value), "Invalid listen_host value");
        config.listen_host = std::string(value);
        return true;
    }
    if (key == "listen_port") {
        config.listen_port = parse_port(value);
        return true;
    }
    if (key == "expected_host_header") {
        require(is_clean_token(value), "Invalid expected_host_header value");
        config.expected_host_header = std::string(value);
        return true;
    }
    if (key == "reader") {
        config.reader = std::string(value);
        return true;
    }
    if (key == "max_connections") {
        const auto limit = parse_decimal(value, "Invalid max_connections");
        require(limit >= 1 && limit <= max_connections_limit, "max_connections out of range");
        config.max_connections = static_cast<std::size_t>(limit);
        return true;
    }
    return false;
}

bool apply_proxy_tls_and_timing_entry(std::string_view key, std::string_view value, ProxyConfig& config)
{
    if (key == "ca_cert") {
        config.ca_cert_path = std::string(value);
        return true;
    }
    if (key == "server_cert") {
        config.server_cert_path = std::string(value);
        return true;
    }
    if (key == "server_key") {
        config.server_key_path = std::string(value);
        return true;
    }
    if (key == "handshake_timeout_ms") {
        config.handshake_timeout =
            parse_bounded_ms(value, min_timeout, max_timeout, "Invalid handshake_timeout_ms");
        return true;
    }
    if (key == "request_timeout_ms") {
        config.request_timeout =
            parse_bounded_ms(value, min_timeout, max_timeout, "Invalid request_timeout_ms");
        return true;
    }
    if (key == "poll_slice_ms") {
        config.poll_slice =
            parse_bounded_ms(value, min_poll_slice, max_poll_slice, "Invalid poll_slice_ms");
        return true;
    }
    return false;
}

void apply_proxy_entry(std::string_view key,
                       std::string_view value,
                       std::unordered_set<std::string>& seen_keys,
                       std::unordered_set<std::string>& seen_fingerprints,
                       std::unordered_set<std::string>& seen_hello_hosts,
                       std::unordered_set<std::string>& seen_unstated_operation_hosts,
                       ProxyConfig& config)
{
    if (key == "allow_client") {
        parse_allow_client_entry(value, seen_fingerprints, config);
        return;
    }
    if (key == "allow_windows_hello") {
        require(is_host_alias(value), "Invalid allow_windows_hello host name");
        require(seen_hello_hosts.emplace(value).second, "Duplicate allow_windows_hello entry");
        return;
    }
    if (key == "allow_unstated_operation") {
        require(is_host_alias(value), "Invalid allow_unstated_operation host name");
        require(seen_unstated_operation_hosts.emplace(value).second,
                "Duplicate allow_unstated_operation entry");
        return;
    }
    mark_unique_key(seen_keys, key);
    if (key == "require_operation") {
        if (value == "yes") {
            config.require_operation = true;
            return;
        }
        if (value == "no") {
            config.require_operation = false;
            return;
        }
        throw std::runtime_error("Invalid require_operation value, expected yes or no");
    }
    if (key == "allowed_token_kinds") {
        try {
            config.allowed_token_kinds = remote_reader::parse_token_kinds_header(value);
        } catch (const std::runtime_error&) {
            throw std::runtime_error("Invalid allowed_token_kinds, expected a nonempty ordered subset of "
                                     "piv-p256,emv-mastercard-cda,emv-visa-fdda");
        }
        return;
    }
    if (apply_proxy_network_entry(key, value, config) || apply_proxy_tls_and_timing_entry(key, value, config)) {
        return;
    }
    throw std::runtime_error("Unknown proxy configuration key");
}

#ifdef _WIN32
#ifdef PYLOROS_ENABLE_TEST_HOOKS
std::atomic<detail::WindowsAclFault> next_windows_acl_fault{detail::WindowsAclFault::none};
std::atomic<detail::WindowsAclFault> next_windows_public_acl_fault{detail::WindowsAclFault::none};

detail::WindowsAclFault take_windows_acl_fault(bool private_key) noexcept
{
    auto& fault_slot = private_key ? next_windows_acl_fault : next_windows_public_acl_fault;
    return fault_slot.exchange(detail::WindowsAclFault::none, std::memory_order_acq_rel);
}
#else
constexpr detail::WindowsAclFault take_windows_acl_fault(bool) noexcept
{
    return detail::WindowsAclFault::none;
}
#endif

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

std::vector<std::uint8_t> query_current_user_token()
{
    HANDLE raw_token = nullptr;
    require(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token) != 0,
            "Could not open current process token");
    const WinHandle token(raw_token);
    DWORD needed = 0;
    static_cast<void>(::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed));
    require(needed > 0, "Could not query token user size");
    std::vector<std::uint8_t> buf(needed);
    require(::GetTokenInformation(token.get(), TokenUser, buf.data(), needed, &needed) != 0,
            "Could not query token user");
    return buf;
}

struct WellKnownSid {
    std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> bytes{};
};

WellKnownSid make_well_known_sid(WELL_KNOWN_SID_TYPE sid_type)
{
    WellKnownSid sid;
    DWORD size = static_cast<DWORD>(sid.bytes.size());
    require(::CreateWellKnownSid(sid_type, nullptr, sid.bytes.data(), &size) != 0,
            "Could not construct well-known SID");
    return sid;
}

std::string format_sid_ascii(PSID sid)
{
    LPWSTR raw = nullptr;
    require(::ConvertSidToStringSidW(sid, &raw) != 0, "Could not format SID");
    const LocalMemory guard(raw);
    std::string out;
    for (const wchar_t* cursor = raw; *cursor != L'\0'; ++cursor) {
        out.push_back(static_cast<char>(*cursor));
    }
    return out;
}

// Rights another account must not hold on a public configuration, CA anchor or certificate
// file: the NTFS counterpart of rejecting group/world-writable files on POSIX. Reading is
// allowed, because those files hold no secrets.
constexpr DWORD forbidden_other_public_mask =
    FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER;
// A private key additionally must not be readable by another account.
constexpr DWORD forbidden_other_key_mask = forbidden_other_public_mask | FILE_READ_DATA;

template<typename AllowedPred>
void collect_accessible_other_aces(PACL dacl,
                                   DWORD forbidden_mask,
                                   const AllowedPred& is_allowed_sid,
                                   std::vector<detail::WindowsKeyAclFinding>& findings)
{
    GENERIC_MAPPING file_map{
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        LPVOID raw_ace = nullptr;
        require(::GetAce(dacl, i, &raw_ace) != 0, "Could not read DACL entry");
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        require(header->AceType == ACCESS_ALLOWED_ACE_TYPE, "Unsupported DACL entry type");
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) {
            continue;
        }
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(raw_ace);
        DWORD mask = allowed->Mask;
        ::MapGenericMask(&mask, &file_map);
        if ((mask & forbidden_mask) == 0 || is_allowed_sid(&allowed->SidStart)) {
            continue;
        }
        findings.push_back(
            {detail::WindowsKeyAclFindingKind::accessible_by_other, format_sid_ascii(&allowed->SidStart)});
    }
}

struct StackBufferCleaner {
    std::array<char, 4096>& buf;

    explicit StackBufferCleaner(std::array<char, 4096>& target) noexcept
        : buf(target)
    {
    }

    ~StackBufferCleaner() noexcept
    {
        SecureZeroMemory(buf.data(), buf.size());
    }

    StackBufferCleaner(const StackBufferCleaner&) = delete;
    StackBufferCleaner& operator=(const StackBufferCleaner&) = delete;
    StackBufferCleaner(StackBufferCleaner&&) = delete;
    StackBufferCleaner& operator=(StackBufferCleaner&&) = delete;
};

struct StringBufferGuard {
    std::string& target;
    bool armed{true};

    explicit StringBufferGuard(std::string& buf) noexcept
        : target(buf)
    {
    }

    ~StringBufferGuard() noexcept
    {
        if (armed) {
            SecureZeroMemory(target.data(), target.size());
            target.clear();
        }
    }

    StringBufferGuard(const StringBufferGuard&) = delete;
    StringBufferGuard& operator=(const StringBufferGuard&) = delete;
    StringBufferGuard(StringBufferGuard&&) = delete;
    StringBufferGuard& operator=(StringBufferGuard&&) = delete;
};

std::vector<detail::WindowsKeyAclFinding> inspect_windows_file_handle(
    HANDLE handle,
    DWORD forbidden_other_mask,
    detail::WindowsAclFault fault)
{
    try {
        BY_HANDLE_FILE_INFORMATION file_info{};
        require(::GetFileInformationByHandle(handle, &file_info) != 0,
                "Could not inspect file attributes");
        if ((file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return {{detail::WindowsKeyAclFindingKind::reparse_point, {}}};
        }

        require(fault != detail::WindowsAclFault::get_security_info_failed, "Injected ACL inspection failure");
        PSID owner_sid = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR raw_sd = nullptr;
        require(::GetSecurityInfo(handle, SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                  &owner_sid, nullptr, &dacl, nullptr, &raw_sd) == ERROR_SUCCESS,
                "Could not read file security descriptor");
        const LocalMemory sd_guard(raw_sd);

        require(owner_sid != nullptr, "File has no owner SID");
        const auto user_buf = query_current_user_token();
        const auto* token_user = static_cast<const TOKEN_USER*>(static_cast<const void*>(user_buf.data()));
        auto system_sid = make_well_known_sid(WinLocalSystemSid);
        auto admins_sid = make_well_known_sid(WinBuiltinAdministratorsSid);
        auto is_allowed_sid = [&](PSID sid) noexcept {
            return ::EqualSid(sid, token_user->User.Sid) != 0
                   || ::EqualSid(sid, system_sid.bytes.data()) != 0
                   || ::EqualSid(sid, admins_sid.bytes.data()) != 0;
        };

        WellKnownSid injected_owner_sid;
        if (fault == detail::WindowsAclFault::untrusted_owner_sid) {
            injected_owner_sid = make_well_known_sid(WinWorldSid);
            owner_sid = injected_owner_sid.bytes.data();
        }

        std::vector<detail::WindowsKeyAclFinding> findings;
        const bool owner_trusted = is_allowed_sid(owner_sid);
        if (!owner_trusted) {
            findings.push_back({detail::WindowsKeyAclFindingKind::untrusted_owner, {}});
        }
        if (dacl == nullptr) {
            findings.push_back({detail::WindowsKeyAclFindingKind::null_dacl, {}});
            return findings;
        }
        // OWNER RIGHTS (S-1-3-4) grants rights to whoever owns the file, which was checked above
        // on the same handle. It is trusted only when that owner is trusted. CREATOR OWNER
        // (S-1-3-0) is not special: on a file it only appears as an ordinary entry.
        auto owner_rights_sid = make_well_known_sid(WinCreatorOwnerRightsSid);
        auto is_allowed_ace_sid = [&](PSID sid) noexcept {
            return is_allowed_sid(sid)
                   || (owner_trusted && ::EqualSid(sid, owner_rights_sid.bytes.data()) != 0);
        };
        collect_accessible_other_aces(dacl, forbidden_other_mask, is_allowed_ace_sid, findings);
        return findings;
    } catch (const std::exception&) {
        return {{detail::WindowsKeyAclFindingKind::inspect_failed, {}}};
    }
}

[[noreturn]] void throw_windows_key_acl_error(const detail::WindowsKeyAclFinding& finding)
{
    using Kind = detail::WindowsKeyAclFindingKind;
    if (finding.kind == Kind::reparse_point) {
        throw std::runtime_error("Refusing to follow reparse point for private key file");
    }
    if (finding.kind == Kind::untrusted_owner) {
        throw std::runtime_error(
            "Private key file owner must be the current user, SYSTEM, or Administrators");
    }
    if (finding.kind == Kind::null_dacl) {
        throw std::runtime_error(
            "Private key file has an unrestricted (null) DACL; restrict it to the current user, "
            "SYSTEM, and Administrators");
    }
    if (finding.kind == Kind::accessible_by_other) {
        throw std::runtime_error(
            "Private key file is accessible by other accounts (" + finding.detail
            + "); restrict it to the current user, SYSTEM, and Administrators");
    }
    throw std::runtime_error("Could not verify private key file ACL");
}

[[noreturn]] void throw_windows_public_acl_error(const detail::WindowsKeyAclFinding& finding,
                                                 const std::string& label)
{
    using Kind = detail::WindowsKeyAclFindingKind;
    constexpr const char* repair =
        "; allow write, delete and permission changes only for the current user, SYSTEM, and "
        "Administrators (see examples/windows/README.md)";
    if (finding.kind == Kind::reparse_point) {
        throw std::runtime_error(label + " is a reparse point; refusing to follow it");
    }
    if (finding.kind == Kind::untrusted_owner) {
        throw std::runtime_error(
            label + " owner must be the current user, SYSTEM, or Administrators");
    }
    if (finding.kind == Kind::null_dacl) {
        throw std::runtime_error(label + " has an unrestricted (null) DACL" + repair);
    }
    if (finding.kind == Kind::accessible_by_other) {
        throw std::runtime_error(
            label + " is writable by other accounts (" + finding.detail + ")" + repair);
    }
    throw std::runtime_error(label + " ACL could not be verified");
}

// Shared by configuration, CA anchor, certificate and private key files. One handle is opened
// without following a reparse point in the final path component; ownership, the DACL and the
// file type are checked on that handle and the bytes are read from the same handle. Sharing
// excludes FILE_SHARE_WRITE, so no other process can write to the file while it is read: an
// open writer makes this open fail, and an open here makes an in-place writer fail. Rotation by
// writing a temporary file and renaming it over this one works once the read has finished.
void read_bounded_windows_file(const std::filesystem::path& path,
                               std::size_t max_bytes,
                               const char* open_error,
                               const char* size_error,
                               std::string& out,
                               const char* label,
                               bool private_key)
{
    const std::string subject = private_key ? "Private key file" : label;
    const auto fault = take_windows_acl_fault(private_key);
    const auto handle = detail::open_windows_file_for_read(path, subject, open_error);

    const auto findings = inspect_windows_file_handle(
        handle.get(), private_key ? forbidden_other_key_mask : forbidden_other_public_mask, fault);
    if (!findings.empty()) {
        if (private_key) {
            throw_windows_key_acl_error(findings.front());
        }
        throw_windows_public_acl_error(findings.front(), subject);
    }

    const std::string regular_error =
        private_key ? std::string("Private key path must be a regular file")
                    : subject + " path must be a regular file";
    BY_HANDLE_FILE_INFORMATION file_info{};
    require(::GetFileInformationByHandle(handle.get(), &file_info) != 0, open_error);
    require(::GetFileType(handle.get()) == FILE_TYPE_DISK, regular_error.c_str());
    require((file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0, regular_error.c_str());

    out.clear();
    out.reserve(max_bytes);
    StringBufferGuard out_guard{out};
    std::array<char, 4096> chunk{};
    const StackBufferCleaner clean_chunk{chunk};
    while (true) {
        DWORD read_bytes = 0;
        require(::ReadFile(handle.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &read_bytes, nullptr) != 0,
                open_error);
        if (read_bytes == 0) {
            break;
        }
        const auto bytes = static_cast<std::size_t>(read_bytes);
        require(bytes <= max_bytes - out.size(), size_error);
        out.append(chunk.data(), bytes);
    }
    out_guard.armed = false;
}

#endif

} // namespace

#ifdef _WIN32
#ifdef PYLOROS_ENABLE_TEST_HOOKS
void detail::arm_next_windows_acl_fault_for_tests(WindowsAclFault fault) noexcept
{
    next_windows_acl_fault.store(fault, std::memory_order_release);
}

void detail::arm_next_windows_public_acl_fault_for_tests(WindowsAclFault fault) noexcept
{
    next_windows_public_acl_fault.store(fault, std::memory_order_release);
}
#endif

detail::WindowsFileHandle detail::open_windows_file_for_read(const std::filesystem::path& path,
                                                             const std::string& subject,
                                                             const char* open_error)
{
    const HANDLE raw_handle = ::CreateFileW(
        path.c_str(),
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (raw_handle == INVALID_HANDLE_VALUE) {
        // Read the error before anything else can allocate and overwrite it. Without
        // FILE_SHARE_WRITE the open fails while another process holds the file open for writing;
        // report that plainly and never retry with weaker sharing.
        const DWORD open_status = ::GetLastError();
        require(open_status != ERROR_SHARING_VIOLATION,
                (subject + " is open for writing or locked by another process; retry after it is closed").c_str());
        const std::error_code reason{static_cast<int>(open_status), std::system_category()};
        throw std::runtime_error(pyloros::detail::with_reason(open_error, reason));
    }
    return WindowsFileHandle(raw_handle, [](void* handle) noexcept { ::CloseHandle(handle); });
}

std::vector<detail::WindowsKeyAclFinding> detail::inspect_windows_key_acl(const std::filesystem::path& path)
{
    return inspect_windows_file_acl(path, true);
}

std::vector<detail::WindowsKeyAclFinding> detail::inspect_windows_file_acl(const std::filesystem::path& path,
                                                                           bool private_key)
{
    const auto fault = take_windows_acl_fault(true);
    const HANDLE raw_handle = ::CreateFileW(
        path.c_str(), READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (raw_handle == INVALID_HANDLE_VALUE) {
        return {{WindowsKeyAclFindingKind::inspect_failed, {}}};
    }
    const WinHandle handle(raw_handle);
    return inspect_windows_file_handle(
        handle.get(), private_key ? forbidden_other_key_mask : forbidden_other_public_mask, fault);
}
#else
void detail::validate_posix_file(const struct stat& st, KeyFilePolicy policy, uid_t effective_uid)
{
    require(S_ISREG(st.st_mode), "Configuration or credential path must be a regular file");
    require(st.st_uid == 0 || st.st_uid == effective_uid,
            "Configuration or credential file must be owned by root or the current user");
    require((st.st_mode & 0022) == 0,
            "Refusing group- or world-writable configuration or credential file");
    if (policy == KeyFilePolicy::owner_or_group_read) {
        require((st.st_mode & 0027) == 0,
                "Private key file must not be accessible to other users");
    } else if (policy == KeyFilePolicy::owner_only) {
        require((st.st_mode & 0077) == 0,
                "Private key file must be readable only by its owner");
    }
}
#endif

ClientConfig parse_client_config(std::string_view text)
{
    ClientConfig config;
    std::unordered_set<std::string> seen;
    for_each_config_entry(text, [&](std::string_view key, std::string_view value) {
        apply_client_entry(key, value, seen, config);
    });

    require(!config.connect_host.empty(), "Missing required connect_host");
    require(config.port != 0, "Missing required port");
    require(!config.server_dns_name.empty(), "Missing required server_dns_name");
    require(!config.ca_cert_path.empty(), "Missing required ca_cert");
    require(!config.client_cert_path.empty(), "Missing required client_cert");
    require(!config.client_key_path.empty(), "Missing required client_key");
    require(!config.windows_hello_tpm_required || config.windows_hello != WindowsHelloPolicy::off,
            "windows_hello_tpm = required requires windows_hello = optional or required");
    if (config.host_header.empty()) {
        config.host_header = config.server_dns_name + ":" + std::to_string(config.port);
    }
    return config;
}

ClientConfig load_client_config(const std::filesystem::path& path)
{
    std::string text;
    read_bounded_file(path, max_config_size, "Could not open remote client configuration file",
                      "Remote client configuration file exceeds maximum size", text,
                      "Remote client configuration file");
    return parse_client_config(text);
}

bool detail::is_windows_drive_absolute_path(std::string_view path) noexcept
{
    if (path.size() < 3U) {
        return false;
    }
    const auto drive = static_cast<unsigned char>(path[0]);
    const bool letter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    return letter && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
}

bool detail::is_windows_unc_or_device_path(std::string_view path) noexcept
{
    const auto is_separator = [](char ch) noexcept { return ch == '\\' || ch == '/'; };
    if (path.size() >= 2U && is_separator(path[0]) && is_separator(path[1])) {
        return true;
    }
    // \??\ is the NT object namespace prefix: CreateFileW opens \??\C:\x and
    // \??\UNC\host\share\x without normalisation. A relative path never contains '?'.
    return path.size() >= 4U && is_separator(path[0]) && path[1] == '?' && path[2] == '?'
        && is_separator(path[3]);
}

void require_absolute_client_paths(const ClientConfig& config)
{
#ifdef _WIN32
    // std::filesystem::path::is_absolute() accepts UNC and \\?\ paths on Windows. A UNC path
    // names a host straight from the configuration, and Windows signs in to that host before
    // any of our checks run; \\?\ and \\.\ skip path normalisation. Drive letters, including
    // mapped ones, stay accepted. The C ABI path to remote.conf follows the same rule.
    require(!detail::is_windows_unc_or_device_path(config.ca_cert_path),
            "Remote ca_cert path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
    require(!detail::is_windows_unc_or_device_path(config.client_cert_path),
            "Remote client_cert path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
    require(!detail::is_windows_unc_or_device_path(config.client_key_path),
            "Remote client_key path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
    require(detail::is_windows_drive_absolute_path(config.ca_cert_path),
            "Remote ca_cert path must be absolute and start with a drive letter, for example C:\\ProgramData\\Pyloros\\ca.pem");
    require(detail::is_windows_drive_absolute_path(config.client_cert_path),
            "Remote client_cert path must be absolute and start with a drive letter, for example C:\\ProgramData\\Pyloros\\client.pem");
    require(detail::is_windows_drive_absolute_path(config.client_key_path),
            "Remote client_key path must be absolute and start with a drive letter, for example C:\\ProgramData\\Pyloros\\client.key");
    if (!config.tpm_ek_ca_cert_path.empty()) {
        require(!detail::is_windows_unc_or_device_path(config.tpm_ek_ca_cert_path),
                "Remote tpm_ek_ca_cert path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
        require(detail::is_windows_drive_absolute_path(config.tpm_ek_ca_cert_path),
                "Remote tpm_ek_ca_cert path must be absolute and start with a drive letter, for example C:\\ProgramData\\Pyloros\\tpm-ek-ca.pem");
    }
#else
    require(std::filesystem::path(config.ca_cert_path).is_absolute(),
            "Remote ca_cert path must be absolute");
    require(std::filesystem::path(config.client_cert_path).is_absolute(),
            "Remote client_cert path must be absolute");
    require(std::filesystem::path(config.client_key_path).is_absolute(),
            "Remote client_key path must be absolute");
    if (!config.tpm_ek_ca_cert_path.empty()) {
        require(std::filesystem::path(config.tpm_ek_ca_cert_path).is_absolute(),
                "Remote tpm_ek_ca_cert path must be absolute");
    }
#endif
}

ProxyConfig parse_proxy_config(std::string_view text)
{
    ProxyConfig config;
    std::unordered_set<std::string> seen_keys;
    std::unordered_set<std::string> seen_fingerprints;
    std::unordered_set<std::string> seen_hello_hosts;
    std::unordered_set<std::string> seen_unstated_operation_hosts;
    for_each_config_entry(text, [&](std::string_view key, std::string_view value) {
        apply_proxy_entry(key, value, seen_keys, seen_fingerprints, seen_hello_hosts,
                          seen_unstated_operation_hosts, config);
    });

    require(config.listen_port != 0, "Missing required listen_port");
    require(!config.expected_host_header.empty(), "Missing required expected_host_header");
    require(!config.ca_cert_path.empty(), "Missing required ca_cert");
    require(!config.server_cert_path.empty(), "Missing required server_cert");
    require(!config.server_key_path.empty(), "Missing required server_key");
    require(!config.allowed_clients.empty(), "At least one allow_client entry is required");
    for (const auto& hello_host : seen_hello_hosts) {
        bool matched = false;
        for (auto& client : config.allowed_clients) {
            if (client.host_name == hello_host) {
                client.allow_windows_hello = true;
                matched = true;
            }
        }
        require(matched, "allow_windows_hello names an unknown allow_client host");
    }
    require(seen_unstated_operation_hosts.empty() || config.require_operation,
            "allow_unstated_operation requires require_operation = yes");
    for (const auto& exempt_host : seen_unstated_operation_hosts) {
        bool matched = false;
        for (auto& client : config.allowed_clients) {
            if (client.host_name == exempt_host) {
                client.allow_unstated_operation = true;
                matched = true;
            }
        }
        require(matched, "allow_unstated_operation names an unknown allow_client host");
    }
#ifdef _WIN32
    // Proxy paths may stay relative to the working directory, as in 1.0.x, but never point at
    // another host or a device namespace.
    require(!detail::is_windows_unc_or_device_path(config.ca_cert_path),
            "Proxy ca_cert path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
    require(!detail::is_windows_unc_or_device_path(config.server_cert_path),
            "Proxy server_cert path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
    require(!detail::is_windows_unc_or_device_path(config.server_key_path),
            "Proxy server_key path must not be a UNC or device path (\\\\server\\share, \\\\?\\, \\\\.\\)");
#endif
    return config;
}

ProxyConfig load_proxy_config(const std::filesystem::path& path)
{
    std::string text;
    read_bounded_file(path, max_config_size, "Could not open remote proxy configuration file",
                      "Remote proxy configuration file exceeds maximum size", text,
                      "Remote proxy configuration file");
    return parse_proxy_config(text);
}

remote_reader::TlsCredentials load_tls_credentials(const std::filesystem::path& ca_cert_path,
                                                   const std::filesystem::path& cert_path,
                                                   const std::filesystem::path& key_path,
                                                   KeyFilePolicy key_policy)
{
    remote_reader::TlsCredentials creds;
    KeyCleanserGuard guard{creds};
    read_bounded_file(ca_cert_path, remote_reader::max_pem_size,
                      "Could not open CA certificate PEM file",
                      "CA certificate PEM file exceeds maximum size", creds.ca_pem,
                      "CA certificate PEM file");
    read_bounded_file(cert_path, remote_reader::max_pem_size,
                      "Could not open host certificate PEM file",
                      "Host certificate PEM file exceeds maximum size", creds.cert_pem,
                      "Host certificate PEM file");
    read_bounded_file(key_path, remote_reader::max_pem_size,
                      "Could not open host private key PEM file",
                      "Host private key PEM file exceeds maximum size", creds.key_pem,
                      "Private key file", key_policy);
    require(!creds.key_pem.empty(), "Host private key PEM file is empty");
    remote_reader::validate_tls_credentials(creds);
    guard.armed = false;
    return creds;
}

std::vector<std::vector<std::uint8_t>> load_tpm_ek_root_certificates(const std::filesystem::path& path)
{
    constexpr std::string_view begin_marker{"-----BEGIN CERTIFICATE-----"};
    constexpr std::string_view end_marker{"-----END CERTIFICATE-----"};

    std::string pem;
    read_bounded_file(path, remote_reader::max_pem_size,
                      "Could not open TPM EK CA certificate PEM file",
                      "TPM EK CA certificate PEM file exceeds maximum size", pem,
                      "TPM EK CA certificate PEM file");
    std::string_view remaining = trim_ascii_whitespace(pem);
    require(!remaining.empty(), "TPM EK CA certificate PEM file is empty");

    std::vector<std::vector<std::uint8_t>> roots;
    while (!remaining.empty()) {
        require(roots.size() < max_tpm_ek_ca_certs, "Too many certificates in TPM EK CA PEM file");
        require(remaining.starts_with(begin_marker), "Invalid TPM EK CA certificate PEM block");
        const auto end_pos = remaining.find(end_marker);
        require(end_pos != std::string_view::npos, "Unterminated TPM EK CA certificate PEM block");
        const auto block_len = end_pos + end_marker.size();
        const auto block = remaining.substr(0, block_len);

        const std::unique_ptr<BIO, decltype(&BIO_free)> bio(
            BIO_new_mem_buf(block.data(), static_cast<int>(block.size())), &BIO_free);
        require(bio != nullptr, "Could not allocate TPM EK CA PEM reader");
        const std::unique_ptr<X509, decltype(&X509_free)> cert(
            PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
        require(cert != nullptr, "Could not parse TPM EK CA certificate PEM");
        require(X509_check_ca(cert.get()) >= 1, "TPM EK CA certificate missing CA basic constraints");

        unsigned char* der_ptr = nullptr;
        const int der_len = i2d_X509(cert.get(), &der_ptr);
        const std::unique_ptr<unsigned char, decltype(&free_x509_der)> der_guard(der_ptr, &free_x509_der);
        require(der_len > 0, "Could not encode TPM EK CA certificate DER");
        roots.emplace_back(der_ptr, der_ptr + der_len);

        remaining = trim_ascii_whitespace(remaining.substr(block_len));
    }
    return roots;
}

void populate_client_allowlist(const ProxyConfig& config, remote_reader::ClientAllowlist& allowlist)
{
    require(!config.allowed_clients.empty(), "At least one allow_client entry is required");
    for (const auto& client : config.allowed_clients) {
        allowlist.enroll(client.fingerprint, client.host_name,
                         client.allow_windows_hello, client.allow_unstated_operation);
    }
}

bool any_windows_hello_allowed(const ProxyConfig& config) noexcept
{
    return std::ranges::any_of(config.allowed_clients, &AllowedClient::allow_windows_hello);
}

} // namespace pyloros::remote_config
