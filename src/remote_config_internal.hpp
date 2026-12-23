#pragma once

#include "pyloros/remote_config.hpp"

#include <string_view>

namespace pyloros::remote_config::detail {

// Windows path shapes, as plain text checks usable on every platform.
// is_windows_drive_absolute_path: "X:\..." or "X:/..." with an ASCII drive letter.
// is_windows_unc_or_device_path: starts with two separators (any mix of \ and /), which
// covers UNC paths and the \\?\ and \\.\ device namespaces, or with the NT prefix \??\.
[[nodiscard]] bool is_windows_drive_absolute_path(std::string_view path) noexcept;
[[nodiscard]] bool is_windows_unc_or_device_path(std::string_view path) noexcept;

} // namespace pyloros::remote_config::detail

#ifdef _WIN32
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace pyloros::remote_config::detail {

enum class WindowsKeyAclFindingKind {
    reparse_point,
    untrusted_owner,
    null_dacl,
    accessible_by_other,
    inspect_failed,
};

struct WindowsKeyAclFinding {
    WindowsKeyAclFindingKind kind{WindowsKeyAclFindingKind::inspect_failed};
    std::string detail;
};

enum class WindowsAclFault {
    none,
    get_security_info_failed,
    untrusted_owner_sid,
};

[[nodiscard]] std::vector<WindowsKeyAclFinding> inspect_windows_key_acl(const std::filesystem::path& path);
// private_key = false applies the public-file rules (configuration, CA anchor, certificate):
// other accounts may read, but must not write, append, delete, or change the DACL or owner.
[[nodiscard]] std::vector<WindowsKeyAclFinding> inspect_windows_file_acl(const std::filesystem::path& path,
                                                                         bool private_key);
#ifdef PYLOROS_ENABLE_TEST_HOOKS
// Arms a fault for the next private key read or inspect_windows_* call.
void arm_next_windows_acl_fault_for_tests(WindowsAclFault fault) noexcept;
// Arms a fault for the next configuration, CA anchor or certificate read.
void arm_next_windows_public_acl_fault_for_tests(WindowsAclFault fault) noexcept;
#endif

using WindowsFileHandle = std::unique_ptr<void, void (*)(void*) noexcept>;

// The single open used by every configuration and credential read: FILE_FLAG_OPEN_REPARSE_POINT
// and FILE_SHARE_READ | FILE_SHARE_DELETE (no FILE_SHARE_WRITE). A sharing violation is
// reported as "<subject> is open for writing or locked by another process"; any other failure throws
// open_error with the reason of the system.
[[nodiscard]] WindowsFileHandle open_windows_file_for_read(const std::filesystem::path& path,
                                                           const std::string& subject,
                                                           const char* open_error);

} // namespace pyloros::remote_config::detail
#else
#include <sys/stat.h>

namespace pyloros::remote_config::detail {

void validate_posix_file(const struct stat& status, KeyFilePolicy policy, uid_t effective_uid);

} // namespace pyloros::remote_config::detail
#endif
