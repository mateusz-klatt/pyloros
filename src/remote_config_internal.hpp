#pragma once

#include "pyloros/remote_config.hpp"

#ifdef _WIN32
#include <filesystem>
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
void arm_next_windows_acl_fault_for_tests(WindowsAclFault fault) noexcept;

} // namespace pyloros::remote_config::detail
#else
#include <sys/stat.h>

namespace pyloros::remote_config::detail {

void validate_posix_file(const struct stat& status, KeyFilePolicy policy, uid_t effective_uid);

} // namespace pyloros::remote_config::detail
#endif
