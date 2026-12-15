#pragma once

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

#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace pyloros::test_support {

inline std::wstring current_user_sid_string()
{
    HANDLE raw_token = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token) == 0) {
        throw std::runtime_error("OpenProcessToken failed");
    }
    std::unique_ptr<void, decltype(&::CloseHandle)> token(raw_token, &::CloseHandle);
    DWORD needed = 0;
    static_cast<void>(::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed));
    std::vector<std::uint8_t> buf(needed);
    if (::GetTokenInformation(token.get(), TokenUser, buf.data(), needed, &needed) == 0) {
        throw std::runtime_error("GetTokenInformation failed");
    }
    const auto* user = static_cast<const TOKEN_USER*>(static_cast<const void*>(buf.data()));
    LPWSTR raw_sid = nullptr;
    if (::ConvertSidToStringSidW(user->User.Sid, &raw_sid) == 0) {
        throw std::runtime_error("ConvertSidToStringSidW failed");
    }
    std::unique_ptr<void, decltype(&::LocalFree)> guard(raw_sid, &::LocalFree);
    return std::wstring(raw_sid);
}

inline void apply_protected_sddl(const std::filesystem::path& target, const std::wstring& sddl)
{
    PSECURITY_DESCRIPTOR raw_sd = nullptr;
    if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &raw_sd, nullptr) == 0) {
        throw std::runtime_error("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }
    std::unique_ptr<void, decltype(&::LocalFree)> guard(raw_sd, &::LocalFree);
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (::GetSecurityDescriptorDacl(raw_sd, &present, &dacl, &defaulted) == 0 || present == FALSE) {
        throw std::runtime_error("GetSecurityDescriptorDacl failed");
    }
    std::wstring mutable_path = target.wstring();
    if (::SetNamedSecurityInfoW(mutable_path.data(), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, dacl, nullptr) != ERROR_SUCCESS) {
        throw std::runtime_error("SetNamedSecurityInfoW failed");
    }
}

inline void apply_null_dacl(const std::filesystem::path& target)
{
    std::wstring mutable_path = target.wstring();
    if (::SetNamedSecurityInfoW(mutable_path.data(), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
        throw std::runtime_error("Failed to apply NULL DACL");
    }
}

// Gives a test directory a protected DACL (current user, SYSTEM, Administrators, inherited by
// new files and subdirectories), so configuration and credential files written there pass the
// Windows integrity checks whatever ACL the host's %TEMP% carries.
inline void restrict_windows_test_dir(const std::filesystem::path& target)
{
    apply_protected_sddl(target, L"D:P(A;OICI;GA;;;" + current_user_sid_string()
                                     + L")(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
}

inline void restrict_windows_key_file(const std::filesystem::path& target)
{
    apply_protected_sddl(target, L"D:P(A;;GA;;;" + current_user_sid_string() + L")(A;;GA;;;SY)");
}

} // namespace pyloros::test_support
#endif
