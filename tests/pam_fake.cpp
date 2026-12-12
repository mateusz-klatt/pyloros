#include "bindings.hpp"
#include "pyloros/pcsc.hpp"

#include <security/pam_modules.h>
#include <syslog.h>

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <string_view>

extern "C" int __real_pam_get_user(pam_handle_t*, const char**, const char*);

namespace {

std::array<char, 256> log_message{};
unsigned list_readers_calls = 0;

} // namespace

extern "C" void __wrap_pam_syslog(const pam_handle_t* handle, int priority, const char* format, ...)
{
    if (handle == nullptr || priority != LOG_WARNING || log_message.front() != '\0') {
        std::abort();
    }
    std::va_list args;
    va_start(args, format);
    std::vsnprintf(log_message.data(), log_message.size(), format, args);
    va_end(args);
}

std::string take_pam_test_log()
{
    const std::string message(log_message.data());
    log_message.front() = '\0';
    return message;
}

unsigned take_pam_test_list_calls()
{
    const unsigned calls = list_readers_calls;
    list_readers_calls = 0;
    return calls;
}

extern "C" int __wrap_pam_get_user(pam_handle_t* handle, const char** user, const char* prompt)
{
    const char* mode = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (mode && std::string_view(mode) == "missing-user-on-success") {
        *user = nullptr;
        return PAM_SUCCESS;
    }
    if (mode && std::string_view(mode) == "user-error-with-name") {
        *user = "enrolled-user";
        return PAM_SYSTEM_ERR;
    }
    return __real_pam_get_user(handle, user, prompt);
}

namespace pyloros {
namespace {

constexpr std::string_view reader_name = "ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00";
constexpr std::array<std::uint8_t, 4> enrolled_uid{0x11, 0x22, 0x33, 0x44};

std::string_view scenario()
{
    const char* value = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (!value) {
        throw std::runtime_error("Missing test scenario");
    }
    return value;
}

} // namespace

std::vector<std::string> list_readers()
{
    ++list_readers_calls;
    if (scenario() == "service-stopped") {
        throw std::runtime_error("PC/SC service unavailable during enumeration");
    }
    if (scenario() == "no-reader") {
        return {};
    }
    if (scenario() == "multiple-readers") {
        return {"ACS ACR1252U Test PICC", std::string(reader_name)};
    }
    return {std::string(reader_name)};
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader)
{
    if (reader != reader_name || scenario() == "no-card") {
        throw std::runtime_error("Test card unavailable");
    }
    std::vector<std::uint8_t> response(enrolled_uid.begin(), enrolled_uid.end());
    if (scenario() == "wrong-uid") {
        response.front() ^= 0xff;
    }
    response.push_back(scenario() == "bad-status" ? 0x6a : 0x90);
    response.push_back(0x00);
    return response;
}

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    if (scenario() == "binding-error") {
        throw std::runtime_error("Cannot open a binding file for enrolled-user");
    }
    if (scenario() == "unexpected-exception") {
        struct Unexpected {};
        throw Unexpected{};
    }
    return user == "enrolled-user" && std::ranges::equal(uid, enrolled_uid);
}

} // namespace pyloros
