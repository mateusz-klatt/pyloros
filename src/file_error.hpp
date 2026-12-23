#pragma once

#include <string>
#include <system_error>

namespace pyloros::detail {

// Add why the system refused, for example ": Permission denied". Errors without a portable
// meaning are left out: Windows describes them in the language and code page of the user.
[[nodiscard]] inline std::string with_reason(std::string message, const std::error_code& error)
{
    const auto condition = error.default_error_condition();
    if (error && condition.category() == std::generic_category()) {
        message += ": " + condition.message();
    }
    return message;
}

} // namespace pyloros::detail
