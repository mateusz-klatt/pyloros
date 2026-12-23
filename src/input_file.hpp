#pragma once

#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <ios>
#include <stdexcept>
#include <string>
#include <string_view>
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

[[nodiscard]] inline std::error_code last_errno() noexcept
{
    return {errno, std::generic_category()};
}

// Read a small, public file named on the command line.
[[nodiscard]] inline std::string read_input_file(std::string_view filename, const std::string& label)
{
    constexpr std::size_t limit = 4096;
    errno = 0;
    std::ifstream input(std::filesystem::path(filename), std::ios::binary);
    if (!input.is_open()) {
        const auto reason = last_errno();
        throw std::runtime_error(with_reason("Could not open " + label, reason));
    }
    std::array<char, limit + 1> buffer{};
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    if (!input.eof()) {
        throw std::runtime_error("Could not read " + label + " or it exceeds 4096 bytes");
    }
    return {buffer.data(), static_cast<std::size_t>(input.gcount())};
}

} // namespace pyloros::detail
