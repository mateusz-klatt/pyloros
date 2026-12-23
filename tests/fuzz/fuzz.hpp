#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace pyloros::fuzz {

using Input = std::span<const std::uint8_t>;

// Stop the process when a rule is broken, so that the fuzzer saves the input.
inline void check(bool holds, std::string_view rule)
{
    if (!holds) {
        std::cerr << "Broken rule: " << rule << '\n';
        std::abort();
    }
}

// Run a parser on data from outside. It may refuse the data with std::runtime_error.
// Any other exception is a defect and ends the process.
template<class Parse>
auto accepted(const Parse& parse) -> std::optional<decltype(parse())>
{
    try {
        return parse();
    } catch (const std::runtime_error&) {
        return std::nullopt;
    }
}

inline std::string to_text(Input input)
{
    std::string text(input.size(), '\0');
    std::ranges::transform(input, text.begin(), [](std::uint8_t byte) { return static_cast<char>(byte); });
    return text;
}

} // namespace pyloros::fuzz
