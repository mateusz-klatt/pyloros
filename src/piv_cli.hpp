#pragma once

#include <iosfwd>
#include <span>
#include <string_view>

namespace pyloros {

inline constexpr std::string_view piv_usage =
    "       pylorosctl piv export-key [--reader <exact PC/SC name>] [--print-kind]\n";

int run_piv_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
