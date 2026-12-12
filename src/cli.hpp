#pragma once

#include <iosfwd>
#include <span>
#include <string_view>

namespace pyloros {

int run_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
