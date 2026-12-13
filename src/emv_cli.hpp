#pragma once

#include "pyloros/emv.hpp"

#include <iosfwd>
#include <span>
#include <string_view>

namespace pyloros {

inline constexpr std::string_view emv_usage =
    "       pylorosctl emv challenge\n"
    "       pylorosctl emv export-key [--reader <exact PC/SC name>] [--ca-key <ca-public.pem>] [--print-kind]\n"
    "       pylorosctl emv prove <challenge> [--reader <exact PC/SC name>] [--ca-key <ca-public.pem>]\n"
    "       pylorosctl emv verify <public-key.pem> <challenge> <proof.txt>\n";

int run_emv_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err,
                const emv::AuthorityLookup& lookup = emv::demo_authority);

} // namespace pyloros
