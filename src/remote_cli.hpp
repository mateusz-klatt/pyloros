#pragma once

#include <iosfwd>
#include <span>
#include <string_view>

namespace pyloros {

inline constexpr std::string_view remote_usage =
    "       pylorosctl remote check-config --config <remote.conf>\n"
    "       pylorosctl remote verify --config <remote.conf> --key <kind>:<pubkey.pem> [--key ...] [--user <account>]\n";

int run_remote_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
