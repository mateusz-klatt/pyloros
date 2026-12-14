#pragma once

#include <iosfwd>
#include <span>
#include <string_view>

namespace pyloros {

inline constexpr std::string_view pki_usage =
    "       pylorosctl pki init-ca --out-dir <dir> [--cn <name>] [--days <1..3650>] [--force]\n"
    "       pylorosctl pki issue-server --ca-cert <ca.pem> --ca-key <ca.key> --dns <server-dns> "
    "--out-cert <server.pem> --out-key <server.key> [--days <1..3650>] [--force]\n"
    "       pylorosctl pki issue-client --ca-cert <ca.pem> --ca-key <ca.key> --name <host-name> "
    "--out-cert <client.pem> --out-key <client.key> [--days <1..3650>] [--force]\n"
    "       pylorosctl pki fingerprint <cert.pem>\n";

int run_pki_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
