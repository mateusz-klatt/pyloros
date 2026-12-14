#pragma once

#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {

inline constexpr std::string_view proxy_usage =
    "       pylorosctl serve-proxy --config <proxy.conf> [--reader <exact PC/SC name>] [--check-config]\n";

// Wait until SIGINT/SIGTERM or an interactive 'q'/'quit' command stops the proxy,
// routing 'r'/'reject' commands to the active ApprovalController when command_in is set.
void wait_for_proxy_shutdown(const remote_transport::RemoteReaderServer& server,
                             remote_transport::ApprovalController& approval,
                             std::ostream& out,
                             std::mutex& out_mutex,
                             std::shared_ptr<std::istream> command_in = {});

#ifndef _WIN32
void wait_for_posix_proxy_console(const remote_transport::RemoteReaderServer& server,
                                 remote_transport::ApprovalController& approval,
                                 std::ostream& out,
                                 std::mutex& out_mutex);
#endif

struct ProxyRuntime {
    std::function<std::vector<std::string>()> list_readers{&pyloros::list_readers};
    pilot_reader::Dependencies pilot_deps{};
    std::function<void(const remote_transport::RemoteReaderServer&,
                       remote_transport::ApprovalController&,
                       std::ostream&,
                       std::mutex&)> wait_until_stop{};
    std::shared_ptr<std::istream> command_in{};
    std::optional<std::uint16_t> override_listen_port{};
};

int run_proxy_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  ProxyRuntime runtime);

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
