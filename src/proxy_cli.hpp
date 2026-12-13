#pragma once

#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {

inline constexpr std::string_view proxy_usage =
    "       pylorosctl serve-proxy --config <proxy.conf> [--reader <exact PC/SC name>] [--check-config]\n";

// Wait until SIGINT or SIGTERM signals the proxy to shut down cleanly.
void wait_for_proxy_shutdown(const remote_transport::RemoteReaderServer& server);

struct ProxyRuntime {
    std::function<std::vector<std::string>()> list_readers{&pyloros::list_readers};
    pilot_reader::Dependencies pilot_deps{};
    std::function<void(const remote_transport::RemoteReaderServer&)> wait_until_stop{
        &wait_for_proxy_shutdown};
    std::optional<std::uint16_t> override_listen_port{};
};

int run_proxy_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  ProxyRuntime runtime);

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
