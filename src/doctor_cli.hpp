#pragma once

#include "pyloros/remote_client.hpp"

#include <chrono>
#include <ctime>
#include <functional>
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {

inline constexpr std::string_view doctor_usage =
    "       pylorosctl doctor [--proxy-config <proxy.conf>] [--remote-config <remote.conf> [--connect]] [--reader <exact PC/SC name>]\n";

using RemoteProbe = std::function<int(const remote_transport::ClientEndpoint&,
                                      std::chrono::milliseconds,
                                      remote_transport::ProbeStep&)>;

struct DoctorRuntime {
    std::function<std::vector<std::string>()> list_readers;
    std::function<std::time_t()> now;
    std::string_view version;
    RemoteProbe probe_remote{};
};

int run_doctor_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);
int run_doctor_cli(std::span<const std::string_view> args,
                   std::ostream& out,
                   std::ostream& err,
                   const DoctorRuntime& runtime);

} // namespace pyloros
