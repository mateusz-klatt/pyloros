#pragma once

#include <ctime>
#include <functional>
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {

inline constexpr std::string_view doctor_usage =
    "       pylorosctl doctor [--proxy-config <proxy.conf>] [--remote-config <remote.conf>] [--reader <exact PC/SC name>]\n";

struct DoctorRuntime {
    std::function<std::vector<std::string>()> list_readers;
    std::function<std::time_t()> now;
    std::string_view version;
};

int run_doctor_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);
int run_doctor_cli(std::span<const std::string_view> args,
                   std::ostream& out,
                   std::ostream& err,
                   const DoctorRuntime& runtime);

} // namespace pyloros
