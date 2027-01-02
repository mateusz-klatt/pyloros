#pragma once

#include "hello_bindings.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/remote_config.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <optional>
#include <span>
#include <string_view>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace pyloros {

inline constexpr std::string_view hello_usage =
    "       pylorosctl hello enroll --config <remote.conf> --user <account>\n"
    "       pylorosctl hello list --user <account>\n"
    "       pylorosctl hello revoke --user <account> (--server <server_dns_name> | --all)\n";

std::uint64_t default_enroll_hello_record(const HelloKeyRecord& record);

struct HelloCliRuntime {
    std::function<uid_t()> effective_uid{&::geteuid};
    std::function<std::vector<HelloKeyRecord>(std::string_view)> load_records{&pyloros::load_hello_records};
    std::function<std::optional<HelloKeyRecord>(std::string_view, std::string_view)> find_record{
        &pyloros::find_hello_record};
    std::function<std::uint64_t(const HelloKeyRecord&)> enroll_record{&pyloros::default_enroll_hello_record};
    std::function<bool(std::string_view, std::string_view)> revoke_record{&pyloros::revoke_hello_record};
    std::function<std::size_t(std::string_view)> revoke_all_records{&pyloros::revoke_all_hello_records};
    std::function<hello_protocol::HelloEnrollExchangeResult(const hello_protocol::HelloEnrollEndpoint&)>
        request_enrollment{&hello_protocol::request_remote_hello_enrollment};
};

int run_hello_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  const HelloCliRuntime& runtime);

int run_hello_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err);

} // namespace pyloros
