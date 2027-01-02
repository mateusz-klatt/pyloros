#pragma once

#include "hello_pipe_io.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <chrono>
#include <condition_variable>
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

#ifdef _WIN32
inline constexpr std::string_view proxy_usage =
    "       pylorosctl serve-proxy --config <proxy.conf> [--reader <exact PC/SC name>] [--check-config]\n"
    "                              [--approval-mode console|jsonl] [--jsonl-events 1|2|3|4]\n"
    "                              [--hello-in-handle <handle> --hello-out-handle <handle>] [--hello-tpm]\n";
#else
inline constexpr std::string_view proxy_usage =
    "       pylorosctl serve-proxy --config <proxy.conf> [--reader <exact PC/SC name>] [--check-config]\n"
    "                              [--approval-mode console|jsonl] [--jsonl-events 1|2|3|4]\n"
    "                              [--hello-in-fd <fd> --hello-out-fd <fd>] [--hello-tpm]\n";
#endif

class LineWriter;

enum class JsonlEvents { basic, tap_again, operation, hello };

struct ProxyConsole {
    std::ostream& out;
    std::mutex mutex{};
    // Protected by mutex, together with the output that tells the operator what they can reject.
    std::optional<std::uint64_t> displayed_request_id{};
    bool jsonl{false};
    JsonlEvents events{JsonlEvents::basic};
    // Absent for older requests, which must also be acknowledged without a digest.
    std::optional<std::string> displayed_operation_digest{};
    bool commands_closed{false};
    std::optional<std::uint64_t> acknowledged_request_id{};
    // Set only for a request that was active. The rejection can arrive before the request is displayed.
    std::optional<std::uint64_t> rejected_request_id{};
    std::condition_variable approval_ready{};
    // JSONL mode only. Lines are written on the writer's own thread under output_mutex,
    // so a supervisor that stops reading never holds `mutex`.
    LineWriter* output{nullptr};
    LineWriter* diagnostics{nullptr};
    std::shared_ptr<std::mutex> output_mutex{};
};

// Wait until SIGINT/SIGTERM or an interactive 'q'/'quit' command stops the proxy,
// routing 'r'/'reject' to the displayed approval request when command_in is set.
void wait_for_proxy_shutdown(const remote_transport::RemoteReaderServer& server,
                             remote_transport::ApprovalController& approval,
                             ProxyConsole& console,
                             std::shared_ptr<std::istream> command_in = {});

#ifndef _WIN32
void wait_for_posix_proxy_console(const remote_transport::RemoteReaderServer& server,
                                 remote_transport::ApprovalController& approval,
                                 ProxyConsole& console);
#endif

struct ProxyRuntime {
    std::function<std::vector<std::string>()> list_readers{&pyloros::list_readers};
    pilot_reader::Dependencies pilot_deps{};
    std::function<void(const remote_transport::RemoteReaderServer&,
                       remote_transport::ApprovalController&,
                       ProxyConsole&)> wait_until_stop{};
    std::shared_ptr<std::istream> command_in{};
    std::optional<std::uint16_t> override_listen_port{};
    presentation::Clock rejection_log_clock{std::chrono::steady_clock::now};
    // Longest time a JSONL line may wait for the supervisor before the proxy stops.
    std::chrono::milliseconds jsonl_write_timeout{5000};
    // Called last with the exit status when a write is still blocked. The writer
    // thread then still refers to the output stream, which must stay alive.
    std::function<void(int)> on_output_stalled{};
    // Optional injected framed pipe endpoints for in-process JSONL v4 Windows Hello tests.
    std::optional<HelloPipeEndpoints> hello_pipe{};
};

int run_proxy_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  ProxyRuntime runtime);

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
