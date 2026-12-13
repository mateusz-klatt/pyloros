#include "proxy_cli.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/remote_config.hpp"

#include <chrono>
#include <csignal>
#include <ostream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace pyloros {
namespace {

volatile std::sig_atomic_t g_shutdown_requested = 0;

void handle_shutdown_signal(int) noexcept
{
    g_shutdown_requested = 1;
}

class SignalGuard {
public:
    using Handler = void (*)(int);

    SignalGuard() noexcept
        : previous_int_(std::signal(SIGINT, &handle_shutdown_signal)),
          previous_term_(std::signal(SIGTERM, &handle_shutdown_signal))
    {
    }
    SignalGuard(const SignalGuard&) = delete;
    SignalGuard& operator=(const SignalGuard&) = delete;
    SignalGuard(SignalGuard&&) = delete;
    SignalGuard& operator=(SignalGuard&&) = delete;
    ~SignalGuard() noexcept
    {
        std::signal(SIGINT, previous_int_);
        std::signal(SIGTERM, previous_term_);
    }

private:
    Handler previous_int_;
    Handler previous_term_;
};

class ServerStopGuard {
public:
    explicit ServerStopGuard(remote_transport::RemoteReaderServer& server) noexcept : server_(server) {}
    ServerStopGuard(const ServerStopGuard&) = delete;
    ServerStopGuard& operator=(const ServerStopGuard&) = delete;
    ServerStopGuard(ServerStopGuard&&) = delete;
    ServerStopGuard& operator=(ServerStopGuard&&) = delete;
    ~ServerStopGuard() noexcept { server_.stop(); }

private:
    remote_transport::RemoteReaderServer& server_;
};

struct ProxyOptions {
    std::string config_path;
    std::optional<std::string> reader;
    bool check_config{false};
};

int proxy_help(std::ostream& err)
{
    err << "Usage:\n" << proxy_usage;
    return 2;
}

bool parse_proxy_options(std::span<const std::string_view> args, ProxyOptions& options)
{
    while (!args.empty()) {
        const auto flag = args.front();
        if (flag == "--config") {
            if (!options.config_path.empty() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.config_path = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--reader") {
            if (options.reader.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.reader = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--check-config") {
            if (options.check_config) {
                return false;
            }
            options.check_config = true;
            args = args.subspan(1);
        } else {
            return false;
        }
    }
    return !options.config_path.empty();
}

void populate_server_config(const remote_config::ProxyConfig& config,
                            remote_reader::TlsCredentials credentials,
                            std::optional<std::uint16_t> override_listen_port,
                            remote_transport::ServerConfig& out)
{
    out.listen_host = config.listen_host;
    out.listen_port = override_listen_port.value_or(config.listen_port);
    out.expected_host_header = config.expected_host_header;
    out.credentials = std::move(credentials);
    out.max_connections = config.max_connections;
    out.handshake_timeout = config.handshake_timeout;
    out.request_timeout = config.request_timeout;
}

} // namespace

void wait_for_proxy_shutdown(const remote_transport::RemoteReaderServer&)
{
    while (g_shutdown_requested == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

int run_proxy_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  ProxyRuntime runtime)
{
    ProxyOptions options;
    if (!parse_proxy_options(args, options)) {
        return proxy_help(err);
    }

    const auto config = remote_config::load_proxy_config(options.config_path);
    auto credentials = remote_config::load_tls_credentials(config.ca_cert_path, config.server_cert_path, config.server_key_path);
    remote_reader::ClientAllowlist allowlist;
    remote_config::populate_client_allowlist(config, allowlist);

    const std::optional<std::string> requested_reader =
        options.reader.has_value() ? options.reader : config.reader;
    if (options.check_config) {
        out << "Proxy configuration OK (" << config.allowed_clients.size()
            << " allowed client(s), listen " << config.listen_host << ':' << config.listen_port << ").\n";
        return 0;
    }

    const auto selected_reader = select_reader(runtime.list_readers(), requested_reader);
    runtime.pilot_deps.poll_slice = config.poll_slice;
    pilot_reader::PilotReader pilot(selected_reader, std::move(runtime.pilot_deps));

    remote_transport::ServerConfig server_config;
    populate_server_config(config, std::move(credentials), runtime.override_listen_port, server_config);
    auto handler = remote_transport::make_pilot_handler(pilot);
    remote_transport::RemoteReaderServer server(std::move(server_config), allowlist, std::move(handler));

    g_shutdown_requested = 0;
    const SignalGuard signal_guard;
    server.start();
    {
        const ServerStopGuard stop_guard(server);
        out << "Listening on " << config.listen_host << ':' << server.bound_port()
            << " for reader '" << selected_reader << "' (" << config.allowed_clients.size()
            << " allowed client(s)).\n";
        out.flush();
        runtime.wait_until_stop(server);
    }
    out << "Proxy stopped.\n";
    return 0;
}

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    return run_proxy_cli(args, out, err, ProxyRuntime{});
}

} // namespace pyloros
