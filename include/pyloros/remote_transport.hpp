#pragma once

#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_reader.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace pyloros::remote_transport {

inline constexpr std::size_t default_max_connections = 8;
inline constexpr std::size_t max_allowed_connections = 64;
inline constexpr std::chrono::milliseconds default_handshake_timeout{3000};
inline constexpr std::chrono::milliseconds default_request_timeout{10000};
inline constexpr std::chrono::milliseconds default_accept_poll_interval{50};
inline constexpr std::chrono::milliseconds max_accept_poll_interval{1000};

struct ClientEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
};

struct ProxyResponse {
    int http_status{503};
    std::string reason;
    std::optional<token::Proof> proof;
};

using ChallengeHandler = std::function<ProxyResponse(const token::Challenge& challenge,
                                                     std::string_view authorized_client_host,
                                                     presentation::TimePoint deadline)>;

// Map a PilotReader::sign_fresh_presentation outcome onto the stateless proxy's
// HTTP status code and optional multi-token proof.
[[nodiscard]] ProxyResponse response_from_pilot_result(const pilot_reader::SignResult& result);

// Build a thread-safe ChallengeHandler that delegates each remote challenge to
// PilotReader::sign_fresh_presentation under a monotonic request identifier.
[[nodiscard]] ChallengeHandler make_pilot_handler(pilot_reader::PilotReader& reader);

// Execute one mTLS 1.3 /v1/pyloros/challenge exchange over a TCP socket within
// attempt.deadline(), enforcing RFC 9525 exact DNS SAN verification, strict
// HTTP/1.1 multi-token proof framing, and single-use local verification against
// the account's enrolled keys in attempt.
[[nodiscard]] remote_reader::ExchangeResult request_remote_proof(const ClientEndpoint& endpoint,
                                                                 remote_reader::PendingAttempt& attempt);

struct ServerConfig {
    std::string listen_host;
    std::uint16_t listen_port{0};
    std::string expected_host_header;
    remote_reader::TlsCredentials credentials;
    std::size_t max_connections{default_max_connections};
    std::chrono::milliseconds handshake_timeout{default_handshake_timeout};
    std::chrono::milliseconds request_timeout{default_request_timeout};
    std::chrono::milliseconds accept_poll_interval{default_accept_poll_interval};
};

// Stateless HTTPS mTLS 1.3 reader proxy server over TCP. Holds no user account
// bindings or token keys: verifies client TLS 1.3 certificates against the
// configured private CA and ClientAllowlist, enforces bounded connections and
// deadlines, delegates each 32-byte challenge to ChallengeHandler, and returns
// the signed proof without storing user state.
class RemoteReaderServer {
public:
    RemoteReaderServer(ServerConfig config,
                       const remote_reader::ClientAllowlist& allowlist,
                       ChallengeHandler handler);
    ~RemoteReaderServer();

    RemoteReaderServer(const RemoteReaderServer&) = delete;
    RemoteReaderServer& operator=(const RemoteReaderServer&) = delete;

    [[nodiscard]] std::uint16_t bound_port() const noexcept;
    [[nodiscard]] const std::string& expected_host_header() const noexcept;
    [[nodiscard]] bool is_running() const noexcept;

    void start();
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace pyloros::remote_transport
