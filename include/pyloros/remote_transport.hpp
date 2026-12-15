#pragma once

#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_reader.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace pyloros::remote_transport {

inline constexpr std::size_t default_max_connections = 8;
inline constexpr std::size_t max_allowed_connections = 64;
inline constexpr std::size_t default_max_preauth_connections_per_peer = 2;
inline constexpr std::chrono::milliseconds default_handshake_timeout{3000};
inline constexpr std::chrono::milliseconds default_request_timeout{10000};
inline constexpr std::chrono::milliseconds default_accept_poll_interval{50};
inline constexpr std::chrono::milliseconds max_accept_poll_interval{1000};
inline constexpr std::chrono::milliseconds default_post_cancel_cooldown{2000};
inline constexpr std::chrono::milliseconds max_post_cancel_cooldown{60000};

// Short out-of-band comparison context derived from the negotiated TLS 1.3
// session exporter secret and the full 32-byte authentication challenge.
struct ApprovalPrompt {
    std::string peer_host;
    std::string comparison_code;
    std::chrono::milliseconds remaining{0};
    std::uint64_t request_id{0};
};

using ApprovalPromptObserver = std::function<void(const ApprovalPrompt&)>;

struct ClientEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
    ApprovalPromptObserver on_approval_prompt{};
};

struct ProxyResponse {
    int http_status{503};
    std::string reason;
    std::optional<token::Proof> proof;
};

struct ApprovalRequest {
    token::Challenge challenge{};
    std::string authorized_client_host;
    std::string comparison_code;
    presentation::TimePoint deadline{};
    std::function<bool()> check_disconnected{};
    // Invoked strictly outside PilotReader/ApprovalController locks once the
    // reader is reserved, to emit HTTP 102 Processing. Returning false aborts
    // the reservation before waiting for a card tap.
    std::function<bool(std::chrono::milliseconds)> on_reserved{};
};

using ChallengeHandler = std::function<ProxyResponse(const token::Challenge& challenge,
                                                     std::string_view authorized_client_host,
                                                     presentation::TimePoint deadline)>;

using ApprovalChallengeHandler = std::function<ProxyResponse(const ApprovalRequest& request)>;

enum class ApprovalEventKind {
    requested,
    approved,
    rejected,
    busy,
    expired,
    failed,
};

struct ApprovalEvent {
    ApprovalEventKind kind{ApprovalEventKind::failed};
    std::string authorized_client_host;
    std::string comparison_code;
    std::chrono::milliseconds remaining{0};
    std::uint64_t request_id{0};
    pilot_reader::FailureCategory failure_category{pilot_reader::FailureCategory::none};
    std::optional<std::uint32_t> pcsc_status{};
};

using ApprovalEventObserver = std::function<void(const ApprovalEvent&)>;

struct PreReservationRejection {
    int http_status{400};
    std::string reason;
    std::string authorized_client_host;
};

using PreReservationRejectionObserver = std::function<void(const PreReservationRejection&)>;

struct ApprovalControllerOptions {
    presentation::Clock clock{};
    std::chrono::milliseconds post_cancel_cooldown{default_post_cancel_cooldown};
};

// Tag selecting the conscious-approval RemoteReaderServer constructor.
struct ApprovalTag {};
inline constexpr ApprovalTag with_approval{};

// Map a PilotReader::sign_fresh_presentation outcome onto the stateless proxy's
// HTTP status code and optional multi-token proof.
[[nodiscard]] ProxyResponse response_from_pilot_result(const pilot_reader::SignResult& result);

// Build a thread-safe ApprovalChallengeHandler that delegates each remote
// challenge to PilotReader::sign_fresh_presentation under a monotonic request
// identifier and emits HTTP 102 reservation confirmation via on_reserved.
[[nodiscard]] ApprovalChallengeHandler make_pilot_handler(pilot_reader::PilotReader& reader);

// Coordinate conscious operator approval on a single PilotReader: announces the
// authenticated requesting host and TLS-bound comparison code only after the
// reader is reserved, keeps contending hosts from disturbing the active prompt,
// enforces a per-reader post-cancel cooldown after non-signing outcomes, and
// lets the operator explicitly reject the active request (HTTP 403).
class ApprovalController {
public:
    explicit ApprovalController(pilot_reader::PilotReader& reader,
                                ApprovalEventObserver observer = {},
                                ApprovalControllerOptions options = {});

    ApprovalController(const ApprovalController&) = delete;
    ApprovalController& operator=(const ApprovalController&) = delete;
    ApprovalController(ApprovalController&&) = delete;
    ApprovalController& operator=(ApprovalController&&) = delete;

    [[nodiscard]] std::optional<ApprovalPrompt> active_request() const;
    bool reject_active();
    bool reject_request(std::uint64_t request_id);
    [[nodiscard]] ProxyResponse handle_request(const ApprovalRequest& request);

private:
    struct ActiveSlot {
        std::uint64_t numeric_id{0};
        std::string request_id;
        ApprovalPrompt prompt;
        presentation::TimePoint deadline{};
        std::shared_ptr<std::atomic<bool>> rejected;
    };

    bool take_reject_target(std::optional<std::uint64_t> expected_id, std::string& target_id);
    bool reject_target(std::optional<std::uint64_t> expected_id);
    void clear_active_slot(bool arm_cooldown);
    void notify(const ApprovalEvent& event) const;

    pilot_reader::PilotReader& reader_;
    ApprovalEventObserver observer_;
    presentation::Clock clock_;
    std::chrono::milliseconds post_cancel_cooldown_;
    mutable std::mutex mutex_;
    std::uint64_t next_id_{0};
    bool in_flight_{false};
    std::optional<ActiveSlot> active_;
    std::optional<presentation::TimePoint> cooldown_until_;
};

// Build an ApprovalChallengeHandler backed by an ApprovalController.
[[nodiscard]] ApprovalChallengeHandler make_approval_handler(ApprovalController& controller);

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
    std::size_t max_preauth_connections_per_peer{default_max_preauth_connections_per_peer};
    PreReservationRejectionObserver on_pre_reservation_rejection{};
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
    RemoteReaderServer(ServerConfig config,
                       const remote_reader::ClientAllowlist& allowlist,
                       ApprovalTag,
                       ApprovalChallengeHandler handler);
    ~RemoteReaderServer();

    RemoteReaderServer(const RemoteReaderServer&) = delete;
    RemoteReaderServer& operator=(const RemoteReaderServer&) = delete;
    RemoteReaderServer(RemoteReaderServer&&) = delete;
    RemoteReaderServer& operator=(RemoteReaderServer&&) = delete;

    [[nodiscard]] std::uint16_t bound_port() const noexcept;
    [[nodiscard]] const std::string& expected_host_header() const noexcept;
    [[nodiscard]] bool is_running() const noexcept;

    void start();
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

namespace detail {

enum class AcceptFault {
    none,
    invalid_socket,
    bad_peer_address,
    throw_in_spawn,
};

void arm_next_accept_fault_for_tests(AcceptFault fault) noexcept;
[[nodiscard]] std::optional<std::string> peer_preauth_bucket_from_sockaddr(const void* addr,
                                                                           std::size_t addr_len);

} // namespace detail

} // namespace pyloros::remote_transport
