#pragma once

#include "pyloros/hello_protocol.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/remote_reader.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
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

struct ProxyResponse {
    int http_status{503};
    std::string reason;
    std::optional<token::Proof> proof;
};

struct HelloProxyResponse {
    int http_status{503};
    std::string reason{"Service Unavailable"};
    hello_protocol::HelloResponseStage stage{hello_protocol::HelloResponseStage::asserted};
    hello::Bytes payload{};
};

struct HelloTransportContext {
    hello_protocol::ParsedHelloRequest request{};
    std::string authorized_client_host;
    std::string comparison_code;
    presentation::TimePoint deadline{};
    std::function<bool()> check_disconnected{};
    std::function<bool(std::chrono::milliseconds)> on_reserved{};
    // Derive TLS 1.3 exporter secret E inside pylorosctl without exposing E over IPC.
    std::function<hello::ExporterOutput(const piv::Challenge&)> derive_exporter{};
    // Send Step 1 HTTP 200 (registered, keep-alive) and read+validate Step 2 confirm on the same TLS connection.
    std::function<std::optional<hello_protocol::ParsedHelloRequest>(std::span<const std::uint8_t>)>
        exchange_enrollment_confirm{};
    // Send Step 1 HTTP 200 (tpm-attested, keep-alive, Protocol 6) and read+validate Step 2 activate on the same TLS connection.
    std::function<std::optional<hello_protocol::ParsedHelloRequest>(std::span<const std::uint8_t>)>
        exchange_tpm_activation{};
};

using HelloTransportHandler = std::function<HelloProxyResponse(const HelloTransportContext&)>;

struct ApprovalRequest {
    // The value to sign and compare. For v4 this is bound to the operation, never the wire nonce.
    token::Challenge challenge{};
    std::string authorized_client_host;
    std::string comparison_code;
    presentation::TimePoint deadline{};
    std::function<bool()> check_disconnected{};
    // Invoked strictly outside PilotReader/ApprovalController locks once the
    // reader is reserved, to emit HTTP 102 Processing. Returning false aborts
    // the reservation before waiting for a card tap.
    std::function<bool(std::chrono::milliseconds)> on_reserved{};
    // Effective policy for this attempt. Handlers must apply it before using the token.
    remote_reader::TokenKindMask allowed_token_kinds{remote_reader::token_kind_mask_all};
    remote_reader::ProtocolVersion protocol{remote_reader::ProtocolVersion::v2};
    std::optional<operation::PamOperation> operation{};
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
    // The exchange with the card broke off. The same request waits for another tap.
    tap_again,
};

struct ApprovalEvent {
    ApprovalEventKind kind{ApprovalEventKind::failed};
    std::string authorized_client_host;
    std::string comparison_code;
    std::chrono::milliseconds remaining{0};
    std::uint64_t request_id{0};
    pilot_reader::FailureCategory failure_category{pilot_reader::FailureCategory::none};
    std::optional<std::uint32_t> pcsc_status{};
    remote_reader::TokenKindMask allowed_token_kinds{remote_reader::token_kind_mask_all};
    remote_reader::ProtocolVersion protocol{remote_reader::ProtocolVersion::v2};
    presentation::TimePoint deadline{};
    // Set for requested events. Once it reports true it stays true for the attempt.
    std::function<bool()> check_disconnected{};
    // Only the requested event carries the fields shown to the user.
    std::optional<operation::PamOperation> operation{};
    bool is_windows_hello{false};
    hello_protocol::HelloPurpose hello_purpose{hello_protocol::HelloPurpose::auth};
    std::string enroll_account{};
    std::string hello_failure_reason{};
};

using ApprovalEventObserver = std::function<void(const ApprovalEvent&)>;

struct PreReservationRejection {
    int http_status{400};
    std::string reason;
    std::string authorized_client_host;
    remote_reader::TokenKindMask allowed_token_kinds{0};
    remote_reader::ProtocolVersion protocol{remote_reader::ProtocolVersion::v2};
};

using PreReservationRejectionObserver = std::function<void(const PreReservationRejection&)>;

struct ApprovalControllerOptions {
    presentation::Clock clock{};
    std::chrono::milliseconds post_cancel_cooldown{default_post_cancel_cooldown};
    bool refresh_baseline_after_prompt{false};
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

struct HelloSlotSession {
    std::uint64_t request_id{0};
    presentation::TimePoint deadline{};
    const std::atomic<bool>* rejected{nullptr};
    std::function<bool()> check_disconnected{};
};

struct HelloSlotOutcome {
    HelloProxyResponse response{};
    ApprovalEventKind terminal_event{ApprovalEventKind::failed};
    std::string failure_reason{};
};

using HelloSlotCallback = std::function<HelloSlotOutcome(const HelloSlotSession&)>;

// Coordinate conscious operator approval across a single active slot (card or Windows Hello):
// announces the authenticated requesting host and TLS-bound comparison code only after the
// slot is reserved, keeps contending hosts from disturbing the active prompt, enforces a
// post-cancel cooldown after non-signing outcomes, and lets the operator explicitly reject
// the active request (HTTP 403).
class ApprovalController {
public:
    explicit ApprovalController(pilot_reader::PilotReader& reader,
                                ApprovalEventObserver observer = {},
                                ApprovalControllerOptions options = {});

    explicit ApprovalController(ApprovalEventObserver observer = {},
                                ApprovalControllerOptions options = {});

    ApprovalController(const ApprovalController&) = delete;
    ApprovalController& operator=(const ApprovalController&) = delete;
    ApprovalController(ApprovalController&&) = delete;
    ApprovalController& operator=(ApprovalController&&) = delete;

    [[nodiscard]] bool has_card_reader() const noexcept { return reader_ != nullptr; }
    [[nodiscard]] std::optional<ApprovalPrompt> active_request() const;
    bool reject_active();
    bool reject_request(std::uint64_t request_id);
    [[nodiscard]] ProxyResponse handle_request(const ApprovalRequest& request);
    [[nodiscard]] HelloProxyResponse handle_hello_request(const HelloTransportContext& context,
                                                          const HelloSlotCallback& callback);

private:
    struct AttemptProbeState;

    struct ActiveSlot {
        std::uint64_t numeric_id{0};
        std::string reader_request_id;
        ApprovalPrompt prompt;
        presentation::TimePoint deadline{};
        std::shared_ptr<AttemptProbeState> state;
    };

    ApprovalController(pilot_reader::PilotReader* reader,
                       ApprovalEventObserver observer,
                       ApprovalControllerOptions options);

    [[nodiscard]] std::uint64_t try_acquire_slot();
    bool reject_target(std::optional<std::uint64_t> expected_id);
    bool finish_active_slot(bool reserved, bool approved_ok);
    void notify(const ApprovalRequest& request, ApprovalEvent event) const;
    void notify_hello(const HelloTransportContext& context, ApprovalEvent event) const;

    pilot_reader::PilotReader* reader_{nullptr};
    ApprovalEventObserver observer_;
    presentation::Clock clock_;
    std::chrono::milliseconds post_cancel_cooldown_;
    bool refresh_baseline_after_prompt_;
    mutable std::mutex mutex_;
    std::uint64_t next_id_{0};
    bool in_flight_{false};
    std::optional<ActiveSlot> active_;
    std::optional<presentation::TimePoint> cooldown_until_;
};

// Build an ApprovalChallengeHandler backed by an ApprovalController.
[[nodiscard]] ApprovalChallengeHandler make_approval_handler(ApprovalController& controller);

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
    remote_reader::TokenKindMask allowed_token_kinds{remote_reader::token_kind_mask_all};
    // Opt in only when the view can show and confirm bound operations.
    bool supports_operation_binding{false};
    // Refuse protocol 2 and 3 requests unless the authenticated alias has an explicit exception (#171 step 6a).
    bool require_operation{false};
    // Opt in only when JSONL v4 and an authenticated Windows Hello pipe to Pyloros.Tray are active.
    bool supports_windows_hello{false};
    // Opt in only when JSONL v4, --hello-tpm, and a 1.7.0 TPM-capable pipe to Pyloros.Tray are active (K14).
    bool supports_windows_hello_tpm{false};
    HelloTransportHandler hello_handler{};
};

// Stateless HTTPS mTLS 1.3 reader proxy server over TCP. Holds no user account
// bindings or token keys: verifies client TLS 1.3 certificates against the
// configured private CA and ClientAllowlist, enforces bounded connections and
// deadlines, delegates each 32-byte challenge to ChallengeHandler, and returns
// the signed proof without storing user state.
class RemoteReaderServer {
public:
    // The legacy callback cannot enforce a per-request mask or signal reservation.
    // Use with_approval for v3, v4 or a restricted proxy policy.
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

#ifdef PYLOROS_ENABLE_TEST_HOOKS
void arm_next_accept_fault_for_tests(AcceptFault fault) noexcept;
void set_before_slot_finish_hook_for_tests(std::function<void()> hook);
#endif
[[nodiscard]] std::optional<std::string> peer_preauth_bucket_from_sockaddr(const void* addr,
                                                                           std::size_t addr_len);

} // namespace detail

} // namespace pyloros::remote_transport
