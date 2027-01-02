#include "pyloros/remote_transport.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pyloros::remote_transport {
namespace {

using detail::BioContext;
using detail::NativeSocket;
using detail::OpenSslPtr;
using detail::PollFd;
using detail::SockLen;
using detail::SocketHandle;
using detail::TimePoint;
using detail::TlsHttpStream;
using detail::View;
using detail::attach_socket_bio;
using detail::configure_socket_cloexec;
using detail::create_stream_socket;
using detail::derive_comparison_code;
using detail::disable_socket_sigpipe;
using detail::ensure_socket_runtime;
using detail::init_socket_bio_method;
using detail::invalid_socket;
using detail::io_poll_slice_ms;
using detail::poll_native_socket;
using detail::remaining_until;
using detail::require_condition;
using detail::resolve_tcp_addresses;
using detail::set_socket_nonblocking;
using detail::write_tls_message;
using remote_reader::ProtocolVersion;

constexpr int listen_backlog = 16;

#ifdef _WIN32
void configure_listener_socket_options(NativeSocket fd)
{
    const BOOL one = TRUE;
    const auto* raw = static_cast<const char*>(static_cast<const void*>(&one));
    require_condition(::setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, raw, static_cast<int>(sizeof(one))) == 0,
                      "Could not configure exclusive socket address option");
}

void shutdown_socket_write(NativeSocket fd) noexcept
{
    static_cast<void>(::shutdown(fd, SD_SEND));
}

NativeSocket accept_client_socket(NativeSocket listener, sockaddr_storage& peer, SockLen& peer_len) noexcept
{
    peer_len = static_cast<SockLen>(sizeof(peer));
    return ::accept(listener, static_cast<sockaddr*>(static_cast<void*>(&peer)), &peer_len);
}
#else
void configure_listener_socket_options(NativeSocket fd)
{
    const int one = 1;
    require_condition(::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0,
                      "Could not configure socket reuse option");
}

void shutdown_socket_write(NativeSocket fd) noexcept
{
    static_cast<void>(::shutdown(fd, SHUT_WR));
}

NativeSocket accept_client_socket(NativeSocket listener, sockaddr_storage& peer, SockLen& peer_len) noexcept
{
    peer_len = static_cast<SockLen>(sizeof(peer));
#ifdef SOCK_CLOEXEC
    return ::accept4(listener, static_cast<sockaddr*>(static_cast<void*>(&peer)), &peer_len, SOCK_CLOEXEC);
#else
    return ::accept(listener, static_cast<sockaddr*>(static_cast<void*>(&peer)), &peer_len);
#endif
}
#endif

struct CredentialCleanser {
    remote_reader::TlsCredentials& creds;
    explicit CredentialCleanser(remote_reader::TlsCredentials& target) noexcept : creds(target) {}
    ~CredentialCleanser() noexcept { remote_reader::cleanse_credentials(creds); }
    CredentialCleanser(const CredentialCleanser&) = delete;
    CredentialCleanser& operator=(const CredentialCleanser&) = delete;
    CredentialCleanser(CredentialCleanser&&) = delete;
    CredentialCleanser& operator=(CredentialCleanser&&) = delete;
};

#ifdef PYLOROS_ENABLE_TEST_HOOKS
std::atomic<int> g_next_accept_fault{static_cast<int>(detail::AcceptFault::none)};
std::mutex g_before_slot_finish_hook_mutex;
std::function<void()> g_before_slot_finish_hook;

detail::AcceptFault take_accept_fault() noexcept
{
    return static_cast<detail::AcceptFault>(
        g_next_accept_fault.exchange(static_cast<int>(detail::AcceptFault::none)));
}

void run_before_slot_finish_hook_for_tests()
{
    std::function<void()> hook;
    {
        std::scoped_lock lock(g_before_slot_finish_hook_mutex);
        hook = std::exchange(g_before_slot_finish_hook, {});
    }
    if (hook) {
        hook();
    }
}
#else
constexpr detail::AcceptFault take_accept_fault() noexcept
{
    return detail::AcceptFault::none;
}

void run_before_slot_finish_hook_for_tests() noexcept {}
#endif

bool is_ipv4_mapped_ipv6(const std::array<std::uint8_t, 16>& bytes) noexcept
{
    for (std::size_t i = 0; i < 10; ++i) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return bytes[10] == 0xff && bytes[11] == 0xff;
}

std::string encode_hex_bytes(const std::uint8_t* data, std::size_t count)
{
    constexpr std::string_view hex{"0123456789abcdef"};
    std::string out(count * 2, '0');
    for (std::size_t i = 0; i < count; ++i) {
        out.data()[i * 2] = hex[(data[i] >> 4U) & 0x0fU];
        out.data()[i * 2 + 1] = hex[data[i] & 0x0fU];
    }
    return out;
}

std::optional<std::string> try_peer_preauth_key(const sockaddr_storage& peer, SockLen peer_len)
{
    if (peer.ss_family == AF_INET6) {
        if (static_cast<std::size_t>(peer_len) < sizeof(sockaddr_in6)) {
            return std::nullopt;
        }
        const auto* addr6 = static_cast<const sockaddr_in6*>(static_cast<const void*>(&peer));
        std::array<std::uint8_t, 16> bytes{};
        std::copy_n(addr6->sin6_addr.s6_addr, bytes.size(), bytes.begin());
        if (is_ipv4_mapped_ipv6(bytes)) {
            return "4:" + encode_hex_bytes(bytes.data() + 12, 4);
        }
        return "6:" + encode_hex_bytes(bytes.data(), 8);
    }
    std::array<char, NI_MAXHOST> host{};
    if (::getnameinfo(static_cast<const sockaddr*>(static_cast<const void*>(&peer)),
                      peer_len, host.data(), static_cast<unsigned int>(host.size()),
                      nullptr, 0, NI_NUMERICHOST) != 0) {
        return std::nullopt;
    }
    return std::string(host.data());
}

std::uint16_t query_bound_port(NativeSocket fd)
{
    sockaddr_storage addr{};
    SockLen addr_len = static_cast<SockLen>(sizeof(addr));
    require_condition(::getsockname(fd, static_cast<sockaddr*>(static_cast<void*>(&addr)), &addr_len) == 0,
                      "Could not query bound socket port");
    std::array<char, 16> service{};
    require_condition(::getnameinfo(static_cast<const sockaddr*>(static_cast<const void*>(&addr)),
                                    addr_len, nullptr, 0, service.data(),
                                    static_cast<unsigned int>(service.size()), NI_NUMERICSERV) == 0,
                      "Could not format bound socket port");
    unsigned int port = 0;
    const std::string_view view(service.data());
    const auto [ptr, ec] = std::from_chars(view.data(), view.data() + view.size(), port);
    require_condition(ec == std::errc{}, "Invalid bound socket port");
    require_condition(ptr == view.data() + view.size(), "Invalid bound socket port");
    require_condition(port <= 65535U, "Bound socket port out of range");
    return static_cast<std::uint16_t>(port);
}

SocketHandle bind_tcp_listener(const std::string& host, std::uint16_t port)
{
    ensure_socket_runtime();
    const auto addresses = resolve_tcp_addresses(host, port, true);
    for (const addrinfo* p = addresses.get(); p != nullptr; p = p->ai_next) {
        SocketHandle sock(create_stream_socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        require_condition(sock.get() != invalid_socket, "Could not create TCP listener socket");
        configure_socket_cloexec(sock.get());
        configure_listener_socket_options(sock.get());
        if (::bind(sock.get(), p->ai_addr, static_cast<SockLen>(p->ai_addrlen)) == 0) {
            require_condition(::listen(sock.get(), listen_backlog) == 0,
                              "Could not listen on remote reader socket");
            return sock;
        }
    }
    throw std::runtime_error("Could not bind remote reader listening socket");
}

piv::Bytes profile_denied(ProtocolVersion protocol)
{
    return remote_reader::format_error_response(
        remote_reader::http_status_profile_denied, "Unprocessable Content", protocol);
}

piv::Bytes build_proxy_response(const ApprovalRequest& request, const ProxyResponse& response, bool reserved)
{
    if (response.http_status != 200) {
        return remote_reader::format_error_response(response.http_status, response.reason, request.protocol);
    }
    require_condition(response.proof.has_value(), "Proxy handler returned 200 without proof");
    require_condition(request.protocol == ProtocolVersion::v2 || reserved, "Missing reservation");
    const auto& proof = *response.proof;
    // Custom handlers also have to enforce policy before signing. Never transmit
    // a proof outside the negotiated set, even if a handler violates that rule.
    if ((request.allowed_token_kinds & remote_reader::token_kind_bit(proof.kind)) == 0) {
        return request.protocol == ProtocolVersion::v2 ? remote_reader::format_error_response(502, "Bad Gateway")
                                                       : profile_denied(request.protocol);
    }
    return remote_reader::format_proof_response(proof, request.protocol);
}

ProxyResponse pilot_response(const pilot_reader::SignResult& result, ProtocolVersion protocol)
{
    if (protocol != ProtocolVersion::v2 && result.failure_category == pilot_reader::FailureCategory::profile_denied) {
        return {remote_reader::http_status_profile_denied, "Unprocessable Content", std::nullopt};
    }
    return response_from_pilot_result(result);
}

ApprovalEventKind event_kind_for_outcome(presentation::Outcome outcome) noexcept
{
    if (outcome == presentation::Outcome::signed_ok) {
        return ApprovalEventKind::approved;
    }
    if (outcome == presentation::Outcome::deadline) {
        return ApprovalEventKind::expired;
    }
    return ApprovalEventKind::failed;
}

ApprovalChallengeHandler wrap_legacy_handler(ChallengeHandler handler)
{
    if (!handler) {
        return {};
    }
    return [cb = std::move(handler)](const ApprovalRequest& request) -> ProxyResponse {
        if (request.protocol != ProtocolVersion::v2) {
            return {426, "Upgrade Required", std::nullopt};
        }
        if (request.allowed_token_kinds != remote_reader::token_kind_mask_all) {
            return {502, "Bad Gateway", std::nullopt};
        }
        return cb(request.challenge, request.authorized_client_host, request.deadline);
    };
}

} // namespace

ProxyResponse response_from_pilot_result(const pilot_reader::SignResult& result)
{
    if (result.outcome == presentation::Outcome::signed_ok && result.proof.has_value()) {
        return {200, "OK", result.proof};
    }
    if (result.outcome == presentation::Outcome::busy) {
        return {409, "Conflict", std::nullopt};
    }
    if (result.outcome == presentation::Outcome::deadline) {
        return {504, "Gateway Timeout", std::nullopt};
    }
    if (result.outcome == presentation::Outcome::unavailable) {
        return {503, "Service Unavailable", std::nullopt};
    }
    if (result.outcome == presentation::Outcome::signing_failed) {
        return {502, "Bad Gateway", std::nullopt};
    }
    return {400, "Bad Request", std::nullopt};
}

ApprovalChallengeHandler make_pilot_handler(pilot_reader::PilotReader& reader)
{
    auto sequence = std::make_shared<std::atomic<std::uint64_t>>(0);
    return [&reader, sequence](const ApprovalRequest& request) -> ProxyResponse {
        const auto id = sequence->fetch_add(1) + 1;
        pilot_reader::SignRequest req;
        req.request_id = "proxy-" + std::to_string(id);
        req.challenge = request.challenge;
        req.allowed_token_kinds = request.allowed_token_kinds;
        req.deadline = request.deadline;
        req.connected = true;
        req.check_disconnected = request.check_disconnected;
        req.on_reserved = [&reader, &request, request_id = req.request_id] {
            if (request.on_reserved && !request.on_reserved(remaining_until(request.deadline))) {
                static_cast<void>(reader.disconnect(request_id));
            }
        };
        return pilot_response(reader.sign_fresh_presentation(req), request.protocol);
    };
}

ApprovalController::ApprovalController(pilot_reader::PilotReader& reader,
                                       ApprovalEventObserver observer,
                                       ApprovalControllerOptions options)
    : ApprovalController(&reader, std::move(observer), std::move(options))
{
}

ApprovalController::ApprovalController(ApprovalEventObserver observer,
                                       ApprovalControllerOptions options)
    : ApprovalController(nullptr, std::move(observer), std::move(options))
{
}

ApprovalController::ApprovalController(pilot_reader::PilotReader* reader,
                                       ApprovalEventObserver observer,
                                       ApprovalControllerOptions options)
    : reader_(reader),
      observer_(std::move(observer)),
      clock_(options.clock ? std::move(options.clock)
                           : presentation::Clock{[] { return std::chrono::steady_clock::now(); }}),
      post_cancel_cooldown_(options.post_cancel_cooldown),
      refresh_baseline_after_prompt_(options.refresh_baseline_after_prompt)
{
    require_condition(post_cancel_cooldown_ >= std::chrono::milliseconds::zero(),
                      "Post-cancel cooldown must be non-negative");
    require_condition(post_cancel_cooldown_ <= max_post_cancel_cooldown,
                      "Post-cancel cooldown exceeds limit");
}

std::optional<ApprovalPrompt> ApprovalController::active_request() const
{
    std::scoped_lock lock(mutex_);
    if (!active_.has_value()) {
        return std::nullopt;
    }
    return ApprovalPrompt{
        active_->prompt.peer_host,
        active_->prompt.comparison_code,
        remaining_until(active_->deadline),
        active_->numeric_id,
    };
}

struct ApprovalController::AttemptProbeState {
    std::atomic<bool> rejected{false};
    std::mutex mutex{};
    bool closed{false};
    std::function<bool()> check_disconnected{};

    explicit AttemptProbeState(std::function<bool()> fn) noexcept
        : check_disconnected(std::move(fn))
    {
    }

    [[nodiscard]] bool transport_gone()
    {
        std::scoped_lock lock(mutex);
        if (closed) {
            return true;
        }
        if (check_disconnected && check_disconnected()) {
            closed = true;
            return true;
        }
        return false;
    }

    void close() noexcept
    {
        std::scoped_lock lock(mutex);
        closed = true;
    }
};

std::uint64_t ApprovalController::try_acquire_slot()
{
    std::scoped_lock lock(mutex_);
    const bool in_cooldown = cooldown_until_.has_value() && clock_() < *cooldown_until_;
    if (in_flight_ || in_cooldown) {
        return 0;
    }
    cooldown_until_.reset();
    in_flight_ = true;
    return ++next_id_;
}

bool ApprovalController::reject_target(std::optional<std::uint64_t> expected_id)
{
    bool first = false;
    const auto mark_rejected = [&]() -> std::optional<std::string> {
        std::scoped_lock lock(mutex_);
        if (!active_.has_value() || (expected_id.has_value() && active_->numeric_id != *expected_id)) {
            return std::nullopt;
        }
        first = !active_->state->rejected.exchange(true);
        return active_->reader_request_id;
    };
    const auto target_id = mark_rejected();
    if (!target_id.has_value()) {
        return false;
    }
    // Release ApprovalController::mutex_ before calling reader_->disconnect() so an injected
    // PilotReader clock querying active_request() can never invert the lock order.
    // APDU admission observes state->rejected directly after PilotReader::mutex_, and calling
    // reader_->disconnect() also wakes any waiting reader before reject returns.
    // Windows Hello requests store an empty reader_request_id and never touch PilotReader (U6).
    if (reader_ != nullptr && !target_id->empty()) {
        static_cast<void>(reader_->disconnect(*target_id));
    }
    return first;
}

bool ApprovalController::reject_active()
{
    return reject_target(std::nullopt);
}

bool ApprovalController::reject_request(std::uint64_t request_id)
{
    return reject_target(request_id);
}

bool ApprovalController::finish_active_slot(bool reserved, bool approved_ok)
{
    std::scoped_lock lock(mutex_);
    const bool was_rejected = active_.has_value() && active_->state->rejected.load();
    const bool approved = approved_ok && !was_rejected;
    active_.reset();
    if (reserved && !approved && post_cancel_cooldown_ > std::chrono::milliseconds::zero()) {
        cooldown_until_ = clock_() + post_cancel_cooldown_;
    }
    in_flight_ = false;
    return was_rejected;
}

void ApprovalController::notify(const ApprovalRequest& request, ApprovalEvent event) const
{
    if (observer_) {
        event.allowed_token_kinds = request.allowed_token_kinds;
        event.protocol = request.protocol;
        event.deadline = request.deadline;
        observer_(event);
    }
}

void ApprovalController::notify_hello(const HelloTransportContext& context, ApprovalEvent event) const
{
    if (observer_) {
        event.allowed_token_kinds = 0;
        event.protocol = context.request.protocol;
        event.deadline = context.deadline;
        event.is_windows_hello = true;
        event.hello_purpose = context.request.purpose;
        observer_(event);
    }
}

ProxyResponse ApprovalController::handle_request(const ApprovalRequest& request)
{
    const std::uint64_t numeric_id = try_acquire_slot();
    if (numeric_id == 0) {
        notify(request, ApprovalEvent{
            ApprovalEventKind::busy,
            request.authorized_client_host,
            {},
            std::chrono::milliseconds::zero(),
            0,
        });
        return {409, "Conflict", std::nullopt};
    }

    struct SlotGuard {
        ApprovalController* self;
        const bool& reserved;
        const bool& succeeded;
        bool& was_rejected;
        SlotGuard(ApprovalController* target, const bool& res, const bool& ok, bool& rej) noexcept
            : self(target), reserved(res), succeeded(ok), was_rejected(rej)
        {
        }
        SlotGuard(const SlotGuard&) = delete;
        SlotGuard& operator=(const SlotGuard&) = delete;
        SlotGuard(SlotGuard&&) = delete;
        SlotGuard& operator=(SlotGuard&&) = delete;
        ~SlotGuard() noexcept { was_rejected = self->finish_active_slot(reserved, succeeded); }
    };

    struct ProbeCloseGuard {
        std::shared_ptr<AttemptProbeState> state;
        ~ProbeCloseGuard() noexcept { state->close(); }
    };

    if (reader_ == nullptr) {
        bool reserved_entered = false;
        bool signed_ok = false;
        bool was_rejected = false;
        {
            const SlotGuard guard(this, reserved_entered, signed_ok, was_rejected);
        }
        notify(request, ApprovalEvent{
            ApprovalEventKind::failed,
            request.authorized_client_host,
            request.comparison_code,
            remaining_until(request.deadline),
            numeric_id,
            pilot_reader::FailureCategory::reader_unavailable,
        });
        return {503, "Service Unavailable", std::nullopt};
    }

    bool reserved_entered = false;
    bool signed_ok = false;
    bool was_rejected = false;
    pilot_reader::SignResult result;
    {
        // Created right after the gate, so a failure while preparing the request
        // still clears in_flight_ instead of leaving the reader busy.
        const SlotGuard guard(this, reserved_entered, signed_ok, was_rejected);
        const std::string request_id = "proxy-" + std::to_string(numeric_id);
        const auto probe_state = std::make_shared<AttemptProbeState>(request.check_disconnected);
        const ProbeCloseGuard probe_guard{probe_state};
        pilot_reader::SignRequest sign_req;
        sign_req.request_id = request_id;
        sign_req.challenge = request.challenge;
        sign_req.allowed_token_kinds = request.allowed_token_kinds;
        sign_req.deadline = request.deadline;
        sign_req.connected = true;
        // Published probe owns probe_state so retained callbacks report disconnected
        // once ProbeCloseGuard closes the attempt, without touching stack state.
        // Operator rejection is wired separately via sign_req.cancel_flag so PilotReader
        // checks it alongside deadline and phase right at APDU admission.
        const auto check_transport_gone = [probe_state] { return probe_state->transport_gone(); };
        sign_req.check_disconnected = check_transport_gone;
        sign_req.cancel_flag = &probe_state->rejected;
        sign_req.refresh_baseline_after_prompt = refresh_baseline_after_prompt_;
        sign_req.on_reserved = [this, &request, numeric_id, &request_id, &reserved_entered, probe_state,
                                check_transport_gone] {
            reserved_entered = true;
            const auto remaining = remaining_until(request.deadline);
            if (request.on_reserved && !request.on_reserved(remaining)) {
                static_cast<void>(reader_->disconnect(request_id));
                return;
            }
            {
                std::scoped_lock lock(mutex_);
                active_ = ActiveSlot{
                    numeric_id,
                    request_id,
                    ApprovalPrompt{request.authorized_client_host, request.comparison_code, remaining, numeric_id},
                    request.deadline,
                    probe_state,
                };
            }
            ApprovalEvent requested{
                ApprovalEventKind::requested,
                request.authorized_client_host,
                request.comparison_code,
                remaining,
                numeric_id,
            };
            requested.check_disconnected = check_transport_gone;
            requested.operation = request.operation;
            notify(request, std::move(requested));
        };
        const auto ask_for_another_tap = [this, &request, numeric_id](const pilot_reader::SignResult& broken_off) {
            ApprovalEvent tap_again{
                ApprovalEventKind::tap_again,
                request.authorized_client_host,
                request.comparison_code,
                remaining_until(request.deadline),
                numeric_id,
                broken_off.failure_category,
                broken_off.pcsc_status,
            };
            notify(request, std::move(tap_again));
        };
        sign_req.on_tap_again = ask_for_another_tap;
        result = reader_->sign_fresh_presentation(sign_req);
        signed_ok = (result.outcome == presentation::Outcome::signed_ok);
        run_before_slot_finish_hook_for_tests();
    }

    if (was_rejected) {
        notify(request, ApprovalEvent{
            ApprovalEventKind::rejected,
            request.authorized_client_host,
            request.comparison_code,
            std::chrono::milliseconds::zero(),
            numeric_id,
        });
        return {403, "Forbidden", std::nullopt};
    }

    notify(request, ApprovalEvent{
        event_kind_for_outcome(result.outcome),
        request.authorized_client_host,
        request.comparison_code,
        remaining_until(request.deadline),
        numeric_id,
        result.failure_category,
        result.pcsc_status,
    });
    return pilot_response(result, request.protocol);
}

HelloProxyResponse ApprovalController::handle_hello_request(const HelloTransportContext& context,
                                                            const HelloSlotCallback& callback)
{
    require_condition(static_cast<bool>(callback), "Windows Hello slot callback must be provided");
    const std::uint64_t numeric_id = try_acquire_slot();
    if (numeric_id == 0) {
        notify_hello(context, ApprovalEvent{
            ApprovalEventKind::busy,
            context.authorized_client_host,
            {},
            std::chrono::milliseconds::zero(),
            0,
        });
        return HelloProxyResponse{409, "Conflict"};
    }

    struct SlotGuard {
        ApprovalController* self;
        const bool& reserved;
        const bool& succeeded;
        bool& was_rejected;
        SlotGuard(ApprovalController* target, const bool& res, const bool& ok, bool& rej) noexcept
            : self(target), reserved(res), succeeded(ok), was_rejected(rej)
        {
        }
        SlotGuard(const SlotGuard&) = delete;
        SlotGuard& operator=(const SlotGuard&) = delete;
        SlotGuard(SlotGuard&&) = delete;
        SlotGuard& operator=(SlotGuard&&) = delete;
        ~SlotGuard() noexcept { was_rejected = self->finish_active_slot(reserved, succeeded); }
    };

    struct ProbeCloseGuard {
        std::shared_ptr<AttemptProbeState> state;
        ~ProbeCloseGuard() noexcept { state->close(); }
    };

    bool reserved_entered = false;
    bool approved_ok = false;
    bool was_rejected = false;
    HelloSlotOutcome outcome{};
    {
        const SlotGuard guard(this, reserved_entered, approved_ok, was_rejected);
        const auto remaining = remaining_until(context.deadline);
        if (remaining <= std::chrono::milliseconds::zero()) {
            outcome.response = HelloProxyResponse{504, "Gateway Timeout"};
            outcome.terminal_event = ApprovalEventKind::expired;
        } else {
            reserved_entered = true;
            if (context.on_reserved && !context.on_reserved(remaining)) {
                outcome.response = HelloProxyResponse{502, "Bad Gateway"};
                outcome.terminal_event = ApprovalEventKind::failed;
            } else {
                const auto probe_state = std::make_shared<AttemptProbeState>(context.check_disconnected);
                const ProbeCloseGuard probe_guard{probe_state};
                const auto check_transport_gone = [probe_state] { return probe_state->transport_gone(); };
                {
                    std::scoped_lock lock(mutex_);
                    active_ = ActiveSlot{
                        numeric_id,
                        {},
                        ApprovalPrompt{
                            context.authorized_client_host, context.comparison_code, remaining, numeric_id},
                        context.deadline,
                        probe_state,
                    };
                }
                ApprovalEvent requested{
                    ApprovalEventKind::requested,
                    context.authorized_client_host,
                    context.comparison_code,
                    remaining,
                    numeric_id,
                };
                requested.check_disconnected = check_transport_gone;
                requested.operation = context.request.pam_operation;
                requested.enroll_account = context.request.enroll_account;
                notify_hello(context, std::move(requested));

                if (!probe_state->rejected.load()) {
                    outcome = callback(HelloSlotSession{
                        numeric_id,
                        context.deadline,
                        &probe_state->rejected,
                        check_transport_gone,
                    });
                    approved_ok = (outcome.response.http_status == 200);
                }
                run_before_slot_finish_hook_for_tests();
            }
        }
    }

    if (was_rejected) {
        notify_hello(context, ApprovalEvent{
            ApprovalEventKind::rejected,
            context.authorized_client_host,
            context.comparison_code,
            std::chrono::milliseconds::zero(),
            numeric_id,
        });
        return HelloProxyResponse{403, "Forbidden"};
    }

    ApprovalEvent terminal{
        outcome.terminal_event,
        context.authorized_client_host,
        context.comparison_code,
        remaining_until(context.deadline),
        numeric_id,
    };
    terminal.hello_failure_reason = outcome.failure_reason;
    notify_hello(context, std::move(terminal));
    return outcome.response;
}

ApprovalChallengeHandler make_approval_handler(ApprovalController& controller)
{
    return [&controller](const ApprovalRequest& request) -> ProxyResponse {
        return controller.handle_request(request);
    };
}

struct RemoteReaderServer::Impl {
    struct WorkerSlot {
        std::thread thread;
        std::atomic<bool> done{false};
    };

    class PreauthSlotGuard {
    public:
        PreauthSlotGuard(Impl& owner, std::string peer_ip) noexcept
            : owner_(&owner), peer_ip_(std::move(peer_ip))
        {
        }
        ~PreauthSlotGuard() noexcept { release(); }
        PreauthSlotGuard(const PreauthSlotGuard&) = delete;
        PreauthSlotGuard& operator=(const PreauthSlotGuard&) = delete;
        PreauthSlotGuard(PreauthSlotGuard&& other) noexcept
            : owner_(std::exchange(other.owner_, nullptr)), peer_ip_(std::move(other.peer_ip_))
        {
        }
        PreauthSlotGuard& operator=(PreauthSlotGuard&&) = delete;

        void release() noexcept
        {
            if (owner_ != nullptr) {
                owner_->release_preauth_slot(peer_ip_);
                owner_ = nullptr;
            }
        }

    private:
        Impl* owner_{nullptr};
        std::string peer_ip_;
    };

    Impl(ServerConfig cfg, const remote_reader::ClientAllowlist& allow, ApprovalChallengeHandler cb)
        : config(std::move(cfg)),
          allowlist(allow),
          handler(std::move(cb)),
          server_ctx(nullptr, &SSL_CTX_free),
          bio_method(nullptr, BIO_meth_free)
    {
        const CredentialCleanser wipe_server_key{config.credentials};
        require_condition(token::valid_kind_mask(config.allowed_token_kinds), "Invalid proxy token policy");
        require_condition(remote_reader::detail::is_clean_header_token(config.listen_host), "Invalid listen host");
        require_condition(static_cast<bool>(handler), "Challenge handler must be provided");
        require_condition(config.max_connections > 0, "Max connections must be positive");
        require_condition(config.max_connections <= max_allowed_connections, "Max connections exceeds limit");
        require_condition(config.max_preauth_connections_per_peer > 0,
                          "Max pre-auth connections per peer must be positive");
        require_condition(config.max_preauth_connections_per_peer <= max_allowed_connections,
                          "Max pre-auth connections per peer exceeds limit");
        require_condition(config.handshake_timeout > std::chrono::milliseconds::zero(),
                          "Handshake timeout must be positive");
        require_condition(config.request_timeout > std::chrono::milliseconds::zero(),
                          "Request timeout must be positive");
        require_condition(config.accept_poll_interval > std::chrono::milliseconds::zero(),
                          "Accept poll interval must be positive");
        require_condition(config.accept_poll_interval <= max_accept_poll_interval,
                          "Accept poll interval exceeds limit");

        server_ctx = remote_reader::detail::create_mtls_context(config.credentials, true);
        init_socket_bio_method(bio_method);
        SocketHandle bound = bind_tcp_listener(config.listen_host, config.listen_port);
        bound_port = query_bound_port(bound.get());
        expected_host = config.expected_host_header.empty()
            ? (config.listen_host + ":" + std::to_string(bound_port))
            : config.expected_host_header;
        require_condition(remote_reader::detail::is_clean_header_token(expected_host), "Invalid expected Host header");
        listener = std::make_unique<SocketHandle>(std::move(bound));
        // accept_one_connection pushes a worker only while size < max_connections, so after this
        // reservation push_back never reallocates and cannot destroy a joinable std::thread.
        // workers.clear() in join_all_workers keeps the capacity across stop() and start().
        workers.reserve(config.max_connections);
    }

    bool try_acquire_preauth_slot(const std::string& peer_ip)
    {
        std::scoped_lock lock(preauth_mutex);
        auto& count = preauth_counts[peer_ip];
        if (count >= config.max_preauth_connections_per_peer) {
            return false;
        }
        ++count;
        return true;
    }

    void release_preauth_slot(const std::string& peer_ip) noexcept
    {
        std::scoped_lock lock(preauth_mutex);
        const auto it = preauth_counts.find(peer_ip);
        if (it->second <= 1) {
            preauth_counts.erase(it);
        } else {
            --it->second;
        }
    }

    void notify_pre_reservation_rejection(int status,
                                          const char* reason,
                                          std::string_view authorized_host,
                                          ProtocolVersion protocol = ProtocolVersion::v2) const
    {
        if (config.on_pre_reservation_rejection) {
            config.on_pre_reservation_rejection(
                PreReservationRejection{status, reason, std::string(authorized_host), 0, protocol});
        }
    }

    void reap_finished_workers()
    {
        std::erase_if(workers, [](const std::unique_ptr<WorkerSlot>& slot) {
            if (!slot->done.load()) {
                return false;
            }
            slot->thread.join();
            return true;
        });
    }

    void join_all_workers()
    {
        for (const auto& slot : workers) {
            slot->thread.join();
        }
        workers.clear();
    }

    // Closing a socket while request data is still arriving resets the connection, and the client
    // can lose an answer it has not read yet. Read and drop that data for a short time first.
    static void drain_rejected_client(SSL* ssl, BioContext& bio_ctx, std::chrono::milliseconds limit)
    {
        bio_ctx.deadline = std::chrono::steady_clock::now() + limit;
        std::array<std::uint8_t, 1024> dropped{};
        std::size_t total = 0;
        while (total < remote_reader::max_http_message_size) {
            const int rd = SSL_read(ssl, dropped.data(), static_cast<int>(dropped.size()));
            if (rd <= 0) {
                return;
            }
            total += static_cast<std::size_t>(rd);
        }
    }

    std::function<bool()> make_disconnect_probe(NativeSocket client_fd) const
    {
        return [client_fd, running_ptr = &running]() -> bool {
            if (!running_ptr->load()) {
                return true;
            }
            PollFd pfd{};
            pfd.fd = client_fd;
            pfd.events = POLLIN;
            // Non-zero covers both readable/EOF/HUP/ERR (> 0) and terminal poll/WSAPoll errors (< 0),
            // failing closed instead of treating a broken descriptor as healthy.
            return poll_native_socket(&pfd, 1, 0) != 0;
        };
    }

    void handle_connection(SocketHandle client_socket, PreauthSlotGuard preauth_guard) const
    {
        try {
            require_condition(client_socket.get() != invalid_socket, "Accepted invalid client socket");
            configure_socket_cloexec(client_socket.get());
            disable_socket_sigpipe(client_socket.get());
            set_socket_nonblocking(client_socket.get());
            const auto handshake_deadline = std::chrono::steady_clock::now() + config.handshake_timeout;

            BioContext bio_ctx{client_socket.get(), handshake_deadline, &running};
            OpenSslPtr<SSL, SSL_free> ssl(SSL_new(server_ctx.get()), SSL_free);
            require_condition(ssl != nullptr, "Could not allocate OpenSSL server SSL session");
            attach_socket_bio(ssl.get(), bio_method.get(), bio_ctx);

            require_condition(SSL_accept(ssl.get()) == 1, "mTLS server handshake failed");
            require_condition(SSL_version(ssl.get()) == TLS1_3_VERSION, "Server did not negotiate TLS 1.3");
            preauth_guard.release();

            const auto request_deadline = std::chrono::steady_clock::now() + config.request_timeout;
            const auto short_grace = (std::min)(config.handshake_timeout, std::chrono::milliseconds(1000));
            const auto client_fp = remote_reader::detail::peer_certificate_sha256(ssl.get());
            const auto authorized_host = allowlist.lookup(client_fp);
            if (!authorized_host.has_value()) {
                notify_pre_reservation_rejection(403, "Client certificate not allowlisted", {});
                write_tls_message(ssl.get(), remote_reader::format_error_response(403, "Forbidden"));
                static_cast<void>(SSL_shutdown(ssl.get()));
                shutdown_socket_write(client_socket.get());
                drain_rejected_client(ssl.get(), bio_ctx, short_grace);
                return;
            }

            bio_ctx.deadline = request_deadline;
            TlsHttpStream stream(ssl.get());
            const auto raw_request = stream.read_message();
            require_condition(stream.empty(), "Unexpected trailing HTTP data");
            const auto response_bytes = dispatch_authorized_request(
                ssl.get(), stream, bio_ctx, client_socket.get(), client_fp,
                raw_request, *authorized_host, request_deadline);

            const auto min_write_deadline = std::chrono::steady_clock::now() + short_grace;
            bio_ctx.deadline = (std::max)(request_deadline, min_write_deadline);
            write_tls_message(ssl.get(), response_bytes);
            static_cast<void>(SSL_shutdown(ssl.get()));
            shutdown_socket_write(client_socket.get());
        } catch (...) {
            // Fail closed by tearing down the TLS session and TCP socket without leaking secrets.
            // Any exception type ends only this connection, never the proxy process.
        }
    }

    piv::Bytes dispatch_hello_request(SSL* ssl,
                                      TlsHttpStream& stream,
                                      BioContext& bio_ctx,
                                      NativeSocket client_fd,
                                      const remote_reader::Fingerprint& client_fp,
                                      View raw_request,
                                      std::string_view authorized_host,
                                      TimePoint deadline,
                                      ProtocolVersion hello_version) const
    {
        const bool is_tpm = (hello_version == ProtocolVersion::v6);
        const auto hello_req = is_tpm
            ? hello_protocol::parse_hello_tpm_challenge_request(raw_request, expected_host, false)
            : hello_protocol::parse_hello_challenge_request(raw_request, expected_host, false);
        if (!hello_req.valid) {
            notify_pre_reservation_rejection(400, "Malformed Windows Hello request", authorized_host,
                                             hello_version);
            return remote_reader::format_error_response(400, "Bad Request", hello_version);
        }
        const bool enabled = is_tpm
            ? (config.supports_windows_hello && config.supports_windows_hello_tpm)
            : config.supports_windows_hello;
        if (!enabled || !config.hello_handler) {
            notify_pre_reservation_rejection(
                426,
                is_tpm ? "Windows Hello TPM approval is not enabled" : "Windows Hello approval is not enabled",
                authorized_host,
                hello_version);
            return remote_reader::format_error_response(426, "Upgrade Required", hello_version);
        }
        if (!allowlist.allows_windows_hello(client_fp)) {
            notify_pre_reservation_rejection(remote_reader::http_status_profile_denied,
                                             "Client is not permitted to use Windows Hello",
                                             authorized_host, hello_version);
            return remote_reader::format_error_response(
                remote_reader::http_status_profile_denied, "Unprocessable Content", hello_version);
        }

        try {
            const auto initial_bound = operation::bind_challenge(hello_req.nonce, hello_req.operation_digest);
            bool reserved = false;
            HelloTransportContext ctx;
            ctx.request = hello_req;
            ctx.authorized_client_host = std::string(authorized_host);
            ctx.comparison_code = derive_comparison_code(ssl, initial_bound);
            ctx.deadline = deadline;
            ctx.check_disconnected = make_disconnect_probe(client_fd);
            const auto confirm_hello =
                [ssl, &bio_ctx, deadline, hello_version, &reserved](std::chrono::milliseconds remaining_ms) -> bool {
                    if (reserved) {
                        return false;
                    }
                    try {
                        bio_ctx.deadline = deadline;
                        write_tls_message(
                            ssl, remote_reader::format_processing_response(remaining_ms, hello_version));
                        reserved = true;
                        return true;
                    } catch (const std::exception&) {
                        return false;
                    }
                };
            ctx.on_reserved = confirm_hello;
            ctx.derive_exporter = [ssl](const piv::Challenge& bound_challenge) {
                return hello_protocol::detail::derive_hello_exporter_from_ssl(ssl, bound_challenge);
            };
            if (!is_tpm) {
                const auto confirm_enroll =
                    [this, ssl, &stream, &bio_ctx, deadline, &hello_req](
                        std::span<const std::uint8_t> reg_auth_data)
                    -> std::optional<hello_protocol::ParsedHelloRequest> {
                        try {
                            bio_ctx.deadline = deadline;
                            write_tls_message(
                                ssl,
                                hello_protocol::format_hello_stage_response(
                                    hello_protocol::HelloResponseStage::registered, reg_auth_data, false));
                            const auto confirm_raw = stream.read_message();
                            if (!stream.empty()) {
                                return std::nullopt;
                            }
                            auto confirm = hello_protocol::parse_hello_challenge_request(
                                confirm_raw, expected_host, true);
                            if (!confirm.valid
                                || confirm.purpose != hello_protocol::HelloPurpose::confirm
                                || confirm.enroll_account != hello_req.enroll_account
                                || confirm.nonce == hello_req.nonce) {
                                return std::nullopt;
                            }
                            return confirm;
                        } catch (...) {
                            return std::nullopt;
                        }
                    };
                ctx.exchange_enrollment_confirm = confirm_enroll;
            } else {
                const auto activate_enroll =
                    [this, ssl, &stream, &bio_ctx, deadline, &hello_req](
                        std::span<const std::uint8_t> offer_payload)
                    -> std::optional<hello_protocol::ParsedHelloRequest> {
                        try {
                            bio_ctx.deadline = deadline;
                            write_tls_message(
                                ssl,
                                hello_protocol::format_hello_tpm_stage_response(
                                    hello_protocol::HelloResponseStage::tpm_attested, offer_payload, false),
                                hello_protocol::max_hello_tpm_http_message_size);
                            stream.set_max_message_size(hello_protocol::max_hello_tpm_http_message_size);
                            const auto activate_raw = stream.read_message();
                            if (!stream.empty()) {
                                return std::nullopt;
                            }
                            auto activate = hello_protocol::parse_hello_tpm_challenge_request(
                                activate_raw, expected_host, true);
                            if (!activate.valid
                                || activate.purpose != hello_protocol::HelloPurpose::activate
                                || activate.enroll_account != hello_req.enroll_account
                                || activate.nonce == hello_req.nonce) {
                                return std::nullopt;
                            }
                            return activate;
                        } catch (...) {
                            return std::nullopt;
                        }
                    };
                ctx.exchange_tpm_activation = activate_enroll;
            }

            const auto response = config.hello_handler(ctx);
            if (response.http_status != 200) {
                return remote_reader::format_error_response(
                    response.http_status, response.reason, hello_version);
            }
            require_condition(reserved, "Missing reservation");
            return is_tpm
                ? hello_protocol::format_hello_tpm_stage_response(response.stage, response.payload, true)
                : hello_protocol::format_hello_stage_response(response.stage, response.payload, true);
        } catch (...) {
            return remote_reader::format_error_response(500, "Internal Server Error", hello_version);
        }
    }

    piv::Bytes dispatch_authorized_request(SSL* ssl,
                                           TlsHttpStream& stream,
                                           BioContext& bio_ctx,
                                           NativeSocket client_fd,
                                           const remote_reader::Fingerprint& client_fp,
                                           View raw_request,
                                           std::string_view authorized_host,
                                           TimePoint deadline) const
    {
        const auto parsed = remote_reader::parse_versioned_challenge_request(raw_request, expected_host);
        if (parsed.status == remote_reader::RequestParseStatus::upgrade_required
            && (parsed.version == ProtocolVersion::v5 || parsed.version == ProtocolVersion::v6)) {
            return dispatch_hello_request(
                ssl, stream, bio_ctx, client_fd, client_fp, raw_request, authorized_host, deadline,
                parsed.version);
        }
        if (parsed.status == remote_reader::RequestParseStatus::bad_request) {
            notify_pre_reservation_rejection(400, "Malformed challenge request", authorized_host);
            return remote_reader::format_error_response(400, "Bad Request");
        }
        if (parsed.status != remote_reader::RequestParseStatus::ok) {
            notify_pre_reservation_rejection(426, "Unsupported protocol version", authorized_host);
            return remote_reader::format_error_response(426, "Upgrade Required");
        }
        const auto protocol = parsed.version;
        if (config.require_operation
            && (protocol == ProtocolVersion::v2 || protocol == ProtocolVersion::v3)
            && !allowlist.allows_unstated_operation(client_fp)) {
            notify_pre_reservation_rejection(
                426, "Operation description required for this client", authorized_host, protocol);
            return remote_reader::format_error_response(426, "Upgrade Required", protocol);
        }
        if (protocol == ProtocolVersion::v4 && !config.supports_operation_binding) {
            notify_pre_reservation_rejection(426, "Display cannot show the operation", authorized_host, protocol);
            return remote_reader::format_error_response(426, "Upgrade Required", protocol);
        }
        const auto allowed = remote_reader::intersect_token_kinds(
            config.allowed_token_kinds, parsed.requested_token_kinds);
        if (allowed == 0) {
            notify_pre_reservation_rejection(remote_reader::http_status_profile_denied,
                                              "No permitted token profile", authorized_host, protocol);
            return profile_denied(protocol);
        }
        try {
            ApprovalRequest req;
            req.protocol = protocol;
            req.operation = parsed.operation;
            // Bind once, before the TLS comparison code and the signing callback see the challenge.
            req.challenge = protocol == ProtocolVersion::v4
                ? operation::bind_challenge(parsed.challenge, operation::digest(operation::encode(req.operation.value())))
                : parsed.challenge;
            req.allowed_token_kinds = allowed;
            req.authorized_client_host = std::string(authorized_host);
            req.comparison_code = derive_comparison_code(ssl, req.challenge);
            req.deadline = deadline;
            req.check_disconnected = make_disconnect_probe(client_fd);
            bool reserved = false;
            const auto confirm_reservation =
                [ssl, &bio_ctx, deadline, protocol, &reserved](std::chrono::milliseconds remaining_ms) -> bool {
                    if (reserved) {
                        return false;
                    }
                    try {
                        bio_ctx.deadline = deadline;
                        write_tls_message(ssl, remote_reader::format_processing_response(remaining_ms, protocol));
                        reserved = true;
                        return true;
                    } catch (const std::exception&) {
                        return false;
                    }
                };
            req.on_reserved = confirm_reservation;
            const auto response = handler(req);
            return build_proxy_response(req, response, reserved);
        } catch (...) {
            return remote_reader::format_error_response(500, "Internal Server Error", protocol);
        }
    }

    // Sleeps at most accept_poll_interval, in short slices, so stop() is not delayed.
    void pause_after_failed_accept() const
    {
        const auto until = std::chrono::steady_clock::now() + config.accept_poll_interval;
        while (running.load()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= until) {
                return;
            }
            std::this_thread::sleep_for((std::min)(
                until - now, std::chrono::steady_clock::duration(std::chrono::milliseconds(io_poll_slice_ms))));
        }
    }

    void accept_one_connection()
    {
        reap_finished_workers();
        PollFd pfd{};
        pfd.fd = listener->get();
        pfd.events = POLLIN;
        const int ready = poll_native_socket(
            &pfd, 1, static_cast<int>(config.accept_poll_interval.count()));
        if (ready <= 0) {
            return;
        }
        sockaddr_storage peer_addr{};
        SockLen peer_len = 0;
        SocketHandle accepted(accept_client_socket(listener->get(), peer_addr, peer_len));
        const auto fault = take_accept_fault();
        if (fault == detail::AcceptFault::invalid_socket) {
            accepted.reset();
        }
        if (accepted.get() == invalid_socket) {
            // A persistent accept error (EMFILE, ENFILE) keeps the listener readable;
            // pause instead of spinning until descriptors are freed.
            pause_after_failed_accept();
            return;
        }
        reap_finished_workers();
        if (workers.size() >= config.max_connections) {
            return;
        }
        if (fault == detail::AcceptFault::bad_peer_address) {
            peer_addr = sockaddr_storage{};
            peer_len = 0;
        }
        auto peer_key = try_peer_preauth_key(peer_addr, peer_len);
        if (!peer_key.has_value()) {
            return;
        }
        if (!try_acquire_preauth_slot(*peer_key)) {
            return;
        }
        // Move, not copy: nothing that can throw may run between taking the slot and guarding it.
        PreauthSlotGuard preauth_guard(*this, std::move(*peer_key));
        if (fault == detail::AcceptFault::throw_in_spawn) {
            throw std::runtime_error("Simulated worker launch failure");
        }
        auto slot = std::make_unique<WorkerSlot>();
        WorkerSlot* slot_ptr = slot.get();
        slot->thread = std::thread(
            [this, sock = std::move(accepted), guard = std::move(preauth_guard), slot_ptr]() mutable {
                handle_connection(std::move(sock), std::move(guard));
                slot_ptr->done.store(true);
            });
        workers.push_back(std::move(slot));
    }

    void run_accept_iteration()
    {
        try {
            accept_one_connection();
        } catch (...) {
            // Fail closed on accept, address formatting, or thread-launch errors without terminating the proxy.
        }
    }

    void accept_loop()
    {
        while (running.load()) {
            run_accept_iteration();
        }
        join_all_workers();
    }

    ServerConfig config;
    const remote_reader::ClientAllowlist& allowlist;
    ApprovalChallengeHandler handler;
    remote_reader::detail::SslCtxPtr server_ctx;
    OpenSslPtr<BIO_METHOD, BIO_meth_free> bio_method;
    std::unique_ptr<SocketHandle> listener;
    std::uint16_t bound_port{0};
    std::string expected_host;
    std::atomic<bool> running{false};
    std::thread accept_thread;
    std::vector<std::unique_ptr<WorkerSlot>> workers;

private:
    std::mutex preauth_mutex;
    std::unordered_map<std::string, std::size_t> preauth_counts;
};

RemoteReaderServer::RemoteReaderServer(ServerConfig config,
                                       const remote_reader::ClientAllowlist& allowlist,
                                       ChallengeHandler handler)
    : RemoteReaderServer(std::move(config), allowlist, with_approval,
                         wrap_legacy_handler(std::move(handler)))
{
}

RemoteReaderServer::RemoteReaderServer(ServerConfig config,
                                       const remote_reader::ClientAllowlist& allowlist,
                                       ApprovalTag,
                                       ApprovalChallengeHandler handler)
    : impl_(std::make_unique<Impl>(std::move(config), allowlist, std::move(handler)))
{
}

RemoteReaderServer::~RemoteReaderServer()
{
    stop();
}

std::uint16_t RemoteReaderServer::bound_port() const noexcept
{
    return impl_->bound_port;
}

const std::string& RemoteReaderServer::expected_host_header() const noexcept
{
    return impl_->expected_host;
}

bool RemoteReaderServer::is_running() const noexcept
{
    return impl_->running.load();
}

void RemoteReaderServer::start()
{
    if (impl_->running.exchange(true)) {
        return;
    }
    impl_->accept_thread = std::thread([this] { impl_->accept_loop(); });
}

void RemoteReaderServer::stop()
{
    impl_->running.store(false);
    if (impl_->accept_thread.joinable()) {
        impl_->accept_thread.join();
    }
}

namespace detail {

#ifdef PYLOROS_ENABLE_TEST_HOOKS
void arm_next_accept_fault_for_tests(AcceptFault fault) noexcept
{
    g_next_accept_fault.store(static_cast<int>(fault));
}

void set_before_slot_finish_hook_for_tests(std::function<void()> hook)
{
    std::scoped_lock lock(g_before_slot_finish_hook_mutex);
    g_before_slot_finish_hook = std::move(hook);
}
#endif

std::optional<std::string> peer_preauth_bucket_from_sockaddr(const void* addr, std::size_t addr_len)
{
    sockaddr_storage storage{};
    const auto copy_len = (std::min)(addr_len, sizeof(storage));
    std::copy_n(static_cast<const std::uint8_t*>(addr), copy_len,
                static_cast<std::uint8_t*>(static_cast<void*>(&storage)));
    return try_peer_preauth_key(storage, static_cast<SockLen>(copy_len));
}

} // namespace detail

} // namespace pyloros::remote_transport
