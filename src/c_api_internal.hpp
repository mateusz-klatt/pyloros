#pragma once

#include "pyloros/pyloros.h"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace pyloros::c_api::detail {

using TimePoint = std::chrono::steady_clock::time_point;
using ClockFn = std::function<TimePoint()>;

inline constexpr std::size_t default_max_workers = 64;
inline constexpr std::size_t max_handle_slots = 65536;
inline constexpr std::uint64_t max_handle_generation = (UINT64_C(1) << 45) - 1U;
inline constexpr std::uint32_t max_config_path_bytes = 4096;
inline constexpr std::uint32_t max_account_bytes = 256;
inline constexpr std::uint32_t min_attempt_timeout_ms = 100;
inline constexpr std::uint32_t max_attempt_timeout_ms = 60000;

struct AttemptTransportRequest {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    SSL_CTX* ssl_ctx{nullptr};
    token::Challenge challenge{};
    remote_reader::TokenKindMask requested_token_kinds{0};
};

class AttemptSink {
public:
    [[nodiscard]] virtual bool on_reservation(std::string server_dns,
                                              std::string comparison_code,
                                              std::chrono::milliseconds proxy_remaining) noexcept = 0;
    virtual void on_reservation_and_response(std::string server_dns,
                                             std::string comparison_code,
                                             std::chrono::milliseconds proxy_remaining,
                                             piv::Bytes raw_response,
                                             bool has_trailing_data) noexcept = 0;
    virtual void on_http_response(piv::Bytes raw_response, bool has_trailing_data) noexcept = 0;
    virtual void on_transport_error(pyloros_state_t terminal_state) noexcept = 0;
    [[nodiscard]] virtual bool is_cancelled_or_resolved() const noexcept = 0;
    [[nodiscard]] virtual TimePoint deadline() const noexcept = 0;
    [[nodiscard]] virtual TimePoint now() const noexcept = 0;
    [[nodiscard]] virtual remote_transport::detail::NativeSocket cancel_read_fd() const noexcept = 0;

protected:
    ~AttemptSink() = default;
};

using TransportRunner = std::function<void(const AttemptTransportRequest&, AttemptSink&)>;

enum class PipeFault {
    none,
    fail_pipe,
    fail_writer,
    fail_connect,
    fail_connect_timeout,
    fail_accept_timeout,
    fail_fcntl,
};

// Transport & validation helpers (src/c_api_transport.cpp)
void run_mtls_v3_transport(const AttemptTransportRequest& request, AttemptSink& sink) noexcept;
[[nodiscard]] bool pin_library_once() noexcept;
[[nodiscard]] bool pin_library_image(const void* address) noexcept;
[[nodiscard]] bool init_private_openssl_once() noexcept;
[[nodiscard]] bool is_private_openssl_initialized() noexcept;
void stop_private_openssl_thread() noexcept;
#ifndef _WIN32
[[nodiscard]] bool pin_dlopen_path(const char* path) noexcept;
#endif
[[nodiscard]] bool is_numeric_ip_literal(const std::string& host) noexcept;
[[nodiscard]] bool is_valid_prompt_dns(std::string_view dns) noexcept;
[[nodiscard]] bool is_valid_comparison_code(std::string_view code) noexcept;
[[nodiscard]] bool is_valid_utf8_no_nul(const std::uint8_t* data, std::uint32_t size) noexcept;

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
enum class PollFault {
    none,
    eintr_once,
    permanent_error,
};

using VerifyHookFn = std::function<void()>;
using ResolveFn = int (*)(const char* host, const char* service, const addrinfo* hints, addrinfo** result);

struct RuntimeOverrides {
    ClockFn clock;
    TransportRunner transport;
    VerifyHookFn on_verify_outside_lock;
    std::size_t max_workers{default_max_workers};
    std::size_t max_client_handles{max_handle_slots};
    std::size_t max_attempt_handles{max_handle_slots};
    std::uint64_t max_handle_gen{max_handle_generation};
    PipeFault pipe_fault{PipeFault::none};
    bool fail_thread_spawn{false};
    bool fail_socket_creation{false};
    bool fail_verify_exception{false};
    bool force_missing_key_index{false};
    PollFault poll_fault{PollFault::none};
};

// Test-only hooks (strictly omitted from the shipped libpyloros shared library)
void set_runtime_overrides_for_tests(RuntimeOverrides overrides);
void reset_runtime_overrides_for_tests();
[[nodiscard]] std::size_t active_worker_count_for_tests() noexcept;
[[nodiscard]] pyloros_rc_t open_test_client_for_tests(const remote_config::ClientConfig& config,
                                                      remote_reader::detail::SslCtxPtr ssl_ctx,
                                                      pyloros_client_t* out_client) noexcept;
void set_transport_faults_for_tests(bool fail_socket, PollFault poll_fault) noexcept;
// Replaces getaddrinfo. Pass nullptr to restore it.
void set_resolver_for_tests(ResolveFn resolver) noexcept;
void configure_pin_for_tests(bool fail_pin, const void* probe_address, bool reset_pinned) noexcept;
void configure_openssl_init_for_tests(bool fail_init, bool reset_initialized) noexcept;
#endif

} // namespace pyloros::c_api::detail
