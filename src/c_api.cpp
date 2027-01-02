#include "c_api_internal.hpp"

#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"
#include "remote_config_internal.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pyloros::c_api::detail {
namespace {

using remote_reader::TokenKindMask;
using remote_transport::detail::NativeSocket;
using remote_transport::detail::SockLen;
using remote_transport::detail::invalid_socket;

static_assert(sizeof(std::uintptr_t) == 8, "Handle encoding requires 64-bit uintptr_t");

struct IndexedKey {
    std::uint32_t original_index{0};
    token::EnrolledKey key;
};

struct BufferedResponse {
    piv::Bytes raw_response;
    bool has_trailing_data{false};
};

#ifdef _WIN32
struct ScopedSocket {
    NativeSocket fd{invalid_socket};

    explicit ScopedSocket(NativeSocket socket_fd) noexcept
        : fd(socket_fd)
    {
    }

    ~ScopedSocket() noexcept
    {
        if (fd != invalid_socket) {
            static_cast<void>(::closesocket(fd));
        }
    }

    ScopedSocket(const ScopedSocket&) = delete;
    ScopedSocket& operator=(const ScopedSocket&) = delete;
    ScopedSocket(ScopedSocket&&) = delete;
    ScopedSocket& operator=(ScopedSocket&&) = delete;
};

int configure_cancel_socket(NativeSocket fd) noexcept
{
    u_long mode = 1;
    return ::ioctlsocket(fd, FIONBIO, &mode);
}

int create_nonblocking_cloexec_pipe(NativeSocket fds[2], PipeFault fault) noexcept
{
    using remote_transport::detail::PollFd;
    using remote_transport::detail::poll_native_socket;

    ScopedSocket listener(
        fault == PipeFault::fail_pipe
            ? invalid_socket
            : ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    if (listener.fd == invalid_socket) {
        return -1;
    }

    DWORD exclusive = 1;
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_addr.sin_port = 0;
    SockLen addr_len = static_cast<SockLen>(sizeof(bind_addr));

    // Keep every Winsock call in its own sequenced statement (never combine side effects via '|')
    // and return before connect/accept on any listener or writer setup failure.
    int setup_err = static_cast<int>(
        ::setsockopt(listener.fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                     static_cast<const char*>(static_cast<const void*>(&exclusive)),
                     static_cast<SockLen>(sizeof(exclusive))) != 0);
    setup_err |= static_cast<int>(
        ::bind(listener.fd, static_cast<sockaddr*>(static_cast<void*>(&bind_addr)), addr_len) != 0);
    setup_err |= static_cast<int>(
        ::getsockname(listener.fd, static_cast<sockaddr*>(static_cast<void*>(&bind_addr)), &addr_len) != 0);
    setup_err |= static_cast<int>(::listen(listener.fd, 4) != 0);
    setup_err |= static_cast<int>(configure_cancel_socket(listener.fd) != 0);

    ScopedSocket writer(
        fault == PipeFault::fail_writer
            ? invalid_socket
            : ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    setup_err |= static_cast<int>(writer.fd == invalid_socket);
    setup_err |= static_cast<int>(configure_cancel_socket(writer.fd) != 0);
    if (setup_err != 0) {
        return -1;
    }

    // Both writer and listener are non-blocking so connect and accept waits stay bounded by WSAPoll.
    if (fault != PipeFault::fail_accept_timeout) {
        sockaddr_in connect_addr = bind_addr;
        if (fault == PipeFault::fail_connect) {
            connect_addr.sin_port = 0;
        }
        const int connect_rc =
            ::connect(writer.fd, static_cast<sockaddr*>(static_cast<void*>(&connect_addr)), addr_len);
        const int connect_wsa = ::WSAGetLastError();
        const int immediate_fail =
            static_cast<int>(connect_rc != 0) & static_cast<int>(connect_wsa != WSAEWOULDBLOCK);
        if (immediate_fail != 0) {
            return -1;
        }

        PollFd connect_pfd{writer.fd, POLLOUT, 0};
        const int connect_poll_rc = (fault == PipeFault::fail_connect_timeout)
            ? 0
            : poll_native_socket(&connect_pfd, 1, 1000);
        int so_error = 0;
        SockLen so_len = static_cast<SockLen>(sizeof(so_error));
        const int opt_rc = ::getsockopt(
            writer.fd, SOL_SOCKET, SO_ERROR,
            static_cast<char*>(static_cast<void*>(&so_error)), &so_len);
        const int connect_wait_err =
            static_cast<int>(connect_poll_rc <= 0)
            | static_cast<int>((connect_pfd.revents & POLLOUT) == 0)
            | static_cast<int>(opt_rc != 0)
            | static_cast<int>(so_error != 0);
        if (connect_wait_err != 0) {
            return -1;
        }
    }

    PollFd accept_pfd{listener.fd, POLLRDNORM, 0};
    const int accept_timeout_ms = (fault == PipeFault::fail_accept_timeout) ? 50 : 1000;
    const int poll_rc = poll_native_socket(&accept_pfd, 1, accept_timeout_ms);
    if ((static_cast<int>(poll_rc <= 0) | static_cast<int>((accept_pfd.revents & POLLRDNORM) == 0)) != 0) {
        return -1;
    }

    sockaddr_in peer_addr{};
    SockLen peer_len = static_cast<SockLen>(sizeof(peer_addr));
    ScopedSocket reader(
        ::accept(listener.fd, static_cast<sockaddr*>(static_cast<void*>(&peer_addr)), &peer_len));
    sockaddr_in writer_addr{};
    SockLen writer_len = static_cast<SockLen>(sizeof(writer_addr));

    // Read writer's bound endpoint before comparing against the accepted peer, and explicitly
    // clear HANDLE_FLAG_INHERIT on the accepted reader socket so child processes cannot inherit it.
    int peer_err = static_cast<int>(reader.fd == invalid_socket);
    peer_err |= static_cast<int>(
        ::getsockname(writer.fd, static_cast<sockaddr*>(static_cast<void*>(&writer_addr)), &writer_len) != 0);
    peer_err |= static_cast<int>(peer_addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK));
    peer_err |= static_cast<int>(peer_addr.sin_port != writer_addr.sin_port);

    const NativeSocket cfg_reader = (fault == PipeFault::fail_fcntl) ? invalid_socket : reader.fd;
    peer_err |= static_cast<int>(
        ::SetHandleInformation(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(cfg_reader)),
                               HANDLE_FLAG_INHERIT, 0) == 0);
    peer_err |= static_cast<int>(configure_cancel_socket(cfg_reader) != 0);
    if (peer_err != 0) {
        return -1;
    }

    fds[0] = std::exchange(reader.fd, invalid_socket);
    fds[1] = std::exchange(writer.fd, invalid_socket);
    return 0;
}

bool is_absolute_config_path(std::string_view path_view) noexcept
{
    return remote_config::detail::is_windows_drive_absolute_path(path_view);
}

std::filesystem::path utf8_to_config_path(std::string_view path_view)
{
    const int wide_len = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, path_view.data(), static_cast<int>(path_view.size()), nullptr, 0);
    remote_transport::detail::require_condition(wide_len > 0, "Invalid UTF-8 configuration path");
    std::wstring wide(static_cast<std::size_t>(wide_len), L'\0');
    remote_transport::detail::require_condition(
        ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_view.data(),
                              static_cast<int>(path_view.size()), wide.data(), wide_len)
            == wide_len,
        "Invalid UTF-8 configuration path");
    return std::filesystem::path(std::move(wide));
}
#else
#if !defined(__linux__)
int configure_pipe_fd(int fd) noexcept
{
    const int fd_flags = ::fcntl(fd, F_GETFD, 0);
    const int fl_flags = ::fcntl(fd, F_GETFL, 0);
    const int set_fd = ::fcntl(fd, F_SETFD, (fd_flags < 0 ? 0 : fd_flags) | FD_CLOEXEC);
    const int set_fl = ::fcntl(fd, F_SETFL, (fl_flags < 0 ? 0 : fl_flags) | O_NONBLOCK);
    return static_cast<int>(fd_flags < 0) | static_cast<int>(fl_flags < 0)
        | static_cast<int>(set_fd != 0) | static_cast<int>(set_fl != 0);
}
#endif

int create_nonblocking_cloexec_pipe(NativeSocket fds[2], PipeFault fault) noexcept
{
#if defined(__linux__)
    return fault != PipeFault::none ? -1 : ::pipe2(fds, O_NONBLOCK | O_CLOEXEC);
#else
    const int pipe_rc = fault == PipeFault::fail_pipe ? -1 : ::pipe(fds);
    if (pipe_rc != 0) {
        return -1;
    }
    const int cfg_fd0 = fault == PipeFault::fail_fcntl ? -1 : fds[0];
    if ((configure_pipe_fd(cfg_fd0) | configure_pipe_fd(fds[1])) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return -1;
    }
    return 0;
#endif
}

bool is_absolute_config_path(std::string_view path_view) noexcept
{
    return path_view.front() == '/';
}

std::filesystem::path utf8_to_config_path(std::string_view path_view)
{
    return std::filesystem::path(path_view);
}
#endif

class CancelPipe {
public:
    CancelPipe() noexcept = default;
    ~CancelPipe()
    {
        close_all();
    }

    CancelPipe(const CancelPipe&) = delete;
    CancelPipe& operator=(const CancelPipe&) = delete;
    CancelPipe(CancelPipe&&) = delete;
    CancelPipe& operator=(CancelPipe&&) = delete;

    [[nodiscard]] bool open(PipeFault fault) noexcept
    {
        NativeSocket fds[2]{invalid_socket, invalid_socket};
        const int rc = create_nonblocking_cloexec_pipe(fds, fault);
        if (rc != 0) {
            return false;
        }
        read_fd_ = fds[0];
        write_fd_ = fds[1];
        return true;
    }

    void signal() noexcept
    {
        constexpr char wake = 'x';
#ifdef _WIN32
        static_cast<void>(::send(write_fd_, &wake, 1, 0));
#else
        const ssize_t written = ::write(write_fd_, &wake, 1);
        static_cast<void>(written);
#endif
    }

    [[nodiscard]] NativeSocket read_fd() const noexcept
    {
        return read_fd_;
    }

private:
    void close_all() noexcept
    {
        if (read_fd_ != invalid_socket) {
#ifdef _WIN32
            static_cast<void>(::closesocket(read_fd_));
#else
            ::close(read_fd_);
#endif
            read_fd_ = invalid_socket;
        }
        if (write_fd_ != invalid_socket) {
#ifdef _WIN32
            static_cast<void>(::closesocket(write_fd_));
#else
            ::close(write_fd_);
#endif
            write_fd_ = invalid_socket;
        }
    }

    NativeSocket read_fd_{invalid_socket};
    NativeSocket write_fd_{invalid_socket};
};

class OpaqueHandleTable {
public:
    explicit OpaqueHandleTable(std::uint64_t type_tag) noexcept
        : type_tag_(type_tag)
    {
    }

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    void configure_for_tests(std::size_t max_slots, std::uint64_t max_generation)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        slots_.clear();
        free_slots_.clear();
        max_slots_ = max_slots;
        max_generation_ = max_generation;
    }
#endif

    [[nodiscard]] std::uintptr_t insert(std::shared_ptr<void> object)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::size_t idx = 0;
        if (!free_slots_.empty()) {
            idx = free_slots_.back();
            free_slots_.pop_back();
            slots_[idx].active = true;
            slots_[idx].object = std::move(object);
        } else {
            if (slots_.size() >= max_slots_) {
                return 0;
            }
            // Reserve free_slots_ upfront so noexcept take() can never throw std::bad_alloc.
            free_slots_.reserve(slots_.size() + 1U);
            idx = slots_.size();
            slots_.push_back(Slot{1U, true, std::move(object)});
        }
        return encode(slots_[idx].generation, idx);
    }

    [[nodiscard]] std::shared_ptr<void> lookup(std::uintptr_t handle) const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto idx = decode_valid_index_locked(handle);
        if (!idx.has_value()) {
            return {};
        }
        return slots_[*idx].object;
    }

    [[nodiscard]] std::shared_ptr<void> take(std::uintptr_t handle) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto idx = decode_valid_index_locked(handle);
        if (!idx.has_value()) {
            return {};
        }
        auto& slot = slots_[*idx];
        slot.active = false;
        auto removed = std::move(slot.object);
        if (slot.generation < max_generation_) {
            ++slot.generation;
            free_slots_.push_back(*idx);
        }
        return removed;
    }

private:
    struct Slot {
        std::uint64_t generation{1};
        bool active{false};
        std::shared_ptr<void> object;
    };

    // Keep bit 63 always zero so all handles are strictly positive (<= INT64_MAX) in jlong/nint bindings.
    static constexpr unsigned tag_shift = 61;
    static constexpr unsigned gen_shift = 16;
    static constexpr std::uint64_t index_mask = 0xFFFFU;
    static constexpr std::uint64_t gen_mask = (UINT64_C(1) << 45) - 1U;

    [[nodiscard]] std::uintptr_t encode(std::uint64_t generation, std::size_t idx) const noexcept
    {
        const std::uint64_t raw =
            (type_tag_ << tag_shift) | ((generation & gen_mask) << gen_shift) | (idx & index_mask);
        return static_cast<std::uintptr_t>(raw);
    }

    [[nodiscard]] std::optional<std::size_t> decode_valid_index_locked(std::uintptr_t handle) const noexcept
    {
        const auto raw = static_cast<std::uint64_t>(handle);
        const std::uint64_t tag = raw >> tag_shift;
        if (tag != type_tag_) {
            return std::nullopt;
        }
        const auto idx = static_cast<std::size_t>(raw & index_mask);
        const std::uint64_t gen = (raw >> gen_shift) & gen_mask;
        if (idx >= slots_.size()) {
            return std::nullopt;
        }
        const auto& slot = slots_[idx];
        if (!slot.active || slot.generation != gen) {
            return std::nullopt;
        }
        return idx;
    }

    std::uint64_t type_tag_;
    mutable std::mutex mutex_;
    std::vector<Slot> slots_;
    std::vector<std::size_t> free_slots_;
    std::size_t max_slots_{max_handle_slots};
    std::uint64_t max_generation_{max_handle_generation};
};

class ClientState {
public:
    ClientState(remote_config::ClientConfig config, remote_reader::detail::SslCtxPtr ssl_ctx)
        : config_(std::move(config)),
          ssl_ctx_(std::move(ssl_ctx))
    {
    }

    [[nodiscard]] const remote_config::ClientConfig& config() const noexcept
    {
        return config_;
    }

    [[nodiscard]] SSL_CTX* ssl_ctx() const noexcept
    {
        return ssl_ctx_.get();
    }

    template<typename PoolAdmit>
    [[nodiscard]] pyloros_rc_t admit_attempt(PoolAdmit&& pool_admit) noexcept
    {
        std::lock_guard<std::mutex> lock(drain_mutex_);
        if (closed_) {
            return PYLOROS_E_CLOSED;
        }
        const auto rc = pool_admit();
        if (rc != PYLOROS_OK) {
            return rc;
        }
        ++in_flight_attempts_;
        return PYLOROS_OK;
    }

    void release_attempt() noexcept
    {
        {
            std::lock_guard<std::mutex> lock(drain_mutex_);
            --in_flight_attempts_;
        }
        drain_cv_.notify_all();
    }

    [[nodiscard]] pyloros_rc_t close_and_drain(std::uint32_t max_wait_ms) noexcept
    {
        std::unique_lock<std::mutex> lock(drain_mutex_);
        closed_ = true;
        if (in_flight_attempts_ == 0U) {
            return PYLOROS_OK;
        }
        if (max_wait_ms == 0U) {
            return PYLOROS_E_DRAIN_TIMEOUT;
        }
        const bool drained = drain_cv_.wait_for(
            lock, std::chrono::milliseconds(max_wait_ms),
            [&] { return in_flight_attempts_ == 0U; });
        return drained ? PYLOROS_OK : PYLOROS_E_DRAIN_TIMEOUT;
    }

private:
    remote_config::ClientConfig config_;
    remote_reader::detail::SslCtxPtr ssl_ctx_{nullptr, SSL_CTX_free};

    mutable std::mutex drain_mutex_;
    std::condition_variable drain_cv_;
    bool closed_{false};
    std::size_t in_flight_attempts_{0};
};

class RuntimeState {
public:
    RuntimeState() noexcept = default;

    OpaqueHandleTable clients{1U};
    OpaqueHandleTable attempts{2U};

    [[nodiscard]] std::uint64_t next_prompt_id() noexcept
    {
        return next_prompt_id_.fetch_add(1U);
    }

    [[nodiscard]] pyloros_rc_t admit_worker(const std::shared_ptr<ClientState>& client) noexcept
    {
        return client->admit_attempt([this]() noexcept {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            if (active_workers_ >= max_workers_) {
                return PYLOROS_E_CAPACITY;
            }
            ++active_workers_;
            return PYLOROS_OK;
        });
    }

    void release_worker(const std::shared_ptr<ClientState>& client) noexcept
    {
        // Decrement global worker slot BEFORE notifying client drain so close_and_drain() returning OK
        // establishes happens-before with active_workers_ being freed (lock order: never nested here).
        {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            --active_workers_;
        }
        client->release_attempt();
    }

    [[nodiscard]] TransportRunner transport_runner() const
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        std::lock_guard<std::mutex> lock(pool_mutex_);
        return transport_ ? transport_ : TransportRunner{run_mtls_v3_transport};
#else
        return TransportRunner{run_mtls_v3_transport};
#endif
    }

    [[nodiscard]] ClockFn clock_snapshot() const
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        std::lock_guard<std::mutex> lock(pool_mutex_);
        return clock_;
#else
        return {};
#endif
    }

    [[nodiscard]] PipeFault pipe_fault() const noexcept
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        std::lock_guard<std::mutex> lock(pool_mutex_);
        return pipe_fault_;
#else
        return PipeFault::none;
#endif
    }

    void maybe_throw_thread_spawn_fault() const
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        bool trigger = false;
        {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            trigger = fail_thread_spawn_;
        }
        if (trigger) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                    "Injected worker thread creation failure");
        }
#endif
    }

    void maybe_throw_verify_fault() const
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        bool trigger = false;
        {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            trigger = fail_verify_exception_;
        }
        if (trigger) {
            throw 42;
        }
#endif
    }

    void invoke_verify_hook_outside_lock() const
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        VerifyHookFn hook;
        {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            hook = on_verify_outside_lock_;
        }
        if (hook) {
            hook();
        }
#endif
    }

    [[nodiscard]] bool should_drop_matched_key_index() const noexcept
    {
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
        std::lock_guard<std::mutex> lock(pool_mutex_);
        return force_missing_key_index_;
#else
        return false;
#endif
    }

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    void apply_overrides_for_tests(RuntimeOverrides overrides)
    {
        {
            std::lock_guard<std::mutex> lock(pool_mutex_);
            clock_ = std::move(overrides.clock);
            transport_ = std::move(overrides.transport);
            on_verify_outside_lock_ = std::move(overrides.on_verify_outside_lock);
            max_workers_ = overrides.max_workers;
            pipe_fault_ = overrides.pipe_fault;
            fail_thread_spawn_ = overrides.fail_thread_spawn;
            fail_verify_exception_ = overrides.fail_verify_exception;
            force_missing_key_index_ = overrides.force_missing_key_index;
        }
        set_transport_faults_for_tests(overrides.fail_socket_creation, overrides.poll_fault);
        clients.configure_for_tests(overrides.max_client_handles, overrides.max_handle_gen);
        attempts.configure_for_tests(overrides.max_attempt_handles, overrides.max_handle_gen);
    }

    [[nodiscard]] std::size_t active_worker_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(pool_mutex_);
        return active_workers_;
    }
#endif

private:
    mutable std::mutex pool_mutex_;
    std::size_t active_workers_{0};
    std::size_t max_workers_{default_max_workers};
    std::atomic<std::uint64_t> next_prompt_id_{1};

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    PipeFault pipe_fault_{PipeFault::none};
    bool fail_thread_spawn_{false};
    bool fail_verify_exception_{false};
    bool force_missing_key_index_{false};
    ClockFn clock_;
    TransportRunner transport_;
    VerifyHookFn on_verify_outside_lock_;
#endif
};

static_assert(std::is_nothrow_default_constructible_v<RuntimeState>,
              "RuntimeState must be nothrow default-constructible for noexcept immortal storage");

// Immortal in-place storage: never allocates on the heap (truly noexcept, cannot std::terminate on OOM)
// and is intentionally never destroyed so detached workers cannot touch a destroyed mutex during teardown.
RuntimeState& runtime() noexcept
{
    alignas(RuntimeState) static std::array<std::byte, sizeof(RuntimeState)> storage{};
    static RuntimeState* const state =
        std::construct_at(static_cast<RuntimeState*>(static_cast<void*>(storage.data())));
    return *state;
}

bool is_terminal_state(pyloros_state_t state) noexcept
{
    return state != PYLOROS_PENDING && state != PYLOROS_PROMPT;
}

std::optional<token::Kind> profile_bit_to_kind(std::uint32_t profile) noexcept
{
    switch (profile) {
    case PYLOROS_PROFILE_PIV_P256:
        return token::Kind::piv_p256;
    case PYLOROS_PROFILE_MASTERCARD_CDA:
        return token::Kind::emv_mastercard_cda;
    case PYLOROS_PROFILE_VISA_FDDA:
        return token::Kind::emv_visa_fdda;
    default:
        return std::nullopt;
    }
}

bool verify_single_key(const token::EnrolledKey& key,
                       const token::Challenge& challenge,
                       const token::Proof& proof) noexcept
{
    if (key.kind != proof.kind) {
        return false;
    }
    try {
        token::verify_proof(key, challenge, proof);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

int extract_http_status(const piv::Bytes& raw_response) noexcept
{
    const std::string_view text(
        static_cast<const char*>(static_cast<const void*>(raw_response.data())), raw_response.size());
    const auto line_end = text.find("\r\n");
    if (line_end == std::string_view::npos) {
        return -1;
    }
    try {
        return remote_reader::detail::parse_http_status_code(text.substr(0, line_end));
    } catch (const std::exception&) {
        return -1;
    }
}

pyloros_state_t map_error_response_state(const remote_reader::ParsedErrorResponse& parsed,
                                         bool saw_reservation) noexcept
{
    if (parsed.status_code == 403) {
        return saw_reservation ? PYLOROS_REJECTED : PYLOROS_HOST_DENIED;
    }
    if (parsed.status_code == 422) {
        return remote_reader::is_v3_profile_denied_response(parsed)
            ? PYLOROS_PROFILE_DENIED
            : PYLOROS_REMOTE_ERROR;
    }
    if (parsed.status_code == 409) {
        return PYLOROS_BUSY;
    }
    if (parsed.status_code == 426) {
        return PYLOROS_PROTOCOL_MISMATCH;
    }
    if (parsed.status_code == 502) {
        return PYLOROS_SIGNING_FAILED;
    }
    if (parsed.status_code == 503) {
        return PYLOROS_UNAVAILABLE;
    }
    if (parsed.status_code == 504) {
        return PYLOROS_TIMEOUT;
    }
    return PYLOROS_REMOTE_ERROR;
}

struct ProofEvaluation {
    pyloros_state_t state{PYLOROS_INTERNAL_ERROR};
    std::uint32_t key_index{PYLOROS_NO_KEY};
    std::uint32_t profile{0};
};

// Perform proof parsing, profile enforcement, and single-pass cryptographic verification
// strictly WITHOUT holding AttemptState::mutex_ so concurrent poll/cancel/release never block.
ProofEvaluation evaluate_proof_offline(const piv::Bytes& raw_response,
                                       bool has_trailing_data,
                                       TokenKindMask effective_profiles,
                                       const std::vector<IndexedKey>& eligible_keys,
                                       const token::Challenge& challenge) noexcept
{
    if (has_trailing_data) {
        return ProofEvaluation{PYLOROS_PROTOCOL_ERROR, PYLOROS_NO_KEY, 0U};
    }
    token::Proof proof;
    try {
        proof = remote_reader::parse_proof_response_v3(raw_response);
    } catch (const std::exception&) {
        return ProofEvaluation{PYLOROS_PROTOCOL_ERROR, PYLOROS_NO_KEY, 0U};
    }
    const auto proof_bit = remote_reader::token_kind_bit(proof.kind);
    if ((proof_bit & effective_profiles) == 0U) {
        return ProofEvaluation{PYLOROS_PROFILE_DENIED, PYLOROS_NO_KEY, 0U};
    }
    try {
        runtime().invoke_verify_hook_outside_lock();
        runtime().maybe_throw_verify_fault();
        std::uint32_t matched_index = PYLOROS_NO_KEY;
        for (const auto& entry : eligible_keys) {
            if (matched_index == PYLOROS_NO_KEY
                && verify_single_key(entry.key, challenge, proof)) {
                matched_index = entry.original_index;
            }
        }
        if (matched_index == PYLOROS_NO_KEY) {
            return ProofEvaluation{PYLOROS_NOT_VERIFIED, PYLOROS_NO_KEY, 0U};
        }
        if (runtime().should_drop_matched_key_index()) {
            matched_index = PYLOROS_NO_KEY;
        }
        return ProofEvaluation{PYLOROS_VERIFIED, matched_index, proof_bit};
    } catch (...) {
        return ProofEvaluation{PYLOROS_INTERNAL_ERROR, PYLOROS_NO_KEY, 0U};
    }
}

bool has_single_public_key_pem_block(std::string_view pem) noexcept
{
    constexpr std::string_view begin_marker = "-----BEGIN PUBLIC KEY-----";
    constexpr std::string_view end_marker = "-----END PUBLIC KEY-----";
    constexpr std::string_view whitespace = " \t\r\n";
    const auto first = pem.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        return false;
    }
    const auto last = pem.find_last_not_of(whitespace);
    const auto trimmed = pem.substr(first, last - first + 1U);
    if (!trimmed.starts_with(begin_marker) || !trimmed.ends_with(end_marker)) {
        return false;
    }
    const auto end_pos = trimmed.find(end_marker);
    return end_pos == trimmed.size() - end_marker.size()
           && trimmed.find(begin_marker, begin_marker.size()) == std::string_view::npos;
}

class AttemptState final : public AttemptSink {
public:
    AttemptState(std::shared_ptr<ClientState> client,
                 std::string target_account,
                 std::vector<IndexedKey> eligible_keys,
                 std::vector<token::EnrolledKey> enrolled_keys,
                 TokenKindMask effective_profiles,
                 token::Challenge challenge,
                 std::chrono::milliseconds budget,
                 ClockFn clock_fn)
        : client_(std::move(client)),
          expected_server_dns_(client_->config().server_dns_name),
          eligible_keys_(std::move(eligible_keys)),
          effective_profiles_(effective_profiles),
          clock_fn_(std::move(clock_fn)),
          deadline_(current_time() + budget),
          pending_attempt_(expected_server_dns_,
                           std::move(target_account),
                           std::move(enrolled_keys),
                           challenge,
                           budget,
                           [this] { return current_time(); })
    {
    }

    [[nodiscard]] bool init_cancel_pipe(PipeFault fault) noexcept
    {
        return cancel_pipe_.open(fault);
    }

    void fill_transport_request(AttemptTransportRequest& out) const
    {
        out.connect_host = client_->config().connect_host;
        out.port = client_->config().port;
        out.server_dns_name = client_->config().server_dns_name;
        out.host_header = client_->config().host_header;
        out.ssl_ctx = client_->ssl_ctx();
        out.challenge = pending_attempt_.challenge();
        out.requested_token_kinds = effective_profiles_;
    }

    [[nodiscard]] std::shared_ptr<ClientState> client() const noexcept
    {
        return client_;
    }

    bool on_reservation(std::string server_dns,
                        std::string comparison_code,
                        std::chrono::milliseconds proxy_remaining) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return apply_reservation_locked(std::move(server_dns), std::move(comparison_code), proxy_remaining);
    }

    void on_reservation_and_response(std::string server_dns,
                                     std::string comparison_code,
                                     std::chrono::milliseconds proxy_remaining,
                                     piv::Bytes raw_response,
                                     bool has_trailing_data) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!apply_reservation_locked(std::move(server_dns), std::move(comparison_code), proxy_remaining)) {
            return;
        }
        const int status = extract_http_status(raw_response);
        if (status == 200) {
            early_response_ = true;
            buffered_response_ = BufferedResponse{std::move(raw_response), has_trailing_data};
            return;
        }
        if (status < 400 || status > 599 || has_trailing_data) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return;
        }
        handle_error_response_locked(raw_response);
    }

    void on_http_response(piv::Bytes raw_response, bool has_trailing_data) noexcept override
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            check_expiry_locked();
            if (is_terminal_state(state_)) {
                return;
            }
            const int status = extract_http_status(raw_response);
            if (status == 200) {
                if (!saw_reservation_ || buffered_response_.has_value()) {
                    finish_locked(PYLOROS_PROTOCOL_ERROR);
                    return;
                }
                if (!prompt_acknowledged_) {
                    early_response_ = true;
                    buffered_response_ = BufferedResponse{std::move(raw_response), has_trailing_data};
                    return;
                }
            } else if (status < 400 || status > 599 || has_trailing_data) {
                finish_locked(PYLOROS_PROTOCOL_ERROR);
                return;
            } else {
                handle_error_response_locked(raw_response);
                return;
            }
        }
        const auto eval = evaluate_proof_offline(
            raw_response, has_trailing_data, effective_profiles_, eligible_keys_,
            pending_attempt_.challenge());
        commit_proof_evaluation(eval);
    }

    void on_transport_error(pyloros_state_t terminal_state) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return;
        }
        finish_locked(terminal_state);
    }

    bool is_cancelled_or_resolved() const noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return is_terminal_state(state_) || current_time() >= deadline_;
    }

    TimePoint deadline() const noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return deadline_;
    }

    TimePoint now() const noexcept override
    {
        return current_time();
    }

    NativeSocket cancel_read_fd() const noexcept override
    {
        return cancel_pipe_.read_fd();
    }

    void poll(pyloros_result_v1& out_result) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        out_result.state = state_;
        if (state_ == PYLOROS_VERIFIED) {
            out_result.key_index = matched_key_index_;
            out_result.profile = matched_profile_;
            out_result.flags = result_flags_;
        } else {
            out_result.key_index = PYLOROS_NO_KEY;
            out_result.profile = 0U;
            out_result.flags = 0U;
        }
        out_result.reserved = 0U;
    }

    [[nodiscard]] pyloros_rc_t get_prompt(pyloros_prompt_v1& out_prompt) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return PYLOROS_E_RESOLVED;
        }
        if (state_ != PYLOROS_PROMPT) {
            return PYLOROS_E_NO_PROMPT;
        }
        prompt_fetched_ = true;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            (std::max)(TimePoint::duration::zero(), deadline_ - current_time()));
        out_prompt.remaining_ms = static_cast<std::uint32_t>(remaining.count());
        out_prompt.prompt_id = prompt_id_;
        out_prompt.host_size = static_cast<std::uint32_t>(prompt_server_dns_.size());
        out_prompt.code_size = static_cast<std::uint32_t>(prompt_code_.size());
        std::memset(out_prompt.server_dns, 0, sizeof(out_prompt.server_dns));
        std::memset(out_prompt.comparison_code, 0, sizeof(out_prompt.comparison_code));
        std::memcpy(out_prompt.server_dns, prompt_server_dns_.data(), prompt_server_dns_.size());
        std::memcpy(out_prompt.comparison_code, prompt_code_.data(), prompt_code_.size());
        out_prompt.reserved = 0U;
        return PYLOROS_OK;
    }

    [[nodiscard]] pyloros_rc_t ack_prompt(std::uint64_t prompt_id) noexcept
    {
        std::optional<BufferedResponse> saved;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            check_expiry_locked();
            if (is_terminal_state(state_)) {
                return PYLOROS_E_RESOLVED;
            }
            if (state_ != PYLOROS_PROMPT || !prompt_fetched_) {
                return PYLOROS_E_NO_PROMPT;
            }
            if (prompt_id == 0U || prompt_id != prompt_id_) {
                return PYLOROS_E_PROMPT_ID;
            }
            prompt_acknowledged_ = true;
            state_ = PYLOROS_PENDING;
            if (buffered_response_.has_value()) {
                saved = std::move(*buffered_response_);
                buffered_response_.reset();
            }
        }
        if (saved.has_value()) {
            const auto eval = evaluate_proof_offline(
                saved->raw_response, saved->has_trailing_data, effective_profiles_, eligible_keys_,
                pending_attempt_.challenge());
            commit_proof_evaluation(eval);
        }
        return PYLOROS_OK;
    }

    [[nodiscard]] pyloros_rc_t cancel() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return PYLOROS_E_RESOLVED;
        }
        finish_locked(PYLOROS_CANCELLED);
        return PYLOROS_OK;
    }

    void cancel_on_release() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!is_terminal_state(state_)) {
            finish_locked(PYLOROS_CANCELLED);
        }
    }

private:
    [[nodiscard]] TimePoint current_time() const noexcept
    {
        return clock_fn_ ? clock_fn_() : std::chrono::steady_clock::now();
    }

    void check_expiry_locked() noexcept
    {
        if (!is_terminal_state(state_) && current_time() >= deadline_) {
            finish_locked(state_ == PYLOROS_PROMPT ? PYLOROS_PROMPT_NOT_SHOWN : PYLOROS_TIMEOUT);
        }
    }

    void finish_locked(pyloros_state_t terminal) noexcept
    {
        state_ = terminal;
        matched_key_index_ = PYLOROS_NO_KEY;
        matched_profile_ = 0U;
        result_flags_ = 0U;
        buffered_response_.reset();
        pending_attempt_.abort();
        cancel_pipe_.signal();
    }

    bool apply_reservation_locked(std::string server_dns,
                                  std::string comparison_code,
                                  std::chrono::milliseconds proxy_remaining) noexcept
    {
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return false;
        }
        if (saw_reservation_ || !is_valid_prompt_dns(server_dns) || !is_valid_comparison_code(comparison_code)) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return false;
        }
        saw_reservation_ = true;
        const auto shortened = current_time() + proxy_remaining;
        deadline_ = (std::min)(deadline_, shortened);
        prompt_server_dns_ = std::move(server_dns);
        prompt_code_ = std::move(comparison_code);
        prompt_id_ = runtime().next_prompt_id();
        state_ = PYLOROS_PROMPT;
        return true;
    }

    void handle_error_response_locked(const piv::Bytes& raw_response) noexcept
    {
        try {
            const auto parsed = remote_reader::parse_error_response(raw_response);
            finish_locked(map_error_response_state(parsed, saw_reservation_));
        } catch (const std::exception&) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
        }
    }

    void commit_proof_evaluation(const ProofEvaluation& eval) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return;
        }
        if (eval.state != PYLOROS_VERIFIED) {
            finish_locked(eval.state);
            return;
        }
        if (eval.key_index == PYLOROS_NO_KEY) {
            finish_locked(PYLOROS_INTERNAL_ERROR);
            return;
        }
        pending_attempt_.abort();
        state_ = PYLOROS_VERIFIED;
        matched_key_index_ = eval.key_index;
        matched_profile_ = eval.profile;
        result_flags_ = early_response_ ? PYLOROS_RESULT_RESPONSE_BEFORE_ACK : 0U;
        buffered_response_.reset();
        cancel_pipe_.signal();
    }

    std::shared_ptr<ClientState> client_;
    std::string expected_server_dns_;
    std::vector<IndexedKey> eligible_keys_;
    TokenKindMask effective_profiles_;
    ClockFn clock_fn_;

    mutable std::mutex mutex_;
    TimePoint deadline_;
    // Used here solely as the challenge carrier (abort() marks it consumed_, without wiping the challenge);
    // single-use proof consumption and deadline enforcement are owned exclusively by commit_proof_evaluation().
    remote_reader::PendingAttempt pending_attempt_;
    CancelPipe cancel_pipe_;

    pyloros_state_t state_{PYLOROS_PENDING};
    bool saw_reservation_{false};
    bool prompt_fetched_{false};
    bool prompt_acknowledged_{false};
    bool early_response_{false};
    std::uint64_t prompt_id_{0};
    std::string prompt_server_dns_;
    std::string prompt_code_;
    std::optional<BufferedResponse> buffered_response_;

    std::uint32_t matched_key_index_{PYLOROS_NO_KEY};
    std::uint32_t matched_profile_{0};
    std::uint32_t result_flags_{0};
};

class WorkerSlotGuard {
public:
    explicit WorkerSlotGuard(std::shared_ptr<ClientState> client) noexcept
        : client_(std::move(client))
    {
    }

    ~WorkerSlotGuard()
    {
        if (armed_) {
            runtime().release_worker(client_);
        }
    }

    WorkerSlotGuard(const WorkerSlotGuard&) = delete;
    WorkerSlotGuard& operator=(const WorkerSlotGuard&) = delete;
    WorkerSlotGuard(WorkerSlotGuard&&) = delete;
    WorkerSlotGuard& operator=(WorkerSlotGuard&&) = delete;

    void disarm() noexcept
    {
        armed_ = false;
    }

private:
    std::shared_ptr<ClientState> client_;
    bool armed_{true};
};

class AttemptHandleGuard {
public:
    explicit AttemptHandleGuard(pyloros_attempt_t handle) noexcept
        : handle_(handle)
    {
    }

    ~AttemptHandleGuard()
    {
        if (handle_ != 0U) {
            static_cast<void>(runtime().attempts.take(handle_));
        }
    }

    AttemptHandleGuard(const AttemptHandleGuard&) = delete;
    AttemptHandleGuard& operator=(const AttemptHandleGuard&) = delete;
    AttemptHandleGuard(AttemptHandleGuard&&) = delete;
    AttemptHandleGuard& operator=(AttemptHandleGuard&&) = delete;

    void disarm() noexcept
    {
        handle_ = 0U;
    }

private:
    pyloros_attempt_t handle_{0};
};

pyloros_rc_t validate_start_header_and_account(const pyloros_start_v1* input) noexcept
{
    if (input == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->struct_size != sizeof(pyloros_start_v1)) {
        return PYLOROS_E_ABI;
    }
    if (input->account_utf8.reserved != 0U || input->account_utf8.data == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->account_utf8.size == 0U || input->account_utf8.size > max_account_bytes) {
        return PYLOROS_E_ARGUMENT;
    }
    if (!is_valid_utf8_no_nul(input->account_utf8.data, input->account_utf8.size)) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->timeout_ms != 0U
        && (input->timeout_ms < min_attempt_timeout_ms || input->timeout_ms > max_attempt_timeout_ms)) {
        return PYLOROS_E_ARGUMENT;
    }
    return PYLOROS_OK;
}

pyloros_rc_t parse_single_key(const pyloros_key_v1& raw_key,
                              std::unordered_set<std::string>& seen_canonical,
                              token::EnrolledKey& out_key) noexcept
{
    if (raw_key.reserved != 0U || raw_key.public_key_pem.reserved != 0U || raw_key.public_key_pem.data == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto kind = profile_bit_to_kind(raw_key.profile);
    if (!kind.has_value()) {
        return PYLOROS_E_KEY;
    }
    if (raw_key.public_key_pem.size == 0U || raw_key.public_key_pem.size > remote_reader::max_pem_size) {
        return PYLOROS_E_KEY;
    }
    const std::string_view pem(
        static_cast<const char*>(static_cast<const void*>(raw_key.public_key_pem.data)),
        raw_key.public_key_pem.size);
    if (pem.find('\0') != std::string_view::npos || !has_single_public_key_pem_block(pem)) {
        return PYLOROS_E_KEY;
    }
    try {
        out_key = token::parse_public_key_pem(*kind, pem);
        std::string canonical(token::kind_name(*kind));
        canonical.push_back('\n');
        canonical.append(token::write_public_key_pem(out_key));
        if (!seen_canonical.insert(std::move(canonical)).second) {
            return PYLOROS_E_KEY;
        }
        return PYLOROS_OK;
    } catch (const std::exception&) {
        return PYLOROS_E_KEY;
    }
}

pyloros_rc_t validate_and_select_keys(const pyloros_start_v1& input,
                                      std::vector<IndexedKey>& out_eligible,
                                      std::vector<token::EnrolledKey>& out_enrolled,
                                      TokenKindMask& out_effective_mask)
{
    if (input.key_count == 0U || input.key_count > remote_reader::max_enrolled_keys) {
        return PYLOROS_E_KEY;
    }
    if (input.keys == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }

    std::vector<IndexedKey> parsed_all;
    parsed_all.reserve(input.key_count);
    std::unordered_set<std::string> seen_canonical;
    TokenKindMask enrolled_mask = 0U;

    for (std::uint32_t i = 0; i < input.key_count; ++i) {
        token::EnrolledKey parsed;
        const auto key_rc = parse_single_key(input.keys[i], seen_canonical, parsed);
        if (key_rc != PYLOROS_OK) {
            return key_rc;
        }
        enrolled_mask |= remote_reader::token_kind_bit(parsed.kind);
        parsed_all.push_back(IndexedKey{i, std::move(parsed)});
    }

    if (input.allowed_profiles == 0U
        || (input.allowed_profiles & ~remote_reader::token_kind_mask_all) != 0U) {
        return PYLOROS_E_POLICY;
    }

    out_effective_mask = input.allowed_profiles & enrolled_mask;
    if (out_effective_mask == 0U) {
        return PYLOROS_E_POLICY;
    }

    out_eligible.clear();
    out_enrolled.clear();
    for (auto& entry : parsed_all) {
        if ((remote_reader::token_kind_bit(entry.key.kind) & out_effective_mask) != 0U) {
            out_enrolled.push_back(entry.key);
            out_eligible.push_back(std::move(entry));
        }
    }
    return PYLOROS_OK;
}

std::shared_ptr<ClientState> lookup_client(pyloros_client_t handle) noexcept
{
    return std::static_pointer_cast<ClientState>(runtime().clients.lookup(handle));
}

std::shared_ptr<AttemptState> lookup_attempt(pyloros_attempt_t handle) noexcept
{
    return std::static_pointer_cast<AttemptState>(runtime().attempts.lookup(handle));
}

class PrivateOpenSslThreadGuard {
public:
    PrivateOpenSslThreadGuard() noexcept = default;

    ~PrivateOpenSslThreadGuard() noexcept
    {
        stop_private_openssl_thread();
    }

    PrivateOpenSslThreadGuard(const PrivateOpenSslThreadGuard&) = delete;
    PrivateOpenSslThreadGuard& operator=(const PrivateOpenSslThreadGuard&) = delete;
    PrivateOpenSslThreadGuard(PrivateOpenSslThreadGuard&&) = delete;
    PrivateOpenSslThreadGuard& operator=(PrivateOpenSslThreadGuard&&) = delete;
};

void run_attempt_worker(std::shared_ptr<AttemptState> attempt,
                        AttemptTransportRequest request,
                        TransportRunner runner) noexcept
{
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    {
        WorkerSlotGuard slot_guard(attempt->client());
        try {
            runner(request, *attempt);
        } catch (...) {
            attempt->on_transport_error(PYLOROS_INTERNAL_ERROR);
        }
        attempt.reset();
    }
}

pyloros_rc_t insert_client_state(std::shared_ptr<ClientState> client, pyloros_client_t* out_client)
{
    const auto handle = runtime().clients.insert(std::move(client));
    if (handle == 0U) {
        return PYLOROS_E_CAPACITY;
    }
    *out_client = handle;
    return PYLOROS_OK;
}

} // namespace

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
void set_runtime_overrides_for_tests(RuntimeOverrides overrides)
{
    runtime().apply_overrides_for_tests(std::move(overrides));
}

void reset_runtime_overrides_for_tests()
{
    set_runtime_overrides_for_tests(RuntimeOverrides{});
}

std::size_t active_worker_count_for_tests() noexcept
{
    return runtime().active_worker_count();
}

pyloros_rc_t open_test_client_for_tests(const remote_config::ClientConfig& config,
                                        remote_reader::detail::SslCtxPtr ssl_ctx,
                                        pyloros_client_t* out_client) noexcept
{
    *out_client = 0;
    auto client = std::make_shared<ClientState>(config, std::move(ssl_ctx));
    return insert_client_state(std::move(client), out_client);
}
#endif

} // namespace pyloros::c_api::detail

extern "C" {

PYLOROS_API uint32_t PYLOROS_CALL pyloros_abi_version(void) PYLOROS_NOTHROW
{
    return PYLOROS_ABI_V1_0;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_open_remote(
    const uint8_t* config_path_utf8, uint32_t path_size, pyloros_client_t* out_client) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    if (out_client == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    *out_client = 0;
    if (config_path_utf8 == nullptr || path_size == 0U || path_size > max_config_path_bytes
        || !is_valid_utf8_no_nul(config_path_utf8, path_size)) {
        return PYLOROS_E_ARGUMENT;
    }
    const std::string_view path_view(
        static_cast<const char*>(static_cast<const void*>(config_path_utf8)), path_size);
    if (!is_absolute_config_path(path_view)) {
        return PYLOROS_E_ARGUMENT;
    }
    if (!pin_library_once() || !init_private_openssl_once()) {
        return PYLOROS_E_INTERNAL;
    }
    const PrivateOpenSslThreadGuard openssl_thread_guard;

    pyloros::remote_reader::TlsCredentials creds;
    try {
        const auto config_path = utf8_to_config_path(path_view);
        auto config = pyloros::remote_config::load_client_config(config_path);
        if (config.windows_hello == pyloros::remote_config::WindowsHelloPolicy::required) {
            return PYLOROS_E_CONFIG;
        }
        pyloros::remote_config::require_absolute_client_paths(config);
        creds = pyloros::remote_config::load_tls_credentials(
            config.ca_cert_path, config.client_cert_path, config.client_key_path,
            pyloros::remote_config::KeyFilePolicy::owner_only);
        auto ssl_ctx = pyloros::remote_reader::detail::create_mtls_context(creds, false);
        pyloros::remote_reader::cleanse_credentials(creds);

        auto client = std::make_shared<ClientState>(std::move(config), std::move(ssl_ctx));
        return insert_client_state(std::move(client), out_client);
    } catch (...) {
        pyloros::remote_reader::cleanse_credentials(creds);
        return PYLOROS_E_CONFIG;
    }
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_start(
    pyloros_client_t client_handle,
    const pyloros_start_v1* input,
    pyloros_attempt_t* out_attempt) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    if (out_attempt == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    *out_attempt = 0;

    const auto client = lookup_client(client_handle);
    if (!client) {
        return PYLOROS_E_HANDLE;
    }

    const auto header_rc = validate_start_header_and_account(input);
    if (header_rc != PYLOROS_OK) {
        return header_rc;
    }

    try {
        std::vector<IndexedKey> eligible_keys;
        std::vector<pyloros::token::EnrolledKey> enrolled_keys;
        pyloros::remote_reader::TokenKindMask effective_profiles = 0U;
        const auto keys_rc = validate_and_select_keys(*input, eligible_keys, enrolled_keys, effective_profiles);
        if (keys_rc != PYLOROS_OK) {
            return keys_rc;
        }

        const auto admit_rc = runtime().admit_worker(client);
        if (admit_rc != PYLOROS_OK) {
            return admit_rc;
        }
        WorkerSlotGuard slot_guard(client);

        const auto requested = input->timeout_ms == 0U
            ? client->config().timeout
            : std::chrono::milliseconds(input->timeout_ms);
        const auto budget = (std::min)(client->config().timeout, requested);

        std::string target_account(
            static_cast<const char*>(static_cast<const void*>(input->account_utf8.data)),
            input->account_utf8.size);
        const auto challenge = pyloros::piv::generate_challenge();

        auto attempt = std::make_shared<AttemptState>(
            client, std::move(target_account), std::move(eligible_keys), std::move(enrolled_keys),
            effective_profiles, challenge, budget, runtime().clock_snapshot());
        pyloros::remote_transport::detail::ensure_socket_runtime();
        if (!attempt->init_cancel_pipe(runtime().pipe_fault())) {
            return PYLOROS_E_INTERNAL;
        }

        const auto attempt_handle = runtime().attempts.insert(attempt);
        if (attempt_handle == 0U) {
            return PYLOROS_E_CAPACITY;
        }
        AttemptHandleGuard handle_guard(attempt_handle);

        if (!pin_library_once()) {
            return PYLOROS_E_INTERNAL;
        }
        AttemptTransportRequest request;
        attempt->fill_transport_request(request);
        auto runner = runtime().transport_runner();
        runtime().maybe_throw_thread_spawn_fault();
        std::thread worker(run_attempt_worker, attempt, std::move(request), std::move(runner));
        worker.detach();

        handle_guard.disarm();
        slot_guard.disarm();
        *out_attempt = attempt_handle;
        return PYLOROS_OK;
    } catch (...) {
        *out_attempt = 0;
        return PYLOROS_E_INTERNAL;
    }
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(
    pyloros_attempt_t attempt_handle, pyloros_result_v1* out_result) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    if (out_result == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (out_result->struct_size != sizeof(pyloros_result_v1)) {
        return PYLOROS_E_ABI;
    }
    if (out_result->reserved != 0U) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    attempt->poll(*out_result);
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_get_prompt(
    pyloros_attempt_t attempt_handle, pyloros_prompt_v1* out_prompt) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    if (out_prompt == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (out_prompt->struct_size != sizeof(pyloros_prompt_v1)) {
        return PYLOROS_E_ABI;
    }
    if (out_prompt->reserved != 0U) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->get_prompt(*out_prompt);
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_ack_prompt(
    pyloros_attempt_t attempt_handle, uint64_t prompt_id) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->ack_prompt(prompt_id);
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(pyloros_attempt_t attempt_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->cancel();
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_release(pyloros_attempt_t attempt_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    const auto removed = std::static_pointer_cast<AttemptState>(runtime().attempts.take(attempt_handle));
    if (!removed) {
        return PYLOROS_E_HANDLE;
    }
    removed->cancel_on_release();
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_close(
    pyloros_client_t client_handle, uint32_t max_wait_ms) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    const auto client = lookup_client(client_handle);
    if (!client) {
        return PYLOROS_E_HANDLE;
    }
    return client->close_and_drain(max_wait_ms);
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_release(pyloros_client_t client_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const PrivateOpenSslThreadGuard openssl_thread_guard;
    const auto removed = std::static_pointer_cast<ClientState>(runtime().clients.take(client_handle));
    if (!removed) {
        return PYLOROS_E_HANDLE;
    }
    return PYLOROS_OK;
}

} // extern "C"
