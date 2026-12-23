#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <utility>

namespace pyloros::deadline {

inline constexpr std::size_t max_packet_bytes = 512;
inline constexpr std::size_t max_attempt_id_length = 64;
inline constexpr std::int64_t max_deadline_ms = 60'000;
inline constexpr std::size_t max_pending_handshakes = 8;
inline constexpr std::size_t max_accepts_per_step = max_pending_handshakes;
inline constexpr int worker_exit_unavailable = 10;
inline constexpr std::chrono::milliseconds default_post_cancel_cooldown{2000};
inline constexpr std::chrono::milliseconds worker_reap_timeout{1000};

namespace detail {
using WaitPidFn = pid_t (*)(pid_t, int*, int);
} // namespace detail

enum class Outcome {
    ok,
    unavailable,
    deadline,
    busy,
    unauthorized,
    not_enrolled,
    service_error,
};

struct PeerCredentials {
    pid_t pid{0};
    uid_t uid{static_cast<uid_t>(-1)};
    gid_t gid{static_cast<gid_t>(-1)};
};

struct Request {
    std::string attempt_id;
    std::string account;
    std::int64_t deadline_ms{};
};

struct Reply {
    std::string attempt_id;
    std::string account;
    Outcome outcome{Outcome::service_error};
};

// Delegated account scope for a non-root service UID.
// Default-constructed scope is fail-closed and permits no accounts.
struct DelegatedScope {
    bool allow_any_account{false};
    std::set<std::string> accounts;

    [[nodiscard]] static DelegatedScope any_account()
    {
        return DelegatedScope{true, {}};
    }

    [[nodiscard]] static DelegatedScope only(std::set<std::string> allowed)
    {
        return DelegatedScope{false, std::move(allowed)};
    }
};

// Map dedicated non-root service UIDs to allowed target accounts.
struct CallerPolicy {
    std::map<uid_t, DelegatedScope> delegated_callers;
    std::function<std::optional<std::string>(uid_t)> resolve_uid;
};

enum class WorkerStatus {
    running,
    ok,
    unavailable,
    service_error,
};

class Worker {
public:
    Worker() = default;
    virtual ~Worker() = default;
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;
    Worker(Worker&&) = delete;
    Worker& operator=(Worker&&) = delete;
    virtual WorkerStatus poll() = 0;
    virtual void stop() = 0;
};

// Non-blocking POSIX process handle for an isolated reader worker.
class PosixProcessWorker final : public Worker {
public:
    explicit PosixProcessWorker(pid_t pid, detail::WaitPidFn waitpid_fn = &::waitpid);
    ~PosixProcessWorker() override;
    PosixProcessWorker(const PosixProcessWorker&) = delete;
    PosixProcessWorker& operator=(const PosixProcessWorker&) = delete;
    PosixProcessWorker(PosixProcessWorker&&) = delete;
    PosixProcessWorker& operator=(PosixProcessWorker&&) = delete;

    WorkerStatus poll() override;
    void stop() override;

private:
    pid_t pid_{-1};
    detail::WaitPidFn waitpid_fn_;
    bool reaped_{false};
    WorkerStatus status_{WorkerStatus::running};
};

using Clock = std::function<std::chrono::steady_clock::time_point()>;
using WorkerFactory = std::function<std::unique_ptr<Worker>(const Request&)>;
using RecoveryProbe = std::function<bool()>;
using AcceptedCallback = std::function<void()>;
using AccountEnrolledCheck = std::function<bool(std::string_view)>;

struct SupervisorConfig {
    std::string socket_path;
    CallerPolicy policy;
    WorkerFactory start_worker;
    RecoveryProbe recovery_probe;
    std::chrono::milliseconds operation_timeout{500};
    std::chrono::milliseconds request_read_timeout{50};
    Clock clock;
    std::chrono::milliseconds post_cancel_cooldown{default_post_cancel_cooldown};
    AccountEnrolledCheck account_enrolled{};
};

std::string_view outcome_name(Outcome outcome);
std::optional<Outcome> parse_outcome(std::string_view text);
bool valid_attempt_id(std::string_view attempt_id);

std::string encode_request(const Request& request);
Request decode_request(std::string_view raw);
std::string encode_accepted(std::string_view attempt_id, std::string_view account);
std::string encode_reply(const Reply& reply);
// Returns std::nullopt for an intermediate "accepted" packet or the final Outcome.
std::optional<Outcome> decode_packet(std::string_view raw, std::string_view expected_attempt_id,
                                     std::string_view expected_account);
Outcome decode_reply(std::string_view raw, std::string_view expected_attempt_id,
                     std::string_view expected_account);

std::optional<std::string> resolve_system_uid(uid_t uid);
PeerCredentials read_peer_credentials(int socket_fd);
bool authorize_caller(const PeerCredentials& peer, std::string_view account,
                      const CallerPolicy& policy);
bool authorize_server(const PeerCredentials& peer, uid_t expected_uid) noexcept;

// Bounded Linux SOCK_SEQPACKET client enforcing one monotonic deadline across
// connect, optional server SO_PEERCRED UID verification, send, intermediate
// "accepted" notification, final receive, and attempt_id/account correlation.
Outcome request_operation(std::string_view socket_path, const Request& request,
                          std::chrono::milliseconds client_timeout,
                          Clock clock = {},
                          std::optional<uid_t> expected_server_uid = std::nullopt,
                          AcceptedCallback on_accepted = {});

// Single-slot non-blocking poll() supervisor for isolated Linux reader workers.
class Supervisor {
public:
    explicit Supervisor(SupervisorConfig config);
    ~Supervisor();
    Supervisor(const Supervisor&) = delete;
    Supervisor& operator=(const Supervisor&) = delete;
    Supervisor(Supervisor&&) = delete;
    Supervisor& operator=(Supervisor&&) = delete;

    void step(std::chrono::milliseconds poll_timeout);
    bool busy() const;
    bool quarantined() const;
    int listen_fd() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

namespace detail {
std::optional<std::string> resolve_system_uid_with_buffer(uid_t uid, std::size_t buffer_size);
bool valid_socket_directory_metadata(uid_t owner, mode_t mode, uid_t expected_uid) noexcept;
pid_t waitpid_no_eintr(WaitPidFn fn, pid_t pid, int* wstatus, int options) noexcept;
} // namespace detail

} // namespace pyloros::deadline
