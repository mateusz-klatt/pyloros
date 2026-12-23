#include "deadline_supervisor.hpp"

#include "bindings.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace pyloros::deadline {
namespace {

static_assert(EAGAIN == EWOULDBLOCK, "Linux expects EAGAIN == EWOULDBLOCK");

constexpr uid_t invalid_uid = static_cast<uid_t>(-1);
constexpr gid_t invalid_gid = static_cast<gid_t>(-1);
constexpr std::chrono::milliseconds worker_poll_interval{20};
constexpr std::size_t default_passwd_buffer_size = 4096;
constexpr int listen_backlog = 8;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class Fd {
public:
    Fd() = default;
    explicit Fd(int descriptor) : value_(descriptor) {}
    ~Fd() { reset(); }

    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    Fd& operator=(Fd&& other) noexcept
    {
        Fd moved(std::move(other));
        std::swap(value_, moved.value_);
        return *this;
    }

    int get() const { return value_; }
    bool valid() const { return value_ >= 0; }

    void reset(int descriptor = -1) noexcept
    {
        if (value_ >= 0) {
            ::close(value_);
        }
        value_ = descriptor;
    }

private:
    int value_{-1};
};

std::chrono::steady_clock::time_point now_from(const Clock& clock)
{
    return clock ? clock() : std::chrono::steady_clock::now();
}

std::pair<sockaddr_un, socklen_t> make_unix_address(std::string_view socket_path)
{
    sockaddr_un address{};
    require(!socket_path.empty() && socket_path.size() < sizeof(address.sun_path)
                && socket_path.find('\0') == std::string_view::npos,
            "Invalid Unix socket path length");
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socket_path.data(), socket_path.size());
    address.sun_path[socket_path.size()] = '\0';
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size() + 1);
    return {address, length};
}

void verify_socket_directory(std::string_view socket_path)
{
    require(socket_path.front() == '/', "Supervisor socket path must be absolute");
    const auto last_slash = socket_path.rfind('/');
    const std::string parent(last_slash == 0 ? std::string_view{"/"} : socket_path.substr(0, last_slash));
    Fd dir{::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
    require(dir.valid(), "Could not open supervisor socket directory");
    struct stat st{};
    require(::fstat(dir.get(), &st) == 0, "Could not inspect supervisor socket directory");
    require(detail::valid_socket_directory_metadata(st.st_uid, st.st_mode, ::geteuid()),
            "Supervisor socket directory has unsafe ownership or permissions");
}

const sockaddr* as_sockaddr(const sockaddr_un& address)
{
    return static_cast<const sockaddr*>(static_cast<const void*>(&address));
}

bool valid_json_string_char(unsigned char ch)
{
    return ch >= 0x20U && ch <= 0x7eU && ch != '\\';
}

struct JsonCursor {
    std::string_view text;
    std::size_t pos{0};

    void skip_spaces()
    {
        while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) {
            ++pos;
        }
    }

    bool consume(char expected)
    {
        skip_spaces();
        if (pos >= text.size() || text[pos] != expected) {
            return false;
        }
        ++pos;
        return true;
    }

    std::string_view read_string()
    {
        require(consume('"'), "Expected JSON string");
        const std::size_t start = pos;
        while (pos < text.size() && text[pos] != '"') {
            require(valid_json_string_char(static_cast<unsigned char>(text[pos])),
                    "Unsupported character in JSON string");
            ++pos;
        }
        require(pos < text.size(), "Unterminated JSON string");
        const auto value = text.substr(start, pos - start);
        ++pos;
        return value;
    }

    std::int64_t read_int64()
    {
        skip_spaces();
        const std::size_t start = pos;
        if (pos < text.size() && text[pos] == '-') {
            ++pos;
        }
        const std::size_t digits_start = pos;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            ++pos;
        }
        require(pos > digits_start, "Expected JSON integer");
        std::int64_t value = 0;
        const auto* first = text.data() + start;
        const auto* last = text.data() + pos;
        const auto parsed = std::from_chars(first, last, value);
        require(parsed.ec == std::errc{}, "JSON integer out of range");
        return value;
    }
};

void parse_json_object(std::string_view raw,
                       const std::function<void(std::string_view, JsonCursor&)>& on_field)
{
    require(!raw.empty(), "Empty JSON packet");
    require(raw.size() <= max_packet_bytes, "Oversized JSON packet");
    JsonCursor cursor{raw, 0};
    require(cursor.consume('{'), "Expected JSON object");
    bool expect_field = true;
    while (expect_field) {
        const auto key = cursor.read_string();
        require(cursor.consume(':'), "Expected ':' after JSON key");
        on_field(key, cursor);
        expect_field = cursor.consume(',');
    }
    require(cursor.consume('}'), "Expected closing '}'");
    cursor.skip_spaces();
    require(cursor.pos == cursor.text.size(), "Trailing bytes after JSON object");
}

std::string encode_reply_frame(std::string_view attempt_id, std::string_view account,
                               std::string_view result)
{
    return "{\"attempt_id\":\"" + std::string(attempt_id) + "\",\"account\":\""
        + std::string(account) + "\",\"result\":\"" + std::string(result) + "\"}";
}

bool send_accepted(int client_fd, std::string_view attempt_id, std::string_view account)
{
    const auto frame = encode_accepted(attempt_id, account);
    const auto sent = ::send(client_fd, frame.data(), frame.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    return sent == static_cast<ssize_t>(frame.size());
}

void send_reply_and_close(Fd& client, std::string_view attempt_id,
                          std::string_view account, Outcome outcome)
{
    const auto frame = encode_reply(Reply{std::string(attempt_id), std::string(account), outcome});
    static_cast<void>(::send(client.get(), frame.data(), frame.size(), MSG_NOSIGNAL | MSG_DONTWAIT));
    client.reset();
}

bool peer_is_waiting(int fd)
{
    pollfd pfd{fd, POLLIN | POLLRDHUP, 0};
    return ::poll(&pfd, 1, 0) == 0;
}

Outcome outcome_from_worker(WorkerStatus status)
{
    if (status == WorkerStatus::ok) {
        return Outcome::ok;
    }
    return status == WorkerStatus::unavailable ? Outcome::unavailable : Outcome::service_error;
}

int clamp_poll_ms(std::chrono::steady_clock::duration remaining)
{
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count();
    if (millis <= 0) {
        return 0;
    }
    return static_cast<int>(std::min<std::int64_t>(millis, max_deadline_ms));
}

bool wait_socket_ready(int fd, short events, std::chrono::steady_clock::time_point deadline,
                       const Clock& clock)
{
    for (;;) {
        const auto now = now_from(clock);
        if (now >= deadline) {
            return false;
        }
        pollfd pfd{fd, events, 0};
        const int wait_ms = std::max(1, clamp_poll_ms(deadline - now));
        const int rc = ::poll(&pfd, 1, wait_ms);
        if (rc > 0) {
            return true;
        }
        if (rc == 0) {
            return false;
        }
    }
}

struct PendingClient {
    Fd socket;
    std::chrono::steady_clock::time_point read_deadline;
};

struct ActiveOperation {
    Fd client;
    std::unique_ptr<Worker> worker;
    std::string attempt_id;
    std::string account;
    std::chrono::steady_clock::time_point deadline;
    bool retiring{false};
};

Outcome receive_operation_outcome(int client_fd, const Request& request,
                                  std::chrono::steady_clock::time_point deadline,
                                  const Clock& clock,
                                  const AcceptedCallback& on_accepted)
{
    bool accepted = false;
    for (;;) {
        if (!wait_socket_ready(client_fd, POLLIN, deadline, clock)) {
            return Outcome::deadline;
        }

        std::array<char, max_packet_bytes + 1> buffer{};
        const auto received = ::recv(client_fd, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC);
        if (now_from(clock) >= deadline) {
            return Outcome::deadline;
        }
        require(received > 0 && static_cast<std::size_t>(received) <= max_packet_bytes,
                "Invalid reply packet length");
        const auto packet = decode_packet(
            std::string_view(buffer.data(), static_cast<std::size_t>(received)),
            request.attempt_id, request.account);
        if (!packet.has_value()) {
            require(!accepted, "Duplicate accepted packet");
            accepted = true;
            if (on_accepted) {
                on_accepted();
            }
            continue;
        }
        require(*packet != Outcome::ok || accepted, "Success reply without accepted packet");
        return *packet;
    }
}

} // namespace

std::string_view outcome_name(Outcome outcome)
{
    switch (outcome) {
    case Outcome::ok:
        return "ok";
    case Outcome::unavailable:
        return "unavailable";
    case Outcome::deadline:
        return "deadline";
    case Outcome::busy:
        return "busy";
    case Outcome::unauthorized:
        return "unauthorized";
    case Outcome::not_enrolled:
        return "not_enrolled";
    case Outcome::service_error:
    default:
        return "service_error";
    }
}

std::optional<Outcome> parse_outcome(std::string_view text)
{
    constexpr std::array<std::pair<std::string_view, Outcome>, 7> table{{
        {"ok", Outcome::ok},
        {"unavailable", Outcome::unavailable},
        {"deadline", Outcome::deadline},
        {"busy", Outcome::busy},
        {"unauthorized", Outcome::unauthorized},
        {"not_enrolled", Outcome::not_enrolled},
        {"service_error", Outcome::service_error},
    }};
    for (const auto& [name, value] : table) {
        if (name == text) {
            return value;
        }
    }
    return std::nullopt;
}

bool valid_attempt_id(std::string_view attempt_id)
{
    constexpr std::string_view allowed =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    return !attempt_id.empty() && attempt_id.size() <= max_attempt_id_length
        && attempt_id.find_first_not_of(allowed) == std::string_view::npos;
}

std::string encode_request(const Request& request)
{
    require(valid_attempt_id(request.attempt_id), "Invalid attempt identifier");
    require(pyloros::detail::valid_account_name(request.account), "Invalid account name");
    require(request.deadline_ms <= max_deadline_ms, "Invalid deadline budget");
    return "{\"attempt_id\":\"" + request.attempt_id + "\",\"account\":\"" + request.account + "\",\"deadline_ms\":" + std::to_string(request.deadline_ms) + "}";
}

Request decode_request(std::string_view raw)
{
    std::optional<std::string> attempt_id;
    std::optional<std::string> account;
    std::optional<std::int64_t> deadline_ms;

    parse_json_object(raw, [&](std::string_view key, JsonCursor& cursor) {
        if (key == "attempt_id") {
            require(!attempt_id.has_value(), "Duplicate attempt_id");
            attempt_id = std::string(cursor.read_string());
        } else if (key == "account") {
            require(!account.has_value(), "Duplicate account");
            account = std::string(cursor.read_string());
        } else if (key == "deadline_ms") {
            require(!deadline_ms.has_value(), "Duplicate deadline_ms");
            deadline_ms = cursor.read_int64();
        } else {
            throw std::runtime_error("Unexpected request field");
        }
    });

    require(attempt_id.has_value() && account.has_value() && deadline_ms.has_value(),
            "Missing required request field");
    require(valid_attempt_id(*attempt_id), "Invalid attempt identifier");
    require(pyloros::detail::valid_account_name(*account), "Invalid account name");
    require(*deadline_ms <= max_deadline_ms, "Invalid deadline budget");
    return Request{std::move(*attempt_id), std::move(*account), *deadline_ms};
}

std::string encode_accepted(std::string_view attempt_id, std::string_view account)
{
    return encode_reply_frame(attempt_id, account, "accepted");
}

std::string encode_reply(const Reply& reply)
{
    return encode_reply_frame(reply.attempt_id, reply.account, outcome_name(reply.outcome));
}

std::optional<Outcome> decode_packet(std::string_view raw, std::string_view expected_attempt_id,
                                     std::string_view expected_account)
{
    std::optional<std::string> attempt_id;
    std::optional<std::string> account;
    std::optional<std::string> result;

    parse_json_object(raw, [&](std::string_view key, JsonCursor& cursor) {
        if (key == "attempt_id") {
            require(!attempt_id.has_value(), "Duplicate attempt_id");
            attempt_id = std::string(cursor.read_string());
        } else if (key == "account") {
            require(!account.has_value(), "Duplicate account");
            account = std::string(cursor.read_string());
        } else if (key == "result") {
            require(!result.has_value(), "Duplicate result");
            result = std::string(cursor.read_string());
        } else {
            throw std::runtime_error("Unexpected reply field");
        }
    });

    require(attempt_id.has_value() && account.has_value() && result.has_value(),
            "Missing required reply field");
    require(*attempt_id == expected_attempt_id && *account == expected_account,
            "Reply does not match the active attempt");
    if (*result == "accepted") {
        return std::nullopt;
    }
    const auto parsed = parse_outcome(*result);
    require(parsed.has_value(), "Unknown reply outcome");
    return *parsed;
}

Outcome decode_reply(std::string_view raw, std::string_view expected_attempt_id,
                     std::string_view expected_account)
{
    const auto packet = decode_packet(raw, expected_attempt_id, expected_account);
    require(packet.has_value(), "Unexpected accepted packet");
    return *packet;
}

std::optional<std::string> detail::resolve_system_uid_with_buffer(uid_t uid, std::size_t buffer_size)
{
    std::vector<char> buffer(buffer_size);
    passwd entry{};
    passwd* result = nullptr;
    if (::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &result) != 0) {
        result = nullptr;
    }
    return result != nullptr ? std::optional<std::string>{result->pw_name} : std::nullopt;
}

std::optional<std::string> resolve_system_uid(uid_t uid)
{
    return detail::resolve_system_uid_with_buffer(uid, default_passwd_buffer_size);
}

PeerCredentials read_peer_credentials(int socket_fd)
{
    ucred cred{};
    socklen_t length = sizeof(cred);
    require(::getsockopt(socket_fd, SOL_SOCKET, SO_PEERCRED, &cred, &length) == 0,
            "Could not read Linux SO_PEERCRED credentials");
    require(length == sizeof(cred), "Unexpected Linux SO_PEERCRED size");
    return PeerCredentials{cred.pid, cred.uid, cred.gid};
}

bool authorize_caller(const PeerCredentials& peer, std::string_view account,
                      const CallerPolicy& policy)
{
    if (peer.pid <= 0 || peer.uid == invalid_uid || peer.gid == invalid_gid
        || !pyloros::detail::valid_account_name(account)) {
        return false;
    }
    if (peer.uid == 0) {
        return true;
    }
    const auto delegated = policy.delegated_callers.find(peer.uid);
    if (delegated != policy.delegated_callers.end()) {
        const auto& scope = delegated->second;
        return scope.allow_any_account || scope.accounts.contains(std::string(account));
    }
    const auto resolved = policy.resolve_uid ? policy.resolve_uid(peer.uid) : resolve_system_uid(peer.uid);
    return resolved.has_value() && *resolved == account;
}

bool authorize_server(const PeerCredentials& peer, uid_t expected_uid) noexcept
{
    return peer.pid > 0 && peer.uid == expected_uid && peer.gid != invalid_gid;
}

bool detail::valid_socket_directory_metadata(uid_t owner, mode_t mode, uid_t expected_uid) noexcept
{
    return owner == expected_uid && (mode & (S_IWGRP | S_IWOTH)) == 0;
}

pid_t detail::waitpid_no_eintr(WaitPidFn fn, pid_t pid, int* wstatus, int options) noexcept
{
    pid_t rc = -1;
    do {
        rc = fn(pid, wstatus, options);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

PosixProcessWorker::PosixProcessWorker(pid_t pid, detail::WaitPidFn waitpid_fn)
    : pid_(pid), waitpid_fn_(waitpid_fn)
{
    require(pid > 0, "Invalid worker process ID");
}

PosixProcessWorker::~PosixProcessWorker()
{
    PosixProcessWorker::stop();
    // SIGKILL ends a worker at once unless it is stuck in the kernel. Such a worker must not
    // block the supervisor. It is left behind and collected when the supervisor exits.
    const auto give_up_at = std::chrono::steady_clock::now() + worker_reap_timeout;
    while (PosixProcessWorker::poll() == WorkerStatus::running
           && std::chrono::steady_clock::now() < give_up_at) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

WorkerStatus PosixProcessWorker::poll()
{
    if (reaped_) {
        return status_;
    }
    int wstatus = 0;
    const pid_t rc = detail::waitpid_no_eintr(waitpid_fn_, pid_, &wstatus, WNOHANG);
    if (rc == 0) {
        return WorkerStatus::running;
    }
    reaped_ = true;
    if (rc == pid_ && WIFEXITED(wstatus)) {
        const int code = WEXITSTATUS(wstatus);
        if (code == 0) {
            status_ = WorkerStatus::ok;
        } else if (code == worker_exit_unavailable) {
            status_ = WorkerStatus::unavailable;
        } else {
            status_ = WorkerStatus::service_error;
        }
    } else {
        status_ = WorkerStatus::service_error;
    }
    return status_;
}

void PosixProcessWorker::stop()
{
    if (!reaped_) {
        static_cast<void>(::kill(pid_, SIGKILL));
    }
}

Outcome request_operation(std::string_view socket_path, const Request& request,
                          std::chrono::milliseconds client_timeout, Clock clock,
                          std::optional<uid_t> expected_server_uid,
                          AcceptedCallback on_accepted)
{
    if (client_timeout.count() <= 0) {
        return Outcome::deadline;
    }
    try {
        const auto frame = encode_request(request);
        const auto [address, address_len] = make_unix_address(socket_path);
        const auto deadline = now_from(clock) + client_timeout;

        Fd client{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
        require(client.valid(), "Could not create client Unix socket");

        if (::connect(client.get(), as_sockaddr(address), address_len) < 0) {
            return errno == EAGAIN ? Outcome::busy : Outcome::service_error;
        }
        if (expected_server_uid.has_value()
            && !authorize_server(read_peer_credentials(client.get()), *expected_server_uid)) {
            return Outcome::unauthorized;
        }
        if (now_from(clock) >= deadline) {
            return Outcome::deadline;
        }
        const auto sent = ::send(client.get(), frame.data(), frame.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        require(sent == static_cast<ssize_t>(frame.size()), "Could not send request frame");

        return receive_operation_outcome(client.get(), request, deadline, clock, on_accepted);
    } catch (...) {
        return Outcome::service_error;
    }
}

struct Supervisor::Impl {
    SupervisorConfig config;
    Fd listen_socket;
    std::vector<PendingClient> pending;
    std::optional<ActiveOperation> active;
    std::optional<std::chrono::steady_clock::time_point> cooldown_until;
    bool quarantined{false};

    static SupervisorConfig validate_config(SupervisorConfig cfg)
    {
        require(cfg.operation_timeout.count() > 0, "Invalid supervisor operation timeout");
        require(cfg.request_read_timeout.count() > 0, "Invalid supervisor request read timeout");
        require(cfg.post_cancel_cooldown.count() >= 0, "Invalid supervisor post-cancel cooldown");
        require(static_cast<bool>(cfg.start_worker), "Supervisor requires a worker factory");
        return cfg;
    }

    static Fd open_listener(std::string_view socket_path)
    {
        const auto [address, address_len] = make_unix_address(socket_path);
        verify_socket_directory(socket_path);
        Fd sock{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
        require(sock.valid(), "Could not create supervisor Unix socket");
        require(::bind(sock.get(), as_sockaddr(address), address_len) == 0,
                "Could not bind supervisor Unix socket");
        require(::listen(sock.get(), listen_backlog) == 0,
                "Could not listen on supervisor Unix socket");
        return sock;
    }

    explicit Impl(SupervisorConfig cfg)
        : config(validate_config(std::move(cfg))),
          listen_socket(open_listener(config.socket_path))
    {
    }

    ~Impl()
    {
        if (active) {
            active->worker->stop();
            active.reset();
        }
        pending.clear();
        listen_socket.reset();
        static_cast<void>(::unlink(config.socket_path.c_str()));
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;

    std::chrono::steady_clock::time_point now() const
    {
        return now_from(config.clock);
    }

    bool in_cooldown(std::chrono::steady_clock::time_point current_time) const
    {
        return cooldown_until.has_value() && current_time < *cooldown_until;
    }

    void arm_cooldown()
    {
        cooldown_until = now() + config.post_cancel_cooldown;
    }

    void stop_active_worker(bool notify_deadline)
    {
        if (notify_deadline) {
            send_reply_and_close(active->client, active->attempt_id, active->account,
                                 Outcome::deadline);
        } else {
            active->client.reset();
        }
        active->worker->stop();
        active->retiring = true;
        quarantined = true;
        if (active->worker->poll() != WorkerStatus::running) {
            active.reset();
            arm_cooldown();
        }
    }

    void accept_incoming()
    {
        for (std::size_t accepted = 0; accepted < max_accepts_per_step; ++accepted) {
            const int client_fd = ::accept4(listen_socket.get(), nullptr, nullptr,
                                            SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (client_fd < 0) {
                break;
            }
            Fd client{client_fd};
            if (pending.size() < max_pending_handshakes) {
                const auto read_deadline = now() + config.request_read_timeout;
                pending.push_back(PendingClient{std::move(client), read_deadline});
            }
        }
    }

    bool is_account_enrolled(std::string_view account) const
    {
        if (!config.account_enrolled) {
            return true;
        }
        try {
            return config.account_enrolled(account);
        } catch (...) {
            return false;
        }
    }

    bool try_recover_quarantine()
    {
        bool recovered = false;
        try {
            recovered = config.recovery_probe && config.recovery_probe();
        } catch (...) {
            recovered = false;
        }
        if (recovered) {
            quarantined = false;
        }
        return recovered;
    }

    void admit_request(Fd client, std::string_view raw)
    {
        const auto admitted_at = now();
        Request req;
        PeerCredentials peer;
        try {
            req = decode_request(raw);
            peer = read_peer_credentials(client.get());
        } catch (const std::exception&) {
            send_reply_and_close(client, "", "", Outcome::service_error);
            return;
        }

        if (!authorize_caller(peer, req.account, config.policy)) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::unauthorized);
            return;
        }
        if (req.deadline_ms <= 0) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::deadline);
            return;
        }

        const auto budget = std::min(config.operation_timeout, std::chrono::milliseconds(req.deadline_ms));
        const auto op_deadline = admitted_at + budget;

        if (!is_account_enrolled(req.account)) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::not_enrolled);
            return;
        }

        advance_active();
        if (active.has_value() || in_cooldown(now())) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::busy);
            return;
        }

        if (quarantined && !try_recover_quarantine()) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::unavailable);
            return;
        }

        if (!peer_is_waiting(client.get())) {
            return;
        }
        // Preserve a positive sub-millisecond budget for the worker. The supervisor enforces the exact cutoff.
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(op_deadline - now());
        if (remaining <= std::chrono::milliseconds{0}) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::deadline);
            return;
        }
        const Request worker_request{req.attempt_id, req.account, remaining.count()};
        std::unique_ptr<Worker> worker;
        try {
            worker = config.start_worker(worker_request);
        } catch (const std::exception&) {
            worker.reset();
        }
        if (!worker) {
            send_reply_and_close(client, req.attempt_id, req.account, Outcome::service_error);
            return;
        }

        active = ActiveOperation{std::move(client), std::move(worker), std::move(req.attempt_id), std::move(req.account), op_deadline, false};
        if (!send_accepted(active->client.get(), active->attempt_id, active->account)) {
            stop_active_worker(false);
        }
    }

    void handle_pending_client(Fd client)
    {
        std::array<char, max_packet_bytes + 1> buffer{};
        const auto received = ::recv(client.get(), buffer.data(), buffer.size(),
                                     MSG_DONTWAIT | MSG_TRUNC);
        if (received <= 0) {
            return;
        }
        if (static_cast<std::size_t>(received) > max_packet_bytes) {
            send_reply_and_close(client, "", "", Outcome::service_error);
            return;
        }
        admit_request(std::move(client),
                      std::string_view(buffer.data(), static_cast<std::size_t>(received)));
    }

    void poll_pending()
    {
        std::size_t index = 0;
        while (index < pending.size()) {
            const bool waiting = peer_is_waiting(pending[index].socket.get());
            if (now() >= pending[index].read_deadline) {
                pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(index));
                continue;
            }
            if (waiting) {
                ++index;
                continue;
            }
            Fd client = std::move(pending[index].socket);
            pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(index));
            handle_pending_client(std::move(client));
        }
    }

    void finish_active(WorkerStatus status)
    {
        bool succeeded = false;
        if (!active->retiring) {
            if (now() >= active->deadline) {
                send_reply_and_close(active->client, active->attempt_id, active->account,
                                     Outcome::deadline);
            } else if (peer_is_waiting(active->client.get())) {
                const auto outcome = outcome_from_worker(status);
                send_reply_and_close(active->client, active->attempt_id, active->account, outcome);
                succeeded = outcome == Outcome::ok;
            }
        }
        active.reset();
        if (!succeeded) {
            arm_cooldown();
        }
    }

    void handle_running_active()
    {
        if (active->retiring) {
            return;
        }
        const bool expired = now() >= active->deadline;
        if (!expired && peer_is_waiting(active->client.get())) {
            return;
        }
        stop_active_worker(expired);
    }

    void advance_active()
    {
        if (!active.has_value()) {
            return;
        }
        const auto status = active->worker->poll();
        if (status != WorkerStatus::running) {
            finish_active(status);
        } else {
            handle_running_active();
        }
    }

    int compute_poll_timeout(std::chrono::milliseconds poll_timeout) const
    {
        const auto current_time = now();
        auto wait = std::max(std::chrono::milliseconds{0}, poll_timeout);
        if (active.has_value()) {
            wait = std::min(wait, worker_poll_interval);
            if (!active->retiring) {
                const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                    active->deadline - current_time);
                wait = std::min(wait, std::max(std::chrono::milliseconds{0}, remaining));
            }
        }
        for (const auto& entry : pending) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                entry.read_deadline - current_time);
            wait = std::min(wait, std::max(std::chrono::milliseconds{0}, remaining));
        }
        return clamp_poll_ms(wait);
    }

    void step(std::chrono::milliseconds poll_timeout)
    {
        std::vector<pollfd> watched;
        watched.reserve(2 + pending.size());
        watched.push_back(pollfd{listen_socket.get(), POLLIN, 0});
        for (const auto& entry : pending) {
            watched.push_back(pollfd{entry.socket.get(), POLLIN | POLLRDHUP, 0});
        }
        if (active.has_value() && active->client.valid()) {
            watched.push_back(pollfd{active->client.get(), POLLRDHUP, 0});
        }

        const int timeout_ms = compute_poll_timeout(poll_timeout);
        static_cast<void>(::poll(watched.data(), watched.size(), timeout_ms));

        accept_incoming();
        poll_pending();
        advance_active();
    }
};

Supervisor::Supervisor(SupervisorConfig config)
    : impl_(std::make_unique<Impl>(std::move(config)))
{
}

Supervisor::~Supervisor() = default;

void Supervisor::step(std::chrono::milliseconds poll_timeout)
{
    impl_->step(poll_timeout);
}

bool Supervisor::busy() const
{
    return impl_->active.has_value();
}

bool Supervisor::quarantined() const
{
    return impl_->quarantined;
}

int Supervisor::listen_fd() const
{
    return impl_->listen_socket.get();
}

} // namespace pyloros::deadline
