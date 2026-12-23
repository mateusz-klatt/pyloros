#include "deadline_supervisor.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using namespace std::chrono_literals;
using namespace pyloros::deadline;

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throw(Fn&& fn, const char* message)
{
    bool threw = false;
    try {
        fn();
    } catch (const std::exception&) {
        threw = true;
    }
    require(threw, message);
}

class TempDir {
public:
    TempDir()
    {
        char pattern[] = "/tmp/pyloros-deadline-test.XXXXXX";
        const char* created = ::mkdtemp(pattern);
        require(created != nullptr, "Could not create temp directory");
        path = created;
    }
    ~TempDir()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    fs::path path;
};

struct ManualClock {
    std::chrono::steady_clock::time_point current{std::chrono::steady_clock::time_point{1000ms}};
    std::chrono::steady_clock::time_point operator()() const { return current; }
    void advance(std::chrono::milliseconds delta) { current += delta; }
};

class FakeWorker final : public Worker {
public:
    std::atomic<WorkerStatus> status{WorkerStatus::running};
    std::atomic<int>* external_stop_calls{nullptr};
    bool finish_on_stop{true};

    WorkerStatus poll() override { return status.load(); }
    void stop() override
    {
        if (external_stop_calls != nullptr) {
            external_stop_calls->fetch_add(1);
        }
        if (finish_on_stop) {
            status.store(WorkerStatus::service_error);
        }
    }
};

class TestSocket {
public:
    explicit TestSocket(int fd) : fd_(fd) {}
    ~TestSocket() { reset(); }
    TestSocket(const TestSocket&) = delete;
    TestSocket& operator=(const TestSocket&) = delete;
    TestSocket(TestSocket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

    int get() const { return fd_; }
    void reset()
    {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_{-1};
};

TestSocket connect_seqpacket(const std::string& path)
{
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    require(fd >= 0, "Could not create raw client socket");
    TestSocket sock{fd};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.data(), path.size() + 1);
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    require(::connect(sock.get(), static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0,
            "Could not connect raw client socket");
    return sock;
}

void send_frame(const TestSocket& sock, std::string_view frame)
{
    const auto sent = ::send(sock.get(), frame.data(), frame.size(), MSG_NOSIGNAL);
    require(sent == static_cast<ssize_t>(frame.size()), "Could not send test frame");
}

std::string recv_frame(const TestSocket& sock)
{
    timeval tv{2, 0};
    ::setsockopt(sock.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char buf[1024]{};
    const auto count = ::recv(sock.get(), buf, sizeof(buf), 0);
    require(count > 0, "Expected reply frame");
    return std::string(buf, static_cast<std::size_t>(count));
}

void require_accepted(const TestSocket& sock, std::string_view attempt_id, std::string_view account)
{
    require(!decode_packet(recv_frame(sock), attempt_id, account).has_value(),
            "Expected intermediate accepted packet");
}

void test_protocol_and_validation()
{
    require(outcome_name(Outcome::ok) == "ok", "ok name");
    require(outcome_name(Outcome::unavailable) == "unavailable", "unavailable name");
    require(outcome_name(Outcome::deadline) == "deadline", "deadline name");
    require(outcome_name(Outcome::busy) == "busy", "busy name");
    require(outcome_name(Outcome::unauthorized) == "unauthorized", "unauthorized name");
    require(outcome_name(Outcome::not_enrolled) == "not_enrolled", "not_enrolled name");
    require(outcome_name(Outcome::service_error) == "service_error", "service_error name");
    require(outcome_name(static_cast<Outcome>(99)) == "service_error", "fallback name");

    require(parse_outcome("ok") == Outcome::ok, "parse ok");
    require(parse_outcome("unavailable") == Outcome::unavailable, "parse unavailable");
    require(parse_outcome("deadline") == Outcome::deadline, "parse deadline");
    require(parse_outcome("busy") == Outcome::busy, "parse busy");
    require(parse_outcome("unauthorized") == Outcome::unauthorized, "parse unauthorized");
    require(parse_outcome("not_enrolled") == Outcome::not_enrolled, "parse not_enrolled");
    require(parse_outcome("service_error") == Outcome::service_error, "parse service_error");
    require(!parse_outcome("bogus").has_value(), "reject unknown outcome");

    require(valid_attempt_id("req-1_ABC"), "valid attempt_id");
    require(valid_attempt_id(std::string(max_attempt_id_length, 'a')), "max length attempt_id");
    require(!valid_attempt_id(""), "empty attempt_id");
    require(!valid_attempt_id(std::string(max_attempt_id_length + 1, 'a')), "oversized attempt_id");
    require(!valid_attempt_id("bad.id"), "disallowed dot in attempt_id");

    const Request valid_req{"attempt-1", "alice", 250};
    const auto encoded = encode_request(valid_req);
    const auto decoded = decode_request(encoded);
    require(decoded.attempt_id == "attempt-1" && decoded.account == "alice" && decoded.deadline_ms == 250,
            "request round-trip");

    const auto spaced = decode_request(
        " { \t \"account\" : \"alice\" , \"attempt_id\" : \"id_2\" , \"deadline_ms\" : -5 } ");
    require(spaced.account == "alice" && spaced.attempt_id == "id_2" && spaced.deadline_ms == -5,
            "spaced JSON request");

    expect_throw([] { static_cast<void>(encode_request({"", "alice", 100})); }, "encode bad id");
    expect_throw([] { static_cast<void>(encode_request({"a1", "../root", 100})); }, "encode bad account");
    expect_throw([] { static_cast<void>(encode_request({"a1", "alice", max_deadline_ms + 1})); },
                 "encode huge deadline");

    const std::vector<std::string> bad_requests{
        "",
        std::string(max_packet_bytes + 1, ' '),
        "[]",
        "{}",
        "{\"attempt_id\":\"a1\"",
        "{123:\"a1\"}",
        "{\"attempt_id\" \"a1\"}",
        "{\"attempt_id\":\"bad\\escape\",\"account\":\"alice\",\"deadline_ms\":10}",
        std::string("{\"attempt_id\":\"bad\x01id\",\"account\":\"alice\",\"deadline_ms\":10}", 57),
        std::string("{\"attempt_id\":\"bad\x7fid\",\"account\":\"alice\",\"deadline_ms\":10}", 57),
        "{\"attempt_id\":\"unterminated",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":12",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":\"10\"}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":-}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":99999999999999999999999}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":10} trailing",
        "{\"attempt_id\":\"a1\",\"attempt_id\":\"a2\",\"account\":\"alice\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"account\":\"bob\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":10,\"deadline_ms\":20}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":10,\"extra\":\"x\"}",
        "{\"account\":\"alice\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\"}",
        "{\"attempt_id\":\"bad.id\",\"account\":\"alice\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"account\":\"../root\",\"deadline_ms\":10}",
        "{\"attempt_id\":\"a1\",\"account\":\"alice\",\"deadline_ms\":60001}",
    };
    for (const auto& sample : bad_requests) {
        expect_throw([&] { static_cast<void>(decode_request(sample)); }, "invalid request accepted");
    }

    const auto reply_frame = encode_reply({"attempt-1", "alice", Outcome::ok});
    require(decode_reply(reply_frame, "attempt-1", "alice") == Outcome::ok, "reply round-trip");
    require(decode_packet(reply_frame, "attempt-1", "alice") == Outcome::ok, "packet final round-trip");

    const auto accepted_frame = encode_accepted("attempt-1", "alice");
    require(!decode_packet(accepted_frame, "attempt-1", "alice").has_value(), "accepted packet round-trip");
    expect_throw([&] { static_cast<void>(decode_reply(accepted_frame, "attempt-1", "alice")); },
                 "decode_reply must reject intermediate accepted packet");
    expect_throw([&] { static_cast<void>(decode_packet(accepted_frame, "other", "alice")); },
                 "accepted packet mismatched attempt_id rejected");
    expect_throw([&] { static_cast<void>(decode_packet(accepted_frame, "attempt-1", "bob")); },
                 "accepted packet mismatched account rejected");

    const std::vector<std::string> bad_replies{
        "",
        std::string(max_packet_bytes + 1, ' '),
        "{\"attempt_id\":\"attempt-1\",\"attempt_id\":\"x\",\"account\":\"alice\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"alice\",\"account\":\"bob\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"alice\",\"result\":\"ok\",\"result\":\"busy\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"alice\",\"result\":\"ok\",\"extra\":\"1\"}",
        "{\"account\":\"alice\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"alice\"}",
        "{\"attempt_id\":\"other\",\"account\":\"alice\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"bob\",\"result\":\"ok\"}",
        "{\"attempt_id\":\"attempt-1\",\"account\":\"alice\",\"result\":\"unknown\"}",
    };
    for (const auto& sample : bad_replies) {
        expect_throw([&] { static_cast<void>(decode_reply(sample, "attempt-1", "alice")); },
                     "invalid reply accepted");
    }
}

void test_peer_credentials_and_policy()
{
    const uid_t self_uid = ::geteuid();
    const auto self_name = resolve_system_uid(self_uid);
    require(self_name.has_value() && !self_name->empty(), "resolve own uid");
    require(!resolve_system_uid(static_cast<uid_t>(4294967290U)).has_value(), "resolve missing uid");
    require(!pyloros::deadline::detail::resolve_system_uid_with_buffer(self_uid, 1).has_value(),
            "tiny passwd buffer should fail cleanly");

    int pair[2]{-1, -1};
    require(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0, "socketpair");
    TestSocket a{pair[0]};
    TestSocket b{pair[1]};
    const auto peer = read_peer_credentials(a.get());
    require(peer.pid == ::getpid() && peer.uid == ::geteuid() && peer.gid == ::getegid(),
            "SO_PEERCRED must match current process");
    expect_throw([] { static_cast<void>(read_peer_credentials(-1)); }, "invalid fd peercred");

    CallerPolicy policy;
    policy.delegated_callers[2000] = DelegatedScope::any_account();
    policy.delegated_callers[2001] = DelegatedScope::only({"alice"});
    policy.delegated_callers[2002] = DelegatedScope{};
    policy.resolve_uid = [](uid_t uid) -> std::optional<std::string> {
        if (uid == 3000) {
            return std::string("bob");
        }
        return std::nullopt;
    };

    require(!authorize_caller(PeerCredentials{0, 0, 0}, "alice", policy), "pid <= 0 rejected");
    require(!authorize_caller(PeerCredentials{10, static_cast<uid_t>(-1), 0}, "alice", policy),
            "invalid uid rejected");
    require(!authorize_caller(PeerCredentials{10, 0, static_cast<gid_t>(-1)}, "alice", policy),
            "invalid gid rejected");
    require(!authorize_caller(PeerCredentials{10, 0, 0}, "../root", policy), "invalid account rejected");

    require(authorize_caller(PeerCredentials{10, 0, 0}, "alice", policy), "root allowed");
    require(authorize_caller(PeerCredentials{10, 2000, 2000}, "charlie", policy),
            "wildcard delegated caller allowed");
    require(authorize_caller(PeerCredentials{10, 2001, 2001}, "alice", policy),
            "scoped delegated caller allowed for alice");
    require(!authorize_caller(PeerCredentials{10, 2001, 2001}, "bob", policy),
            "scoped delegated caller rejected for bob");
    require(!authorize_caller(PeerCredentials{10, 2002, 2002}, "alice", policy),
            "default-constructed delegated scope must fail closed");
    require(authorize_caller(PeerCredentials{10, 3000, 3000}, "bob", policy),
            "self-auth allowed for bob");
    require(!authorize_caller(PeerCredentials{10, 3000, 3000}, "alice", policy),
            "self-auth rejected for other account");
    require(!authorize_caller(PeerCredentials{10, 3001, 3001}, "bob", policy),
            "unresolvable uid rejected");

    CallerPolicy system_policy;
    require(authorize_caller(peer, *self_name, system_policy), "system resolver self-auth");
    require(!authorize_caller(peer, "not-this-account-name-xyz", system_policy),
            "system resolver rejects other account");

    // Server SO_PEERCRED authorization (H-3).
    require(authorize_server(PeerCredentials{42, 0, 0}, 0), "valid root server authorized");
    require(!authorize_server(PeerCredentials{0, 0, 0}, 0), "server pid <= 0 rejected");
    require(!authorize_server(PeerCredentials{42, 1000, 1000}, 0), "server wrong uid rejected");
    require(!authorize_server(PeerCredentials{42, 0, static_cast<gid_t>(-1)}, 0),
            "server invalid gid rejected");

    // Socket directory ownership/permission validator (H-3).
    require(pyloros::deadline::detail::valid_socket_directory_metadata(1000, 0700, 1000),
            "0700 owned directory allowed");
    require(pyloros::deadline::detail::valid_socket_directory_metadata(0, 0755, 0),
            "0755 root directory allowed");
    require(!pyloros::deadline::detail::valid_socket_directory_metadata(0, 0700, 1000),
            "wrong owner directory rejected");
    require(!pyloros::deadline::detail::valid_socket_directory_metadata(1000, 0770, 1000),
            "group-writable directory rejected");
    require(!pyloros::deadline::detail::valid_socket_directory_metadata(1000, 0757, 1000),
            "world-writable directory rejected");

    // waitpid EINTR retry helper (M-5).
    {
        static int wait_attempts = 0;
        wait_attempts = 0;
        const auto fake_eintr = [](pid_t pid, int* status, int) -> pid_t {
            ++wait_attempts;
            if (wait_attempts < 3) {
                errno = EINTR;
                return -1;
            }
            if (status != nullptr) {
                *status = 0;
            }
            return pid;
        };
        int st = -1;
        require(pyloros::deadline::detail::waitpid_no_eintr(fake_eintr, 1234, &st, 0) == 1234
                    && wait_attempts == 3 && st == 0,
                "waitpid_no_eintr should retry on EINTR");

        const auto fake_echild = [](pid_t, int*, int) -> pid_t {
            errno = ECHILD;
            return -1;
        };
        require(pyloros::deadline::detail::waitpid_no_eintr(fake_echild, 1234, nullptr, WNOHANG) == -1,
                "waitpid_no_eintr should stop on non-EINTR error");
    }
}

pid_t spawn_exit_child(int exit_code)
{
    const pid_t pid = ::fork();
    require(pid >= 0, "fork failed");
    if (pid == 0) {
        ::_exit(exit_code);
    }
    return pid;
}

pid_t spawn_sleeping_child()
{
    const pid_t pid = ::fork();
    require(pid >= 0, "fork failed");
    if (pid == 0) {
        for (;;) {
            ::pause();
        }
    }
    return pid;
}

WorkerStatus wait_worker_done(Worker& worker)
{
    for (int i = 0; i < 200; ++i) {
        const auto status = worker.poll();
        if (status != WorkerStatus::running) {
            return status;
        }
        std::this_thread::sleep_for(5ms);
    }
    throw std::runtime_error("Timed out waiting for child worker");
}

void test_posix_process_worker()
{
    expect_throw([] { PosixProcessWorker bad(0); }, "pid 0 accepted");

    {
        PosixProcessWorker worker(spawn_exit_child(0));
        require(wait_worker_done(worker) == WorkerStatus::ok, "exit 0 -> ok");
        require(worker.poll() == WorkerStatus::ok, "cached poll ok");
        worker.stop(); // safe no-op after reap
    }
    {
        PosixProcessWorker worker(spawn_exit_child(worker_exit_unavailable));
        require(wait_worker_done(worker) == WorkerStatus::unavailable, "exit 10 -> unavailable");
    }
    {
        PosixProcessWorker worker(spawn_exit_child(42));
        require(wait_worker_done(worker) == WorkerStatus::service_error, "exit 42 -> service_error");
    }
    {
        PosixProcessWorker worker(spawn_sleeping_child());
        require(worker.poll() == WorkerStatus::running, "sleeping child should be running");
        worker.stop();
        require(wait_worker_done(worker) == WorkerStatus::service_error, "killed child -> service_error");
    }
    {
        // Destructor (including polymorphic delete) must SIGKILL and reap an active worker cleanly.
        const pid_t pid = spawn_sleeping_child();
        std::unique_ptr<Worker> worker = std::make_unique<PosixProcessWorker>(pid);
        require(worker->poll() == WorkerStatus::running, "live child before polymorphic dtor");
        worker.reset();
        require(::waitpid(pid, nullptr, WNOHANG) == -1 && errno == ECHILD, "destructor did not collect the worker");
    }
    {
        // A worker that never ends after SIGKILL must not block its owner.
        const pid_t pid = spawn_sleeping_child();
        const auto started = std::chrono::steady_clock::now();
        {
            PosixProcessWorker worker(pid, [](pid_t, int*, int) -> pid_t { return 0; });
            require(worker.poll() == WorkerStatus::running, "worker that never ends");
        }
        require(std::chrono::steady_clock::now() - started >= pyloros::deadline::worker_reap_timeout,
                "destructor gave up before its limit");
        int status = 0;
        require(::waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                "destructor did not kill the worker");
    }
    {
        // Already-reaped child triggers waitpid < 0 (ECHILD).
        const pid_t reaped_pid = spawn_exit_child(0);
        ::waitpid(reaped_pid, nullptr, 0);
        PosixProcessWorker worker(reaped_pid);
        require(worker.poll() == WorkerStatus::service_error, "ECHILD -> service_error");
    }
}

void test_supervisor_lifecycle()
{
    TempDir dir;
    const std::string sock_path = (dir.path / "reader.sock").string();
    const uid_t self_uid = ::geteuid();
    ManualClock clock;
    std::chrono::milliseconds authorization_duration{0};

    auto make_policy = [&] {
        CallerPolicy policy;
        policy.resolve_uid = [&](uid_t uid) -> std::optional<std::string> {
            clock.advance(authorization_duration);
            return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
        };
        return policy;
    };

    auto dummy_factory = [](const Request&) { return std::make_unique<FakeWorker>(); };

    // Invalid supervisor configurations.
    expect_throw([&] {
        SupervisorConfig cfg{sock_path, make_policy(), dummy_factory, {}, 0ms, 50ms, {}};
        Supervisor s(std::move(cfg));
    }, "zero operation_timeout");
    expect_throw([&] {
        SupervisorConfig cfg{sock_path, make_policy(), dummy_factory, {}, 100ms, 0ms, {}};
        Supervisor s(std::move(cfg));
    }, "zero request_read_timeout");
    expect_throw([&] {
        SupervisorConfig cfg{sock_path, make_policy(), {}, {}, 100ms, 50ms, {}};
        Supervisor s(std::move(cfg));
    }, "missing worker factory");
    expect_throw([&] {
        SupervisorConfig cfg{"", make_policy(), dummy_factory, {}, 100ms, 50ms, {}};
        Supervisor s(std::move(cfg));
    }, "empty socket path");
    expect_throw([&] {
        SupervisorConfig cfg{std::string(200, 'a'), make_policy(), dummy_factory, {}, 100ms, 50ms, {}};
        Supervisor s(std::move(cfg));
    }, "oversized socket path");
    expect_throw([&] {
        SupervisorConfig cfg{sock_path, make_policy(), dummy_factory, {}, 100ms, 50ms, {}, -1ms};
        Supervisor s(std::move(cfg));
    }, "negative post_cancel_cooldown");
    expect_throw([&] {
        SupervisorConfig cfg{(dir.path / "missing" / "reader.sock").string(),
                             make_policy(), dummy_factory, {}, 100ms, 50ms, {}};
        Supervisor s(std::move(cfg));
    }, "bind in missing dir");

    FakeWorker* current_worker = nullptr;
    std::atomic<int> worker_stop_calls{0};
    Request last_worker_req;
    bool throw_in_factory = false;
    bool null_in_factory = false;
    bool next_finish_on_stop = true;
    int probe_calls = 0;
    bool probe_result = false;
    bool throw_in_probe = false;
    int enrolled_calls = 0;
    bool account_is_enrolled = true;
    bool throw_in_enrolled = false;
    std::chrono::milliseconds enrolled_duration{0};
    std::chrono::milliseconds probe_duration{0};
    std::chrono::milliseconds factory_duration{0};
    TestSocket* disconnect_during_probe = nullptr;
    TestSocket* disconnect_during_factory = nullptr;

    SupervisorConfig cfg;
    cfg.socket_path = sock_path;
    cfg.policy = make_policy();
    cfg.operation_timeout = 200ms;
    cfg.request_read_timeout = 50ms;
    cfg.clock = [&] { return clock(); };
    cfg.account_enrolled = [&](std::string_view) {
        ++enrolled_calls;
        clock.advance(enrolled_duration);
        if (throw_in_enrolled) {
            throw std::runtime_error("binding read failed");
        }
        return account_is_enrolled;
    };
    cfg.recovery_probe = [&] {
        ++probe_calls;
        clock.advance(probe_duration);
        if (throw_in_probe) {
            throw std::runtime_error("probe failed");
        }
        if (disconnect_during_probe != nullptr) {
            disconnect_during_probe->reset();
        }
        return probe_result;
    };
    cfg.start_worker = [&](const Request& req) -> std::unique_ptr<Worker> {
        last_worker_req = req;
        clock.advance(factory_duration);
        if (disconnect_during_factory != nullptr) {
            disconnect_during_factory->reset();
        }
        if (throw_in_factory) {
            throw std::runtime_error("spawn failed");
        }
        if (null_in_factory) {
            return nullptr;
        }
        auto worker = std::make_unique<FakeWorker>();
        worker->finish_on_stop = next_finish_on_stop;
        worker->external_stop_calls = &worker_stop_calls;
        current_worker = worker.get();
        return worker;
    };

    {
        Supervisor sup(std::move(cfg));
        require(sup.listen_fd() >= 0 && !sup.busy() && !sup.quarantined(), "initial supervisor state");

        // 1. Peer closes before sending request -> ignored.
        {
            auto c = connect_seqpacket(sock_path);
            c.reset();
            sup.step(0ms);
            require(!sup.busy(), "early close must not reserve slot");
        }

        // 2. Malformed & oversized frames rejected pre-admission.
        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, "{bad json");
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "", "") == Outcome::service_error, "malformed frame");
        }
        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, std::string(max_packet_bytes + 10, 'x'));
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "", "") == Outcome::service_error, "oversized frame");
        }

        // 3. Unauthorized caller rejected before deadline/account_enrolled/slot/probe (no oracle!).
        {
            enrolled_calls = 0;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"authz-1", "bob", 0}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "authz-1", "bob") == Outcome::unauthorized,
                    "unauthorized rejected before deadline");
            require(enrolled_calls == 0, "unauthorized caller must never invoke account_enrolled");
        }

        // 4. Non-positive caller deadline rejected before account_enrolled/slot.
        {
            enrolled_calls = 0;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"exp-1", "alice", 0}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "exp-1", "alice") == Outcome::deadline,
                    "zero deadline rejected");
            require(enrolled_calls == 0, "zero deadline must not invoke account_enrolled");
        }

        // 4b. Unenrolled or throwing account_enrolled -> not_enrolled without accepted, worker, or cooldown.
        {
            enrolled_calls = 0;
            account_is_enrolled = false;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"unenr-1", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "unenr-1", "alice") == Outcome::not_enrolled,
                    "unenrolled account returns not_enrolled without accepted");
            require(enrolled_calls == 1 && !sup.busy() && !sup.quarantined()
                        && last_worker_req.attempt_id.empty(),
                    "not_enrolled must not start worker or quarantine");

            throw_in_enrolled = true;
            auto c_throw = connect_seqpacket(sock_path);
            send_frame(c_throw, encode_request({"unenr-throw", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_throw), "unenr-throw", "alice") == Outcome::not_enrolled,
                    "throwing account_enrolled treated as not_enrolled");
            require(enrolled_calls == 2 && !sup.busy() && !sup.quarantined()
                        && last_worker_req.attempt_id.empty(),
                    "throwing account_enrolled must not start worker or arm cooldown");
            throw_in_enrolled = false;
            account_is_enrolled = true;

            // Time spent in account_enrolled counts toward the caller's deadline budget.
            enrolled_duration = 100ms;
            auto c_exp = connect_seqpacket(sock_path);
            send_frame(c_exp, encode_request({"enr-exp", "alice", 100}));
            sup.step(0ms);
            enrolled_duration = 0ms;
            require(decode_reply(recv_frame(c_exp), "enr-exp", "alice") == Outcome::deadline,
                    "account_enrolled time counts toward the request deadline");
            require(!sup.busy() && last_worker_req.attempt_id.empty(),
                    "request expiring during account_enrolled must not start worker");
        }

        // 5. Silent peers beyond cap and read_timeout never block valid requests.
        {
            std::vector<TestSocket> silent;
            for (std::size_t i = 0; i < max_pending_handshakes; ++i) {
                silent.push_back(connect_seqpacket(sock_path));
            }
            sup.step(0ms);
            // Overflow beyond max_pending_handshakes must be accepted and dropped immediately.
            silent.push_back(connect_seqpacket(sock_path));
            sup.step(0ms);
            clock.advance(25ms);
            sup.step(0ms); // still within read_deadline
            clock.advance(30ms);
            sup.step(0ms); // timed out silent peers evicted
        }

        {
            auto c = connect_seqpacket(sock_path);
            sup.step(0ms);
            clock.advance(51ms);
            send_frame(c, encode_request({"late-frame", "alice", 100}));
            sup.step(0ms);
            require(!sup.busy() && last_worker_req.attempt_id.empty(),
                    "Frame arriving after the read deadline must not start a worker");
        }

        // 6. Worker factory throw and null worker -> service_error.
        {
            throw_in_factory = true;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"f-throw", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "f-throw", "alice") == Outcome::service_error,
                    "factory throw");
            throw_in_factory = false;

            null_in_factory = true;
            auto c2 = connect_seqpacket(sock_path);
            send_frame(c2, encode_request({"f-null", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c2), "f-null", "alice") == Outcome::service_error,
                    "factory null");
            null_in_factory = false;
        }

        // 7. Accepted outcomes (ok, unavailable, service_error) + budget clamping + busy + 2s cooldown.
        for (const auto [wstat, expected] : {
                 std::pair{WorkerStatus::ok, Outcome::ok},
                 std::pair{WorkerStatus::unavailable, Outcome::unavailable},
                 std::pair{WorkerStatus::service_error, Outcome::service_error},
             }) {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"run-1", "alice", 5000}));
            sup.step(0ms);
            require(sup.busy() && last_worker_req.deadline_ms == 200, "budget clamped to operation_timeout");
            require_accepted(c, "run-1", "alice");

            // Concurrent request sees busy without an accepted packet.
            auto c_busy = connect_seqpacket(sock_path);
            send_frame(c_busy, encode_request({"busy-1", "alice", 10}));
            authorization_duration = 10ms;
            sup.step(0ms);
            authorization_duration = 0ms;
            require(decode_reply(recv_frame(c_busy), "busy-1", "alice") == Outcome::busy,
                    "occupied slot remains busy after authorization consumes the caller's budget");

            current_worker->status.store(wstat);
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "run-1", "alice") == expected, "worker outcome");
            require(!sup.busy() && !sup.quarantined(), "clean finish leaves no quarantine");

            if (expected != Outcome::ok) {
                // Non-ok accepted outcome arms the 2s post-cancel cooldown (busy without accepted).
                auto c_cool0 = connect_seqpacket(sock_path);
                send_frame(c_cool0, encode_request({"cool-0", "alice", 100}));
                sup.step(0ms);
                require(decode_reply(recv_frame(c_cool0), "cool-0", "alice") == Outcome::busy,
                        "immediate request during post-cancel cooldown must return busy");
                require(!sup.busy() && last_worker_req.attempt_id == "run-1",
                        "cooldown rejection must not start a worker");

                // Authorization, non-positive deadline, and not_enrolled checks precede cooldown busy.
                auto c_cool_authz = connect_seqpacket(sock_path);
                send_frame(c_cool_authz, encode_request({"cool-authz", "bob", 100}));
                sup.step(0ms);
                require(decode_reply(recv_frame(c_cool_authz), "cool-authz", "bob") == Outcome::unauthorized,
                        "unauthorized rejected even during cooldown");

                auto c_cool_zero = connect_seqpacket(sock_path);
                send_frame(c_cool_zero, encode_request({"cool-zero", "alice", 0}));
                sup.step(0ms);
                require(decode_reply(recv_frame(c_cool_zero), "cool-zero", "alice") == Outcome::deadline,
                        "non-positive deadline rejected even during cooldown");

                account_is_enrolled = false;
                auto c_cool_unenr = connect_seqpacket(sock_path);
                send_frame(c_cool_unenr, encode_request({"cool-unenr", "alice", 100}));
                sup.step(0ms);
                require(decode_reply(recv_frame(c_cool_unenr), "cool-unenr", "alice") == Outcome::not_enrolled,
                        "not_enrolled rejected before busy even during cooldown");
                account_is_enrolled = true;

                clock.advance(default_post_cancel_cooldown - 1ms);
                auto c_cool_edge = connect_seqpacket(sock_path);
                send_frame(c_cool_edge, encode_request({"cool-edge", "alice", 100}));
                sup.step(0ms);
                require(decode_reply(recv_frame(c_cool_edge), "cool-edge", "alice") == Outcome::busy,
                        "cooldown still active 1ms before expiry");
                clock.advance(1ms);
            }
        }

        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"authz-expired", "alice", 10}));
            authorization_duration = 10ms;
            sup.step(0ms);
            authorization_duration = 0ms;
            require(decode_reply(recv_frame(c), "authz-expired", "alice") == Outcome::deadline,
                    "authorization time counts toward the operation deadline");
            require(!sup.busy() && last_worker_req.attempt_id == "run-1",
                    "request expiring during authorization must not start a worker");
        }

        // 8. Worker exits cleanly right at deadline -> deadline reply, NO quarantine, 2s cooldown!
        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"late-clean", "alice", 50}));
            sup.step(0ms);
            require(last_worker_req.deadline_ms == 50, "caller smaller deadline respected");
            require_accepted(c, "late-clean", "alice");
            current_worker->status.store(WorkerStatus::ok);
            clock.advance(50ms);
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "late-clean", "alice") == Outcome::deadline,
                    "late clean exit discarded as deadline");
            require(!sup.busy() && !sup.quarantined(), "clean late exit must not quarantine");

            clock.advance(default_post_cancel_cooldown - 1ms);
            auto c_cool = connect_seqpacket(sock_path);
            send_frame(c_cool, encode_request({"late-cool", "alice", 50}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_cool), "late-cool", "alice") == Outcome::busy,
                    "late clean deadline must enforce 2s cooldown");
            clock.advance(1ms);
        }

        // 9. Worker exits cleanly after client disconnects -> discarded, NO quarantine, 2s cooldown!
        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"disc-clean", "alice", 100}));
            sup.step(0ms);
            require_accepted(c, "disc-clean", "alice");
            current_worker->status.store(WorkerStatus::ok);
            c.reset();
            sup.step(0ms);
            require(!sup.busy() && !sup.quarantined(), "clean exit after disconnect must not quarantine");

            clock.advance(default_post_cancel_cooldown - 1ms);
            auto c_cool = connect_seqpacket(sock_path);
            send_frame(c_cool, encode_request({"disc-cool", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_cool), "disc-cool", "alice") == Outcome::busy,
                    "clean exit after disconnect must enforce 2s cooldown");
            clock.advance(1ms);
        }

        // 10. Running worker hits deadline with async reap -> stays busy until reaped + 2s cooldown, then quarantined!
        {
            next_finish_on_stop = false;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"retire-1", "alice", 80}));
            sup.step(0ms);
            require_accepted(c, "retire-1", "alice");
            worker_stop_calls.store(0);
            clock.advance(80ms);
            sup.step(0ms);
            require(decode_reply(recv_frame(c), "retire-1", "alice") == Outcome::deadline,
                    "deadline reply sent on forced stop");
            require(worker_stop_calls.load() == 1, "worker stop invoked");
            require(sup.busy() && sup.quarantined(), "retiring worker keeps slot busy and quarantined");

            // While retiring, a new request still sees busy (probe NOT called yet).
            auto c_busy = connect_seqpacket(sock_path);
            send_frame(c_busy, encode_request({"retire-busy", "alice", 80}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_busy), "retire-busy", "alice") == Outcome::busy,
                    "retiring slot returns busy");
            require(probe_calls == 0, "probe not called while retiring");

            // Reap worker -> no longer busy, still quarantined, 2s cooldown armed from reap time.
            current_worker->status.store(WorkerStatus::service_error);
            sup.step(0ms);
            require(!sup.busy() && sup.quarantined(), "reaped worker stays quarantined");

            // During the 2s cooldown after reap, requests return busy without invoking recovery_probe.
            clock.advance(default_post_cancel_cooldown - 1ms);
            auto c_reap_cool = connect_seqpacket(sock_path);
            send_frame(c_reap_cool, encode_request({"reap-cool", "alice", 80}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_reap_cool), "reap-cool", "alice") == Outcome::busy,
                    "cooldown after retiring reap returns busy");
            require(probe_calls == 0, "recovery probe must not run during post-cancel cooldown");
            clock.advance(1ms);

            // Failing recovery probe keeps quarantine and returns unavailable without arming cooldown.
            probe_result = false;
            probe_duration = 80ms;
            auto c_unavail = connect_seqpacket(sock_path);
            send_frame(c_unavail, encode_request({"q-fail", "alice", 80}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_unavail), "q-fail", "alice") == Outcome::unavailable,
                    "failing probe returns unavailable");
            require(probe_calls == 1 && sup.quarantined(), "quarantine preserved after failed probe");

            throw_in_probe = true;
            auto c_probe_error = connect_seqpacket(sock_path);
            send_frame(c_probe_error, encode_request({"q-throw", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_probe_error), "q-throw", "alice") == Outcome::unavailable,
                    "throwing probe returns unavailable");
            require(probe_calls == 2 && sup.quarantined() && !sup.busy()
                        && last_worker_req.attempt_id == "retire-1",
                    "throwing probe preserves quarantine without starting a worker");
            throw_in_probe = false;

            // Recovery and factory time count toward the original deadline.
            probe_result = true;
            probe_duration = 30ms;
            factory_duration = 20ms;
            next_finish_on_stop = true;
            auto c_rec = connect_seqpacket(sock_path);
            send_frame(c_rec, encode_request({"q-pass", "alice", 80}));
            sup.step(0ms);
            require(probe_calls == 3 && !sup.quarantined() && sup.busy(), "probe cleared quarantine");
            require(last_worker_req.deadline_ms == 50, "worker budget excludes recovery time");
            require_accepted(c_rec, "q-pass", "alice");
            clock.advance(30ms);
            sup.step(0ms);
            require(decode_reply(recv_frame(c_rec), "q-pass", "alice") == Outcome::deadline,
                    "original deadline includes recovery and factory time");
            require(!sup.busy() && sup.quarantined(), "late running worker was stopped");
            factory_duration = 0ms;
            clock.advance(default_post_cancel_cooldown);

            // Successful recovery clears quarantine even after the caller's budget is exhausted.
            probe_duration = 80ms;
            auto c_expired = connect_seqpacket(sock_path);
            send_frame(c_expired, encode_request({"q-expired", "alice", 80}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_expired), "q-expired", "alice") == Outcome::deadline,
                    "recovered request exhausted its entire budget in the probe");
            require(!sup.busy() && !sup.quarantined() && last_worker_req.attempt_id == "q-pass",
                    "expired request must keep the recovery without starting a worker");
            probe_duration = 0ms;
        }

        // 11. Client disconnects while worker is running (synchronous stop) -> quarantined + 2s cooldown.
        {
            next_finish_on_stop = true;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"disc-kill", "alice", 100}));
            sup.step(0ms);
            require_accepted(c, "disc-kill", "alice");
            worker_stop_calls.store(0);
            c.reset();
            sup.step(0ms);
            require(worker_stop_calls.load() == 1, "disconnect killed running worker");
            require(!sup.busy() && sup.quarantined(), "sync stop cleared busy and quarantined");

            clock.advance(default_post_cancel_cooldown - 1ms);
            auto c_cool = connect_seqpacket(sock_path);
            send_frame(c_cool, encode_request({"disc-kill-cool", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_cool), "disc-kill-cool", "alice") == Outcome::busy,
                    "sync disconnect stop must enforce 2s cooldown");
            clock.advance(1ms);
        }

        {
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"disc-probe", "alice", 100}));
            disconnect_during_probe = &c;
            sup.step(0ms);
            disconnect_during_probe = nullptr;
            require(!sup.busy() && !sup.quarantined() && last_worker_req.attempt_id == "disc-kill",
                    "disconnected request must keep the recovery without starting a worker");
        }

        // 11b. Client disconnects while worker factory runs -> failed accepted send stops worker & arms cooldown.
        {
            next_finish_on_stop = true;
            worker_stop_calls.store(0);
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"disc-accept", "alice", 100}));
            disconnect_during_factory = &c;
            sup.step(0ms);
            disconnect_during_factory = nullptr;
            require(worker_stop_calls.load() == 1, "failed accepted send must stop started worker");
            require(!sup.busy() && sup.quarantined(), "failed accepted send must quarantine worker");

            auto c_cool = connect_seqpacket(sock_path);
            send_frame(c_cool, encode_request({"disc-accept-cool", "alice", 100}));
            sup.step(0ms);
            require(decode_reply(recv_frame(c_cool), "disc-accept-cool", "alice") == Outcome::busy,
                    "failed accepted send must arm post-cancel cooldown");
            clock.advance(default_post_cancel_cooldown);
        }

        // 12. Leave an active worker when Supervisor is destroyed to verify destructor cleanup.
        {
            probe_result = true;
            auto c = connect_seqpacket(sock_path);
            send_frame(c, encode_request({"dtor-active", "alice", 100}));
            sup.step(0ms);
            require(sup.busy(), "active worker before supervisor dtor");
            require_accepted(c, "dtor-active", "alice");
        }
    }
    require(!fs::exists(sock_path), "supervisor destructor must unlink socket");

    // 13. Quarantine without any configured recovery_probe must fail closed.
    {
        SupervisorConfig no_probe_cfg;
        no_probe_cfg.socket_path = sock_path;
        no_probe_cfg.policy = make_policy();
        no_probe_cfg.operation_timeout = 100ms;
        no_probe_cfg.request_read_timeout = 50ms;
        no_probe_cfg.clock = [&] { return clock(); };
        no_probe_cfg.start_worker = [&](const Request&) {
            auto w = std::make_unique<FakeWorker>();
            current_worker = w.get();
            return w;
        };
        Supervisor sup(std::move(no_probe_cfg));
        auto c = connect_seqpacket(sock_path);
        send_frame(c, encode_request({"no-probe-1", "alice", 40}));
        sup.step(0ms);
        require_accepted(c, "no-probe-1", "alice");
        clock.advance(40ms);
        sup.step(0ms);
        require(decode_reply(recv_frame(c), "no-probe-1", "alice") == Outcome::deadline,
                "no-probe timeout");
        clock.advance(default_post_cancel_cooldown);

        auto c2 = connect_seqpacket(sock_path);
        send_frame(c2, encode_request({"no-probe-2", "alice", 40}));
        sup.step(0ms);
        require(decode_reply(recv_frame(c2), "no-probe-2", "alice") == Outcome::unavailable,
                "missing recovery_probe must fail closed");
    }
}

std::atomic<int> usr1_received{0};

void usr1_handler(int)
{
    usr1_received.fetch_add(1);
}

void test_client_and_eintr()
{
    TempDir dir;
    const std::string sock_path = (dir.path / "client.sock").string();
    const auto self_name = resolve_system_uid(::geteuid());
    require(self_name.has_value(), "own account name");

    // Client-side immediate rejections.
    require(request_operation(sock_path, {"id1", *self_name, 100}, 0ms) == Outcome::deadline,
            "zero client timeout");
    require(request_operation(sock_path, {"", *self_name, 100}, 100ms) == Outcome::service_error,
            "bad attempt id");
    require(request_operation(sock_path, {"id1", *self_name, 100}, 100ms) == Outcome::service_error,
            "missing socket path");
    require(request_operation(std::string(200, 'x'), {"id1", *self_name, 100}, 100ms)
                == Outcome::service_error,
            "oversized socket path");

    // Client connect EAGAIN -> Outcome::busy (filled backlog on non-accepting listener).
    {
        const std::string full_path = (dir.path / "full.sock").string();
        int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        require(lfd >= 0, "backlog listener");
        TestSocket listener{lfd};
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, full_path.data(), full_path.size() + 1);
        const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + full_path.size() + 1);
        require(::bind(listener.get(), static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0
                    && ::listen(listener.get(), 1) == 0,
                "bind/listen backlog");
        std::vector<TestSocket> fillers;
        bool saw_busy = false;
        for (int i = 0; i < 64; ++i) {
            if (request_operation(full_path, {"b1", *self_name, 50}, 50ms) == Outcome::busy) {
                saw_busy = true;
                break;
            }
            int cfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (cfd >= 0) {
                if (::connect(cfd, static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0) {
                    fillers.emplace_back(cfd);
                } else {
                    ::close(cfd);
                }
            }
        }
        require(saw_busy, "full Unix backlog must yield Outcome::busy");
    }

    // End-to-end multithreaded supervisor + client (including on_accepted, EINTR, and client timeout).
    std::atomic<bool> stop_server{false};
    std::atomic<bool> hold_worker{false};
    std::atomic<bool> worker_started{false};
    std::atomic<int> live_stop_calls{0};

    SupervisorConfig cfg;
    cfg.socket_path = sock_path;
    cfg.operation_timeout = 500ms;
    cfg.request_read_timeout = 100ms;
    cfg.post_cancel_cooldown = 0ms;
    cfg.start_worker = [&](const Request&) -> std::unique_ptr<Worker> {
        worker_started.store(true);
        struct HeldWorker final : Worker {
            std::atomic<bool>& hold;
            std::atomic<int>& stops;
            HeldWorker(std::atomic<bool>& flag, std::atomic<int>& stop_counter)
                : hold(flag), stops(stop_counter) {}
            WorkerStatus poll() override { return hold.load() ? WorkerStatus::running : WorkerStatus::ok; }
            void stop() override
            {
                stops.fetch_add(1);
                hold.store(false);
            }
        };
        return std::make_unique<HeldWorker>(hold_worker, live_stop_calls);
    };
    cfg.recovery_probe = [] { return true; };

    Supervisor sup(std::move(cfg));
    struct ObservedSupervisorState {
        bool busy{false};
        bool quarantined{false};
        int stop_calls{0};
        std::uint64_t generation{0};
    };
    std::mutex observed_mutex;
    ObservedSupervisorState observed{};
    auto read_observed = [&] {
        std::scoped_lock lock(observed_mutex);
        return observed;
    };
    std::thread server_thread([&] {
        while (!stop_server.load()) {
            sup.step(10ms);
            // HeldWorker::stop() runs synchronously inside sup.step() on this thread,
            // so publishing stop_calls alongside busy/quarantined guarantees each
            // snapshot reflects state from the current request rather than an earlier step.
            const bool busy_now = sup.busy();
            const bool quarantined_now = sup.quarantined();
            const int stops_now = live_stop_calls.load();
            {
                std::scoped_lock lock(observed_mutex);
                observed.busy = busy_now;
                observed.quarantined = quarantined_now;
                observed.stop_calls = stops_now;
                ++observed.generation;
            }
        }
    });

    // Normal OK request without and with on_accepted callback.
    require(request_operation(sock_path, {"live-ok", *self_name, 300}, 500ms) == Outcome::ok,
            "live client ok");
    int accepted_calls = 0;
    require(request_operation(sock_path, {"live-uid-ok", *self_name, 300}, 500ms, {}, ::geteuid(),
                              [&] { ++accepted_calls; })
                == Outcome::ok
                && accepted_calls == 1,
            "live client ok with verified server UID and on_accepted");
    const uid_t wrong_server_uid = ::geteuid() == 0 ? static_cast<uid_t>(1) : static_cast<uid_t>(0);
    accepted_calls = 0;
    require(request_operation(sock_path, {"live-uid-bad", *self_name, 300}, 500ms, {}, wrong_server_uid,
                              [&] { ++accepted_calls; })
                == Outcome::unauthorized
                && accepted_calls == 0,
            "live client must reject mismatched server UID before sending request");

    // Pre-acceptance rejection (unauthorized/deadline) must not invoke on_accepted.
    accepted_calls = 0;
    require(request_operation(sock_path, {"live-unauth", "not-this-account-name-xyz", 300}, 500ms, {},
                              ::geteuid(), [&] { ++accepted_calls; })
                == Outcome::unauthorized
                && accepted_calls == 0,
            "unauthorized reply must not invoke on_accepted");
    require(request_operation(sock_path, {"live-zero", *self_name, 0}, 500ms, {}, ::geteuid(),
                              [&] { ++accepted_calls; })
                == Outcome::deadline
                && accepted_calls == 0,
            "pre-acceptance deadline must not invoke on_accepted");

    // Throwing std::exception or non-std::exception in on_accepted closes socket and stops worker.
    hold_worker.store(true);
    const int first_expected_stops = live_stop_calls.load() + 1;
    accepted_calls = 0;
    require(request_operation(sock_path, {"live-conv-err", *self_name, 500}, 500ms, {}, ::geteuid(),
                              [&] {
                                  ++accepted_calls;
                                  throw std::runtime_error("PAM conversation failed");
                              })
                == Outcome::service_error
                && accepted_calls == 1,
            "throwing on_accepted must abort with service_error");
    ObservedSupervisorState snap = read_observed();
    for (int i = 0; i < 100 && (snap.stop_calls < first_expected_stops || snap.busy); ++i) {
        std::this_thread::sleep_for(5ms);
        snap = read_observed();
    }
    require(snap.stop_calls == first_expected_stops && !snap.busy && snap.quarantined,
            "throwing on_accepted must close client socket so supervisor kills worker");

    hold_worker.store(true);
    const int second_expected_stops = first_expected_stops + 1;
    accepted_calls = 0;
    require(request_operation(sock_path, {"live-nonstd-err", *self_name, 500}, 500ms, {}, ::geteuid(),
                              [&] {
                                  ++accepted_calls;
                                  throw 42;
                              })
                == Outcome::service_error
                && accepted_calls == 1,
            "non-std exception in on_accepted must abort with service_error");
    snap = read_observed();
    for (int i = 0; i < 100 && (snap.stop_calls < second_expected_stops || snap.busy); ++i) {
        std::this_thread::sleep_for(5ms);
        snap = read_observed();
    }
    require(snap.stop_calls == second_expected_stops && !snap.busy && snap.quarantined,
            "non-std exception in on_accepted must close client socket so supervisor kills worker");

    // Client timeout while worker is held (poll returns 0).
    hold_worker.store(true);
    accepted_calls = 0;
    require(request_operation(sock_path, {"live-to", *self_name, 500}, 40ms, {}, std::nullopt,
                              [&] { ++accepted_calls; })
                == Outcome::deadline
                && accepted_calls == 1,
            "live client timeout after accepted");
    hold_worker.store(false);

    // Wait for at least one full step after releasing the held worker before next test.
    const auto after_release_gen = read_observed().generation;
    snap = read_observed();
    for (int i = 0; i < 50 && (snap.generation < after_release_gen + 2 || snap.busy); ++i) {
        std::this_thread::sleep_for(5ms);
        snap = read_observed();
    }
    require(snap.generation >= after_release_gen + 2 && !snap.busy,
            "supervisor did not finish cleanup after client timeout");

    // Client EINTR resilience: signal arrives during poll(), client retries and succeeds.
    struct sigaction sa{};
    sa.sa_handler = usr1_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    struct sigaction old_sa{};
    require(::sigaction(SIGUSR1, &sa, &old_sa) == 0, "install SIGUSR1");

    hold_worker.store(true);
    worker_started.store(false);
    const pthread_t main_tid = ::pthread_self();
    std::thread kicker([&] {
        for (int i = 0; i < 100 && !worker_started.load(); ++i) {
            std::this_thread::sleep_for(2ms);
        }
        std::this_thread::sleep_for(10ms);
        ::pthread_kill(main_tid, SIGUSR1);
        std::this_thread::sleep_for(15ms);
        hold_worker.store(false);
    });
    require(request_operation(sock_path, {"live-eintr", *self_name, 500}, 500ms) == Outcome::ok,
            "client should survive EINTR during poll");
    kicker.join();
    ::sigaction(SIGUSR1, &old_sa, nullptr);
    require(usr1_received.load() >= 1, "SIGUSR1 should have interrupted poll");

    // Post-connect deadline expiry via stepping clock.
    {
        int calls = 0;
        const auto t0 = std::chrono::steady_clock::now();
        Clock step_clock = [&] {
            ++calls;
            return calls == 1 ? t0 : t0 + 100ms;
        };
        require(request_operation(sock_path, {"step-conn", *self_name, 200}, 50ms, step_clock)
                    == Outcome::deadline,
                "post-connect deadline expiry");
    }

    // Post-recv deadline expiry via stepping clock.
    {
        int calls = 0;
        const auto t0 = std::chrono::steady_clock::now();
        Clock step_clock = [&] {
            ++calls;
            // Call 1: deadline calc; Call 2: post-connect; Call 3: wait_socket_ready; Call 4: post-recv
            return calls <= 3 ? t0 : t0 + 100ms;
        };
        require(request_operation(sock_path, {"step-recv", *self_name, 200}, 50ms, step_clock)
                    == Outcome::deadline,
                "post-recv late reply must be discarded as deadline");
    }

    // Loop-top expiry inside wait_socket_ready (call 3 sees now >= deadline).
    {
        int calls = 0;
        const auto t0 = std::chrono::steady_clock::now();
        Clock step_clock = [&] {
            ++calls;
            return calls <= 2 ? t0 : t0 + 100ms;
        };
        require(request_operation(sock_path, {"step-wait", *self_name, 200}, 50ms, step_clock)
                    == Outcome::deadline,
                "pre-poll deadline expiry");
    }

    // Deadline expiry caused while on_accepted runs.
    {
        ManualClock step_clock;
        int cb_calls = 0;
        require(request_operation(sock_path, {"step-accepted", *self_name, 200}, 50ms,
                                  [&] { return step_clock(); }, std::nullopt,
                                  [&] {
                                      ++cb_calls;
                                      step_clock.advance(50ms);
                                  })
                    == Outcome::deadline
                    && cb_calls == 1,
                "deadline exhausted in on_accepted must return deadline");
    }

    stop_server.store(true);
    server_thread.join();

    // Custom bad-reply server tests (protocol violations, mismatched attempt_id, oversized reply, EOF).
    {
        const std::string bad_path = (dir.path / "bad.sock").string();
        int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        require(lfd >= 0, "bad server socket");
        TestSocket listener{lfd};
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, bad_path.data(), bad_path.size() + 1);
        const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + bad_path.size() + 1);
        require(::bind(listener.get(), static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0
                    && ::listen(listener.get(), 8) == 0,
                "bad server bind/listen");

        std::thread responder([&] {
            for (int mode = 0; mode < 7; ++mode) {
                int cfd = ::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) {
                    return;
                }
                TestSocket client{cfd};
                char buf[512]{};
                static_cast<void>(::recv(client.get(), buf, sizeof(buf), 0));
                if (mode == 0) {
                    // "ok" without prior "accepted".
                    const auto ok = encode_reply({"id-ok", *self_name, Outcome::ok});
                    static_cast<void>(::send(client.get(), ok.data(), ok.size(), MSG_NOSIGNAL));
                } else if (mode == 1) {
                    // Duplicate "accepted".
                    const auto acc = encode_accepted("id-ok", *self_name);
                    static_cast<void>(::send(client.get(), acc.data(), acc.size(), MSG_NOSIGNAL));
                    static_cast<void>(::send(client.get(), acc.data(), acc.size(), MSG_NOSIGNAL));
                } else if (mode == 2) {
                    // Mismatched attempt_id in "accepted".
                    const auto wrong_acc = encode_accepted("wrong-id", *self_name);
                    static_cast<void>(::send(client.get(), wrong_acc.data(), wrong_acc.size(), MSG_NOSIGNAL));
                } else if (mode == 3) {
                    // Valid "accepted" then mismatched attempt_id in final reply.
                    const auto acc = encode_accepted("id-ok", *self_name);
                    const auto wrong = encode_reply({"wrong-id", *self_name, Outcome::ok});
                    static_cast<void>(::send(client.get(), acc.data(), acc.size(), MSG_NOSIGNAL));
                    static_cast<void>(::send(client.get(), wrong.data(), wrong.size(), MSG_NOSIGNAL));
                } else if (mode == 4) {
                    const std::string huge(max_packet_bytes + 5, 'z');
                    static_cast<void>(::send(client.get(), huge.data(), huge.size(), MSG_NOSIGNAL));
                } else if (mode == 5) {
                    // Valid "accepted" then close without final reply (EOF).
                    const auto acc = encode_accepted("id-ok", *self_name);
                    static_cast<void>(::send(client.get(), acc.data(), acc.size(), MSG_NOSIGNAL));
                }
                // mode == 6: close immediately without reply (EOF)
            }
        });

        int bad_accepted = 0;
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 0,
                "ok without prior accepted rejected");
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 1,
                "duplicate accepted rejected");
        bad_accepted = 0;
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 0,
                "mismatched accepted id rejected");
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 1,
                "mismatched final reply id rejected");
        bad_accepted = 0;
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 0,
                "oversized reply rejected");
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 1,
                "eof after accepted rejected");
        bad_accepted = 0;
        require(request_operation(bad_path, {"id-ok", *self_name, 200}, 200ms, {}, std::nullopt,
                                  [&] { ++bad_accepted; })
                    == Outcome::service_error
                    && bad_accepted == 0,
                "eof reply rejected");
        responder.join();
    }

    // Listener security hardening: reject embedded NUL, relative path, symlink parent, and world-writable dir.
    {
        auto make_bad_cfg = [&](std::string path) {
            SupervisorConfig bad_cfg;
            bad_cfg.socket_path = std::move(path);
            bad_cfg.start_worker = [](const Request&) { return std::make_unique<FakeWorker>(); };
            return bad_cfg;
        };
        const std::string nul_path = (dir.path / "a").string() + std::string("\0b.sock", 7);
        expect_throw([&] { Supervisor s(make_bad_cfg(nul_path)); }, "embedded NUL socket path rejected");
        expect_throw([&] { Supervisor s(make_bad_cfg("relative.sock")); }, "relative socket path rejected");
        expect_throw([&] { Supervisor s(make_bad_cfg("/pyloros-root-test.sock")); },
                     "root-level or non-owned parent dir rejected");

        const auto sym_parent = dir.path / "sym-parent";
        fs::create_symlink(dir.path, sym_parent);
        expect_throw([&] { Supervisor s(make_bad_cfg((sym_parent / "s.sock").string())); },
                     "symlink parent directory rejected");

        const auto open_dir = dir.path / "writable-dir";
        fs::create_directory(open_dir);
        require(::chmod(open_dir.c_str(), 0777) == 0, "chmod writable dir");
        expect_throw([&] { Supervisor s(make_bad_cfg((open_dir / "s.sock").string())); },
                     "world-writable parent directory rejected");

        // Bounded accept_incoming burst (> max_accepts_per_step connections before step).
        const auto burst_dir = dir.path / "burst";
        fs::create_directory(burst_dir);
        require(::chmod(burst_dir.c_str(), 0700) == 0, "chmod burst dir");
        const std::string burst_sock = (burst_dir / "b.sock").string();
        Supervisor burst_sup(make_bad_cfg(burst_sock));
        expect_throw([&] { Supervisor dup(make_bad_cfg(burst_sock)); },
                     "duplicate bind on existing socket path rejected");
        std::vector<TestSocket> flood;
        flood.reserve(max_accepts_per_step + 4);
        for (std::size_t i = 0; i < max_accepts_per_step + 4; ++i) {
            int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) {
                break;
            }
            TestSocket s{fd};
            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            std::memcpy(addr.sun_path, burst_sock.data(), burst_sock.size() + 1);
            const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + burst_sock.size() + 1);
            if (::connect(s.get(), static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0) {
                flood.push_back(std::move(s));
            }
        }
        // Drain bounded batch cleanly without starving the event loop.
        burst_sup.step(1ms);
        burst_sup.step(1ms);
    }
}

} // namespace

int main()
{
    try {
        test_protocol_and_validation();
        test_peer_credentials_and_policy();
        test_posix_process_worker();
        test_supervisor_lifecycle();
        test_client_and_eintr();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
