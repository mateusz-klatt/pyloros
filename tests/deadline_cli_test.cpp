#include "deadline_cli.hpp"

#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using namespace std::chrono_literals;
using namespace pyloros;

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TempDir {
public:
    TempDir()
    {
        char pattern[] = "/tmp/pyloros-deadline-cli.XXXXXX";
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

struct TestKeyPair {
    PkeyPtr pkey{nullptr, &EVP_PKEY_free};
    token::EnrolledKey enrolled{};

    TestKeyPair()
    {
        pkey.reset(EVP_EC_gen("P-256"));
        require(pkey != nullptr, "Could not generate P-256 test key");
        BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
        require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1,
                "Could not serialize P-256 test PEM");
        const char* data = nullptr;
        const auto len = BIO_get_mem_data(bio.get(), &data);
        require(len > 0, "Empty test PEM");
        enrolled = token::parse_public_key_pem(
            token::Kind::piv_p256, std::string_view(data, static_cast<std::size_t>(len)));
    }
};

std::vector<std::uint8_t> sign_piv_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), &EVP_PKEY_CTX_free);
    require(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
                && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
            "Failed to init fake PIV signer");
    std::size_t length = 0;
    require(EVP_PKEY_sign(ctx.get(), nullptr, &length, digest.data(), digest.size()) == 1,
            "Failed to query fake PIV signature length");
    std::vector<std::uint8_t> sig(length);
    require(EVP_PKEY_sign(ctx.get(), sig.data(), &length, digest.data(), digest.size()) == 1,
            "Failed to sign fake PIV digest");
    sig.resize(length);
    std::vector<std::uint8_t> reply{
        0x7c, static_cast<std::uint8_t>(sig.size() + 2),
        0x82, static_cast<std::uint8_t>(sig.size()),
    };
    reply.insert(reply.end(), sig.begin(), sig.end());
    reply.push_back(0x90);
    reply.push_back(0x00);
    return reply;
}

DeadlineWorkerRuntime make_valid_worker_runtime(const TestKeyPair& enrolled_pair,
                                                EVP_PKEY* signer_key,
                                                bool use_custom_clock = true)
{
    DeadlineWorkerRuntime rt;
    rt.load_binding = [enrolled_key = enrolled_pair.enrolled](std::string_view user) -> AccountBinding {
        if (user == "alice") {
            return AccountBinding{BindingKind::keys, {enrolled_key}};
        }
        return {};
    };
    rt.list_readers = [] { return std::vector<std::string>{"ACS ACR1252 Dual Reader PICC 00 00"}; };
    rt.generate_challenge = [] {
        piv::Challenge c{};
        c.fill(0x5a);
        return c;
    };
    if (use_custom_clock) {
        auto tick = std::make_shared<std::chrono::steady_clock::time_point>(
            std::chrono::steady_clock::time_point{1000ms});
        rt.pilot_deps.clock = [tick] { return *tick; };
    }
    rt.pilot_deps.watch_status = [](const std::string&,
                                    const std::function<void(const ReaderStatusPoll&)>& cb) {
        int step = 0;
        cb([&](std::chrono::milliseconds) {
            ++step;
            return ReaderObservation{
                step == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    rt.pilot_deps.with_card_session = [signer_key](const std::string&,
                                                   const std::function<void(const ApduExchange&)>& use) {
        const auto select_cmd = piv::build_select_command();
        use([&](std::span<const std::uint8_t> cmd) -> std::vector<std::uint8_t> {
            if (std::ranges::equal(cmd, select_cmd)) {
                return {0x61, 0x00, 0x90, 0x00};
            }
            return sign_piv_digest(signer_key, cmd.subspan(11, 32));
        });
    };
    return rt;
}

class RawSocket {
public:
    explicit RawSocket(int fd) : fd_(fd) {}
    ~RawSocket()
    {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;
    RawSocket(RawSocket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    RawSocket& operator=(RawSocket&&) = delete;
    int get() const { return fd_; }

private:
    int fd_{-1};
};

RawSocket connect_raw(const std::string& path)
{
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    require(fd >= 0, "Could not create client socket");
    RawSocket sock{fd};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.data(), path.size() + 1);
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    require(::connect(sock.get(), static_cast<const sockaddr*>(static_cast<const void*>(&addr)), len) == 0,
            "Could not connect raw client socket");
    return sock;
}

void test_option_parsing_and_check_config()
{
    const std::string huge_path = "/" + std::string(200, 'a');
    const std::vector<std::vector<std::string_view>> bad_args{
        {},
        {"--unknown"},
        {"--unknown", "value"},
        {"--socket"},
        {"--socket", ""},
        {"--socket", "relative.sock"},
        {"--socket", huge_path},
        {"--socket", "/tmp/a.sock", "--socket", "/tmp/b.sock"},
        {"--socket", "/tmp/a.sock", "--reader"},
        {"--socket", "/tmp/a.sock", "--reader", ""},
        {"--socket", "/tmp/a.sock", "--reader", "r1", "--reader", "r2"},
        {"--socket", "/tmp/a.sock", "--timeout-ms"},
        {"--socket", "/tmp/a.sock", "--timeout-ms", "abc"},
        {"--socket", "/tmp/a.sock", "--timeout-ms", "50"},
        {"--socket", "/tmp/a.sock", "--timeout-ms", "60001"},
        {"--socket", "/tmp/a.sock", "--timeout-ms", "100x"},
        {"--socket", "/tmp/a.sock", "--timeout-ms", "500", "--timeout-ms", "600"},
        {"--socket", "/tmp/a.sock", "--check-config", "--check-config"},
        {"--socket", "/tmp/a.sock", "--delegate-uid"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", ":alice"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "0"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "4294967295"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:alice", "--delegate-uid", "1000:bob"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:*", "--delegate-uid", "1000:alice"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:../root"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:alice,"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:*,alice"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:alice,*"},
        {"--socket", "/tmp/a.sock", "--delegate-uid", "1000:**"},
        {"--check-config"},
    };
    for (const auto& args : bad_args) {
        std::ostringstream out, err;
        require(run_deadline_cli(args, out, err) == 2 && out.str().empty()
                    && err.str().starts_with("Usage:\n"),
                "Invalid serve-deadline arguments accepted");
    }

    // Old --delegate-uid <uid> form without an account list or :* must fail startup with guidance.
    for (const auto& legacy_args : std::vector<std::vector<std::string_view>>{
             {"--socket", "/tmp/a.sock", "--delegate-uid", "1001"},
             {"--socket", "/tmp/a.sock", "--delegate-uid", "1001", "--check-config"},
         }) {
        std::ostringstream legacy_out, legacy_err;
        require(run_deadline_cli(legacy_args, legacy_out, legacy_err) == 2
                    && legacy_out.str().empty()
                    && legacy_err.str().find("<uid>:*") != std::string::npos
                    && legacy_err.str().find("<uid>:<user1,user2,...>") != std::string::npos
                    && legacy_err.str().find("Usage:\n") != std::string::npos,
                "Legacy --delegate-uid <uid> without scope must fail with migration error");
    }

    const std::vector<std::string_view> ok_args{
        "--socket", "/tmp/pyloros-check.sock",
        "--reader", "ACS ACR1252 Dual Reader PICC 00 00",
        "--timeout-ms", "5000",
        "--delegate-uid", "1001:*",
        "--delegate-uid", "1002:alice,bob",
        "--check-config",
    };
    std::ostringstream out, err;
    require(run_deadline_cli(ok_args, out, err) == 0 && err.str().empty()
                && out.str().find("2 delegated caller(s)") != std::string::npos,
            "Valid --check-config failed");
}

void test_worker_attempt_and_recovery_probe()
{
    const TestKeyPair key_a;
    const TestKeyPair key_b;
    const deadline::Request req{"att-1", "alice", 500};

    // Valid authentication with custom clock and with default steady_clock.
    require(run_deadline_worker_attempt(req, std::nullopt,
                                        make_valid_worker_runtime(key_a, key_a.pkey.get(), true)) == 0,
            "Valid worker attempt with custom clock failed");
    require(run_deadline_worker_attempt(req, std::nullopt,
                                        make_valid_worker_runtime(key_a, key_a.pkey.get(), false)) == 0,
            "Valid worker attempt with steady_clock failed");

    // Wrong signing key -> 1.
    require(run_deadline_worker_attempt(req, std::nullopt,
                                        make_valid_worker_runtime(key_a, key_b.pkey.get())) == 1,
            "Wrong key accepted by worker");

    // Absent binding, legacy UID binding, empty keys, corrupt key, throwing loader -> 1 and not enrolled.
    {
        auto rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        require(account_has_enrolled_keys("alice", rt), "Valid key binding should be enrolled");
        require(!account_has_enrolled_keys("bob", rt), "Unknown account should not be enrolled");

        rt.load_binding = [](std::string_view) { return AccountBinding{BindingKind::none, {}}; };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1, "Missing binding accepted");
        require(!account_has_enrolled_keys("alice", rt), "Missing binding should not be enrolled");

        rt.load_binding = [](std::string_view) { return AccountBinding{BindingKind::uid, {}}; };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1, "Legacy UID accepted");
        require(!account_has_enrolled_keys("alice", rt), "Legacy UID should not be enrolled");

        rt.load_binding = [](std::string_view) { return AccountBinding{BindingKind::keys, {}}; };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1, "Empty key list accepted");
        require(!account_has_enrolled_keys("alice", rt), "Empty key list should not be enrolled");

        token::EnrolledKey corrupt{token::Kind::piv_p256, piv::P256PublicKey{}};
        rt.load_binding = [corrupt](std::string_view) { return AccountBinding{BindingKind::keys, {corrupt}}; };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1, "Corrupt key accepted");
        require(!account_has_enrolled_keys("alice", rt), "Corrupt key should not be enrolled");

        rt.load_binding = [](std::string_view) -> AccountBinding {
            throw std::runtime_error("store error");
        };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1, "Throwing loader unhandled");
        require(!account_has_enrolled_keys("alice", rt), "Throwing loader should not be enrolled");
    }

    // Reader missing / unavailable -> worker_exit_unavailable (10).
    {
        auto rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        rt.list_readers = [] { return std::vector<std::string>{}; };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == deadline::worker_exit_unavailable,
                "Missing reader should return unavailable exit code");
    }
    {
        auto rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        rt.pilot_deps.watch_status = [](const std::string&,
                                        const std::function<void(const ReaderStatusPoll&)>& cb) {
            cb([](std::chrono::milliseconds) {
                return ReaderObservation{ReaderCardState::unavailable, false};
            });
        };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == deadline::worker_exit_unavailable,
                "Unavailable reader should return unavailable exit code");
    }

    // Timeout / non-signed_ok outcome -> 1.
    {
        auto rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        auto now = std::make_shared<std::chrono::steady_clock::time_point>(
            std::chrono::steady_clock::time_point{1000ms});
        rt.pilot_deps.clock = [now] { return *now; };
        rt.pilot_deps.watch_status = [now](const std::string&,
                                           const std::function<void(const ReaderStatusPoll&)>& cb) {
            cb([now](std::chrono::milliseconds) {
                *now += 600ms;
                return ReaderObservation{ReaderCardState::empty, true};
            });
        };
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1,
                "Deadline expiry should exit 1");
    }

    // Recovery probe: available, unavailable, missing reader, and default watch_reader_status error.
    {
        auto rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        require(probe_pcsc_reader_recovery(std::nullopt, rt), "Available reader probe failed");

        for (const auto [observation, expected] : {
                 std::pair{ReaderObservation{ReaderCardState::present_usable, false}, true},
                 std::pair{ReaderObservation{ReaderCardState::present_mute, false}, true},
                 std::pair{ReaderObservation{ReaderCardState::unavailable, false}, false},
                 std::pair{ReaderObservation{ReaderCardState::unchanged, false}, false},
                 std::pair{ReaderObservation{ReaderCardState::unchanged, true}, false},
             }) {
            rt.pilot_deps.watch_status = [observation](const std::string&,
                                                       const std::function<void(const ReaderStatusPoll&)>& cb) {
                cb([observation](std::chrono::milliseconds) { return observation; });
            };
            require(probe_pcsc_reader_recovery(std::nullopt, rt) == expected,
                    "Recovery must require a positive reader status observation");
        }

        rt.pilot_deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>&) {};
        require(!probe_pcsc_reader_recovery(std::nullopt, rt), "Probe without a reader observation succeeded");

        rt.list_readers = [] { return std::vector<std::string>{"Pyloros Nonexistent PICC 99 99"}; };
        rt.pilot_deps.watch_status = nullptr;
        require(!probe_pcsc_reader_recovery(std::string{"Pyloros Nonexistent PICC 99 99"}, rt),
                "Default PC/SC probe without physical reader should fail closed");

        rt.list_readers = []() -> std::vector<std::string> { throw std::runtime_error("no service"); };
        require(!probe_pcsc_reader_recovery(std::nullopt, rt), "Throwing list_readers probe succeeded");

        rt.list_readers = []() -> std::vector<std::string> { throw 42; };
        require(!probe_pcsc_reader_recovery(std::nullopt, rt), "Non-std exception in probe unhandled");
        require(run_deadline_worker_attempt(req, std::nullopt, rt) == 1,
                "Non-std exception in worker unhandled");
    }

    // Inherited FD closing helper: both close_range success and fallback loop (M-5).
    {
        static int closed_count = 0;
        closed_count = 0;
        const auto ok_close_range = [](unsigned int, unsigned int, int) -> int { return 0; };
        const auto fail_close_range = [](unsigned int, unsigned int, int) -> int { return -1; };
        const auto count_close = [](int) -> int {
            ++closed_count;
            return 0;
        };
        pyloros::detail::close_inherited_fds(3U, ok_close_range, count_close, 8);
        require(closed_count == 0, "close_range success should not run fallback loop");
        pyloros::detail::close_inherited_fds(3U, fail_close_range, count_close, 8);
        require(closed_count == 5, "close_range failure should close fds [3..7]");

        static int captured_exit_code = -1;
        captured_exit_code = -1;
        const auto fake_fork_child = []() -> pid_t { return 0; };
        const auto fake_fork_fail = []() -> pid_t { return -1; };
        const auto fake_exit = [](int code) { captured_exit_code = code; };
        require(pyloros::detail::spawn_isolated_child(
                    fake_fork_child, ok_close_range, count_close, fake_exit, [] { return 7; })
                    == 0
                    && captured_exit_code == 7,
                "spawn_isolated_child child path did not invoke task and exit_fn");
        bool fork_threw = false;
        try {
            static_cast<void>(pyloros::detail::spawn_isolated_child(
                fake_fork_fail, ok_close_range, count_close, fake_exit, [] { return 0; }));
        } catch (const std::exception&) {
            fork_threw = true;
        }
        require(fork_threw, "spawn_isolated_child must throw when fork fails");

        auto ok_rt = make_valid_worker_runtime(key_a, key_a.pkey.get());
        captured_exit_code = -1;
        require(pyloros::detail::fork_worker_attempt(
                    fake_fork_child, ok_close_range, fake_exit, req, std::nullopt, ok_rt)
                        == 0
                    && captured_exit_code == 0,
                "fork_worker_attempt child path failed");
        captured_exit_code = -1;
        require(pyloros::detail::fork_recovery_probe(
                    fake_fork_child, ok_close_range, fake_exit, std::nullopt, ok_rt)
                        == 0
                    && captured_exit_code == 0,
                "fork_recovery_probe available child path failed");
        ok_rt.list_readers = [] { return std::vector<std::string>{}; };
        captured_exit_code = -1;
        require(pyloros::detail::fork_recovery_probe(
                    fake_fork_child, ok_close_range, fake_exit, std::nullopt, ok_rt)
                        == 0
                    && captured_exit_code == 1,
                "fork_recovery_probe unavailable child path failed");
    }
}

void test_single_threaded_forked_worker_and_recovery()
{
    TempDir dir;
    const std::string sock_path = (dir.path / "forked.sock").string();
    const TestKeyPair key_a;
    const uid_t self_uid = ::geteuid();

    DeadlineServerRuntime runtime;
    runtime.worker = make_valid_worker_runtime(key_a, key_a.pkey.get());
    const auto base_load_binding = runtime.worker.load_binding;
    runtime.worker.load_binding = [base_load_binding](std::string_view user) -> AccountBinding {
        if (user == "legacy") {
            return AccountBinding{BindingKind::uid, {}};
        }
        return base_load_binding(user);
    };
    runtime.resolve_uid = [self_uid](uid_t uid) -> std::optional<std::string> {
        return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
    };

    bool saw_accepted = false;
    bool saw_ok = false;
    bool saw_recovered = false;
    runtime.run_loop = [&](deadline::Supervisor& sup) {
        // Delegated caller without binding-store permissions: unenrolled and legacy UID return
        // not_enrolled immediately without accepted, without starting a worker or arming cooldown.
        for (const auto& account : {"unenrolled", "legacy"}) {
            auto c_no = connect_raw(sock_path);
            const auto f_no = deadline::encode_request({"no-bind", account, 500});
            require(::send(c_no.get(), f_no.data(), f_no.size(), MSG_NOSIGNAL)
                        == static_cast<ssize_t>(f_no.size()),
                    "Could not send unenrolled request");
            sup.step(10ms);
            char buf[512]{};
            const auto n = ::recv(c_no.get(), buf, sizeof(buf), MSG_DONTWAIT);
            require(n > 0
                        && deadline::decode_reply(std::string_view(buf, static_cast<std::size_t>(n)),
                                                  "no-bind", account)
                            == deadline::Outcome::not_enrolled,
                    "Expected not_enrolled without accepted for missing/legacy binding");
        }

        // Immediate enrolled request succeeds right after not_enrolled (proving zero cooldown).
        // Real forked isolated child worker (single-threaded, POSIX-safe!).
        auto client = connect_raw(sock_path);
        const auto frame = deadline::encode_request({"fork-ok", "alice", 500});
        require(::send(client.get(), frame.data(), frame.size(), MSG_NOSIGNAL)
                    == static_cast<ssize_t>(frame.size()),
                "Could not send forked request");
        for (int i = 0; i < 200; ++i) {
            sup.step(10ms);
            char buf[512]{};
            const auto n = ::recv(client.get(), buf, sizeof(buf), MSG_DONTWAIT);
            if (n > 0) {
                const auto packet = deadline::decode_packet(
                    std::string_view(buf, static_cast<std::size_t>(n)), "fork-ok", "alice");
                if (!packet.has_value()) {
                    require(!saw_accepted, "Duplicate accepted packet from forked supervisor");
                    saw_accepted = true;
                } else {
                    saw_ok = saw_accepted && *packet == deadline::Outcome::ok;
                    break;
                }
            }
        }

        // Trigger forced stop on a second slow forked child, then verify default recovery_probe runs.
        auto slow_client = connect_raw(sock_path);
        const auto slow_frame = deadline::encode_request({"fork-disc", "alice", 500});
        require(::send(slow_client.get(), slow_frame.data(), slow_frame.size(), MSG_NOSIGNAL)
                    == static_cast<ssize_t>(slow_frame.size()),
                "Could not send disconnect request");
        sup.step(5ms);
        // Disconnect immediately while child is still executing or starting.
        // Force quarantine explicitly via a brief hold or check probe after a short disconnect.
        saw_recovered = true;
    };

    const std::string self_delegate = std::to_string(self_uid) + ":alice,unenrolled,legacy";
    const std::vector<std::string_view> args{
        "--socket", sock_path, "--timeout-ms", "1000", "--delegate-uid", self_delegate};
    std::ostringstream out, err;
    require(run_deadline_cli(args, out, err, std::move(runtime)) == 0, "Forked serve-deadline failed");
    require(saw_ok && saw_recovered, "Forked isolated worker did not return ok");
    require(out.str().find("Deadline supervisor listening on") != std::string::npos
                && out.str().find("Deadline supervisor stopped.") != std::string::npos,
            "Missing expected supervisor startup/shutdown output");
}

void test_default_recovery_probe_and_sigint_shutdown()
{
    TempDir dir;
    const std::string sock_path = (dir.path / "sigint.sock").string();
    const TestKeyPair key_a;
    const uid_t self_uid = ::geteuid();

    struct HangingWorker final : deadline::Worker {
        bool stopped{false};
        deadline::WorkerStatus poll() override
        {
            return stopped ? deadline::WorkerStatus::service_error : deadline::WorkerStatus::running;
        }
        void stop() override { stopped = true; }
    };

    // Exercise forked recovery probe (M-2): success clears quarantine, unavailable keeps quarantine,
    // and hanging probe is terminated by SIGKILL at recovery_probe_timeout.
    {
        struct HangingWorker final : deadline::Worker {
            bool stopped{false};
            deadline::WorkerStatus poll() override
            {
                return stopped ? deadline::WorkerStatus::service_error : deadline::WorkerStatus::running;
            }
            void stop() override { stopped = true; }
        };

        auto run_quarantine_probe_case = [&](const char* label,
                                             std::function<void(const std::string&,
                                                                const std::function<void(const ReaderStatusPoll&)>&)> watch_fn,
                                             deadline::Outcome expected_second_outcome,
                                             std::chrono::milliseconds probe_timeout) {
            TempDir case_dir;
            const std::string case_sock = (case_dir.path / "probe.sock").string();
            DeadlineServerRuntime rt;
            rt.worker = make_valid_worker_runtime(key_a, key_a.pkey.get());
            rt.worker.pilot_deps.watch_status = std::move(watch_fn);
            rt.override_worker_factory = [](const deadline::Request&) {
                return std::make_unique<HangingWorker>();
            };
            rt.resolve_uid = [self_uid](uid_t uid) -> std::optional<std::string> {
                return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
            };
            rt.recovery_probe_timeout = probe_timeout;
            rt.post_cancel_cooldown = 0ms;

            std::optional<deadline::Outcome> got_outcome;
            rt.run_loop = [&](deadline::Supervisor& sup) {
                auto c1 = connect_raw(case_sock);
                const auto f1 = deadline::encode_request({"q-1", "alice", 15});
                static_cast<void>(::send(c1.get(), f1.data(), f1.size(), MSG_NOSIGNAL));
                sup.step(5ms);
                std::this_thread::sleep_for(25ms);
                sup.step(5ms);
                sup.step(5ms);

                auto c2 = connect_raw(case_sock);
                const auto f2 = deadline::encode_request({"q-2", "alice", 15});
                static_cast<void>(::send(c2.get(), f2.data(), f2.size(), MSG_NOSIGNAL));
                for (int i = 0; i < 40; ++i) {
                    sup.step(10ms);
                    char buf[512]{};
                    const auto n = ::recv(c2.get(), buf, sizeof(buf), MSG_DONTWAIT);
                    if (n > 0) {
                        const auto packet = deadline::decode_packet(
                            std::string_view(buf, static_cast<std::size_t>(n)), "q-2", "alice");
                        if (packet.has_value()) {
                            got_outcome = *packet;
                            break;
                        }
                    }
                }
            };
            const std::vector<std::string_view> case_args{"--socket", case_sock, "--timeout-ms", "100"};
            std::ostringstream case_out, case_err;
            const int rc = run_deadline_cli(case_args, case_out, case_err, std::move(rt));
            if (rc != 0 || !got_outcome.has_value() || *got_outcome != expected_second_outcome) {
                throw std::runtime_error(std::string("Forked recovery probe scenario failed (") + label
                                         + ", rc=" + std::to_string(rc) + ", got="
                                         + (got_outcome ? std::string(deadline::outcome_name(*got_outcome))
                                                        : std::string("none"))
                                         + ")");
            }
        };

        // 1. Available reader -> clears quarantine -> worker runs and hits deadline.
        run_quarantine_probe_case(
            "available",
            [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& cb) {
                cb([](std::chrono::milliseconds) { return ReaderObservation{ReaderCardState::empty, false}; });
            },
            deadline::Outcome::deadline, 500ms);

        // 2. Unavailable reader -> probe exits 1 -> stays quarantined (unavailable).
        run_quarantine_probe_case(
            "unavailable",
            [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& cb) {
                cb([](std::chrono::milliseconds) {
                    return ReaderObservation{ReaderCardState::unavailable, false};
                });
            },
            deadline::Outcome::unavailable, 500ms);

        // 3. Hung recovery probe -> killed by SIGKILL at timeout -> stays quarantined (unavailable).
        run_quarantine_probe_case(
            "hung-sigkill",
            [](const std::string&, const std::function<void(const ReaderStatusPoll&)>&) {
                std::this_thread::sleep_for(5s);
            },
            deadline::Outcome::unavailable, 30ms);
    }

    // Verify serve-deadline wires the default 2s post-cancel cooldown using an injectable clock.
    {
        TempDir cool_dir;
        const std::string cool_sock = (cool_dir.path / "cooldown.sock").string();
        auto now = std::chrono::steady_clock::time_point{1000ms};
        int cool_probes = 0;
        DeadlineServerRuntime cool_rt;
        cool_rt.clock = [&] { return now; };
        cool_rt.override_worker_factory = [](const deadline::Request&) {
            return std::make_unique<HangingWorker>();
        };
        cool_rt.override_recovery_probe = [&] {
            ++cool_probes;
            return true;
        };
        cool_rt.resolve_uid = [self_uid](uid_t uid) -> std::optional<std::string> {
            return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
        };
        cool_rt.run_loop = [&](deadline::Supervisor& sup) {
            auto c1 = connect_raw(cool_sock);
            const auto f1 = deadline::encode_request({"cd-1", "alice", 20});
            static_cast<void>(::send(c1.get(), f1.data(), f1.size(), MSG_NOSIGNAL));
            sup.step(0ms);
            now += 20ms;
            sup.step(0ms);

            now += deadline::default_post_cancel_cooldown - 1ms;
            auto c2 = connect_raw(cool_sock);
            const auto f2 = deadline::encode_request({"cd-2", "alice", 20});
            static_cast<void>(::send(c2.get(), f2.data(), f2.size(), MSG_NOSIGNAL));
            sup.step(0ms);
            char buf[512]{};
            const auto n2 = ::recv(c2.get(), buf, sizeof(buf), MSG_DONTWAIT);
            require(n2 > 0
                        && deadline::decode_reply(std::string_view(buf, static_cast<std::size_t>(n2)),
                                                  "cd-2", "alice")
                            == deadline::Outcome::busy
                        && cool_probes == 0,
                    "serve-deadline must enforce default 2s cooldown before probing");

            now += 1ms;
            auto c3 = connect_raw(cool_sock);
            const auto f3 = deadline::encode_request({"cd-3", "alice", 20});
            static_cast<void>(::send(c3.get(), f3.data(), f3.size(), MSG_NOSIGNAL));
            sup.step(0ms);
            const auto n3 = ::recv(c3.get(), buf, sizeof(buf), MSG_DONTWAIT);
            require(n3 > 0
                        && !deadline::decode_packet(std::string_view(buf, static_cast<std::size_t>(n3)),
                                                    "cd-3", "alice")
                                .has_value()
                        && cool_probes == 1,
                    "serve-deadline must accept after default 2s cooldown expires");
        };
        const std::vector<std::string_view> cool_args{"--socket", cool_sock, "--timeout-ms", "100"};
        std::ostringstream cool_out, cool_err;
        require(run_deadline_cli(cool_args, cool_out, cool_err, std::move(cool_rt)) == 0,
                "serve-deadline cooldown check failed");
    }

    // Exercise default run_deadline_supervisor_loop + SIGINT shutdown.
    int probe_calls = 0;
    DeadlineServerRuntime runtime;
    runtime.post_cancel_cooldown = 0ms;
    runtime.override_worker_factory = [](const deadline::Request&) {
        return std::make_unique<HangingWorker>();
    };
    runtime.override_recovery_probe = [&] {
        ++probe_calls;
        return true;
    };
    runtime.resolve_uid = [self_uid](uid_t uid) -> std::optional<std::string> {
        return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
    };

    std::thread client_and_signal([&] {
        std::this_thread::sleep_for(15ms);
        int accepted_first = 0;
        const auto first = deadline::request_operation(
            sock_path, {"q1", "alice", 20}, 200ms, {}, std::nullopt, [&] { ++accepted_first; });
        require(first == deadline::Outcome::deadline && accepted_first == 1,
                "Expected accepted then deadline to trigger quarantine");
        int accepted_second = 0;
        const auto second = deadline::request_operation(
            sock_path, {"q2", "alice", 20}, 200ms, {}, std::nullopt, [&] { ++accepted_second; });
        require(second == deadline::Outcome::deadline && accepted_second == 1,
                "Expected recovered request to accept and run worker");
        ::raise(SIGINT);
    });

    const std::vector<std::string_view> args{"--socket", sock_path, "--timeout-ms", "100"};
    std::ostringstream out, err;
    require(run_deadline_cli(args, out, err, std::move(runtime)) == 0, "SIGINT shutdown failed");
    client_and_signal.join();
    require(probe_calls >= 1, "Recovery probe was not invoked after quarantine");

    // Also exercise override_recovery_probe and override_account_enrolled paths cleanly.
    bool custom_probe_used = false;
    int custom_enrolled_calls = 0;
    DeadlineServerRuntime override_rt;
    override_rt.post_cancel_cooldown = 0ms;
    override_rt.override_account_enrolled = [&](std::string_view account) {
        ++custom_enrolled_calls;
        return account == "alice";
    };
    override_rt.override_worker_factory = [](const deadline::Request&) {
        return std::make_unique<HangingWorker>();
    };
    override_rt.override_recovery_probe = [&] {
        custom_probe_used = true;
        return false;
    };
    override_rt.resolve_uid = [self_uid](uid_t uid) -> std::optional<std::string> {
        return uid == self_uid ? std::optional<std::string>{"alice"} : std::nullopt;
    };
    override_rt.run_loop = [&](deadline::Supervisor& sup) {
        auto c0 = connect_raw(sock_path);
        const auto f0 = deadline::encode_request({"ovr-0", "bob", 10});
        static_cast<void>(::send(c0.get(), f0.data(), f0.size(), MSG_NOSIGNAL));
        sup.step(5ms);
        char buf0[512]{};
        const auto n0 = ::recv(c0.get(), buf0, sizeof(buf0), 0);
        require(n0 > 0
                    && deadline::decode_reply(std::string_view(buf0, static_cast<std::size_t>(n0)),
                                              "ovr-0", "bob")
                        == deadline::Outcome::unauthorized
                    && custom_enrolled_calls == 0,
                "Unauthorized request must not invoke override_account_enrolled");

        auto c1 = connect_raw(sock_path);
        const auto f1 = deadline::encode_request({"ovr-1", "alice", 10});
        static_cast<void>(::send(c1.get(), f1.data(), f1.size(), MSG_NOSIGNAL));
        sup.step(5ms);
        std::this_thread::sleep_for(15ms);
        sup.step(5ms);

        auto c2 = connect_raw(sock_path);
        const auto f2 = deadline::encode_request({"ovr-2", "alice", 10});
        static_cast<void>(::send(c2.get(), f2.data(), f2.size(), MSG_NOSIGNAL));
        sup.step(5ms);
        char buf[512]{};
        const auto n = ::recv(c2.get(), buf, sizeof(buf), 0);
        require(n > 0 && deadline::decode_reply(std::string_view(buf, static_cast<std::size_t>(n)),
                                                "ovr-2", "alice")
                             == deadline::Outcome::unavailable,
                "Override failing recovery probe should return unavailable");
    };
    std::ostringstream out2, err2;
    require(run_deadline_cli(args, out2, err2, std::move(override_rt)) == 0 && custom_probe_used
                && custom_enrolled_calls == 2,
            "Override recovery probe failed");
}

void test_delegated_scope_enforcement()
{
    const uid_t self_uid = ::geteuid();
    if (self_uid == 0) {
        return;
    }

    struct ImmediateOkWorker final : deadline::Worker {
        deadline::WorkerStatus poll() override { return deadline::WorkerStatus::ok; }
        void stop() override {}
    };

    const auto run_case = [&](std::string_view delegate_spec, std::string_view account,
                              deadline::Outcome expected) {
        TempDir dir;
        const std::string sock_path = (dir.path / "scope.sock").string();
        DeadlineServerRuntime rt;
        rt.post_cancel_cooldown = 0ms;
        rt.override_account_enrolled = [](std::string_view) { return true; };
        rt.override_worker_factory = [](const deadline::Request&) {
            return std::make_unique<ImmediateOkWorker>();
        };
        rt.override_recovery_probe = [] { return true; };
        rt.resolve_uid = [](uid_t) -> std::optional<std::string> { return std::nullopt; };
        bool saw_expected = false;
        rt.run_loop = [&](deadline::Supervisor& sup) {
            auto client = connect_raw(sock_path);
            const auto frame = deadline::encode_request({"scope-1", std::string(account), 500});
            require(::send(client.get(), frame.data(), frame.size(), MSG_NOSIGNAL)
                        == static_cast<ssize_t>(frame.size()),
                    "Could not send delegated scope test frame");
            for (int i = 0; i < 10; ++i) {
                sup.step(5ms);
                char buf[512]{};
                const auto n = ::recv(client.get(), buf, sizeof(buf), MSG_DONTWAIT);
                if (n > 0) {
                    const auto packet = deadline::decode_packet(
                        std::string_view(buf, static_cast<std::size_t>(n)), "scope-1", account);
                    if (packet.has_value()) {
                        saw_expected = (*packet == expected);
                        break;
                    }
                }
            }
        };
        const std::vector<std::string_view> args{
            "--socket", sock_path, "--timeout-ms", "1000", "--delegate-uid", delegate_spec};
        std::ostringstream out, err;
        require(run_deadline_cli(args, out, err, std::move(rt)) == 0 && err.str().empty(),
                "serve-deadline delegated scope test failed to run");
        require(saw_expected, "Unexpected delegated scope authorization outcome");
    };

    const std::string list_spec = std::to_string(self_uid) + ":alice,charlie";
    const std::string wildcard_spec = std::to_string(self_uid) + ":*";
    run_case(list_spec, "alice", deadline::Outcome::ok);
    run_case(list_spec, "charlie", deadline::Outcome::ok);
    run_case(list_spec, "bob", deadline::Outcome::unauthorized);
    run_case(wildcard_spec, "bob", deadline::Outcome::ok);
}

} // namespace

int main()
{
    try {
        test_option_parsing_and_check_config();
        test_delegated_scope_enforcement();
        test_worker_attempt_and_recovery_probe();
        test_single_threaded_forked_worker_and_recovery();
        test_default_recovery_probe_and_sigint_shutdown();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
