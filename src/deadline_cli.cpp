#include "deadline_cli.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/token.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ostream>
#include <set>
#include <stdexcept>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace pyloros {
namespace {

constexpr std::chrono::milliseconds min_deadline_timeout{100};
constexpr std::chrono::milliseconds max_deadline_timeout{deadline::max_deadline_ms};
constexpr std::chrono::milliseconds default_deadline_timeout{15000};
constexpr std::chrono::milliseconds supervisor_poll_slice{20};
constexpr std::chrono::milliseconds recovery_poll_slice{10};
constexpr int fallback_fd_limit = 1024;
constexpr uid_t invalid_uid = static_cast<uid_t>(-1);

static_assert(std::atomic<std::sig_atomic_t>::is_always_lock_free);
std::atomic<std::sig_atomic_t> g_deadline_shutdown{0};

void handle_deadline_signal(int) noexcept
{
    g_deadline_shutdown.store(1);
}

class SignalGuard {
public:
    using Handler = void (*)(int);

    SignalGuard() noexcept
        : previous_int_(std::signal(SIGINT, &handle_deadline_signal)),
          previous_term_(std::signal(SIGTERM, &handle_deadline_signal))
    {
    }
    SignalGuard(const SignalGuard&) = delete;
    SignalGuard& operator=(const SignalGuard&) = delete;
    SignalGuard(SignalGuard&&) = delete;
    SignalGuard& operator=(SignalGuard&&) = delete;
    ~SignalGuard() noexcept
    {
        std::signal(SIGINT, previous_int_);
        std::signal(SIGTERM, previous_term_);
    }

private:
    Handler previous_int_;
    Handler previous_term_;
};

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct DeadlineOptions {
    std::string socket_path;
    std::optional<std::string> reader;
    std::chrono::milliseconds timeout{default_deadline_timeout};
    bool has_timeout{false};
    bool check_config{false};
    std::map<uid_t, deadline::DelegatedScope> delegated_callers;
};

int deadline_help(std::ostream& err)
{
    err << "Usage:\n" << deadline_usage;
    return 2;
}

bool parse_uint64(std::string_view text, std::uint64_t& value)
{
    if (text.empty()) {
        return false;
    }
    const auto* const begin = text.data();
    const auto* const end = begin + text.size();
    const auto parsed = std::from_chars(begin, end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool parse_timeout_option(std::string_view text, std::chrono::milliseconds& out)
{
    std::uint64_t value = 0;
    if (!parse_uint64(text, value)
        || value < static_cast<std::uint64_t>(min_deadline_timeout.count())
        || value > static_cast<std::uint64_t>(max_deadline_timeout.count())) {
        return false;
    }
    out = std::chrono::milliseconds(static_cast<std::int64_t>(value));
    return true;
}

bool parse_account_list(std::string_view text, std::set<std::string>& accounts)
{
    if (text.empty()) {
        return false;
    }
    std::size_t pos = 0;
    for (;;) {
        const auto comma = text.find(',', pos);
        const auto item = comma == std::string_view::npos ? text.substr(pos) : text.substr(pos, comma - pos);
        if (!detail::valid_account_name(item)) {
            return false;
        }
        accounts.emplace(item);
        if (comma == std::string_view::npos) {
            return true;
        }
        pos = comma + 1;
    }
}

bool parse_delegate_option(std::string_view spec,
                           std::map<uid_t, deadline::DelegatedScope>& callers,
                           std::string& error_message)
{
    const auto colon = spec.find(':');
    const auto uid_text = colon == std::string_view::npos ? spec : spec.substr(0, colon);
    std::uint64_t raw_uid = 0;
    if (!parse_uint64(uid_text, raw_uid) || raw_uid == 0 || raw_uid >= static_cast<std::uint64_t>(invalid_uid)) {
        return false;
    }
    const auto uid = static_cast<uid_t>(raw_uid);
    if (callers.contains(uid)) {
        return false;
    }
    if (colon == std::string_view::npos) {
        error_message = "Error: --delegate-uid requires an explicit account list (<uid>:<user1,user2,...>) "
                        "or explicit full scope (<uid>:*).\n";
        return false;
    }
    const auto target = spec.substr(colon + 1);
    if (target == "*") {
        callers.emplace(uid, deadline::DelegatedScope::any_account());
        return true;
    }
    std::set<std::string> allowed;
    if (!parse_account_list(target, allowed)) {
        return false;
    }
    callers.emplace(uid, deadline::DelegatedScope::only(std::move(allowed)));
    return true;
}

bool set_socket_option(std::string_view value, DeadlineOptions& options)
{
    if (!options.socket_path.empty() || value.front() != '/'
        || value.size() >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    options.socket_path = std::string(value);
    return true;
}

bool set_reader_option(std::string_view value, DeadlineOptions& options)
{
    if (options.reader.has_value()) {
        return false;
    }
    options.reader = std::string(value);
    return true;
}

bool set_timeout_option(std::string_view value, DeadlineOptions& options)
{
    if (options.has_timeout || !parse_timeout_option(value, options.timeout)) {
        return false;
    }
    options.has_timeout = true;
    return true;
}

bool consume_option(std::span<const std::string_view>& args,
                    DeadlineOptions& options,
                    std::string& error_message)
{
    const auto flag = args.front();
    if (flag == "--check-config") {
        if (options.check_config) {
            return false;
        }
        options.check_config = true;
        args = args.subspan(1);
        return true;
    }
    if (args.size() < 2 || args[1].empty()) {
        return false;
    }
    const auto value = args[1];
    args = args.subspan(2);
    if (flag == "--socket") {
        return set_socket_option(value, options);
    }
    if (flag == "--reader") {
        return set_reader_option(value, options);
    }
    if (flag == "--timeout-ms") {
        return set_timeout_option(value, options);
    }
    if (flag == "--delegate-uid") {
        return parse_delegate_option(value, options.delegated_callers, error_message);
    }
    return false;
}

bool parse_deadline_options(std::span<const std::string_view> args,
                            DeadlineOptions& options,
                            std::string& error_message)
{
    while (!args.empty()) {
        if (!consume_option(args, options, error_message)) {
            return false;
        }
    }
    return !options.socket_path.empty();
}

void validate_enrolled_keys(std::span<const token::EnrolledKey> keys)
{
    require(!keys.empty(), "Account binding contains no enrolled keys");
    for (const auto& entry : keys) {
        static_cast<void>(token::write_public_key_pem(entry));
    }
}

std::unique_ptr<deadline::Worker> spawn_forked_worker(const deadline::Request& request,
                                                      const std::optional<std::string>& requested_reader,
                                                      const DeadlineWorkerRuntime& runtime)
{
    const pid_t pid =
        detail::fork_worker_attempt(&::fork, &::close_range, &::_exit, request, requested_reader, runtime);
    return std::make_unique<deadline::PosixProcessWorker>(pid);
}

bool run_forked_recovery_probe(const std::optional<std::string>& requested_reader,
                               const DeadlineWorkerRuntime& runtime,
                               std::chrono::milliseconds timeout)
{
    const pid_t pid = detail::fork_recovery_probe(&::fork, &::close_range, &::_exit, requested_reader, runtime);
    deadline::PosixProcessWorker worker(pid);
    const auto deadline_at = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const auto status = worker.poll();
        if (status != deadline::WorkerStatus::running) {
            return status == deadline::WorkerStatus::ok;
        }
        if (std::chrono::steady_clock::now() >= deadline_at) {
            worker.stop();
            return false;
        }
        std::this_thread::sleep_for(recovery_poll_slice);
    }
}

} // namespace

void detail::close_inherited_fds(unsigned first_fd, CloseRangeFn close_range_fn, CloseFn close_fn,
                                 int fallback_limit) noexcept
{
    if (close_range_fn(first_fd, ~0U, 0) == 0) {
        return;
    }
    for (int fd = static_cast<int>(first_fd); fd < fallback_limit; ++fd) {
        static_cast<void>(close_fn(fd));
    }
}

pid_t detail::spawn_isolated_child(ForkFn fork_fn, CloseRangeFn close_range_fn, CloseFn close_fn,
                                   ExitFn exit_fn, const std::function<int()>& task)
{
    std::fflush(nullptr);
    const pid_t pid = fork_fn();
    require(pid >= 0, "Could not fork isolated deadline worker");
    if (pid == 0) {
        std::signal(SIGINT, SIG_DFL);
        std::signal(SIGTERM, SIG_DFL);
        close_inherited_fds(3U, close_range_fn, close_fn, fallback_fd_limit);
        exit_fn(task());
        return 0;
    }
    return pid;
}

pid_t detail::fork_worker_attempt(ForkFn fork_fn, CloseRangeFn close_range_fn, ExitFn exit_fn,
                                  const deadline::Request& request,
                                  const std::optional<std::string>& requested_reader,
                                  const DeadlineWorkerRuntime& runtime)
{
    return spawn_isolated_child(fork_fn, close_range_fn, &::close, exit_fn, [&] {
        return run_deadline_worker_attempt(request, requested_reader, runtime);
    });
}

pid_t detail::fork_recovery_probe(ForkFn fork_fn, CloseRangeFn close_range_fn, ExitFn exit_fn,
                                  const std::optional<std::string>& requested_reader,
                                  const DeadlineWorkerRuntime& runtime)
{
    return spawn_isolated_child(fork_fn, close_range_fn, &::close, exit_fn, [&] {
        return probe_pcsc_reader_recovery(requested_reader, runtime) ? 0 : 1;
    });
}

bool account_has_enrolled_keys(std::string_view account, const DeadlineWorkerRuntime& runtime)
{
    try {
        const auto binding = runtime.load_binding(account);
        if (binding.kind != BindingKind::keys) {
            return false;
        }
        validate_enrolled_keys(binding.keys);
        return true;
    } catch (...) {
        return false;
    }
}

int run_deadline_worker_attempt(const deadline::Request& request,
                                const std::optional<std::string>& requested_reader,
                                const DeadlineWorkerRuntime& runtime)
{
    try {
        const auto binding = runtime.load_binding(request.account);
        if (binding.kind != BindingKind::keys) {
            return 1;
        }
        validate_enrolled_keys(binding.keys);

        std::string reader_name;
        try {
            reader_name = select_reader(runtime.list_readers(), requested_reader);
        } catch (const std::exception&) {
            return deadline::worker_exit_unavailable;
        }

        const auto budget = std::chrono::milliseconds(request.deadline_ms);
        pilot_reader::Dependencies deps = runtime.pilot_deps;
        deps.poll_slice = std::min(budget, pilot_reader::default_poll_slice);
        const auto now = deps.clock ? deps.clock() : std::chrono::steady_clock::now();
        pilot_reader::PilotReader pilot(reader_name, std::move(deps));

        const auto challenge = runtime.generate_challenge();
        pilot_reader::SignRequest sign_request;
        sign_request.request_id = request.attempt_id;
        sign_request.challenge = challenge;
        sign_request.deadline = now + budget;

        const auto result = pilot.sign_fresh_presentation(sign_request);
        if (result.outcome == presentation::Outcome::unavailable) {
            return deadline::worker_exit_unavailable;
        }
        if (result.outcome != presentation::Outcome::signed_ok) {
            return 1;
        }
        return token::verify_any_key(binding.keys, challenge, *result.proof) ? 0 : 1;
    } catch (...) {
        return 1;
    }
}

bool probe_pcsc_reader_recovery(const std::optional<std::string>& requested_reader,
                                const DeadlineWorkerRuntime& runtime)
{
    try {
        const auto reader_name = select_reader(runtime.list_readers(), requested_reader);
        bool available = false;
        const auto observe = [&](const ReaderStatusPoll& poll_status) {
            const auto observation = poll_status(std::chrono::milliseconds{0});
            available = !observation.timed_out
                && (observation.state == ReaderCardState::empty
                    || observation.state == ReaderCardState::present_usable
                    || observation.state == ReaderCardState::present_mute);
        };
        if (runtime.pilot_deps.watch_status) {
            runtime.pilot_deps.watch_status(reader_name, observe);
        } else {
            watch_reader_status(reader_name, observe);
        }
        return available;
    } catch (...) {
        return false;
    }
}

void run_deadline_supervisor_loop(deadline::Supervisor& supervisor)
{
    while (g_deadline_shutdown.load() == 0) {
        supervisor.step(supervisor_poll_slice);
    }
}

int run_deadline_cli(std::span<const std::string_view> args,
                     std::ostream& out,
                     std::ostream& err,
                     DeadlineServerRuntime runtime)
{
    DeadlineOptions options;
    std::string error_message;
    if (!parse_deadline_options(args, options, error_message)) {
        if (!error_message.empty()) {
            err << error_message;
        }
        return deadline_help(err);
    }

    if (options.check_config) {
        out << "Deadline supervisor configuration OK (socket " << options.socket_path
            << ", timeout " << options.timeout.count() << " ms, "
            << options.delegated_callers.size() << " delegated caller(s)).\n";
        return 0;
    }

    deadline::SupervisorConfig config;
    config.socket_path = options.socket_path;
    config.policy.delegated_callers = options.delegated_callers;
    config.policy.resolve_uid = std::move(runtime.resolve_uid);
    config.operation_timeout = options.timeout;
    config.clock = std::move(runtime.clock);
    config.post_cancel_cooldown = runtime.post_cancel_cooldown;
    if (runtime.override_account_enrolled) {
        config.account_enrolled = std::move(runtime.override_account_enrolled);
    } else if (!runtime.override_worker_factory) {
        config.account_enrolled = [worker_rt = runtime.worker](std::string_view account) {
            return account_has_enrolled_keys(account, worker_rt);
        };
    }
    if (runtime.override_worker_factory) {
        config.start_worker = std::move(runtime.override_worker_factory);
    } else {
        config.start_worker = [&](const deadline::Request& req) {
            return spawn_forked_worker(req, options.reader, runtime.worker);
        };
    }
    if (runtime.override_recovery_probe) {
        config.recovery_probe = std::move(runtime.override_recovery_probe);
    } else {
        const auto probe_timeout = std::min(options.timeout, runtime.recovery_probe_timeout);
        config.recovery_probe = [reader = options.reader, worker_rt = runtime.worker, probe_timeout] {
            return run_forked_recovery_probe(reader, worker_rt, probe_timeout);
        };
    }

    deadline::Supervisor supervisor(std::move(config));

    g_deadline_shutdown.store(0);
    const SignalGuard signal_guard;
    out << "Deadline supervisor listening on " << options.socket_path
        << " (timeout " << options.timeout.count() << " ms, "
        << options.delegated_callers.size() << " delegated caller(s)).\n";
    out.flush();
    runtime.run_loop(supervisor);
    out << "Deadline supervisor stopped.\n";
    return 0;
}

int run_deadline_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    return run_deadline_cli(args, out, err, DeadlineServerRuntime{});
}

} // namespace pyloros
