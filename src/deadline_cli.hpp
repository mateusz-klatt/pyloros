#pragma once

#include "bindings.hpp"
#include "deadline_supervisor.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/piv.hpp"

#include <chrono>
#include <functional>
#include <iosfwd>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {

inline constexpr std::string_view deadline_usage =
    "       pylorosctl serve-deadline --socket <abs-path> [--reader <exact PC/SC name>] "
    "[--timeout-ms <100..60000>] [--delegate-uid <uid>[:<user1,user2,...>]] [--check-config]\n";

struct DeadlineWorkerRuntime {
    std::function<AccountBinding(std::string_view)> load_binding{&pyloros::load_binding};
    std::function<std::vector<std::string>()> list_readers{&pyloros::list_readers};
    std::function<piv::Challenge()> generate_challenge{&piv::generate_challenge};
    pilot_reader::Dependencies pilot_deps{};
};

// Check whether an account has at least one valid enrolled public key binding.
// Exceptions and legacy UID bindings are treated as not enrolled.
bool account_has_enrolled_keys(std::string_view account, const DeadlineWorkerRuntime& runtime);

// Run one bounded cryptographic authentication attempt (multi-token PIV / EMV
// Mastercard CDA / Visa fDDA with fresh presentation, zero UID fallback).
// Returns 0 on verified proof, deadline::worker_exit_unavailable (10) when the
// reader is missing or unavailable, or 1 on any other failure.
int run_deadline_worker_attempt(const deadline::Request& request,
                                const std::optional<std::string>& requested_reader,
                                const DeadlineWorkerRuntime& runtime);

// Probe whether the configured PC/SC reader is visible and available after a
// forced worker stop so the supervisor may clear quarantine.
bool probe_pcsc_reader_recovery(const std::optional<std::string>& requested_reader,
                                const DeadlineWorkerRuntime& runtime);

// Drive the supervisor poll loop until SIGINT or SIGTERM arrives.
void run_deadline_supervisor_loop(deadline::Supervisor& supervisor);

struct DeadlineServerRuntime {
    DeadlineWorkerRuntime worker{};
    deadline::WorkerFactory override_worker_factory{};
    deadline::RecoveryProbe override_recovery_probe{};
    deadline::AccountEnrolledCheck override_account_enrolled{};
    std::function<std::optional<std::string>(uid_t)> resolve_uid{};
    std::function<void(deadline::Supervisor&)> run_loop{&run_deadline_supervisor_loop};
    deadline::Clock clock{};
    std::chrono::milliseconds recovery_probe_timeout{2000};
    std::chrono::milliseconds post_cancel_cooldown{deadline::default_post_cancel_cooldown};
};

namespace detail {
using ForkFn = pid_t (*)();
using CloseRangeFn = int (*)(unsigned int, unsigned int, int);
using CloseFn = int (*)(int);
using ExitFn = void (*)(int);
void close_inherited_fds(unsigned first_fd, CloseRangeFn close_range_fn, CloseFn close_fn,
                         int fallback_limit) noexcept;
pid_t spawn_isolated_child(ForkFn fork_fn, CloseRangeFn close_range_fn, CloseFn close_fn,
                           ExitFn exit_fn, const std::function<int()>& task);
pid_t fork_worker_attempt(ForkFn fork_fn, CloseRangeFn close_range_fn, ExitFn exit_fn,
                          const deadline::Request& request,
                          const std::optional<std::string>& requested_reader,
                          const DeadlineWorkerRuntime& runtime);
pid_t fork_recovery_probe(ForkFn fork_fn, CloseRangeFn close_range_fn, ExitFn exit_fn,
                          const std::optional<std::string>& requested_reader,
                          const DeadlineWorkerRuntime& runtime);
} // namespace detail

int run_deadline_cli(std::span<const std::string_view> args,
                     std::ostream& out,
                     std::ostream& err,
                     DeadlineServerRuntime runtime);

int run_deadline_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err);

} // namespace pyloros
