#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::presentation {

inline constexpr std::size_t max_retained_history = 64;
// How many presentations one request may use when the exchange with the card breaks off.
inline constexpr unsigned int max_sign_calls = 3;

using TimePoint = std::chrono::steady_clock::time_point;
using Clock = std::function<TimePoint()>;
using Bytes = std::vector<std::uint8_t>;

enum class ReaderState {
    empty,
    present_usable,
    present_mute,
    unavailable,
};

enum class Outcome {
    pending,
    signed_ok,
    busy,
    deadline,
    disconnected,
    unavailable,
    invalid,
    signing_failed,
};

enum class Phase {
    wait_empty,
    wait_present,
    signing,
    cleaning_up,
    done,
};

struct ReaderObservation {
    ReaderState state{ReaderState::unavailable};
    bool state_changed{true};
};

struct Request {
    std::string request_id;
    std::string reader_name;
    Bytes challenge;
    TimePoint deadline{};
    bool connected{true};
};

struct AttemptSnapshot {
    std::string request_id;
    Outcome outcome{Outcome::invalid};
    Phase phase{Phase::done};
    std::optional<Bytes> signature;
    unsigned int sign_calls{0};
    std::optional<std::string> owner_at_sign;
};

struct SignInvocation {
    std::string request_id;
    std::string reader_name;
    TimePoint started_at{};
};

struct DiscardedResult {
    std::string request_id;
    Outcome reason{Outcome::deadline};
    TimePoint arrived_at{};
};

// Enforce per-request fresh card presentation and single-owner reservation
// rules for one PC/SC reader as defined in docs/card-presentation.md (#17).
class ReaderCoordinator {
public:
    explicit ReaderCoordinator(std::string reader_name, Clock clock = {});

    [[nodiscard]] const std::string& reader_name() const noexcept;
    [[nodiscard]] std::optional<std::string_view> owner() const noexcept;
    [[nodiscard]] bool reader_available() const noexcept;
    [[nodiscard]] std::optional<AttemptSnapshot> active_attempt() const;
    [[nodiscard]] const std::vector<SignInvocation>& sign_invocations() const noexcept;
    [[nodiscard]] const std::vector<DiscardedResult>& discarded_results() const noexcept;

    // Validate the request, take the starting observation and reserve the reader.
    [[nodiscard]] AttemptSnapshot reserve(const Request& request, ReaderState initial_state);

    // Evaluate monotonic deadline expiry for the active attempt, if any.
    std::optional<Outcome> check_deadline();

    // Mark the active attempt disconnected and retain ownership until cleanup completes.
    bool disconnect(std::string_view request_id);

    // Feed a reader observation for the active attempt. A PC/SC state_changed
    // flag without an explicit empty -> present_usable transition never signs.
    // A baseline-only observation re-arms freshness without signing.
    std::optional<Outcome> observe(const ReaderObservation& observation, bool baseline_only = false);

    // After an exchange that broke off, wait for another fresh presentation in the
    // same request. The deadline stays the same. Returns false if the request no longer
    // signs, has expired or has used max_sign_calls; then complete it as failed.
    [[nodiscard]] bool await_next_presentation(std::string_view request_id);

    // Complete or fail an active signing operation. Late results arriving after
    // deadline expiry, disconnect or ownership change are discarded.
    std::optional<AttemptSnapshot> complete_signing(std::string_view request_id,
                                                    std::optional<Bytes> signature);

    // Release an active attempt once worker cleanup completes. If the PC/SC
    // backend has not recovered yet, keep the reader unavailable until
    // confirm_backend_recovery() is called.
    bool finish_cleanup(bool backend_recovered);

    // Clear backend quarantine once no attempt owns the reader.
    bool confirm_backend_recovery();

private:
    struct ActiveAttempt {
        Request request;
        AttemptSnapshot snapshot;
    };

    [[nodiscard]] TimePoint evaluate_deadline();
    [[nodiscard]] Outcome start_signing(TimePoint now);
    void record_discarded(std::string_view request_id, Outcome reason, TimePoint arrived_at);

    std::string reader_name_;
    Clock clock_;
    std::optional<ActiveAttempt> active_;
    bool awaiting_backend_recovery_{false};
    std::vector<SignInvocation> sign_invocations_;
    std::vector<DiscardedResult> discarded_results_;
};

} // namespace pyloros::presentation
