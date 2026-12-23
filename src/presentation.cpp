#include "pyloros/presentation.hpp"

#include <stdexcept>
#include <utility>

namespace pyloros::presentation {
namespace {

AttemptSnapshot rejected_snapshot(std::string_view request_id, Outcome outcome)
{
    return AttemptSnapshot{std::string(request_id), outcome, Phase::done, std::nullopt, 0, std::nullopt};
}

template<typename Entry>
void push_bounded(std::vector<Entry>& entries, Entry entry)
{
    if (entries.size() == max_retained_history) {
        entries.erase(entries.begin());
    }
    entries.push_back(std::move(entry));
}

} // namespace

ReaderCoordinator::ReaderCoordinator(std::string reader_name, Clock clock)
    : reader_name_(std::move(reader_name)),
      clock_(clock ? std::move(clock) : Clock{[] { return std::chrono::steady_clock::now(); }})
{
    if (reader_name_.empty() || reader_name_.find('\0') != std::string::npos) {
        throw std::invalid_argument("Reader name must be non-empty and contain no NUL bytes");
    }
}

const std::string& ReaderCoordinator::reader_name() const noexcept
{
    return reader_name_;
}

std::optional<std::string_view> ReaderCoordinator::owner() const noexcept
{
    if (!active_.has_value()) {
        return std::nullopt;
    }
    return std::string_view{active_->request.request_id};
}

bool ReaderCoordinator::reader_available() const noexcept
{
    return !awaiting_backend_recovery_;
}

std::optional<AttemptSnapshot> ReaderCoordinator::active_attempt() const
{
    if (!active_.has_value()) {
        return std::nullopt;
    }
    return active_->snapshot;
}

const std::vector<SignInvocation>& ReaderCoordinator::sign_invocations() const noexcept
{
    return sign_invocations_;
}

const std::vector<DiscardedResult>& ReaderCoordinator::discarded_results() const noexcept
{
    return discarded_results_;
}

TimePoint ReaderCoordinator::evaluate_deadline()
{
    const auto now = clock_();
    if (active_->snapshot.outcome == Outcome::pending && now >= active_->request.deadline) {
        active_->snapshot.outcome = Outcome::deadline;
        active_->snapshot.phase = Phase::cleaning_up;
    }
    return now;
}

Outcome ReaderCoordinator::start_signing(TimePoint now)
{
    active_->snapshot.phase = Phase::signing;
    ++active_->snapshot.sign_calls;
    active_->snapshot.owner_at_sign = active_->request.request_id;
    push_bounded(sign_invocations_, SignInvocation{active_->request.request_id, reader_name_, now});
    return active_->snapshot.outcome;
}

void ReaderCoordinator::record_discarded(std::string_view request_id, Outcome reason, TimePoint arrived_at)
{
    push_bounded(discarded_results_, DiscardedResult{std::string(request_id), reason, arrived_at});
}

AttemptSnapshot ReaderCoordinator::reserve(const Request& request, ReaderState initial_state)
{
    if (request.request_id.empty() || request.reader_name != reader_name_ || request.challenge.empty()) {
        return rejected_snapshot(request.request_id, Outcome::invalid);
    }
    if (!request.connected) {
        return rejected_snapshot(request.request_id, Outcome::disconnected);
    }
    if (clock_() >= request.deadline) {
        return rejected_snapshot(request.request_id, Outcome::deadline);
    }

    static_cast<void>(check_deadline());
    if (active_.has_value()) {
        return rejected_snapshot(request.request_id, Outcome::busy);
    }
    if (awaiting_backend_recovery_ || initial_state == ReaderState::unavailable) {
        return rejected_snapshot(request.request_id, Outcome::unavailable);
    }

    const auto phase = (initial_state == ReaderState::empty) ? Phase::wait_present : Phase::wait_empty;
    active_.emplace();
    active_->request = request;
    active_->snapshot.request_id = request.request_id;
    active_->snapshot.outcome = Outcome::pending;
    active_->snapshot.phase = phase;
    return active_->snapshot;
}

std::optional<Outcome> ReaderCoordinator::check_deadline()
{
    if (!active_.has_value()) {
        return std::nullopt;
    }
    static_cast<void>(evaluate_deadline());
    return active_->snapshot.outcome;
}

bool ReaderCoordinator::disconnect(std::string_view request_id)
{
    if (!active_.has_value() || active_->request.request_id != request_id) {
        return false;
    }
    if (active_->snapshot.outcome == Outcome::pending) {
        active_->snapshot.outcome = Outcome::disconnected;
    }
    active_->snapshot.phase = Phase::cleaning_up;
    return true;
}

std::optional<Outcome> ReaderCoordinator::observe(const ReaderObservation& observation, bool baseline_only)
{
    if (!active_.has_value()) {
        return std::nullopt;
    }

    const auto now = evaluate_deadline();
    if (active_->snapshot.phase == Phase::cleaning_up || active_->snapshot.phase == Phase::signing) {
        return active_->snapshot.outcome;
    }

    if (observation.state == ReaderState::unavailable) {
        active_.reset();
        return Outcome::unavailable;
    }

    if (baseline_only || active_->snapshot.phase == Phase::wait_empty) {
        active_->snapshot.phase = observation.state == ReaderState::empty ? Phase::wait_present : Phase::wait_empty;
        return active_->snapshot.outcome;
    }

    if (observation.state == ReaderState::present_mute) {
        active_->snapshot.phase = Phase::wait_empty;
        return active_->snapshot.outcome;
    }
    if (observation.state == ReaderState::present_usable) {
        return start_signing(now);
    }
    return active_->snapshot.outcome;
}

bool ReaderCoordinator::await_next_presentation(std::string_view request_id)
{
    if (!active_.has_value() || active_->request.request_id != request_id) {
        return false;
    }
    static_cast<void>(evaluate_deadline());
    if (active_->snapshot.phase != Phase::signing || active_->snapshot.sign_calls >= max_sign_calls) {
        return false;
    }
    active_->snapshot.phase = Phase::wait_empty;
    return true;
}

std::optional<AttemptSnapshot> ReaderCoordinator::complete_signing(std::string_view request_id,
                                                                   std::optional<Bytes> signature)
{
    if (!active_.has_value() || active_->request.request_id != request_id) {
        const auto now = clock_();
        record_discarded(request_id, Outcome::deadline, now);
        return std::nullopt;
    }

    const auto now = evaluate_deadline();
    if (active_->snapshot.outcome == Outcome::deadline
        || active_->snapshot.outcome == Outcome::disconnected) {
        record_discarded(request_id, active_->snapshot.outcome, now);
        return active_->snapshot;
    }

    if (active_->snapshot.phase != Phase::signing) {
        throw std::logic_error("No signing operation is active for this request");
    }

    active_->snapshot.phase = Phase::done;
    if (!signature.has_value() || signature->empty()) {
        active_->snapshot.outcome = Outcome::signing_failed;
    } else {
        active_->snapshot.outcome = Outcome::signed_ok;
        active_->snapshot.signature = std::move(*signature);
    }
    std::optional<AttemptSnapshot> result{std::move(active_->snapshot)};
    active_.reset();
    return result;
}

bool ReaderCoordinator::finish_cleanup(bool backend_recovered)
{
    if (!active_.has_value() || active_->snapshot.phase != Phase::cleaning_up) {
        return false;
    }
    active_.reset();
    if (!backend_recovered) {
        awaiting_backend_recovery_ = true;
    }
    return true;
}

bool ReaderCoordinator::confirm_backend_recovery()
{
    if (active_.has_value()) {
        return false;
    }
    awaiting_backend_recovery_ = false;
    return true;
}

} // namespace pyloros::presentation
