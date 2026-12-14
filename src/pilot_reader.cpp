#include "pyloros/pilot_reader.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace pyloros::pilot_reader {
namespace {

std::optional<presentation::ReaderState> to_presentation_state(ReaderCardState state) noexcept
{
    if (state == ReaderCardState::empty) {
        return presentation::ReaderState::empty;
    }
    if (state == ReaderCardState::present_usable) {
        return presentation::ReaderState::present_usable;
    }
    if (state == ReaderCardState::present_mute) {
        return presentation::ReaderState::present_mute;
    }
    if (state == ReaderCardState::unavailable) {
        return presentation::ReaderState::unavailable;
    }
    return std::nullopt;
}

presentation::ReaderState baseline_to_presentation_state(const ReaderObservation& baseline) noexcept
{
    if (baseline.timed_out) {
        return presentation::ReaderState::unavailable;
    }
    const auto mapped = to_presentation_state(baseline.state);
    return mapped.value_or(presentation::ReaderState::unavailable);
}

SignResult make_failure(std::string_view request_id,
                        presentation::Outcome outcome,
                        unsigned int sign_calls = 0)
{
    return SignResult{std::string(request_id), outcome, std::nullopt, sign_calls};
}

} // namespace

PilotReader::PilotReader(std::string reader_name, Dependencies deps)
    : coordinator_(std::move(reader_name), deps.clock),
      watch_status_(deps.watch_status ? std::move(deps.watch_status)
                                      : ReaderWatcher{&pyloros::watch_reader_status}),
      with_card_session_(deps.with_card_session ? std::move(deps.with_card_session)
                                                : CardSession{&pyloros::with_card}),
      clock_(deps.clock ? std::move(deps.clock)
                        : presentation::Clock{[] { return std::chrono::steady_clock::now(); }}),
      check_backend_recovery_(std::move(deps.check_backend_recovery)),
      poll_slice_(deps.poll_slice)
{
    if (poll_slice_ <= std::chrono::milliseconds::zero() || poll_slice_ > max_reader_status_timeout) {
        throw std::invalid_argument("Poll slice must be within bounded PC/SC timeout limits");
    }
}

const std::string& PilotReader::reader_name() const noexcept
{
    return coordinator_.reader_name();
}

std::optional<std::string> PilotReader::owner() const
{
    std::scoped_lock lock(mutex_);
    if (reserving_id_.has_value()) {
        return reserving_id_;
    }
    const auto active = coordinator_.owner();
    if (!active.has_value()) {
        return std::nullopt;
    }
    return std::string(*active);
}

bool PilotReader::reader_available() const
{
    std::scoped_lock lock(mutex_);
    return coordinator_.reader_available();
}

std::size_t PilotReader::discarded_result_count() const
{
    std::scoped_lock lock(mutex_);
    return coordinator_.discarded_results().size();
}

bool PilotReader::disconnect(std::string_view request_id)
{
    std::scoped_lock lock(mutex_);
    if (reserving_id_.has_value() && *reserving_id_ == request_id) {
        reserving_disconnected_ = true;
        return true;
    }
    return coordinator_.disconnect(request_id);
}

bool PilotReader::confirm_backend_recovery()
{
    std::scoped_lock lock(mutex_);
    if (reserving_id_.has_value()) {
        return false;
    }
    return coordinator_.confirm_backend_recovery();
}

std::optional<SignResult> PilotReader::begin_reservation(const SignRequest& request)
{
    std::scoped_lock lock(mutex_);
    if (request.request_id.empty()) {
        return make_failure(request.request_id, presentation::Outcome::invalid);
    }
    if (!request.connected) {
        return make_failure(request.request_id, presentation::Outcome::disconnected);
    }
    if (clock_() >= request.deadline) {
        return make_failure(request.request_id, presentation::Outcome::deadline);
    }

    static_cast<void>(coordinator_.check_deadline());
    if (reserving_id_.has_value() || coordinator_.owner().has_value()) {
        return make_failure(request.request_id, presentation::Outcome::busy);
    }
    if (!coordinator_.reader_available()) {
        return make_failure(request.request_id, presentation::Outcome::unavailable);
    }

    reserving_id_ = request.request_id;
    reserving_disconnected_ = false;
    return std::nullopt;
}

presentation::AttemptSnapshot PilotReader::commit_reservation(
    const SignRequest& request,
    presentation::ReaderState initial_state)
{
    std::scoped_lock lock(mutex_);
    const bool still_connected = !reserving_disconnected_;
    reserving_id_.reset();
    reserving_disconnected_ = false;

    presentation::Request presentation_request;
    presentation_request.request_id = request.request_id;
    presentation_request.reader_name = coordinator_.reader_name();
    presentation_request.challenge.assign(request.challenge.begin(), request.challenge.end());
    presentation_request.deadline = request.deadline;
    presentation_request.connected = still_connected;
    return coordinator_.reserve(presentation_request, initial_state);
}

std::chrono::milliseconds PilotReader::next_poll_timeout(presentation::TimePoint deadline) const
{
    const auto now = clock_();
    if (now >= deadline) {
        return std::chrono::milliseconds::zero();
    }
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
    return std::min(remaining, poll_slice_);
}

std::optional<presentation::Outcome> PilotReader::check_cancelled_before_poll() const
{
    std::scoped_lock lock(mutex_);
    const auto active = coordinator_.active_attempt().value();
    if (active.phase == presentation::Phase::cleaning_up) {
        return active.outcome;
    }
    return std::nullopt;
}

PilotReader::WatchStep PilotReader::apply_observation(const ReaderObservation& observation)
{
    std::scoped_lock lock(mutex_);
    const auto mapped = observation.timed_out ? std::nullopt : to_presentation_state(observation.state);
    if (mapped.has_value()) {
        static_cast<void>(coordinator_.observe({*mapped, true}));
    } else {
        static_cast<void>(coordinator_.check_deadline());
    }

    const auto active = coordinator_.active_attempt();
    if (!active.has_value()) {
        return {WatchAction::unavailable, presentation::Outcome::unavailable};
    }
    if (active->phase == presentation::Phase::signing) {
        return {WatchAction::ready_to_sign, presentation::Outcome::pending};
    }
    if (active->phase == presentation::Phase::cleaning_up) {
        return {WatchAction::cleanup_needed, active->outcome};
    }
    return {WatchAction::keep_waiting, presentation::Outcome::pending};
}

PilotReader::WatchStep PilotReader::expire_if_needed()
{
    std::scoped_lock lock(mutex_);
    const auto outcome = coordinator_.check_deadline().value();
    return {WatchAction::cleanup_needed, outcome};
}

bool PilotReader::probe_backend_recovery() const
{
    if (!check_backend_recovery_) {
        return true;
    }
    try {
        return check_backend_recovery_();
    } catch (...) {
        return false;
    }
}

void PilotReader::finish_cleanup_unlocked(std::unique_lock<std::mutex>& lock)
{
    lock.unlock();
    const bool recovered = probe_backend_recovery();
    lock.lock();
    static_cast<void>(coordinator_.finish_cleanup(recovered));
}

SignResult PilotReader::handle_watch_exception(const std::string& request_id)
{
    std::unique_lock lock(mutex_);
    if (reserving_id_.has_value()) {
        reserving_id_.reset();
        reserving_disconnected_ = false;
        return make_failure(request_id, presentation::Outcome::unavailable);
    }

    const auto active_before = coordinator_.active_attempt();
    if (!active_before.has_value()) {
        return make_failure(request_id, presentation::Outcome::unavailable);
    }
    if (active_before->phase == presentation::Phase::signing) {
        const auto completed = coordinator_.complete_signing(request_id, std::nullopt).value();
        if (completed.phase == presentation::Phase::cleaning_up) {
            finish_cleanup_unlocked(lock);
        }
        return make_failure(request_id, completed.outcome, completed.sign_calls);
    }

    const auto outcome = coordinator_.observe({presentation::ReaderState::unavailable, true}).value();
    if (coordinator_.active_attempt().has_value()) {
        finish_cleanup_unlocked(lock);
    }
    return make_failure(request_id, outcome, active_before->sign_calls);
}

std::optional<SignResult> PilotReader::wait_for_fresh_presentation(const SignRequest& request)
{
    std::optional<SignResult> early_result;
    bool ready_to_sign = false;
    bool needs_cleanup = false;
    presentation::Outcome cleanup_outcome = presentation::Outcome::deadline;

    try {
        watch_status_(coordinator_.reader_name(), [&](const ReaderStatusPoll& poll) {
            const auto initial_state = baseline_to_presentation_state(poll(std::chrono::milliseconds::zero()));
            const auto reserved = commit_reservation(request, initial_state);
            if (reserved.outcome != presentation::Outcome::pending) {
                early_result = make_failure(request.request_id, reserved.outcome);
                return;
            }
            if (request.on_reserved) {
                request.on_reserved();
            }

            for (;;) {
                if (request.check_disconnected && request.check_disconnected()) {
                    static_cast<void>(disconnect(request.request_id));
                }
                if (const auto cancelled = check_cancelled_before_poll(); cancelled.has_value()) {
                    needs_cleanup = true;
                    cleanup_outcome = *cancelled;
                    return;
                }
                const auto timeout = next_poll_timeout(request.deadline);
                const auto step = (timeout == std::chrono::milliseconds::zero())
                    ? expire_if_needed()
                    : apply_observation(poll(timeout));
                if (step.action == WatchAction::keep_waiting) {
                    continue;
                }
                if (step.action == WatchAction::ready_to_sign) {
                    ready_to_sign = true;
                    return;
                }
                if (step.action == WatchAction::cleanup_needed) {
                    needs_cleanup = true;
                    cleanup_outcome = step.outcome;
                    return;
                }
                early_result = make_failure(request.request_id, step.outcome);
                return;
            }
        });
    } catch (const std::exception&) {
        return handle_watch_exception(request.request_id);
    }

    if (ready_to_sign) {
        return std::nullopt;
    }
    if (needs_cleanup) {
        std::unique_lock lock(mutex_);
        finish_cleanup_unlocked(lock);
        return make_failure(request.request_id, cleanup_outcome);
    }
    if (early_result.has_value()) {
        return early_result;
    }
    return handle_watch_exception(request.request_id);
}

SignResult PilotReader::execute_signing(const SignRequest& request)
{
    if (request.check_disconnected && request.check_disconnected()) {
        static_cast<void>(disconnect(request.request_id));
    }
    {
        std::unique_lock lock(mutex_);
        static_cast<void>(coordinator_.check_deadline());
        const auto active = coordinator_.active_attempt().value();
        if (active.phase == presentation::Phase::cleaning_up) {
            finish_cleanup_unlocked(lock);
            return make_failure(request.request_id, active.outcome, active.sign_calls);
        }
    }

    std::optional<token::Proof> proof;
    try {
        with_card_session_(coordinator_.reader_name(), [&](const ApduExchange& exchange) {
            proof = token::sign_challenge(exchange, request.challenge);
        });
    } catch (const std::exception&) {
        proof.reset();
    }

    std::unique_lock lock(mutex_);
    std::optional<presentation::Bytes> signature_bytes;
    if (proof.has_value()) {
        signature_bytes = proof->signature;
    }
    const auto completed = coordinator_.complete_signing(request.request_id, std::move(signature_bytes)).value();
    if (completed.outcome == presentation::Outcome::signed_ok) {
        return SignResult{request.request_id, completed.outcome, std::move(proof), completed.sign_calls};
    }
    if (completed.phase == presentation::Phase::cleaning_up) {
        finish_cleanup_unlocked(lock);
    }
    return make_failure(request.request_id, completed.outcome, completed.sign_calls);
}

SignResult PilotReader::sign_fresh_presentation(const SignRequest& request)
{
    if (const auto rejected = begin_reservation(request); rejected.has_value()) {
        return *rejected;
    }
    if (const auto watch_result = wait_for_fresh_presentation(request); watch_result.has_value()) {
        return *watch_result;
    }
    return execute_signing(request);
}

} // namespace pyloros::pilot_reader
