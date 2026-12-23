#include "pyloros/pilot_reader.hpp"

#include <algorithm>
#include <array>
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

FailureCategory default_failure_category(presentation::Outcome outcome) noexcept
{
    if (outcome == presentation::Outcome::unavailable) {
        return FailureCategory::reader_unavailable;
    }
    if (outcome == presentation::Outcome::signing_failed) {
        return FailureCategory::card_exchange_error;
    }
    return FailureCategory::none;
}

FailureCategory failure_category_for_pcsc(PcscErrorCategory category) noexcept
{
    switch (category) {
    case PcscErrorCategory::card_busy:
        return FailureCategory::card_busy;
    case PcscErrorCategory::card_removed:
        return FailureCategory::card_removed;
    case PcscErrorCategory::card_reset:
        return FailureCategory::card_reset;
    case PcscErrorCategory::reader_unavailable:
        return FailureCategory::reader_unavailable;
    default:
        return FailureCategory::card_exchange_error;
    }
}

// The reader or the card broke the exchange off, so no answer of the token reached the
// proxy. This is what happens when a token leaves the reader too early. The PC/SC status
// for it differs between systems, so every failed exchange counts.
bool exchange_broke_off(FailureCategory category) noexcept
{
    return category == FailureCategory::card_removed || category == FailureCategory::card_reset
        || category == FailureCategory::card_busy || category == FailureCategory::card_exchange_error;
}

SignResult make_failure(std::string_view request_id,
                        presentation::Outcome outcome,
                        unsigned int sign_calls = 0,
                        FailureCategory failure_category = FailureCategory::none,
                        std::optional<std::uint32_t> pcsc_status = std::nullopt)
{
    if (failure_category == FailureCategory::none) {
        failure_category = default_failure_category(outcome);
    }
    if (failure_category == FailureCategory::none) {
        pcsc_status.reset();
    }
    return SignResult{std::string(request_id), outcome, std::nullopt, sign_calls, failure_category, pcsc_status};
}

constexpr std::size_t max_piv_select_response_size = 258;
constexpr std::array<std::uint8_t, 20> ppse_select_command{
    0x00, 0xa4, 0x04, 0x00, 0x0e, '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F', '0', '1', 0x00,
};

bool has_status_word(std::span<const std::uint8_t> reply, std::uint8_t sw1, std::uint8_t sw2) noexcept
{
    return reply.size() >= 2 && reply[reply.size() - 2] == sw1 && reply[reply.size() - 1] == sw2;
}

bool is_piv_selected_reply(std::span<const std::uint8_t> reply) noexcept
{
    return reply.size() <= max_piv_select_response_size && has_status_word(reply, 0x90, 0x00);
}

bool is_emv_app_select(std::span<const std::uint8_t> command) noexcept
{
    return command.size() >= 2 && command[1] == 0xa4 && !std::ranges::equal(command, ppse_select_command);
}

bool is_get_response(std::span<const std::uint8_t> command) noexcept
{
    return command.size() >= 2 && command[1] == 0xc0;
}

bool is_more_data_reply(std::span<const std::uint8_t> reply) noexcept
{
    return reply.size() >= 2 && reply[reply.size() - 2] == 0x61;
}

class ExchangeAborted final : public std::runtime_error {
public:
    ExchangeAborted() : std::runtime_error("Card exchange aborted") {}
};

bool poll_disconnected(const SignRequest& request) noexcept
{
    if (!request.check_disconnected) {
        return false;
    }
    try {
        return request.check_disconnected();
    } catch (...) {
        return true;
    }
}

struct ClassifiedProof {
    std::optional<token::Proof> proof;
    FailureCategory failure_category{FailureCategory::none};
    std::optional<std::uint32_t> pcsc_status{};
};

template<class ShouldAbort>
ClassifiedProof collect_proof_classified(const CardSession& with_card_session,
                                         const std::string& reader_name,
                                         const SignRequest& request,
                                         const ShouldAbort& should_abort)
{
    detail::ExchangeStageTracker tracker;
    try {
        struct SessionContext {
            detail::ExchangeStageTracker& tracker;
            const SignRequest& request;
            const ShouldAbort& should_abort;
            std::optional<token::Proof> proof;
        } ctx{tracker, request, should_abort, std::nullopt};
        with_card_session(reader_name, [&ctx](const ApduExchange& exchange) {
            struct GuardedExchange {
                SessionContext& ctx;
                const ApduExchange& exchange;
            } guarded{ctx, exchange};
            ctx.proof = token::sign_challenge(
                [&guarded](std::span<const std::uint8_t> command) {
                    if (guarded.ctx.should_abort()) {
                        throw ExchangeAborted{};
                    }
                    return guarded.ctx.tracker.invoke(guarded.exchange, command);
                },
                ctx.request.challenge, ctx.request.allowed_token_kinds);
        });
        return {std::move(ctx.proof), FailureCategory::none, std::nullopt};
    } catch (const ExchangeAborted&) {
        return {std::nullopt, FailureCategory::none, std::nullopt};
    } catch (const token::ProfileDenied&) {
        return {std::nullopt, FailureCategory::profile_denied, std::nullopt};
    } catch (const PcscError& error) {
        return {std::nullopt, failure_category_for_pcsc(error.category()), error.status_code()};
    } catch (const std::exception&) {
        return {std::nullopt, tracker.classify_exception(), std::nullopt};
    }
}

} // namespace

namespace detail {

void ExchangeStageTracker::update_emv_selection(std::span<const std::uint8_t> reply) noexcept
{
    if (has_status_word(reply, 0x90, 0x00)) {
        app_selected_ = true;
        selecting_emv_app_ = false;
        return;
    }
    if (is_more_data_reply(reply)) {
        selecting_emv_app_ = true;
        return;
    }
    selecting_emv_app_ = false;
    if (!has_status_word(reply, 0x6a, 0x82)) {
        app_selected_ = true;
    }
}

std::vector<std::uint8_t> ExchangeStageTracker::invoke(const ApduExchange& exchange,
                                                       std::span<const std::uint8_t> command)
{
    const bool tracking_emv_select = saw_select_piv_ && !app_selected_
        && (is_emv_app_select(command) || (selecting_emv_app_ && is_get_response(command)));
    in_apdu_exchange_ = true;
    auto reply = exchange(command);
    in_apdu_exchange_ = false;
    if (!saw_select_piv_) {
        saw_select_piv_ = true;
        app_selected_ = is_piv_selected_reply(reply);
    } else if (tracking_emv_select) {
        update_emv_selection(reply);
    }
    return reply;
}

FailureCategory ExchangeStageTracker::classify_exception() const noexcept
{
    if (!saw_select_piv_ || in_apdu_exchange_) {
        return FailureCategory::card_exchange_error;
    }
    return app_selected_ ? FailureCategory::token_error : FailureCategory::unsupported_token;
}

} // namespace detail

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

std::optional<SignResult> PilotReader::begin_reservation(const SignRequest& request,
                                                         std::uint64_t& attempt_token)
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
    if (!token::valid_kind_mask(request.allowed_token_kinds)) {
        return make_failure(request.request_id, presentation::Outcome::signing_failed, 0,
                            FailureCategory::profile_denied);
    }

    static_cast<void>(coordinator_.check_deadline());
    if (reserving_id_.has_value() || coordinator_.owner().has_value()) {
        return make_failure(request.request_id, presentation::Outcome::busy);
    }
    if (!coordinator_.reader_available()) {
        return make_failure(request.request_id, presentation::Outcome::unavailable);
    }

    attempt_token = ++next_attempt_token_;
    reserving_token_ = attempt_token;
    reserving_id_ = request.request_id;
    reserving_disconnected_ = false;
    return std::nullopt;
}

presentation::AttemptSnapshot PilotReader::commit_reservation(
    const SignRequest& request,
    std::uint64_t attempt_token,
    presentation::ReaderState initial_state)
{
    std::scoped_lock lock(mutex_);
    const bool still_connected = !reserving_disconnected_;
    reserving_id_.reset();
    reserving_token_ = 0;
    reserving_disconnected_ = false;

    presentation::Request presentation_request;
    presentation_request.request_id = request.request_id;
    presentation_request.reader_name = coordinator_.reader_name();
    presentation_request.challenge.assign(request.challenge.begin(), request.challenge.end());
    presentation_request.deadline = request.deadline;
    presentation_request.connected = still_connected;
    const auto reserved = coordinator_.reserve(presentation_request, initial_state);
    if (reserved.outcome == presentation::Outcome::pending) {
        active_token_ = attempt_token;
    }
    return reserved;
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

PilotReader::WatchStep PilotReader::apply_observation(const ReaderObservation& observation, bool baseline_only)
{
    std::scoped_lock lock(mutex_);
    const auto mapped = observation.timed_out ? std::nullopt : to_presentation_state(observation.state);
    if (mapped.has_value()) {
        static_cast<void>(coordinator_.observe({*mapped, true}, baseline_only));
    } else {
        static_cast<void>(coordinator_.check_deadline());
    }

    const auto active = coordinator_.active_attempt();
    if (!active.has_value()) {
        active_token_ = 0;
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
    active_token_ = 0;
}

SignResult PilotReader::handle_watch_exception(const std::string& request_id,
                                               std::uint64_t attempt_token,
                                               std::optional<std::uint32_t> pcsc_status)
{
    std::unique_lock lock(mutex_);
    if (reserving_id_.has_value()) {
        if (reserving_token_ == attempt_token) {
            reserving_id_.reset();
            reserving_token_ = 0;
            reserving_disconnected_ = false;
        }
        return make_failure(request_id, presentation::Outcome::unavailable, 0,
                            FailureCategory::reader_unavailable, pcsc_status);
    }

    const auto active_before = coordinator_.active_attempt();
    if (!active_before.has_value() || active_token_ != attempt_token) {
        return make_failure(request_id, presentation::Outcome::unavailable, 0,
                            FailureCategory::reader_unavailable, pcsc_status);
    }
    if (active_before->phase == presentation::Phase::signing) {
        const auto completed = coordinator_.complete_signing(request_id, std::nullopt).value();
        if (completed.phase == presentation::Phase::cleaning_up) {
            finish_cleanup_unlocked(lock);
        }
        return make_failure(request_id, completed.outcome, completed.sign_calls,
                            FailureCategory::none, pcsc_status);
    }

    const auto outcome = coordinator_.observe({presentation::ReaderState::unavailable, true}).value();
    if (coordinator_.active_attempt().has_value()) {
        finish_cleanup_unlocked(lock);
    }
    active_token_ = 0;
    return make_failure(request_id, outcome, active_before->sign_calls,
                        FailureCategory::none, pcsc_status);
}

std::optional<SignResult> PilotReader::wait_for_fresh_presentation(const SignRequest& request,
                                                                   std::uint64_t attempt_token,
                                                                   const SignResult* broken_off)
{
    std::optional<SignResult> early_result;
    bool ready_to_sign = false;
    bool needs_cleanup = false;
    presentation::Outcome cleanup_outcome = presentation::Outcome::deadline;

    try {
        if (broken_off != nullptr && request.on_tap_again) {
            request.on_tap_again(*broken_off);
        }
        watch_status_(coordinator_.reader_name(), [&](const ReaderStatusPoll& poll) {
            // While it waits for another tap, the request still holds its reservation.
            if (broken_off == nullptr) {
                const auto initial_state = baseline_to_presentation_state(poll(std::chrono::milliseconds::zero()));
                const auto reserved = commit_reservation(request, attempt_token, initial_state);
                if (reserved.outcome != presentation::Outcome::pending) {
                    early_result = make_failure(request.request_id, reserved.outcome);
                    return;
                }
                if (request.on_reserved) {
                    request.on_reserved();
                }
            }

            bool refresh_baseline = broken_off != nullptr || request.refresh_baseline_after_prompt;
            for (;;) {
                if (poll_disconnected(request)) {
                    static_cast<void>(disconnect(request.request_id));
                }
                if (const auto cancelled = check_cancelled_before_poll(); cancelled.has_value()) {
                    needs_cleanup = true;
                    cleanup_outcome = *cancelled;
                    return;
                }
                const auto timeout = next_poll_timeout(request.deadline);
                // An unchanged result retains the first observation. A
                // present card after acknowledgement needs removal and a new tap.
                const bool baseline = std::exchange(refresh_baseline, false);
                const auto step = (timeout == std::chrono::milliseconds::zero())
                    ? expire_if_needed()
                    : apply_observation(poll(baseline ? std::chrono::milliseconds::zero() : timeout), baseline);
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
    } catch (const PcscError& error) {
        return handle_watch_exception(request.request_id, attempt_token, error.status_code());
    } catch (const std::exception&) {
        return handle_watch_exception(request.request_id, attempt_token);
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
    return handle_watch_exception(request.request_id, attempt_token);
}

bool PilotReader::signing_aborted(const SignRequest& request)
{
    if (poll_disconnected(request)) {
        static_cast<void>(disconnect(request.request_id));
    }
    std::scoped_lock lock(mutex_);
    static_cast<void>(coordinator_.check_deadline());
    if (request.cancel_flag != nullptr && request.cancel_flag->load()) {
        static_cast<void>(coordinator_.disconnect(request.request_id));
    }
    return coordinator_.active_attempt().value().phase == presentation::Phase::cleaning_up;
}

SignResult PilotReader::execute_signing(const SignRequest& request)
{
    if (signing_aborted(request)) {
        std::unique_lock lock(mutex_);
        const auto active = coordinator_.active_attempt().value();
        finish_cleanup_unlocked(lock);
        return make_failure(request.request_id, active.outcome, active.sign_calls);
    }

    auto collected = collect_proof_classified(
        with_card_session_, coordinator_.reader_name(), request,
        [this, &request] { return signing_aborted(request); });

    if (poll_disconnected(request)) {
        static_cast<void>(disconnect(request.request_id));
    }

    std::unique_lock lock(mutex_);
    if (request.cancel_flag != nullptr && request.cancel_flag->load()) {
        static_cast<void>(coordinator_.disconnect(request.request_id));
    }
    if (exchange_broke_off(collected.failure_category)
        && coordinator_.await_next_presentation(request.request_id)) {
        return make_failure(request.request_id, presentation::Outcome::pending,
                            coordinator_.active_attempt().value().sign_calls,
                            collected.failure_category, collected.pcsc_status);
    }
    std::optional<presentation::Bytes> signature_bytes;
    if (collected.proof.has_value()) {
        signature_bytes = collected.proof->signature;
    }
    const auto completed = coordinator_.complete_signing(request.request_id, std::move(signature_bytes)).value();
    if (completed.outcome == presentation::Outcome::signed_ok) {
        active_token_ = 0;
        return SignResult{request.request_id, completed.outcome, std::move(collected.proof), completed.sign_calls};
    }
    if (completed.phase == presentation::Phase::cleaning_up) {
        finish_cleanup_unlocked(lock);
    }
    const bool is_signing_failure = (completed.outcome == presentation::Outcome::signing_failed);
    return make_failure(request.request_id, completed.outcome, completed.sign_calls,
                        is_signing_failure ? collected.failure_category : FailureCategory::none,
                        is_signing_failure ? collected.pcsc_status : std::nullopt);
}

SignResult PilotReader::sign_fresh_presentation(const SignRequest& request)
{
    std::uint64_t attempt_token = 0;
    if (const auto rejected = begin_reservation(request, attempt_token); rejected.has_value()) {
        return *rejected;
    }
    std::optional<SignResult> broken_off;
    for (;;) {
        auto waited = wait_for_fresh_presentation(request, attempt_token,
                                                  broken_off.has_value() ? &*broken_off : nullptr);
        auto result = waited.has_value() ? *std::move(waited) : execute_signing(request);
        if (result.outcome == presentation::Outcome::pending) {
            broken_off = std::move(result);
            continue;
        }
        if (broken_off.has_value()) {
            result.sign_calls = std::max(result.sign_calls, broken_off->sign_calls);
            if (result.outcome == presentation::Outcome::deadline) {
                // A token was presented, so report why it failed and not that none came.
                result.outcome = presentation::Outcome::signing_failed;
                result.failure_category = broken_off->failure_category;
                result.pcsc_status = broken_off->pcsc_status;
            }
        }
        return result;
    }
}

} // namespace pyloros::pilot_reader
