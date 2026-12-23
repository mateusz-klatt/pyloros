#pragma once

#include "pyloros/pcsc.hpp"
#include "pyloros/presentation.hpp"
#include "pyloros/token.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros::pilot_reader {

using ReaderWatcher = std::function<void(const std::string&,
                                         const std::function<void(const ReaderStatusPoll&)>&)>;
using CardSession = std::function<void(const std::string&,
                                       const std::function<void(const ApduExchange&)>&)>;
using RecoveryProbe = std::function<bool()>;

inline constexpr std::chrono::milliseconds default_poll_slice{250};

struct Dependencies {
    ReaderWatcher watch_status;
    CardSession with_card_session;
    presentation::Clock clock;
    RecoveryProbe check_backend_recovery;
    std::chrono::milliseconds poll_slice{default_poll_slice};
};

enum class FailureCategory {
    none,
    reader_unavailable,
    card_busy,
    card_removed,
    card_reset,
    card_exchange_error,
    token_error,
    unsupported_token,
    profile_denied,
};

struct SignResult {
    std::string request_id;
    presentation::Outcome outcome{presentation::Outcome::invalid};
    std::optional<token::Proof> proof;
    unsigned int sign_calls{0};
    FailureCategory failure_category{FailureCategory::none};
    std::optional<std::uint32_t> pcsc_status{};
};

struct SignRequest {
    std::string request_id;
    token::Challenge challenge{};
    presentation::TimePoint deadline{};
    bool connected{true};
    // Optional callback invoked once the reader is confirmed available and
    // reserved for this request, immediately before waiting for a fresh tap.
    std::function<void()> on_reserved{};
    // Optional predicate polled between wait slices; returning true cancels the
    // active reservation as disconnected (e.g. when a remote peer closes TCP).
    std::function<bool()> check_disconnected{};
    // Optional lock-free cancellation flag (e.g. operator rejection) read alongside
    // deadline and reader phase under PilotReader's lock right before each APDU.
    const std::atomic<bool>* cancel_flag{nullptr};
    // Effective policy for this attempt, applied before signing or EMV processing.
    std::uint32_t allowed_token_kinds{token::mask_all};
    bool refresh_baseline_after_prompt{false};
    // Optional callback invoked when the exchange with the card broke off and the
    // request waits for another presentation. It gets the reason.
    std::function<void(const SignResult&)> on_tap_again{};
};

// Bridge presentation::ReaderCoordinator (#17), bounded PC/SC reader status
// observation (watch_reader_status), exclusive card exchange (with_card), and
// unified multi-token signing (token::sign_challenge for PIV P-256,
// Mastercard CDA / Walletmor, and Visa fDDA).
class PilotReader {
public:
    explicit PilotReader(std::string reader_name, Dependencies deps = {});

    [[nodiscard]] const std::string& reader_name() const noexcept;
    [[nodiscard]] std::optional<std::string> owner() const;
    [[nodiscard]] bool reader_available() const;
    [[nodiscard]] std::size_t discarded_result_count() const;

    // Reserve the reader, wait for one fresh card presentation within
    // request.deadline, and collect at most one auto-detected token proof. If the
    // exchange breaks off, for example because the token left the reader too early,
    // wait for another fresh presentation, up to presentation::max_sign_calls in all.
    [[nodiscard]] SignResult sign_fresh_presentation(const SignRequest& request);

    // Mark an active or reserving request as disconnected without waiting for
    // its in-flight PC/SC observation or APDU exchange to finish.
    bool disconnect(std::string_view request_id);

    // Clear reader quarantine once no request owns the reader and the backend
    // has been confirmed available again.
    bool confirm_backend_recovery();

private:
    enum class WatchAction {
        keep_waiting,
        ready_to_sign,
        cleanup_needed,
        unavailable,
    };

    struct WatchStep {
        WatchAction action{WatchAction::unavailable};
        presentation::Outcome outcome{presentation::Outcome::unavailable};
    };

    [[nodiscard]] std::optional<SignResult> begin_reservation(const SignRequest& request,
                                                              std::uint64_t& attempt_token);
    [[nodiscard]] presentation::AttemptSnapshot commit_reservation(const SignRequest& request,
                                                                   std::uint64_t attempt_token,
                                                                   presentation::ReaderState initial_state);
    [[nodiscard]] std::chrono::milliseconds next_poll_timeout(presentation::TimePoint deadline) const;
    [[nodiscard]] std::optional<presentation::Outcome> check_cancelled_before_poll() const;
    [[nodiscard]] WatchStep apply_observation(const ReaderObservation& observation, bool baseline_only = false);
    [[nodiscard]] WatchStep expire_if_needed();
    [[nodiscard]] bool probe_backend_recovery() const;
    void finish_cleanup_unlocked(std::unique_lock<std::mutex>& lock);
    [[nodiscard]] SignResult handle_watch_exception(const std::string& request_id,
                                                    std::uint64_t attempt_token,
                                                    std::optional<std::uint32_t> pcsc_status = std::nullopt);
    // broken_off is the last presentation of this request whose exchange broke off, or null.
    [[nodiscard]] std::optional<SignResult> wait_for_fresh_presentation(const SignRequest& request,
                                                                        std::uint64_t attempt_token,
                                                                        const SignResult* broken_off);
    [[nodiscard]] bool signing_aborted(const SignRequest& request);
    [[nodiscard]] SignResult execute_signing(const SignRequest& request);

    mutable std::mutex mutex_;
    presentation::ReaderCoordinator coordinator_;
    ReaderWatcher watch_status_;
    CardSession with_card_session_;
    presentation::Clock clock_;
    RecoveryProbe check_backend_recovery_;
    std::chrono::milliseconds poll_slice_;
    std::uint64_t next_attempt_token_{0};
    std::uint64_t reserving_token_{0};
    std::uint64_t active_token_{0};
    std::optional<std::string> reserving_id_;
    bool reserving_disconnected_{false};
};

namespace detail {

class ExchangeStageTracker {
public:
    std::vector<std::uint8_t> invoke(const ApduExchange& exchange,
                                     std::span<const std::uint8_t> command);
    [[nodiscard]] FailureCategory classify_exception() const noexcept;

private:
    void update_emv_selection(std::span<const std::uint8_t> reply) noexcept;

    bool in_apdu_exchange_{false};
    bool saw_select_piv_{false};
    bool selecting_emv_app_{false};
    bool app_selected_{false};
};

} // namespace detail

} // namespace pyloros::pilot_reader
