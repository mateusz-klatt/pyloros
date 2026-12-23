#include "pyloros/presentation.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using namespace std::chrono_literals;
using pyloros::presentation::Bytes;
using pyloros::presentation::Outcome;
using pyloros::presentation::Phase;
using pyloros::presentation::ReaderCoordinator;
using pyloros::presentation::ReaderObservation;
using pyloros::presentation::ReaderState;
using pyloros::presentation::Request;
using pyloros::presentation::TimePoint;

constexpr std::string_view kReader = "ACS ACR1252 Dual Reader PICC 00 00";

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Exception, typename Operation>
void expect_throws(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const Exception&) {
        return;
    }
    throw std::runtime_error(message);
}

class FakeClock {
public:
    explicit FakeClock(std::chrono::milliseconds initial = 100'000ms)
        : now_(TimePoint{initial})
    {
    }

    TimePoint operator()() const { return now_; }

    TimePoint advance(std::chrono::milliseconds delta)
    {
        now_ += delta;
        return now_;
    }

    TimePoint set(std::chrono::milliseconds offset)
    {
        now_ = TimePoint{offset};
        return now_;
    }

    [[nodiscard]] pyloros::presentation::Clock callable()
    {
        return [this] { return now_; };
    }

private:
    TimePoint now_;
};

Request make_request(std::string request_id, std::chrono::milliseconds deadline = 110'000ms,
                     std::string reader_name = std::string(kReader),
                     Bytes challenge = {0x10, 0x20, 0x30, 0x40}, bool connected = true)
{
    return Request{
        std::move(request_id),
        std::move(reader_name),
        std::move(challenge),
        TimePoint{deadline},
        connected,
    };
}

void test_01_empty_then_usable_before_deadline()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    require(coordinator.reader_name() == kReader, "Reader name mismatch");
    require(!coordinator.owner().has_value(), "Idle coordinator reported an owner");
    require(!coordinator.active_attempt().has_value(), "Idle coordinator reported an active attempt");
    require(coordinator.reader_available(), "Fresh coordinator should be available");
    require(!coordinator.check_deadline().has_value(), "Idle deadline check returned an outcome");
    require(!coordinator.observe({ReaderState::empty, true}).has_value(),
            "Idle observe returned an outcome");

    const auto attempt = coordinator.reserve(make_request("req-1"), ReaderState::empty);
    require(attempt.outcome == Outcome::pending && attempt.phase == Phase::wait_present,
            "Empty initial state should wait for presentation");
    require(coordinator.owner() == "req-1", "Owner mismatch after reservation");

    // Repeated empty observations while waiting for presentation must not start signing.
    clock.advance(500ms);
    require(coordinator.observe({ReaderState::empty, true}) == Outcome::pending,
            "Duplicate empty observation altered pending outcome");
    require(coordinator.sign_invocations().empty(), "Duplicate empty observation started signing");

    clock.advance(1500ms);
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
            "Usable presentation should start signing");
    const auto active = coordinator.active_attempt();
    require(active.has_value() && active->phase == Phase::signing && active->owner_at_sign == "req-1",
            "Active attempt did not record signing phase and owner");
    require(coordinator.sign_invocations().size() == 1
                && coordinator.sign_invocations()[0].request_id == "req-1"
                && coordinator.sign_invocations()[0].reader_name == kReader
                && coordinator.sign_invocations()[0].started_at == clock(),
            "Signing invocation metadata mismatch");

    const Bytes sig{0x30, 0x44, 0x02, 0x20};
    const auto completed = coordinator.complete_signing("req-1", sig);
    require(completed.has_value() && completed->outcome == Outcome::signed_ok
                && completed->phase == Phase::done && completed->sign_calls == 1
                && completed->signature == sig,
            "Completed signing snapshot mismatch");
    require(!coordinator.owner().has_value(), "Owner not released after signing");
}

void test_02_present_at_reservation_remains_present()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    const auto attempt = coordinator.reserve(make_request("req-2", 105'000ms), ReaderState::present_usable);
    require(attempt.phase == Phase::wait_empty, "Already-present card should wait for removal");

    // Also verify present_mute at reservation starts in wait_empty on a fresh coordinator.
    ReaderCoordinator mute_coord(std::string(kReader), clock.callable());
    require(mute_coord.reserve(make_request("req-2m", 105'000ms), ReaderState::present_mute).phase
                == Phase::wait_empty,
            "Mute card at reservation should wait for removal");

    clock.set(105'000ms);
    require(coordinator.check_deadline() == Outcome::deadline, "Deadline check did not expire");
    const auto expired = coordinator.active_attempt();
    require(expired.has_value() && expired->outcome == Outcome::deadline
                && expired->phase == Phase::cleaning_up,
            "Expired attempt should enter cleanup");
    require(coordinator.sign_invocations().empty(), "Seated card triggered signing");
}

void test_03_present_then_empty_then_usable()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    require(coordinator.reserve(make_request("req-3"), ReaderState::present_usable).phase == Phase::wait_empty,
            "Present card did not enter wait_empty");

    clock.advance(1000ms);
    require(coordinator.observe({ReaderState::empty, true}) == Outcome::pending,
            "Empty observation failed");
    require(coordinator.active_attempt()->phase == Phase::wait_present, "Empty did not advance to wait_present");
    require(coordinator.sign_invocations().empty(), "Empty observation started signing");

    clock.advance(1000ms);
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
            "Fresh presentation did not start signing");
    require(coordinator.sign_invocations().size() == 1, "Fresh presentation did not record sign call");
    const auto done = coordinator.complete_signing("req-3", Bytes{0xaa, 0xbb});
    require(done.has_value() && done->outcome == Outcome::signed_ok && done->sign_calls == 1,
            "Fresh presentation signing did not succeed");
}

void test_04_repeated_state_changes_without_empty()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    static_cast<void>(coordinator.reserve(make_request("req-4", 105'000ms), ReaderState::present_usable));

    for (int i = 0; i < 3; ++i) {
        clock.advance(1000ms);
        require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
                "Unexpected outcome on repeated state_changed");
        require(coordinator.active_attempt()->phase == Phase::wait_empty,
                "Repeated state_changed bypassed wait_empty");
        require(coordinator.sign_invocations().empty(), "Repeated state_changed triggered signing");
    }

    clock.set(105'000ms);
    require(coordinator.check_deadline() == Outcome::deadline, "Repeated state_changed did not expire");
    require(coordinator.sign_invocations().empty(), "Expired attempt signed");
}

void test_05_and_06_mute_card_requires_intervening_empty()
{
    // Scenario 5: empty -> present_mute -> present_usable without empty => zero sign calls.
    {
        FakeClock clock;
        ReaderCoordinator coordinator(std::string(kReader), clock.callable());
        static_cast<void>(coordinator.reserve(make_request("req-5", 105'000ms), ReaderState::empty));
        clock.advance(1000ms);
        require(coordinator.observe({ReaderState::present_mute, true}) == Outcome::pending,
                "Mute observation failed");
        require(coordinator.active_attempt()->phase == Phase::wait_empty,
                "Mute card did not force wait_empty");

        clock.advance(1000ms);
        require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
                "Usable after mute returned unexpected outcome");
        require(coordinator.active_attempt()->phase == Phase::wait_empty,
                "Usable after mute bypassed wait_empty");
        require(coordinator.sign_invocations().empty(), "Usable after mute signed without removal");

        clock.set(105'000ms);
        require(coordinator.check_deadline() == Outcome::deadline, "Scenario 5 did not expire");
    }

    // Scenario 6: empty -> present_mute -> empty -> present_usable => one sign call.
    {
        FakeClock clock;
        ReaderCoordinator coordinator(std::string(kReader), clock.callable());
        static_cast<void>(coordinator.reserve(make_request("req-6"), ReaderState::empty));
        clock.advance(1000ms);
        static_cast<void>(coordinator.observe({ReaderState::present_mute, true}));
        clock.advance(1000ms);
        static_cast<void>(coordinator.observe({ReaderState::empty, true}));
        require(coordinator.active_attempt()->phase == Phase::wait_present,
                "Removal after mute did not re-arm wait_present");

        clock.advance(1000ms);
        static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
        require(coordinator.sign_invocations().size() == 1, "Fresh presentation after mute did not sign");
        require(coordinator.complete_signing("req-6", Bytes{0x01})->outcome == Outcome::signed_ok,
                "Signing after mute recovery failed");
    }
}

void test_07_presentation_at_exact_deadline()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    static_cast<void>(coordinator.reserve(make_request("req-7", 105'000ms), ReaderState::empty));
    clock.set(105'000ms);
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::deadline,
            "Presentation at exact deadline was not rejected");
    require(coordinator.sign_invocations().empty(), "Presentation at exact deadline started signing");
}

void test_08_reader_disappears_and_returns_same_name()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    static_cast<void>(coordinator.reserve(make_request("req-8a"), ReaderState::empty));
    clock.advance(1000ms);
    require(coordinator.observe({ReaderState::unavailable, true}) == Outcome::unavailable,
            "Disappeared reader did not fail active request");
    require(!coordinator.owner().has_value(), "Disappeared reader left stale owner");
    require(coordinator.sign_invocations().empty(), "Disappeared reader signed");

    // Reader returns under the same name with card present -> fresh baseline requires removal.
    const auto second = coordinator.reserve(make_request("req-8b", 120'000ms), ReaderState::present_usable);
    require(second.outcome == Outcome::pending && second.phase == Phase::wait_empty,
            "Returned reader did not take a fresh baseline");
    static_cast<void>(coordinator.observe({ReaderState::empty, true}));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.sign_invocations().size() == 1
                && coordinator.sign_invocations()[0].request_id == "req-8b",
            "Returned reader did not sign after fresh presentation");
    require(coordinator.complete_signing("req-8b", Bytes{0x08})->outcome == Outcome::signed_ok,
            "Returned reader signing failed");
}

void test_09_and_10_overlap_and_card_remaining_after_completion()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());

    // Scenario 9: overlapping requests rejected as busy while waiting and while signing.
    static_cast<void>(coordinator.reserve(make_request("req-9a"), ReaderState::empty));
    require(coordinator.reserve(make_request("req-9b"), ReaderState::empty).outcome == Outcome::busy,
            "Second request while waiting was not rejected as busy");
    require(coordinator.owner() == "req-9a", "Busy rejection changed owner");

    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.reserve(make_request("req-9c"), ReaderState::present_usable).outcome == Outcome::busy,
            "Second request while signing was not rejected as busy");
    require(coordinator.complete_signing("req-9a", Bytes{0x09})->outcome == Outcome::signed_ok,
            "First request signing failed");

    // Scenario 10: card remains seated for the next request -> must remove and present again.
    const auto next = coordinator.reserve(make_request("req-10", 120'000ms), ReaderState::present_usable);
    require(next.phase == Phase::wait_empty, "Seated card after previous completion did not require removal");
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.sign_invocations().size() == 1, "Seated card triggered second signing");
    static_cast<void>(coordinator.observe({ReaderState::empty, true}));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.sign_invocations().size() == 2
                && coordinator.sign_invocations()[1].request_id == "req-10",
            "Second request did not sign after fresh presentation");
    require(coordinator.complete_signing("req-10", Bytes{0x10})->outcome == Outcome::signed_ok,
            "Second request completion failed");
}

void test_11_card_removed_after_presentation_and_signing_fails()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    static_cast<void>(coordinator.reserve(make_request("req-11a"), ReaderState::empty));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.sign_invocations().size() == 1, "Signing did not start");

    // Observations while signing must not trigger a second signing attempt.
    require(coordinator.observe({ReaderState::empty, true}) == Outcome::pending,
            "Empty during signing changed outcome");
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
            "Re-present during signing changed outcome");
    require(coordinator.sign_invocations().size() == 1, "Re-present during signing triggered second call");

    // Failed signing via std::nullopt ends the attempt without a retry.
    const auto failed_none = coordinator.complete_signing("req-11a", std::nullopt);
    require(failed_none.has_value() && failed_none->outcome == Outcome::signing_failed
                && !failed_none->signature.has_value() && !coordinator.owner().has_value(),
            "Nullopt signing failure did not terminate attempt cleanly");

    // Failed signing via empty signature buffer also returns signing_failed.
    static_cast<void>(coordinator.reserve(make_request("req-11b"), ReaderState::empty));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    const auto failed_empty = coordinator.complete_signing("req-11b", Bytes{});
    require(failed_empty.has_value() && failed_empty->outcome == Outcome::signing_failed
                && !failed_empty->signature.has_value(),
            "Empty signature buffer was not rejected as signing_failed");
}

void test_15_to_17_broken_exchange_waits_for_another_presentation()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    const auto phase = [&] { return coordinator.active_attempt().value().phase; };
    const auto sign_calls = [&] { return coordinator.active_attempt().value().sign_calls; };

    require(!coordinator.await_next_presentation("req-15"), "An idle reader waited for another presentation");
    static_cast<void>(coordinator.reserve(make_request("req-15"), ReaderState::empty));
    require(!coordinator.await_next_presentation("req-15"), "A request that never signed got another presentation");
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(!coordinator.await_next_presentation("other") && phase() == Phase::signing,
            "Another request changed the signing request");

    // The card is still on the reader. Only an empty reader and a new card start the next call.
    require(coordinator.await_next_presentation("req-15") && phase() == Phase::wait_empty
                && coordinator.owner() == "req-15" && coordinator.active_attempt()->outcome == Outcome::pending,
            "A broken exchange did not keep the request waiting");
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(phase() == Phase::wait_empty && sign_calls() == 1, "The same presentation started a second call");
    require(coordinator.reserve(make_request("req-other"), ReaderState::empty).outcome == Outcome::busy,
            "A waiting request lost its reservation");
    static_cast<void>(coordinator.observe({ReaderState::empty, true}));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(phase() == Phase::signing && sign_calls() == 2, "Another presentation did not start a second call");

    // The third broken exchange is the last one.
    require(coordinator.await_next_presentation("req-15"), "The second broken exchange ended the request");
    static_cast<void>(coordinator.observe({ReaderState::empty, true}));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(sign_calls() == pyloros::presentation::max_sign_calls && !coordinator.await_next_presentation("req-15")
                && phase() == Phase::signing,
            "A request got more presentations than allowed");
    const auto failed = coordinator.complete_signing("req-15", std::nullopt);
    require(failed.has_value() && failed->outcome == Outcome::signing_failed && failed->sign_calls == 3
                && !coordinator.owner().has_value(),
            "The last broken exchange did not end the request");

    // The deadline does not move, and a disconnected request gets no other presentation.
    static_cast<void>(coordinator.reserve(make_request("req-16"), ReaderState::empty));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    clock.set(110'000ms);
    require(!coordinator.await_next_presentation("req-16") && phase() == Phase::cleaning_up
                && coordinator.active_attempt()->outcome == Outcome::deadline,
            "An expired request waited for another presentation");
    require(coordinator.finish_cleanup(true), "Cleanup after the deadline failed");
    static_cast<void>(coordinator.reserve(make_request("req-17", 120'000ms), ReaderState::empty));
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.disconnect("req-17") && !coordinator.await_next_presentation("req-17")
                && coordinator.active_attempt()->outcome == Outcome::disconnected,
            "A disconnected request waited for another presentation");
}

void test_12_disconnect_and_expiry_block_until_cleanup()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());

    // Disconnect with no active owner and finish_cleanup with no active owner return false.
    require(!coordinator.disconnect("nobody"), "Disconnect succeeded with no active owner");
    require(!coordinator.finish_cleanup(true), "Cleanup succeeded with no active owner");

    // Subcase A: client disconnects before presentation.
    static_cast<void>(coordinator.reserve(make_request("req-12a"), ReaderState::empty));
    require(!coordinator.disconnect("wrong-id"), "Disconnect accepted mismatched request id");
    require(!coordinator.finish_cleanup(true), "Cleanup succeeded before entering cleaning_up");
    require(coordinator.disconnect("req-12a"), "Disconnect failed for active owner");
    // Second disconnect preserves the existing outcome cleanly.
    require(coordinator.disconnect("req-12a"), "Repeated disconnect returned false");
    require(coordinator.active_attempt()->outcome == Outcome::disconnected
                && coordinator.active_attempt()->phase == Phase::cleaning_up,
            "Disconnect did not transition to cleaning_up");

    // Subsequent presentation during cleanup starts zero sign calls; new owner is busy.
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::disconnected,
            "Observe during disconnect cleanup returned wrong outcome");
    require(coordinator.sign_invocations().empty(), "Presentation after disconnect triggered signing");
    require(coordinator.reserve(make_request("req-12b"), ReaderState::empty).outcome == Outcome::busy,
            "Contender bypassed disconnect cleanup");
    require(!coordinator.confirm_backend_recovery(),
            "Backend recovery succeeded while cleanup owner was still active");

    // Late signing result arriving during disconnect cleanup is discarded with disconnected reason.
    const auto late_disc = coordinator.complete_signing("req-12a", Bytes{0xde});
    require(late_disc.has_value() && late_disc->outcome == Outcome::disconnected
                && coordinator.discarded_results().size() == 1
                && coordinator.discarded_results()[0].reason == Outcome::disconnected,
            "Late result after disconnect was not discarded properly");

    require(coordinator.finish_cleanup(true), "Cleanup completion failed");
    require(!coordinator.owner().has_value(), "Owner remained after cleanup");

    // Subcase B: attempt expires before presentation.
    static_cast<void>(coordinator.reserve(make_request("req-12c", 105'000ms), ReaderState::empty));
    clock.set(105'000ms);
    require(coordinator.check_deadline() == Outcome::deadline, "Expiry did not trigger");
    require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::deadline,
            "Presentation after expiry did not keep deadline outcome");
    require(coordinator.sign_invocations().empty(), "Presentation after expiry triggered signing");
    require(coordinator.reserve(make_request("req-12d", 120'000ms), ReaderState::empty).outcome
                == Outcome::busy,
            "Contender bypassed expiry cleanup");
    require(coordinator.finish_cleanup(true), "Expiry cleanup failed");
    require(coordinator.reserve(make_request("req-12e", 120'000ms), ReaderState::empty).outcome
                == Outcome::pending,
            "Reader was not reusable after clean cleanup");
}

void test_13_and_14_late_results_and_backend_quarantine()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());

    // Scenario 13: deadline expires while signing continues.
    static_cast<void>(coordinator.reserve(make_request("req-13a", 105'000ms), ReaderState::empty));
    clock.advance(2000ms);
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    clock.set(105'000ms);
    require(coordinator.check_deadline() == Outcome::deadline, "Signing deadline did not expire");
    require(coordinator.reserve(make_request("req-13b", 120'000ms), ReaderState::empty).outcome
                == Outcome::busy,
            "Contender was not rejected while timed-out worker was still active");

    // Late signature for timed-out owner is discarded and ownership stays retained.
    const auto late = coordinator.complete_signing("req-13a", Bytes{0x13});
    require(late.has_value() && late->outcome == Outcome::deadline && !late->signature.has_value()
                && coordinator.owner() == "req-13a" && coordinator.discarded_results().size() == 1
                && coordinator.discarded_results()[0].request_id == "req-13a"
                && coordinator.discarded_results()[0].reason == Outcome::deadline,
            "Late signature after deadline was not discarded");

    // Late signature for an unknown/different request id is discarded and returns nullopt.
    require(!coordinator.complete_signing("stale-other", Bytes{0xff}).has_value()
                && coordinator.discarded_results().size() == 2
                && coordinator.discarded_results()[1].request_id == "stale-other",
            "Unknown request id late signature was not discarded");

    // Scenario 14: worker exits while backend is still busy -> reader quarantined unavailable.
    require(coordinator.finish_cleanup(false), "Quarantine cleanup failed");
    require(!coordinator.owner().has_value() && !coordinator.reader_available(),
            "Reader should be unavailable while awaiting backend recovery");
    require(coordinator.reserve(make_request("req-14b", 120'000ms), ReaderState::empty).outcome
                == Outcome::unavailable,
            "Quarantined reader admitted a new request");

    // Late signature while coordinator is idle is also discarded cleanly.
    require(!coordinator.complete_signing("req-13a", Bytes{0x14}).has_value()
                && coordinator.discarded_results().size() == 3,
            "Idle late signature was not discarded");

    // Backend recovery confirmed -> reader admits new request cleanly.
    require(coordinator.confirm_backend_recovery() && coordinator.reader_available(),
            "Backend recovery confirmation failed");
    require(coordinator.reserve(make_request("req-14c", 120'000ms), ReaderState::empty).outcome
                == Outcome::pending,
            "Recovered reader did not admit next request");
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    require(coordinator.complete_signing("req-14c", Bytes{0x14})->outcome == Outcome::signed_ok,
            "Recovered reader signing failed");
}

void test_admission_boundaries_errors_and_default_clock()
{
    // Constructor rejects empty and NUL-embedded reader names.
    expect_throws<std::invalid_argument>(
        [] { static_cast<void>(ReaderCoordinator("")); }, "Empty reader name was accepted");
    expect_throws<std::invalid_argument>(
        [] { static_cast<void>(ReaderCoordinator(std::string("PICC\0extra", 10))); },
        "NUL-embedded reader name was accepted");

    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());

    // Invalid requests rejected before reserving.
    require(coordinator.reserve(make_request(""), ReaderState::empty).outcome == Outcome::invalid,
            "Empty request id was accepted");
    require(coordinator.reserve(make_request("r", 110'000ms, "Other Reader"), ReaderState::empty).outcome
                == Outcome::invalid,
            "Mismatched reader name was accepted");
    require(coordinator.reserve(make_request("r", 110'000ms, std::string(kReader), Bytes{}),
                                ReaderState::empty)
                    .outcome
                == Outcome::invalid,
            "Empty challenge was accepted");
    require(coordinator.reserve(make_request("r", 110'000ms, std::string(kReader), Bytes{1}, false),
                                ReaderState::empty)
                    .outcome
                == Outcome::disconnected,
            "Disconnected request was accepted");
    require(coordinator.reserve(make_request("r", 100'000ms), ReaderState::empty).outcome
                == Outcome::deadline,
            "Already-expired request was accepted");
    require(coordinator.reserve(make_request("r"), ReaderState::unavailable).outcome == Outcome::unavailable,
            "Unavailable initial reader state was accepted");
    require(!coordinator.owner().has_value(), "Rejected admissions left an owner");

    // Calling complete_signing before signing starts throws std::logic_error.
    static_cast<void>(coordinator.reserve(make_request("req-early"), ReaderState::empty));
    expect_throws<std::logic_error>(
        [&] { static_cast<void>(coordinator.complete_signing("req-early", Bytes{0x01})); },
        "complete_signing succeeded while waiting for presentation");

    // Boundary result arriving exactly at deadline is discarded.
    clock.advance(4000ms);
    static_cast<void>(coordinator.observe({ReaderState::present_usable, true}));
    clock.set(110'000ms);
    const auto boundary = coordinator.complete_signing("req-early", Bytes{0x99});
    require(boundary.has_value() && boundary->outcome == Outcome::deadline
                && !boundary->signature.has_value() && coordinator.owner() == "req-early",
            "Result at exact deadline was not discarded");

    // Default steady_clock constructor works end-to-end.
    ReaderCoordinator real_clock_coordinator{std::string(kReader)};
    const auto real_req = Request{
        "real-1",
        std::string(kReader),
        Bytes{0x42},
        std::chrono::steady_clock::now() + 60s,
        true,
    };
    require(real_clock_coordinator.reserve(real_req, ReaderState::empty).outcome == Outcome::pending,
            "Default-clock coordinator failed to reserve");
    require(real_clock_coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
            "Default-clock coordinator failed to start signing");
    require(real_clock_coordinator.complete_signing("real-1", Bytes{0x07})->outcome == Outcome::signed_ok,
            "Default-clock coordinator failed to complete signing");
}

void test_bounded_history_retention()
{
    FakeClock clock;
    ReaderCoordinator coordinator(std::string(kReader), clock.callable());
    const std::size_t total = pyloros::presentation::max_retained_history + 3;
    for (std::size_t i = 0; i < total; ++i) {
        const auto id = "sign-" + std::to_string(i);
        require(coordinator.reserve(make_request(id, 200'000ms), ReaderState::empty).outcome == Outcome::pending,
                "Bounded history sign reservation failed");
        require(coordinator.observe({ReaderState::present_usable, true}) == Outcome::pending,
                "Bounded history sign transition failed");
        require(coordinator.complete_signing(id, Bytes{0x01})->outcome == Outcome::signed_ok,
                "Bounded history sign completion failed");
    }
    require(coordinator.sign_invocations().size() == pyloros::presentation::max_retained_history,
            "sign_invocations grew past max_retained_history");
    require(coordinator.sign_invocations().front().request_id == "sign-3",
            "Oldest sign invocation was not evicted");
    require(coordinator.sign_invocations().back().request_id == "sign-" + std::to_string(total - 1),
            "Newest sign invocation missing");

    for (std::size_t i = 0; i < total; ++i) {
        const auto stale = "stale-" + std::to_string(i);
        require(!coordinator.complete_signing(stale, Bytes{0x02}).has_value(),
                "Stale completion unexpectedly succeeded");
    }
    require(coordinator.discarded_results().size() == pyloros::presentation::max_retained_history,
            "discarded_results grew past max_retained_history");
    require(coordinator.discarded_results().front().request_id == "stale-3",
            "Oldest discarded result was not evicted");
    require(coordinator.discarded_results().back().request_id == "stale-" + std::to_string(total - 1),
            "Newest discarded result missing");
}

} // namespace

int main()
{
    try {
        test_01_empty_then_usable_before_deadline();
        test_02_present_at_reservation_remains_present();
        test_03_present_then_empty_then_usable();
        test_04_repeated_state_changes_without_empty();
        test_05_and_06_mute_card_requires_intervening_empty();
        test_07_presentation_at_exact_deadline();
        test_08_reader_disappears_and_returns_same_name();
        test_09_and_10_overlap_and_card_remaining_after_completion();
        test_11_card_removed_after_presentation_and_signing_fails();
        test_12_disconnect_and_expiry_block_until_cleanup();
        test_13_and_14_late_results_and_backend_quarantine();
        test_15_to_17_broken_exchange_waits_for_another_presentation();
        test_admission_boundaries_errors_and_default_clock();
        test_bounded_history_retention();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
