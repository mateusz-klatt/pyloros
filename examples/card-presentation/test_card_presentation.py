"""Acceptance tests for the 17 simulated card-presentation scenarios in docs/card-presentation.md."""

import unittest

from card_presentation import (
    MAX_SIGN_CALLS,
    FakeMonotonicClock,
    Outcome,
    PresentationPhase,
    PresentationRequest,
    ReaderCoordinator,
    ReaderState,
)


READER = "ACS ACR1252 Dual Reader PICC 00 00"


def make_request(
    request_id: str,
    *,
    deadline: float = 110.0,
    reader_name: str = READER,
    challenge: bytes = b"challenge-bytes",
    connected: bool = True,
) -> PresentationRequest:
    return PresentationRequest(
        request_id=request_id,
        reader_name=reader_name,
        challenge=challenge,
        deadline=deadline,
        connected=connected,
    )


class CardPresentationAcceptanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeMonotonicClock(100.0)
        self.coordinator = ReaderCoordinator(READER, clock=self.clock)

    def test_01_empty_at_reservation_then_usable_card_present_before_deadline(self):
        attempt = self.coordinator.reserve(make_request("req-1"), ReaderState.EMPTY)
        self.assertEqual(attempt.outcome, Outcome.PENDING)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_PRESENT)
        self.assertEqual(self.coordinator.owner, "req-1")

        self.clock.advance(2.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(attempt.phase, PresentationPhase.SIGNING)
        self.assertEqual(attempt.owner_at_sign, "req-1")
        self.assertEqual(len(self.coordinator.sign_calls), 1)
        self.assertEqual(self.coordinator.sign_calls[0].request_id, "req-1")

        outcome = self.coordinator.complete_signing("req-1", signature=b"sig-1")
        self.assertEqual(outcome, Outcome.SIGNED)
        self.assertEqual(attempt.signature, b"sig-1")
        self.assertEqual(attempt.sign_calls, 1)
        self.assertIsNone(self.coordinator.owner)

    def test_02_card_present_at_reservation_and_remains_present(self):
        attempt = self.coordinator.reserve(
            make_request("req-2", deadline=105.0), ReaderState.PRESENT_USABLE
        )
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)

        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(attempt.outcome, Outcome.DEADLINE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

    def test_03_card_present_at_reservation_then_empty_then_usable_present(self):
        attempt = self.coordinator.reserve(
            make_request("req-3"), ReaderState.PRESENT_USABLE
        )
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)

        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.EMPTY)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_PRESENT)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)
        self.assertEqual(
            self.coordinator.complete_signing("req-3", signature=b"sig-3"),
            Outcome.SIGNED,
        )
        self.assertEqual(attempt.sign_calls, 1)

    def test_04_card_present_with_repeated_state_changes_and_no_empty(self):
        attempt = self.coordinator.reserve(
            make_request("req-4", deadline=105.0), ReaderState.PRESENT_USABLE
        )
        for _ in range(3):
            self.clock.advance(1.0)
            self.coordinator.observe(ReaderState.PRESENT_USABLE, state_changed=True)
            self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)
            self.assertEqual(len(self.coordinator.sign_calls), 0)

        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

    def test_05_empty_then_present_mute_then_usable_without_intervening_empty(self):
        attempt = self.coordinator.reserve(
            make_request("req-5", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_MUTE)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

    def test_06_empty_then_present_mute_then_empty_and_usable_present(self):
        attempt = self.coordinator.reserve(make_request("req-6"), ReaderState.EMPTY)
        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_MUTE)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_EMPTY)

        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.EMPTY)
        self.assertEqual(attempt.phase, PresentationPhase.WAIT_PRESENT)

        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)
        self.assertEqual(
            self.coordinator.complete_signing("req-6", signature=b"sig-6"),
            Outcome.SIGNED,
        )
        self.assertEqual(attempt.sign_calls, 1)

    def test_07_presentation_arrives_at_the_deadline(self):
        attempt = self.coordinator.reserve(
            make_request("req-7", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.set(105.0)
        outcome = self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(outcome, Outcome.DEADLINE)
        self.assertEqual(attempt.outcome, Outcome.DEADLINE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

    def test_08_reader_disappears_while_waiting_and_returns_under_same_name(self):
        first = self.coordinator.reserve(make_request("req-8a"), ReaderState.EMPTY)
        self.clock.advance(1.0)
        outcome = self.coordinator.observe(ReaderState.UNAVAILABLE)
        self.assertEqual(outcome, Outcome.UNAVAILABLE)
        self.assertEqual(first.outcome, Outcome.UNAVAILABLE)
        self.assertIsNone(self.coordinator.owner)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        # Reader returns under the same name with a card already present:
        # the next request takes a fresh baseline and waits for removal first.
        second = self.coordinator.reserve(
            make_request("req-8b", deadline=120.0), ReaderState.PRESENT_USABLE
        )
        self.assertEqual(second.outcome, Outcome.PENDING)
        self.assertEqual(second.phase, PresentationPhase.WAIT_EMPTY)
        self.coordinator.observe(ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)
        self.assertEqual(self.coordinator.sign_calls[0].request_id, "req-8b")
        self.assertEqual(
            self.coordinator.complete_signing("req-8b", signature=b"sig-8b"),
            Outcome.SIGNED,
        )

    def test_09_second_request_arrives_while_first_is_waiting_or_signing(self):
        first = self.coordinator.reserve(make_request("req-9a"), ReaderState.EMPTY)
        busy_while_waiting = self.coordinator.reserve(
            make_request("req-9b"), ReaderState.EMPTY
        )
        self.assertEqual(busy_while_waiting.outcome, Outcome.BUSY)
        self.assertEqual(self.coordinator.owner, "req-9a")

        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(first.phase, PresentationPhase.SIGNING)
        self.assertEqual(first.owner_at_sign, "req-9a")
        self.assertEqual([c.request_id for c in self.coordinator.sign_calls], ["req-9a"])

        busy_while_signing = self.coordinator.reserve(
            make_request("req-9c"), ReaderState.PRESENT_USABLE
        )
        self.assertEqual(busy_while_signing.outcome, Outcome.BUSY)
        self.assertEqual(self.coordinator.owner, "req-9a")

        self.assertEqual(
            self.coordinator.complete_signing("req-9a", signature=b"sig-9a"),
            Outcome.SIGNED,
        )

    def test_10_first_completes_and_card_remains_for_next_request(self):
        first = self.coordinator.reserve(make_request("req-10a"), ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(
            self.coordinator.complete_signing("req-10a", signature=b"sig-10a"),
            Outcome.SIGNED,
        )
        self.assertEqual(first.outcome, Outcome.SIGNED)

        second = self.coordinator.reserve(
            make_request("req-10b", deadline=120.0), ReaderState.PRESENT_USABLE
        )
        self.assertEqual(second.phase, PresentationPhase.WAIT_EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)

        self.coordinator.observe(ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 2)
        self.assertEqual(self.coordinator.sign_calls[1].request_id, "req-10b")
        self.assertEqual(
            self.coordinator.complete_signing("req-10b", signature=b"sig-10b"),
            Outcome.SIGNED,
        )

    def test_11_card_removed_after_presentation_and_signing_fails(self):
        attempt = self.coordinator.reserve(make_request("req-11"), ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(attempt.phase, PresentationPhase.SIGNING)
        self.assertEqual(len(self.coordinator.sign_calls), 1)

        # Card removal during signing does not start a second signing attempt.
        self.coordinator.observe(ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)

        outcome = self.coordinator.complete_signing("req-11", failed=True)
        self.assertEqual(outcome, Outcome.SIGNING_FAILED)
        self.assertEqual(attempt.outcome, Outcome.SIGNING_FAILED)
        self.assertIsNone(attempt.signature)
        self.assertIsNone(self.coordinator.owner)

        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)

    def test_12_disconnect_or_expiry_before_presentation_blocks_until_cleanup(self):
        # Subcase A: client disconnects before presentation.
        disconnected = self.coordinator.reserve(
            make_request("req-12a"), ReaderState.EMPTY
        )
        self.assertTrue(self.coordinator.disconnect("req-12a"))
        self.assertEqual(disconnected.outcome, Outcome.DISCONNECTED)
        self.assertEqual(disconnected.phase, PresentationPhase.CLEANING_UP)

        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        blocked = self.coordinator.reserve(make_request("req-12b"), ReaderState.EMPTY)
        self.assertEqual(blocked.outcome, Outcome.BUSY)
        self.assertEqual(self.coordinator.owner, "req-12a")

        self.assertTrue(self.coordinator.finish_cleanup(backend_recovered=True))
        self.assertIsNone(self.coordinator.owner)

        # Subcase B: attempt expires before presentation.
        expired = self.coordinator.reserve(
            make_request("req-12c", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(expired.phase, PresentationPhase.CLEANING_UP)

        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 0)

        blocked_after_expiry = self.coordinator.reserve(
            make_request("req-12d", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(blocked_after_expiry.outcome, Outcome.BUSY)
        self.assertEqual(self.coordinator.owner, "req-12c")

        self.assertTrue(self.coordinator.finish_cleanup(backend_recovered=True))
        next_owner = self.coordinator.reserve(
            make_request("req-12e", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(next_owner.outcome, Outcome.PENDING)
        self.assertEqual(self.coordinator.owner, "req-12e")

    def test_13_deadline_expires_while_signing_continues(self):
        attempt = self.coordinator.reserve(
            make_request("req-13a", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.advance(2.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(attempt.phase, PresentationPhase.SIGNING)

        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(attempt.outcome, Outcome.DEADLINE)
        self.assertEqual(self.coordinator.owner, "req-13a")

        # Reservation stays retained while signing worker is still active.
        contender = self.coordinator.reserve(
            make_request("req-13b", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(contender.outcome, Outcome.BUSY)

        # Late signature arrives and is discarded; reservation stays held until cleanup.
        late_outcome = self.coordinator.complete_signing(
            "req-13a", signature=b"late-signature"
        )
        self.assertEqual(late_outcome, Outcome.DEADLINE)
        self.assertIsNone(attempt.signature)
        self.assertEqual(len(self.coordinator.discarded_results), 1)
        self.assertEqual(self.coordinator.discarded_results[0].request_id, "req-13a")
        self.assertEqual(self.coordinator.discarded_results[0].reason, Outcome.DEADLINE)
        self.assertEqual(self.coordinator.owner, "req-13a")

        still_busy = self.coordinator.reserve(
            make_request("req-13c", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(still_busy.outcome, Outcome.BUSY)

    def test_14_worker_exits_after_timeout_while_backend_still_busy(self):
        attempt = self.coordinator.reserve(
            make_request("req-14a", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.advance(1.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.clock.set(105.0)
        self.assertEqual(self.coordinator.check_deadline(), Outcome.DEADLINE)
        self.assertEqual(attempt.outcome, Outcome.DEADLINE)

        # Worker exits, but pcscd/driver call is still active: keep reader unavailable.
        self.assertTrue(self.coordinator.finish_cleanup(backend_recovered=False))
        self.assertIsNone(self.coordinator.owner)
        self.assertFalse(self.coordinator.reader_available)

        rejected = self.coordinator.reserve(
            make_request("req-14b", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(rejected.outcome, Outcome.UNAVAILABLE)
        self.assertEqual(len(self.coordinator.sign_calls), 1)

        # Once backend recovery is confirmed, the next request can reserve cleanly.
        self.assertTrue(self.coordinator.confirm_backend_recovery())
        self.assertTrue(self.coordinator.reader_available)

        recovered = self.coordinator.reserve(
            make_request("req-14c", deadline=120.0), ReaderState.EMPTY
        )
        self.assertEqual(recovered.outcome, Outcome.PENDING)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(
            self.coordinator.complete_signing("req-14c", signature=b"sig-14c"),
            Outcome.SIGNED,
        )
        self.assertEqual(len(self.coordinator.sign_calls), 2)

    def present_again(self) -> None:
        self.coordinator.observe(ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)

    def test_15_broken_exchange_then_another_presentation(self):
        self.assertFalse(self.coordinator.await_next_presentation("req-15"))
        attempt = self.coordinator.reserve(make_request("req-15"), ReaderState.EMPTY)
        self.assertFalse(self.coordinator.await_next_presentation("req-15"))
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertFalse(self.coordinator.await_next_presentation("other"))
        self.assertTrue(self.coordinator.await_next_presentation("req-15"))
        self.assertEqual(attempt.outcome, Outcome.PENDING)
        self.assertEqual(self.coordinator.owner, "req-15")

        self.present_again()
        self.assertEqual(
            self.coordinator.complete_signing("req-15", signature=b"sig-15"),
            Outcome.SIGNED,
        )
        self.assertEqual(attempt.sign_calls, 2)
        first, second = self.coordinator.sign_calls
        self.assertEqual(first.challenge, second.challenge)

    def test_16_broken_exchange_without_an_empty_reader(self):
        attempt = self.coordinator.reserve(make_request("req-16"), ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertTrue(self.coordinator.await_next_presentation("req-16"))
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.assertEqual(attempt.sign_calls, 1)

        # The deadline of the request does not move.
        self.clock.advance(10.0)
        self.present_again()
        self.assertEqual(attempt.outcome, Outcome.DEADLINE)
        self.assertEqual(attempt.sign_calls, 1)
        self.assertFalse(self.coordinator.await_next_presentation("req-16"))

    def test_17_broken_exchange_on_the_last_allowed_presentation(self):
        attempt = self.coordinator.reserve(make_request("req-17"), ReaderState.EMPTY)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        for _ in range(MAX_SIGN_CALLS - 1):
            self.assertTrue(self.coordinator.await_next_presentation("req-17"))
            self.present_again()
        self.assertFalse(self.coordinator.await_next_presentation("req-17"))
        self.assertEqual(
            self.coordinator.complete_signing("req-17", failed=True),
            Outcome.SIGNING_FAILED,
        )
        self.assertEqual(attempt.sign_calls, MAX_SIGN_CALLS)
        self.assertIsNone(self.coordinator.owner)

    def test_admission_rejects_invalid_expired_and_disconnected_before_reserving(self):
        invalid = self.coordinator.reserve(
            make_request("", deadline=110.0), ReaderState.EMPTY
        )
        self.assertEqual(invalid.outcome, Outcome.INVALID)
        self.assertIsNone(self.coordinator.owner)

        wrong_reader = self.coordinator.reserve(
            make_request("req-wrong", reader_name="Other Reader"), ReaderState.EMPTY
        )
        self.assertEqual(wrong_reader.outcome, Outcome.INVALID)

        expired = self.coordinator.reserve(
            make_request("req-expired", deadline=100.0), ReaderState.EMPTY
        )
        self.assertEqual(expired.outcome, Outcome.DEADLINE)
        self.assertIsNone(self.coordinator.owner)

        disconnected = self.coordinator.reserve(
            make_request("req-closed", connected=False), ReaderState.EMPTY
        )
        self.assertEqual(disconnected.outcome, Outcome.DISCONNECTED)
        self.assertIsNone(self.coordinator.owner)

        # Reader remains completely free for a valid request.
        valid = self.coordinator.reserve(make_request("req-ok"), ReaderState.EMPTY)
        self.assertEqual(valid.outcome, Outcome.PENDING)
        self.assertEqual(self.coordinator.owner, "req-ok")

    def test_result_arriving_exactly_at_deadline_is_discarded(self):
        attempt = self.coordinator.reserve(
            make_request("req-boundary", deadline=105.0), ReaderState.EMPTY
        )
        self.clock.advance(4.0)
        self.coordinator.observe(ReaderState.PRESENT_USABLE)
        self.clock.set(105.0)
        outcome = self.coordinator.complete_signing(
            "req-boundary", signature=b"boundary-sig"
        )
        self.assertEqual(outcome, Outcome.DEADLINE)
        self.assertIsNone(attempt.signature)
        self.assertEqual(len(self.coordinator.discarded_results), 1)
        self.assertEqual(self.coordinator.owner, "req-boundary")


if __name__ == "__main__":
    unittest.main()
