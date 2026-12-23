"""Simulate per-request fresh card presentation for the hardware pilot."""

from dataclasses import dataclass
from enum import Enum
import time


# How many presentations one request may use when the exchange with the card breaks off.
MAX_SIGN_CALLS = 3


class ReaderState(str, Enum):
    EMPTY = "empty"
    PRESENT_USABLE = "present_usable"
    PRESENT_MUTE = "present_mute"
    UNAVAILABLE = "unavailable"


class Outcome(str, Enum):
    PENDING = "pending"
    SIGNED = "signed"
    BUSY = "busy"
    DEADLINE = "deadline"
    DISCONNECTED = "disconnected"
    UNAVAILABLE = "unavailable"
    INVALID = "invalid"
    SIGNING_FAILED = "signing_failed"


class PresentationPhase(str, Enum):
    WAIT_EMPTY = "wait_empty"
    WAIT_PRESENT = "wait_present"
    SIGNING = "signing"
    CLEANING_UP = "cleaning_up"
    DONE = "done"


@dataclass(frozen=True)
class PresentationRequest:
    request_id: str
    reader_name: str
    challenge: bytes
    deadline: float
    connected: bool = True


@dataclass(frozen=True)
class SignCall:
    request_id: str
    reader_name: str
    challenge: bytes
    started_at: float


@dataclass(frozen=True)
class DiscardedResult:
    request_id: str
    signature: bytes | None
    reason: Outcome
    arrived_at: float


@dataclass
class RequestAttempt:
    request: PresentationRequest
    outcome: Outcome = Outcome.PENDING
    signature: bytes | None = None
    phase: PresentationPhase = PresentationPhase.DONE
    sign_calls: int = 0
    owner_at_sign: str | None = None


class FakeMonotonicClock:
    """Deterministic monotonic clock for simulated card-presentation tests."""

    def __init__(self, initial: float = 0.0) -> None:
        self._now = float(initial)

    def __call__(self) -> float:
        return self._now

    def advance(self, delta: float) -> float:
        if delta < 0:
            raise ValueError("Monotonic clock cannot move backwards")
        self._now += float(delta)
        return self._now

    def set(self, value: float) -> float:
        target = float(value)
        if target < self._now:
            raise ValueError("Monotonic clock cannot move backwards")
        self._now = target
        return self._now


class ReaderCoordinator:
    """Enforce single-owner fresh card presentation rules for one reader."""

    def __init__(self, reader_name: str, *, clock=time.monotonic) -> None:
        if not reader_name:
            raise ValueError("reader_name must be non-empty")
        self.reader_name = reader_name
        self._clock = clock
        self._active: RequestAttempt | None = None
        self._timed_out = False
        self._awaiting_backend_recovery = False
        self.sign_calls: list[SignCall] = []
        self.discarded_results: list[DiscardedResult] = []

    @property
    def owner(self) -> str | None:
        if self._active is None:
            return None
        return self._active.request.request_id

    @property
    def reader_available(self) -> bool:
        return not self._awaiting_backend_recovery

    def reserve(
        self, request: PresentationRequest, initial_state: ReaderState
    ) -> RequestAttempt:
        if (
            not request.request_id
            or request.reader_name != self.reader_name
            or not request.challenge
        ):
            return RequestAttempt(
                request=request,
                outcome=Outcome.INVALID,
                phase=PresentationPhase.DONE,
            )
        if not request.connected:
            return RequestAttempt(
                request=request,
                outcome=Outcome.DISCONNECTED,
                phase=PresentationPhase.DONE,
            )
        if self._clock() >= request.deadline:
            return RequestAttempt(
                request=request,
                outcome=Outcome.DEADLINE,
                phase=PresentationPhase.DONE,
            )

        self.check_deadline()
        if self._active is not None:
            return RequestAttempt(
                request=request,
                outcome=Outcome.BUSY,
                phase=PresentationPhase.DONE,
            )
        if self._awaiting_backend_recovery:
            return RequestAttempt(
                request=request,
                outcome=Outcome.UNAVAILABLE,
                phase=PresentationPhase.DONE,
            )

        if initial_state is ReaderState.UNAVAILABLE:
            return RequestAttempt(
                request=request,
                outcome=Outcome.UNAVAILABLE,
                phase=PresentationPhase.DONE,
            )

        if initial_state is ReaderState.EMPTY:
            phase = PresentationPhase.WAIT_PRESENT
        else:
            phase = PresentationPhase.WAIT_EMPTY

        attempt = RequestAttempt(
            request=request,
            outcome=Outcome.PENDING,
            phase=phase,
        )
        self._active = attempt
        self._timed_out = False
        return attempt

    def check_deadline(self) -> Outcome | None:
        if self._active is None:
            return None
        if (
            self._active.outcome is Outcome.PENDING
            and self._clock() >= self._active.request.deadline
        ):
            self._active.outcome = Outcome.DEADLINE
            self._active.phase = PresentationPhase.CLEANING_UP
            self._timed_out = True
        return self._active.outcome

    def disconnect(self, request_id: str) -> bool:
        if self._active is None or self._active.request.request_id != request_id:
            return False
        if self._active.outcome is Outcome.PENDING:
            self._active.outcome = Outcome.DISCONNECTED
        self._active.phase = PresentationPhase.CLEANING_UP
        return True

    def observe(
        self, state: ReaderState, *, state_changed: bool = True
    ) -> Outcome | None:
        del state_changed  # A PC/SC changed flag alone never establishes presentation.
        if self._active is None:
            return None

        self.check_deadline()
        if self._active.phase is PresentationPhase.CLEANING_UP:
            return self._active.outcome
        if self._active.phase is PresentationPhase.SIGNING:
            return self._active.outcome

        if state is ReaderState.UNAVAILABLE:
            attempt = self._active
            attempt.outcome = Outcome.UNAVAILABLE
            attempt.phase = PresentationPhase.DONE
            self._active = None
            return attempt.outcome

        if self._active.phase is PresentationPhase.WAIT_EMPTY:
            if state is ReaderState.EMPTY:
                self._active.phase = PresentationPhase.WAIT_PRESENT
            return self._active.outcome

        if self._active.phase is PresentationPhase.WAIT_PRESENT:
            if state is ReaderState.PRESENT_MUTE:
                self._active.phase = PresentationPhase.WAIT_EMPTY
                return self._active.outcome
            if state is ReaderState.PRESENT_USABLE:
                return self._start_signing()
        return self._active.outcome

    def _start_signing(self) -> Outcome:
        attempt = self._active
        assert attempt is not None
        if self._clock() >= attempt.request.deadline:
            attempt.outcome = Outcome.DEADLINE
            attempt.phase = PresentationPhase.CLEANING_UP
            self._timed_out = True
            return attempt.outcome

        attempt.phase = PresentationPhase.SIGNING
        attempt.sign_calls += 1
        attempt.owner_at_sign = self.owner
        self.sign_calls.append(
            SignCall(
                request_id=attempt.request.request_id,
                reader_name=self.reader_name,
                challenge=attempt.request.challenge,
                started_at=self._clock(),
            )
        )
        return attempt.outcome

    def await_next_presentation(self, request_id: str) -> bool:
        """After a broken exchange, wait for another fresh presentation."""
        if self._active is None or self._active.request.request_id != request_id:
            return False
        self.check_deadline()
        attempt = self._active
        if (
            attempt.phase is not PresentationPhase.SIGNING
            or attempt.sign_calls >= MAX_SIGN_CALLS
        ):
            return False
        attempt.phase = PresentationPhase.WAIT_EMPTY
        return True

    def complete_signing(
        self,
        request_id: str,
        *,
        signature: bytes | None = None,
        failed: bool = False,
    ) -> Outcome | None:
        if self._active is None or self._active.request.request_id != request_id:
            self.discarded_results.append(
                DiscardedResult(
                    request_id=request_id,
                    signature=signature,
                    reason=Outcome.DEADLINE,
                    arrived_at=self._clock(),
                )
            )
            return None

        self.check_deadline()
        attempt = self._active
        if attempt.outcome in (Outcome.DEADLINE, Outcome.DISCONNECTED):
            self.discarded_results.append(
                DiscardedResult(
                    request_id=request_id,
                    signature=signature,
                    reason=attempt.outcome,
                    arrived_at=self._clock(),
                )
            )
            return attempt.outcome

        if attempt.phase is not PresentationPhase.SIGNING:
            raise RuntimeError("No signing operation is active for this request")

        attempt.phase = PresentationPhase.DONE
        self._active = None
        if failed or not signature:
            attempt.outcome = Outcome.SIGNING_FAILED
            return attempt.outcome

        attempt.outcome = Outcome.SIGNED
        attempt.signature = signature
        return attempt.outcome

    def finish_cleanup(self, *, backend_recovered: bool = True) -> bool:
        if (
            self._active is None
            or self._active.phase is not PresentationPhase.CLEANING_UP
        ):
            return False
        self._active.phase = PresentationPhase.DONE
        self._active = None
        self._timed_out = False
        if not backend_recovered:
            self._awaiting_backend_recovery = True
        return True

    def confirm_backend_recovery(self) -> bool:
        if self._active is not None:
            return False
        self._awaiting_backend_recovery = False
        return True


def main() -> None:
    clock = FakeMonotonicClock(100.0)
    coordinator = ReaderCoordinator("ACS ACR1252 Dual Reader PICC 00 00", clock=clock)

    first = coordinator.reserve(
        PresentationRequest(
            request_id="req-1",
            reader_name=coordinator.reader_name,
            challenge=b"demo-challenge-1",
            deadline=105.0,
        ),
        initial_state=ReaderState.PRESENT_USABLE,
    )
    clock.advance(1.0)
    coordinator.observe(ReaderState.EMPTY)
    clock.advance(1.0)
    coordinator.observe(ReaderState.PRESENT_USABLE)
    coordinator.complete_signing("req-1", signature=b"simulated-signature-1")
    if first.outcome is not Outcome.SIGNED or len(coordinator.sign_calls) != 1:
        raise SystemExit("Simulated fresh card presentation check failed")

    print(
        "Simulated card presentation verified: already-present card waited for "
        "removal and signed once after fresh presentation."
    )


if __name__ == "__main__":
    main()
