"""Simulate bounded Linux reader operations through a private Unix socket."""

import argparse
import errno
import json
import os
import pwd
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Result(str, Enum):
    OK = "ok"
    UNAVAILABLE = "unavailable"
    DEADLINE = "deadline"
    BUSY = "busy"
    UNAUTHORIZED = "unauthorized"
    SERVICE_ERROR = "service_error"


EXIT_UNAVAILABLE = 10
OPERATION_TIMEOUT = 0.5
REQUEST_TIMEOUT = 1.0
REQUEST_READ_TIMEOUT = 0.05
POLL_INTERVAL = 0.02
SHUTDOWN_TIMEOUT = 1.0
MAX_PACKET_BYTES = 512
MAX_DEADLINE_MS = 60_000

SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
PEERCRED_FORMAT = "iii"
PEERCRED_SIZE = struct.calcsize(PEERCRED_FORMAT)

ACCOUNT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")
ATTEMPT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REQUEST_KEYS = frozenset({"attempt_id", "account", "deadline_ms"})
REPLY_KEYS = frozenset({"attempt_id", "account", "result"})


@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


@dataclass(frozen=True)
class RequestPayload:
    attempt_id: str
    account: str
    deadline_ms: int


def default_resolve_uid(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


@dataclass(frozen=True)
class AccessPolicy:
    # Map dedicated non-root service UIDs to allowed target accounts (None means any valid account).
    delegated_callers: Mapping[int, frozenset[str] | None] = field(default_factory=dict)
    resolve_uid: Callable[[int], str | None] = default_resolve_uid


def valid_account_name(account: object) -> bool:
    return isinstance(account, str) and ACCOUNT_NAME_RE.fullmatch(account) is not None


def valid_attempt_id(attempt_id: object) -> bool:
    return isinstance(attempt_id, str) and ATTEMPT_ID_RE.fullmatch(attempt_id) is not None


def encode_request(attempt_id: str, account: str, deadline_ms: int) -> bytes:
    if not valid_attempt_id(attempt_id):
        raise ValueError("Invalid attempt identifier")
    if not valid_account_name(account):
        raise ValueError("Invalid account name")
    if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int):
        raise ValueError("Invalid deadline budget")
    payload = json.dumps(
        {"attempt_id": attempt_id, "account": account, "deadline_ms": deadline_ms},
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    if len(payload) > MAX_PACKET_BYTES:
        raise ValueError("Request exceeds maximum packet size")
    return payload


def decode_request(raw: bytes) -> RequestPayload:
    if not raw or len(raw) > MAX_PACKET_BYTES:
        raise ValueError("Invalid request packet size")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or frozenset(data.keys()) != REQUEST_KEYS:
        raise ValueError("Unexpected request fields")
    attempt_id = data["attempt_id"]
    account = data["account"]
    deadline_ms = data["deadline_ms"]
    if not valid_attempt_id(attempt_id):
        raise ValueError("Invalid attempt identifier")
    if not valid_account_name(account):
        raise ValueError("Invalid account name")
    if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int) or deadline_ms > MAX_DEADLINE_MS:
        raise ValueError("Invalid deadline budget")
    return RequestPayload(attempt_id=attempt_id, account=account, deadline_ms=deadline_ms)


def encode_reply(attempt_id: str, account: str, result: Result) -> bytes:
    return json.dumps(
        {"attempt_id": attempt_id, "account": account, "result": result.value},
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def decode_reply(raw: bytes, expected_attempt_id: str, expected_account: str) -> Result:
    if not raw or len(raw) > MAX_PACKET_BYTES:
        raise ValueError("Invalid reply packet size")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or frozenset(data.keys()) != REPLY_KEYS:
        raise ValueError("Unexpected reply fields")
    if data["attempt_id"] != expected_attempt_id or data["account"] != expected_account:
        raise ValueError("Reply does not match the active attempt")
    return Result(data["result"])


def read_peer_credentials(client: socket.socket) -> PeerCredentials:
    raw = client.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, PEERCRED_SIZE)
    pid, uid, gid = struct.unpack(PEERCRED_FORMAT, raw)
    return PeerCredentials(pid=pid, uid=uid, gid=gid)


def authorize_caller(peer: PeerCredentials, account: str, policy: AccessPolicy) -> bool:
    if not valid_account_name(account) or peer.uid < 0:
        return False
    if peer.uid == 0:
        return True
    if peer.uid in policy.delegated_callers:
        allowed = policy.delegated_callers[peer.uid]
        return allowed is None or account in allowed
    caller_account = policy.resolve_uid(peer.uid)
    return caller_account is not None and caller_account == account


def request(
    path,
    timeout=REQUEST_TIMEOUT,
    *,
    account: str | None = None,
    attempt_id: str | None = None,
    deadline_ms: int | None = None,
):
    target = default_resolve_uid(os.getuid()) if account is None else account
    token = secrets.token_hex(16) if attempt_id is None else attempt_id
    if not valid_account_name(target) or not valid_attempt_id(token):
        return Result.SERVICE_ERROR
    if timeout <= 0:
        return Result.DEADLINE
    budget_ms = min(MAX_DEADLINE_MS, max(1, int(timeout * 1000))) if deadline_ms is None else deadline_ms
    try:
        frame = encode_request(token, target, budget_ms)
    except ValueError:
        return Result.SERVICE_ERROR

    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        try:
            client.settimeout(timeout)
            client.connect(str(path))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Result.DEADLINE
            client.settimeout(remaining)
            client.send(frame)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Result.DEADLINE
            client.settimeout(remaining)
            reply = client.recv(MAX_PACKET_BYTES + 1)
            if time.monotonic() >= deadline:
                return Result.DEADLINE
            return decode_reply(reply, token, target)
        except TimeoutError:
            return Result.DEADLINE
        except BlockingIOError as error:
            if error.errno == errno.EAGAIN:
                return Result.BUSY
            return Result.SERVICE_ERROR
        except (OSError, ValueError):
            return Result.SERVICE_ERROR


def reply_and_close(client, attempt_id: str, account: str, result: Result):
    with client:
        try:
            client.send(encode_reply(attempt_id, account, result))
        except OSError:
            pass


def peer_is_waiting(client):
    # After the single request frame is read, a waiting peer has no pending data and no EOF.
    try:
        client.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        return True
    except OSError:
        return False
    return False


def receive_request_frame(client, timeout: float) -> tuple[bytes | None, bool]:
    """Return (raw_bytes, timed_out). raw_bytes is None on clean disconnect or socket error."""
    try:
        ready, _, _ = select.select([client], [], [], timeout)
    except OSError:
        return None, False
    if not ready:
        return None, True
    try:
        raw = client.recv(MAX_PACKET_BYTES + 1)
    except BlockingIOError:
        return None, True
    except OSError:
        return None, False
    if not raw:
        return None, False
    return raw, False


@dataclass
class Operation:
    worker: subprocess.Popen
    client: socket.socket | None
    deadline: float
    attempt_id: str
    account: str
    forced_stop: bool = False

    def advance(self):
        status = self.worker.poll()
        if self.client is not None:
            if not peer_is_waiting(self.client):
                self.client.close()
                self.client = None
                self.forced_stop = True
            elif time.monotonic() >= self.deadline:
                reply_and_close(self.client, self.attempt_id, self.account, Result.DEADLINE)
                self.client = None
                self.forced_stop = True
            if self.client is None and status is None:
                self.worker.kill()
        if status is None:
            return False
        if self.client is not None:
            if time.monotonic() >= self.deadline:
                result = Result.DEADLINE
                self.forced_stop = True
            elif status == 0:
                result = Result.OK
            elif status == EXIT_UNAVAILABLE:
                result = Result.UNAVAILABLE
            else:
                result = Result.SERVICE_ERROR
            reply_and_close(self.client, self.attempt_id, self.account, result)
            self.client = None
        return True

    def stop(self):
        if self.client is not None:
            reply_and_close(self.client, self.attempt_id, self.account, Result.SERVICE_ERROR)
            self.client = None
        self.forced_stop = True
        self.worker.kill()
        self.worker.wait(timeout=SHUTDOWN_TIMEOUT)


def _check_recovery(recovery_probe: Callable[[], bool] | None) -> bool:
    if recovery_probe is None:
        return False
    try:
        return bool(recovery_probe())
    except Exception:
        return False


def serve(
    listener,
    launch_worker,
    stop,
    operation_timeout=OPERATION_TIMEOUT,
    *,
    policy: AccessPolicy | None = None,
    recovery_probe: Callable[[], bool] | None = None,
    get_peer_credentials: Callable[[socket.socket], PeerCredentials] = read_peer_credentials,
):
    active_policy = AccessPolicy() if policy is None else policy
    current: Operation | None = None
    needs_recovery = False
    try:
        while not stop.is_set():
            if current is not None and current.advance():
                if current.forced_stop:
                    needs_recovery = True
                current = None

            listener.settimeout(POLL_INTERVAL)
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            client.setblocking(False)
            if stop.is_set():
                reply_and_close(client, "", "", Result.SERVICE_ERROR)
                break

            raw, timed_out = receive_request_frame(client, REQUEST_READ_TIMEOUT)
            if timed_out:
                reply_and_close(client, "", "", Result.DEADLINE)
                continue
            if raw is None:
                client.close()
                continue
            try:
                req = decode_request(raw)
            except ValueError:
                reply_and_close(client, "", "", Result.SERVICE_ERROR)
                continue

            try:
                peer = get_peer_credentials(client)
            except OSError:
                reply_and_close(client, req.attempt_id, req.account, Result.SERVICE_ERROR)
                continue
            if not authorize_caller(peer, req.account, active_policy):
                reply_and_close(client, req.attempt_id, req.account, Result.UNAUTHORIZED)
                continue
            if req.deadline_ms <= 0:
                reply_and_close(client, req.attempt_id, req.account, Result.DEADLINE)
                continue

            if current is not None and current.advance():
                if current.forced_stop:
                    needs_recovery = True
                current = None
            if current is not None:
                reply_and_close(client, req.attempt_id, req.account, Result.BUSY)
                continue

            if needs_recovery:
                if not _check_recovery(recovery_probe):
                    reply_and_close(client, req.attempt_id, req.account, Result.UNAVAILABLE)
                    continue
                needs_recovery = False

            effective_timeout = min(operation_timeout, req.deadline_ms / 1000.0)
            deadline = time.monotonic() + effective_timeout
            try:
                worker = launch_worker(req.attempt_id, req.account, effective_timeout)
            except OSError:
                reply_and_close(client, req.attempt_id, req.account, Result.SERVICE_ERROR)
                continue
            current = Operation(
                worker=worker,
                client=client,
                deadline=deadline,
                attempt_id=req.attempt_id,
                account=req.account,
            )
    finally:
        if current is not None:
            current.stop()


SIMULATIONS = {
    "ok": "pass",
    "disappeared": f"raise SystemExit({EXIT_UNAVAILABLE})",
    "crash": "raise SystemExit(1)",
    "delayed": "import time; time.sleep(60)",
}


def launch_simulated_worker(scenario, _attempt_id=None, _account=None, _timeout=None):
    return subprocess.Popen(
        [sys.executable, "-c", SIMULATIONS[scenario]],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def run_supervisor(path, scenario):
    stop = threading.Event()

    def mark_stopping(_signal, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, mark_stopping)
    signal.signal(signal.SIGINT, mark_stopping)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
        try:
            path.chmod(0o600)
            listener.listen(1)
            serve(
                listener,
                lambda attempt_id, account, timeout: launch_simulated_worker(
                    scenario, attempt_id, account, timeout
                ),
                stop,
            )
        finally:
            path.unlink(missing_ok=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    supervisor = commands.add_parser("serve")
    supervisor.add_argument("socket", type=Path)
    supervisor.add_argument("scenario", choices=SIMULATIONS)
    client = commands.add_parser("request")
    client.add_argument("socket", type=Path)
    client.add_argument("--account", default=None)
    client.add_argument("--timeout", type=float, default=REQUEST_TIMEOUT)
    args = parser.parse_args()
    if args.action == "serve":
        return run_supervisor(args.socket, args.scenario)
    outcome = request(args.socket, timeout=args.timeout, account=args.account)
    print(outcome.name.lower())
    return 0 if outcome == Result.OK else 1


if __name__ == "__main__":
    raise SystemExit(main())
