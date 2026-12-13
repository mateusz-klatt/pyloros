"""Simulate bounded Linux reader operations through a private Unix socket."""

import argparse
import errno
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Result(bytes, Enum):
    OK = b"O"
    UNAVAILABLE = b"U"
    DEADLINE = b"D"
    BUSY = b"B"
    SERVICE_ERROR = b"E"


EXIT_UNAVAILABLE = 10
OPERATION_TIMEOUT = 0.5
REQUEST_TIMEOUT = 1.0
POLL_INTERVAL = 0.02
SHUTDOWN_TIMEOUT = 1.0


def request(path, timeout=REQUEST_TIMEOUT):
    if timeout <= 0:
        return Result.DEADLINE
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        try:
            client.settimeout(timeout)
            client.connect(str(path))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Result.DEADLINE
            client.settimeout(remaining)
            reply = client.recv(2)
            if time.monotonic() >= deadline:
                return Result.DEADLINE
            return Result(reply)
        except TimeoutError:
            return Result.DEADLINE
        except BlockingIOError as error:
            if error.errno == errno.EAGAIN:
                return Result.BUSY
            return Result.SERVICE_ERROR
        except (OSError, ValueError):
            return Result.SERVICE_ERROR


def reply_and_close(client, result):
    with client:
        try:
            client.send(result.value)
        except OSError:
            pass


def peer_is_waiting(client):
    # This protocol has no request bytes. A pending read means the peer is open.
    try:
        client.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        return True
    except OSError:
        pass
    return False


@dataclass
class Operation:
    worker: subprocess.Popen
    client: socket.socket | None
    deadline: float

    def advance(self):
        status = self.worker.poll()
        if self.client is not None:
            if not peer_is_waiting(self.client):
                self.client.close()
                self.client = None
            elif time.monotonic() >= self.deadline:
                reply_and_close(self.client, Result.DEADLINE)
                self.client = None
            if self.client is None and status is None:
                self.worker.kill()
        if status is None:
            return False
        if self.client is not None:
            if status == 0:
                result = Result.OK
            elif status == EXIT_UNAVAILABLE:
                result = Result.UNAVAILABLE
            else:
                result = Result.SERVICE_ERROR
            reply_and_close(self.client, result)
            self.client = None
        return True

    def stop(self):
        if self.client is not None:
            reply_and_close(self.client, Result.SERVICE_ERROR)
        self.worker.kill()
        self.worker.wait(timeout=SHUTDOWN_TIMEOUT)


def serve(listener, launch_worker, stop, operation_timeout=OPERATION_TIMEOUT):
    current = None
    try:
        while not stop.is_set():
            if current is not None and current.advance():
                current = None

            listener.settimeout(POLL_INTERVAL)
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            client.setblocking(False)
            if stop.is_set():
                reply_and_close(client, Result.SERVICE_ERROR)
                break
            if not peer_is_waiting(client):
                client.close()
                continue
            if current is not None:
                reply_and_close(client, Result.BUSY)
                continue
            deadline = time.monotonic() + operation_timeout
            try:
                worker = launch_worker()
            except OSError:
                reply_and_close(client, Result.SERVICE_ERROR)
                continue
            current = Operation(worker, client, deadline)
    finally:
        if current is not None:
            current.stop()


SIMULATIONS = {
    "ok": "pass",
    "disappeared": f"raise SystemExit({EXIT_UNAVAILABLE})",
    "crash": "raise SystemExit(1)",
    "delayed": "import time; time.sleep(60)",
}


def launch_simulated_worker(scenario):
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
            serve(listener, lambda: launch_simulated_worker(scenario), stop)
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
    args = parser.parse_args()
    if args.action == "serve":
        return run_supervisor(args.socket, args.scenario)
    outcome = request(args.socket)
    print(outcome.name.lower())
    return 0 if outcome == Result.OK else 1


if __name__ == "__main__":
    raise SystemExit(main())
