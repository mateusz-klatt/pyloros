"""Loopback HTTP prototype with an ephemeral, simulated Pyloros signer."""

import http.client
import secrets
import socket
import threading
import time
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


HOST = "127.0.0.1"
PATH = "/v1/pyloros/challenge"
CONTENT_TYPE = "application/octet-stream"
CHALLENGE_SIZE = 32
SIGNATURE_SIZE = 64
CHALLENGE_LIFETIME_SECONDS = 5
SIGNING_CONTEXT = b"Pyloros loopback authentication v1\x00"


class PendingChallenge:
    def __init__(self, public_key, *, clock=time.monotonic):
        self.challenge = secrets.token_bytes(CHALLENGE_SIZE)
        self._public_key = public_key
        self._clock = clock
        self._expires_at = clock() + CHALLENGE_LIFETIME_SECONDS
        self._consumed = False
        self._lock = threading.Lock()

    def verify(self, signature):
        with self._lock:
            if self._consumed or self._clock() >= self._expires_at:
                return False
            self._consumed = True
            if len(signature) != SIGNATURE_SIZE:
                return False
            try:
                self._public_key.verify(signature, SIGNING_CONTEXT + self.challenge)
            except InvalidSignature:
                return False
            return self._clock() < self._expires_at


@contextmanager
def serve_simulated_signer(private_key):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(2)
            super().setup()

        def log_message(self, format, *args):
            pass

        def send_error(self, code, message=None, explain=None):
            super().send_error(code, message, explain)
            # Deliver the error before closing a socket with unread request bytes.
            deadline = time.monotonic() + 0.2
            remaining = 4096
            try:
                self.connection.shutdown(socket.SHUT_WR)
                while remaining:
                    timeout = deadline - time.monotonic()
                    if timeout <= 0:
                        return
                    self.connection.settimeout(timeout)
                    data = self.connection.recv(remaining)
                    if not data:
                        return
                    remaining -= len(data)
            except OSError:
                pass

        def do_POST(self):
            if self.path != PATH:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            if self.headers.get_all("Host") != [f"{HOST}:{self.server.server_port}"]:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return
            if self.headers.get_all("Content-Type") != [CONTENT_TYPE]:
                self.send_error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
                return
            if ("Transfer-Encoding" in self.headers
                    or self.headers.get_all("Content-Length") != [str(CHALLENGE_SIZE)]):
                self.send_error(HTTPStatus.BAD_REQUEST)
                return

            challenge = self.rfile.read(CHALLENGE_SIZE)
            if len(challenge) != CHALLENGE_SIZE:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return
            signature = private_key.sign(SIGNING_CONTEXT + challenge)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", CONTENT_TYPE)
            self.send_header("Content-Length", str(len(signature)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(signature)

    with HTTPServer((HOST, 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def request_signature(port, challenge):
    connection = http.client.HTTPConnection(HOST, port, timeout=2)
    try:
        connection.request("POST", PATH, challenge, {"Content-Type": CONTENT_TYPE})
        with connection.getresponse() as response:
            if (response.status != HTTPStatus.OK
                    or response.headers.get_all("Content-Type") != [CONTENT_TYPE]
                    or response.headers.get_all("Content-Length") != [str(SIGNATURE_SIZE)]
                    or "Transfer-Encoding" in response.headers):
                raise ValueError("Unexpected response from the simulated signer")
            return response.read(SIGNATURE_SIZE)
    finally:
        connection.close()


def main():
    key = Ed25519PrivateKey.generate()
    with serve_simulated_signer(key) as port:
        pending = PendingChallenge(key.public_key())
        signature = request_signature(port, pending.challenge)
        if not pending.verify(signature):
            raise SystemExit("Loopback challenge verification failed")
    print("Loopback challenge verified with the simulated signer's public key.")


if __name__ == "__main__":
    main()
