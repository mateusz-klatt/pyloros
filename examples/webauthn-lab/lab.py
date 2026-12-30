#!/usr/bin/env python3
"""Run the one-shot Pyloros passkey lab on the loopback interface."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import threading

from ceremony import ACCOUNT, RP_ID, SERVICE, BackupPolicyError, Trial, json_object


HERE = Path(__file__).resolve().parent
PAGES = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}
MAX_BODY = 64 * 1024


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *_):
        # No request targets, client data, identifiers or assertions in logs.
        pass

    def reply(self, status, body, mime="application/json"):
        if mime == "application/json":
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy",
                         "publickey-credentials-create=(self), publickey-credentials-get=(self)")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def matches(self, name, value):
        return self.headers.get_all(name) == [value]

    def do_GET(self):
        if not self.matches("Host", self.server.authority) or self.path not in PAGES:
            return self.reply(404, {})
        name, mime = PAGES[self.path]
        self.reply(200, (HERE / name).read_bytes(), mime)

    def do_POST(self):
        server = self.server
        trial = server.trial
        if not (self.matches("Host", server.authority)
                and self.matches("Origin", trial.origin)
                and self.matches("Sec-Fetch-Site", "same-origin")
                and self.matches("Content-Type", "application/json")
                and self.path in ("/start", "/enroll", "/approve", "/deny")):
            return self.reply(403, {})
        if self.path != "/start":
            keys = self.headers.get_all("X-Lab-Key", [])
            if len(keys) != 1 or not secrets.compare_digest(keys[0].encode(), trial.key.encode()):
                return self.reply(403, {})
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or len(lengths[0]) > 5 or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 1 <= int(lengths[0]) <= MAX_BODY):
            return self.reply(400, {})
        length = int(lengths[0])
        raw = self.rfile.read(length)
        if len(raw) != length:
            return self.reply(400, {})

        with server.lock:
            if server.done.is_set() or (self.path == "/start") != (trial.phase == "new"):
                return self.reply(409, {})
            try:
                payload = json_object(raw)
                if self.path == "/start":
                    result = dict(options=trial.start(), key=trial.key, code=trial.code,
                                  host=trial.host, service=SERVICE, account=ACCOUNT,
                                  user=trial.user_name)
                elif self.path == "/deny":
                    trial.phase = "denied"
                    result = {}
                else:
                    result = trial.complete(self.path[1:], payload)
                status = 200
            except BackupPolicyError:
                status, result = 400, {"error": "backup"}
            except Exception:
                # The server is single-use. A malformed response ends this run.
                trial.phase = "denied"
                status, result = 400, {"error": "rejected"}
            try:
                self.reply(status, dict(result, state=trial.phase, remaining=trial.remaining()))
            except OSError:
                if trial.phase != "verified":
                    trial.phase = "denied"
            finally:
                if trial.phase in ("verified", "denied"):
                    if trial.phase == "verified":
                        print("Verified lengths in bytes:", json.dumps(result["sizes"]), flush=True)
                    server.done.set()


class Lab(ThreadingHTTPServer):
    def __init__(self, timeout):
        super().__init__(("127.0.0.1", 0), Handler)
        self.authority = f"{RP_ID}:{self.server_port}"
        self.trial = Trial("http://" + self.authority, socket.gethostname(), timeout)
        self.lock = threading.Lock()
        self.done = threading.Event()

    def wait_for_result(self):
        try:
            self.done.wait(self.trial.remaining() / 1000)
        except KeyboardInterrupt:
            pass
        # A handler that verified the assertion on time may still be writing
        # the response. Resolve the deadline under the same lock as its decision.
        with self.lock:
            if not self.done.is_set():
                self.trial.phase = "expired"
                self.done.set()
            return self.trial.phase


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=300, help="total seconds for both steps (15-600)")
    args = parser.parse_args()
    if not 15 <= args.timeout <= 600:
        parser.error("--timeout must be between 15 and 600 seconds")

    with Lab(args.timeout) as server:
        trial = server.trial
        print(f"Open {trial.origin}/")
        print(f"Host: {trial.host}   Service: {SERVICE}   Account: {ACCOUNT}   Passkey: {trial.user_name}")
        print(f"Code: {trial.code}", flush=True)
        print("Local test only. Compare the code before approving. Ctrl+C cancels.", flush=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = server.wait_for_result()
        finally:
            server.shutdown()
        if result == "verified":
            print("VERIFIED by Linux (ES256, UP=1 UV=1 BE=0 BS=0). No access granted.")
            return 0
        print("DENIED" if result == "denied" else "EXPIRED OR CANCELLED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
