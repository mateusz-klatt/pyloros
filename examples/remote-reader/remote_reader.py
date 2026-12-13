"""Authenticated remote reader prototype over HTTPS with mutual TLS 1.3.

Exercises the host-enrollment, mTLS, single-use PIV P-256 challenge signing,
reader-reservation, fresh-presentation, worker-recovery, and log-hygiene
requirements specified in docs/remote-reader.md without touching physical
readers or host PAM configuration.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import datetime
from enum import Enum
import hashlib
import http.client
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import threading
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


LOOPBACK_ADDR = "127.0.0.1"
PATH = "/v1/pyloros/challenge"
CONTENT_TYPE = "application/octet-stream"
CHALLENGE_SIZE = 32
MIN_SIGNATURE_SIZE = 64
MAX_SIGNATURE_SIZE = 72
CHALLENGE_LIFETIME_SECONDS = 5.0
SIGNING_CONTEXT = b"Pyloros PIV authentication v1\x00"


class ReaderState(str, Enum):
    EMPTY = "empty"
    PRESENT_USABLE = "present_usable"
    PRESENT_MUTE = "present_mute"
    UNAVAILABLE = "unavailable"


class ReaderError(RuntimeError):
    """Operational reader failure mapped to an HTTP status code."""

    def __init__(self, code: str, http_status: HTTPStatus):
        super().__init__(code)
        self.code = code
        self.http_status = http_status


@dataclass(frozen=True)
class IssuedCertificate:
    cert_pem: bytes
    key_pem: bytes
    fingerprint_sha256: str


@dataclass(frozen=True)
class AuditEvent:
    component: str
    event: str
    outcome: str
    client_host: str | None = None


class AuditLog:
    """Thread-safe operational outcome log omitting secrets and card data."""

    def __init__(self):
        self._lock = threading.Lock()
        self._events: list[AuditEvent] = []

    def record(
        self, component: str, event: str, outcome: str, client_host: str | None = None
    ) -> None:
        with self._lock:
            self._events.append(AuditEvent(component, event, outcome, client_host))

    def snapshot(self) -> list[AuditEvent]:
        with self._lock:
            return list(self._events)


def cert_fingerprint_sha256(der_bytes: bytes) -> str:
    return hashlib.sha256(der_bytes).hexdigest()


class PrivateCA:
    """Private trust anchor issuing server and client certificates with EKUs."""

    def __init__(self, common_name: str = "Pyloros Pilot Private CA"):
        self._key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._key, hashes.SHA256())
        )
        self.cert_pem = self._cert.public_bytes(serialization.Encoding.PEM)

    def issue_host_cert(
        self,
        common_name: str,
        *,
        eku: x509.ObjectIdentifier,
        dns_names: tuple[str, ...] = (),
        expired: bool = False,
    ) -> IssuedCertificate:
        host_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        if expired:
            not_before = now - datetime.timedelta(days=2)
            not_after = now - datetime.timedelta(hours=1)
        else:
            not_before = now - datetime.timedelta(minutes=5)
            not_after = now + datetime.timedelta(hours=12)

        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(self._cert.subject)
            .public_key(host_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=True)
        )
        if dns_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]),
                critical=False,
            )
        cert = builder.sign(self._key, hashes.SHA256())
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = host_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return IssuedCertificate(
            cert_pem=cert_pem,
            key_pem=key_pem,
            fingerprint_sha256=cert_fingerprint_sha256(cert_der),
        )


def _load_pem_into_context(
    context: ssl.SSLContext,
    *,
    ca_pem: bytes,
    cert_pem: bytes,
    key_pem: bytes,
) -> None:
    context.load_verify_locations(cadata=ca_pem.decode("ascii"))
    with tempfile.TemporaryDirectory(prefix="pyloros-tls-") as tmp:
        cert_path = Path(tmp) / "host.crt"
        key_path = Path(tmp) / "host.key"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))


def build_server_ssl_context(ca_pem: bytes, server_cert: IssuedCertificate) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_TICKET
    if hasattr(ctx, "num_tickets"):
        ctx.num_tickets = 0
    _load_pem_into_context(
        ctx, ca_pem=ca_pem, cert_pem=server_cert.cert_pem, key_pem=server_cert.key_pem
    )
    return ctx


def build_client_ssl_context(ca_pem: bytes, client_cert: IssuedCertificate) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.options |= ssl.OP_NO_TICKET
    _load_pem_into_context(
        ctx, ca_pem=ca_pem, cert_pem=client_cert.cert_pem, key_pem=client_cert.key_pem
    )
    return ctx


def _has_client_auth_eku(cert_der: bytes) -> bool:
    cert = x509.load_der_x509_certificate(cert_der)
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.CLIENT_AUTH in eku


class ClientAllowlist:
    """Authorized client leaf certificate fingerprints with active socket tracking."""

    def __init__(self, initial: dict[str, str] | None = None):
        self._lock = threading.Lock()
        self._allowed: dict[str, str] = dict(initial or {})
        self._active_sockets: dict[str, set[socket.socket]] = {}

    def enroll(self, fingerprint_sha256: str, host_name: str) -> None:
        with self._lock:
            self._allowed[fingerprint_sha256] = host_name

    def lookup(self, fingerprint_sha256: str) -> str | None:
        with self._lock:
            return self._allowed.get(fingerprint_sha256)

    def register_connection(self, fingerprint_sha256: str, sock: socket.socket) -> str | None:
        with self._lock:
            host = self._allowed.get(fingerprint_sha256)
            if host is None:
                return None
            self._active_sockets.setdefault(fingerprint_sha256, set()).add(sock)
            return host

    def unregister_connection(self, fingerprint_sha256: str, sock: socket.socket) -> None:
        with self._lock:
            sockets = self._active_sockets.get(fingerprint_sha256)
            if sockets is not None:
                sockets.discard(sock)
                if not sockets:
                    self._active_sockets.pop(fingerprint_sha256, None)

    def revoke(self, fingerprint_sha256: str) -> int:
        with self._lock:
            self._allowed.pop(fingerprint_sha256, None)
            sockets = list(self._active_sockets.pop(fingerprint_sha256, set()))
        closed = 0
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            closed += 1
        return closed

    def rotate(self, old_fingerprint: str, new_fingerprint: str, host_name: str) -> int:
        with self._lock:
            self._allowed.pop(old_fingerprint, None)
            self._allowed[new_fingerprint] = host_name
            sockets = list(self._active_sockets.pop(old_fingerprint, set()))
        closed = 0
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            closed += 1
        return closed


def sign_piv_challenge(private_key: ec.EllipticCurvePrivateKey, challenge: bytes) -> bytes:
    if len(challenge) != CHALLENGE_SIZE:
        raise ValueError("Challenge must be 32 bytes")
    return private_key.sign(SIGNING_CONTEXT + challenge, ec.ECDSA(hashes.SHA256()))


class PendingAttempt:
    """Client-side pending PAM verification bound to server, account, key and challenge."""

    def __init__(
        self,
        expected_server_dns: str,
        target_account: str,
        enrolled_public_key: ec.EllipticCurvePublicKey,
        *,
        lifetime_seconds: float = CHALLENGE_LIFETIME_SECONDS,
        clock=time.monotonic,
    ):
        self.expected_server_dns = expected_server_dns
        self.target_account = target_account
        self.challenge = secrets.token_bytes(CHALLENGE_SIZE)
        self._public_key = enrolled_public_key
        self._clock = clock
        self._expires_at = clock() + lifetime_seconds
        self._consumed = False
        self._lock = threading.Lock()

    @property
    def expires_at(self) -> float:
        return self._expires_at

    def remaining_seconds(self) -> float:
        return self._expires_at - self._clock()

    def abort(self) -> None:
        with self._lock:
            self._consumed = True

    def verify(self, signature: bytes, *, server_dns: str) -> bool:
        with self._lock:
            if self._consumed:
                return False
            self._consumed = True
            if server_dns != self.expected_server_dns:
                return False
            if self._clock() >= self._expires_at:
                return False
            if not (MIN_SIGNATURE_SIZE <= len(signature) <= MAX_SIGNATURE_SIZE):
                return False
            try:
                self._public_key.verify(
                    signature, SIGNING_CONTEXT + self.challenge, ec.ECDSA(hashes.SHA256())
                )
            except InvalidSignature:
                return False
            return self._clock() < self._expires_at


class SimulatedRemoteReader:
    """Single-slot simulated reader enforcing reservation, presentation and recovery."""

    def __init__(
        self,
        signing_key: ec.EllipticCurvePrivateKey,
        *,
        initial_state: ReaderState = ReaderState.EMPTY,
        auto_present: bool = False,
        signing_delay: float = 0.0,
        require_manual_recovery_on_timeout: bool = False,
        sign_fn=None,
    ):
        self._signing_key = signing_key
        self._sign_fn = sign_fn or sign_piv_challenge
        self._cond = threading.Condition()
        self._state = initial_state
        self._auto_present = auto_present
        self._signing_delay = signing_delay
        self._require_manual_recovery_on_timeout = require_manual_recovery_on_timeout
        self._reserved = False
        self._backend_recovering = False
        self._worker_active = False
        self.reservation_attempts = 0
        self.sign_calls = 0
        self.discarded_late_results = 0

    def set_state(self, state: ReaderState) -> None:
        with self._cond:
            self._state = state
            self._cond.notify_all()

    def confirm_backend_recovery(self, state: ReaderState = ReaderState.EMPTY) -> None:
        with self._cond:
            self._backend_recovering = False
            self._worker_active = False
            self._reserved = False
            self._state = state
            self._cond.notify_all()

    def is_reserved(self) -> bool:
        with self._cond:
            return self._reserved or self._backend_recovering

    def sign_challenge(self, challenge: bytes, *, deadline: float) -> bytes:
        with self._cond:
            if self._reserved or self._backend_recovering:
                raise ReaderError("busy", HTTPStatus.SERVICE_UNAVAILABLE)
            if self._state == ReaderState.UNAVAILABLE:
                raise ReaderError("reader_unavailable", HTTPStatus.SERVICE_UNAVAILABLE)
            self._reserved = True
            self.reservation_attempts += 1
            need_empty = self._state in (ReaderState.PRESENT_USABLE, ReaderState.PRESENT_MUTE)
            if self._auto_present and not need_empty and self._state == ReaderState.EMPTY:
                self._state = ReaderState.PRESENT_USABLE

        keep_reserved_for_recovery = False
        try:
            with self._cond:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ReaderError("deadline", HTTPStatus.GATEWAY_TIMEOUT)
                    if self._state == ReaderState.UNAVAILABLE:
                        raise ReaderError("reader_unavailable", HTTPStatus.SERVICE_UNAVAILABLE)
                    if need_empty:
                        if self._state == ReaderState.EMPTY:
                            need_empty = False
                            continue
                    else:
                        if self._state == ReaderState.PRESENT_USABLE:
                            break
                        if self._state == ReaderState.PRESENT_MUTE:
                            need_empty = True
                    self._cond.wait(timeout=min(remaining, 0.05))

                if time.monotonic() >= deadline:
                    raise ReaderError("deadline", HTTPStatus.GATEWAY_TIMEOUT)
                self._worker_active = True
                self.sign_calls += 1

            # Simulate worker signing outside the lock so concurrent requests see busy.
            if self._signing_delay > 0:
                finish_at = time.monotonic() + self._signing_delay
                while True:
                    now = time.monotonic()
                    if now >= deadline:
                        if self._require_manual_recovery_on_timeout:
                            keep_reserved_for_recovery = True
                            with self._cond:
                                self._backend_recovering = True
                                self.discarded_late_results += 1
                        raise ReaderError("deadline", HTTPStatus.GATEWAY_TIMEOUT)
                    if now >= finish_at:
                        break
                    time.sleep(min(0.01, finish_at - now, deadline - now))

            with self._cond:
                if self._state == ReaderState.UNAVAILABLE:
                    raise ReaderError("reader_unavailable", HTTPStatus.SERVICE_UNAVAILABLE)
                if time.monotonic() >= deadline:
                    if self._require_manual_recovery_on_timeout:
                        keep_reserved_for_recovery = True
                        self._backend_recovering = True
                        self.discarded_late_results += 1
                    raise ReaderError("deadline", HTTPStatus.GATEWAY_TIMEOUT)

            signature = self._sign_fn(self._signing_key, challenge)
            if time.monotonic() >= deadline:
                with self._cond:
                    self.discarded_late_results += 1
                    if self._require_manual_recovery_on_timeout:
                        keep_reserved_for_recovery = True
                        self._backend_recovering = True
                raise ReaderError("deadline", HTTPStatus.GATEWAY_TIMEOUT)
            return signature
        finally:
            with self._cond:
                if not keep_reserved_for_recovery:
                    self._worker_active = False
                    self._reserved = False
                    if self._auto_present and self._state == ReaderState.PRESENT_USABLE:
                        self._state = ReaderState.EMPTY
                    self._cond.notify_all()


class _BoundedMTLSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address,
        handler_class,
        *,
        ssl_context: ssl.SSLContext,
        server_dns_name: str,
        allowlist: ClientAllowlist,
        reader: SimulatedRemoteReader,
        audit_log: AuditLog,
        max_connections: int,
        handshake_timeout: float,
        request_timeout: float,
        operation_timeout: float,
    ):
        super().__init__(server_address, handler_class)
        self.ssl_context = ssl_context
        self.server_dns_name = server_dns_name
        self.allowlist = allowlist
        self.reader = reader
        self.audit_log = audit_log
        self.handshake_timeout = handshake_timeout
        self.request_timeout = request_timeout
        self.operation_timeout = operation_timeout
        self._conn_semaphore = threading.BoundedSemaphore(max_connections)

    def get_request(self):
        raw_sock, client_addr = super().get_request()
        if not self._conn_semaphore.acquire(blocking=False):
            self.audit_log.record("server", "connection", "cap_exceeded")
            try:
                raw_sock.close()
            except OSError:
                pass
            raise OSError("connection_cap_exceeded")
        try:
            raw_sock.settimeout(self.handshake_timeout)
            tls_sock = self.ssl_context.wrap_socket(raw_sock, server_side=True)
            if tls_sock.version() != "TLSv1.3" or getattr(tls_sock, "session_reused", False):
                self.audit_log.record("server", "handshake", "rejected_tls_policy")
                tls_sock.close()
                self._conn_semaphore.release()
                raise OSError("tls_policy_violation")
            return tls_sock, client_addr
        except Exception:
            self.audit_log.record("server", "handshake", "failed")
            try:
                raw_sock.close()
            except OSError:
                pass
            self._conn_semaphore.release()
            raise

    def handle_error(self, request, client_address):
        # Expected socket/TLS disconnects (revocation, handshake rejection, timeout)
        # are already recorded in audit_log; keep test and service stderr clean.
        pass

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            try:
                self._conn_semaphore.release()
            except ValueError:
                pass


@contextmanager
def serve_remote_reader(
    *,
    ca_pem: bytes,
    server_cert: IssuedCertificate,
    server_dns_name: str,
    allowlist: ClientAllowlist,
    reader: SimulatedRemoteReader,
    audit_log: AuditLog | None = None,
    max_connections: int = 8,
    handshake_timeout: float = 2.0,
    request_timeout: float = 2.0,
    operation_timeout: float = CHALLENGE_LIFETIME_SECONDS,
):
    log = audit_log if audit_log is not None else AuditLog()
    ssl_context = build_server_ssl_context(ca_pem, server_cert)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            self.request.settimeout(self.server.request_timeout)
            super().setup()

        def log_message(self, format, *args):
            pass

        def _send_status(self, status: HTTPStatus) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        def do_POST(self):
            peer_der = self.connection.getpeercert(binary_form=True)
            if not peer_der or not _has_client_auth_eku(peer_der):
                log.record("server", "authz", "rejected_eku")
                self._send_status(HTTPStatus.FORBIDDEN)
                return

            fp = cert_fingerprint_sha256(peer_der)
            host_name = self.server.allowlist.register_connection(fp, self.connection)
            if host_name is None:
                log.record("server", "authz", "rejected_unenrolled")
                self._send_status(HTTPStatus.FORBIDDEN)
                return

            try:
                if self.path != PATH:
                    log.record("server", "request", "rejected_path", host_name)
                    self._send_status(HTTPStatus.NOT_FOUND)
                    return

                expected_host = f"{self.server.server_dns_name}:{self.server.server_port}"
                if self.headers.get_all("Host") != [expected_host]:
                    log.record("server", "request", "rejected_host", host_name)
                    self._send_status(HTTPStatus.BAD_REQUEST)
                    return

                if self.headers.get_all("Content-Type") != [CONTENT_TYPE]:
                    log.record("server", "request", "rejected_media_type", host_name)
                    self._send_status(HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
                    return

                if (
                    "Transfer-Encoding" in self.headers
                    or self.headers.get_all("Content-Length") != [str(CHALLENGE_SIZE)]
                ):
                    log.record("server", "request", "rejected_length", host_name)
                    self._send_status(HTTPStatus.BAD_REQUEST)
                    return

                challenge = self.rfile.read(CHALLENGE_SIZE)
                if len(challenge) != CHALLENGE_SIZE:
                    log.record("server", "request", "rejected_short_body", host_name)
                    self._send_status(HTTPStatus.BAD_REQUEST)
                    return

                # Re-check allowlist before reserving the physical reader.
                if self.server.allowlist.lookup(fp) is None:
                    log.record("server", "authz", "revoked_before_reserve", host_name)
                    self._send_status(HTTPStatus.FORBIDDEN)
                    return

                deadline = time.monotonic() + self.server.operation_timeout
                try:
                    signature = self.server.reader.sign_challenge(challenge, deadline=deadline)
                except ReaderError as err:
                    log.record("server", "sign", err.code, host_name)
                    self._send_status(err.http_status)
                    return

                # Re-check allowlist before sending the signature back.
                if self.server.allowlist.lookup(fp) is None:
                    log.record("server", "authz", "revoked_after_sign", host_name)
                    self._send_status(HTTPStatus.FORBIDDEN)
                    return

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", CONTENT_TYPE)
                self.send_header("Content-Length", str(len(signature)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                self.wfile.write(signature)
                self.wfile.flush()
                log.record("server", "sign", "ok", host_name)
            finally:
                self.server.allowlist.unregister_connection(fp, self.connection)

    server = _BoundedMTLSServer(
        (LOOPBACK_ADDR, 0),
        Handler,
        ssl_context=ssl_context,
        server_dns_name=server_dns_name,
        allowlist=allowlist,
        reader=reader,
        audit_log=log,
        max_connections=max_connections,
        handshake_timeout=handshake_timeout,
        request_timeout=request_timeout,
        operation_timeout=operation_timeout,
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server.server_port, log
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


class _LoopbackSNIHTTPSConnection(http.client.HTTPSConnection):
    """Connects over loopback while enforcing RFC 9525 DNS SAN verification."""

    def __init__(
        self,
        *,
        connect_addr: str,
        port: int,
        server_dns_name: str,
        context: ssl.SSLContext,
        deadline: float,
    ):
        timeout = max(0.001, deadline - time.monotonic())
        super().__init__(server_dns_name, port, timeout=timeout, context=context)
        self._connect_addr = connect_addr
        self._server_dns_name = server_dns_name
        self._deadline = deadline

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Client operation deadline expired")
        return remaining

    def connect(self):
        raw = socket.create_connection((self._connect_addr, self.port), timeout=self._remaining())
        raw.settimeout(self._remaining())
        self.sock = self._context.wrap_socket(raw, server_hostname=self._server_dns_name)
        if self.sock.version() != "TLSv1.3":
            self.sock.close()
            raise ssl.SSLError("Expected TLS 1.3 handshake")


def request_remote_signature(
    *,
    port: int,
    server_dns_name: str,
    ca_pem: bytes,
    client_cert: IssuedCertificate,
    challenge: bytes,
    deadline: float,
    connect_addr: str = LOOPBACK_ADDR,
) -> bytes:
    ctx = build_client_ssl_context(ca_pem, client_cert)
    conn = _LoopbackSNIHTTPSConnection(
        connect_addr=connect_addr,
        port=port,
        server_dns_name=server_dns_name,
        context=ctx,
        deadline=deadline,
    )
    try:
        conn.connect()
        conn.sock.settimeout(max(0.001, deadline - time.monotonic()))
        conn.request(
            "POST",
            PATH,
            challenge,
            {
                "Host": f"{server_dns_name}:{port}",
                "Content-Type": CONTENT_TYPE,
            },
        )
        conn.sock.settimeout(max(0.001, deadline - time.monotonic()))
        with conn.getresponse() as response:
            if response.status != HTTPStatus.OK:
                raise ReaderError(f"http_{response.status}", HTTPStatus(response.status))
            if (
                response.headers.get_all("Content-Type") != [CONTENT_TYPE]
                or "Transfer-Encoding" in response.headers
            ):
                raise ValueError("Unexpected response headers from remote reader")
            lengths = response.headers.get_all("Content-Length")
            if not lengths or len(lengths) != 1 or not lengths[0].isdigit():
                raise ValueError("Missing or invalid Content-Length")
            sig_len = int(lengths[0])
            if not (MIN_SIGNATURE_SIZE <= sig_len <= MAX_SIGNATURE_SIZE):
                raise ValueError("Signature length outside PIV P-256 DER bounds")
            if conn.sock is not None:
                conn.sock.settimeout(max(0.001, deadline - time.monotonic()))
            signature = response.read(sig_len)
            if len(signature) != sig_len:
                raise ValueError("Truncated signature response")
            return signature
    finally:
        conn.close()


def authenticate_remote_account(
    *,
    port: int,
    server_dns_name: str,
    ca_pem: bytes,
    client_cert: IssuedCertificate,
    target_account: str,
    enrolled_public_key: ec.EllipticCurvePublicKey,
    lifetime_seconds: float = CHALLENGE_LIFETIME_SECONDS,
    audit_log: AuditLog | None = None,
) -> bool:
    attempt = PendingAttempt(
        expected_server_dns=server_dns_name,
        target_account=target_account,
        enrolled_public_key=enrolled_public_key,
        lifetime_seconds=lifetime_seconds,
    )
    try:
        signature = request_remote_signature(
            port=port,
            server_dns_name=server_dns_name,
            ca_pem=ca_pem,
            client_cert=client_cert,
            challenge=attempt.challenge,
            deadline=attempt.expires_at,
        )
    except (OSError, ssl.SSLError, ReaderError, ValueError, http.client.HTTPException):
        attempt.abort()
        if audit_log is not None:
            audit_log.record("client", "authenticate", "transport_or_reader_failed")
        return False

    verified = attempt.verify(signature, server_dns=server_dns_name)
    if audit_log is not None:
        audit_log.record("client", "authenticate", "ok" if verified else "verify_failed")
    return verified


def main() -> int:
    ca = PrivateCA()
    server_dns = "reader.pyloros.internal"
    server_cert = ca.issue_host_cert(
        server_dns, eku=ExtendedKeyUsageOID.SERVER_AUTH, dns_names=(server_dns,)
    )
    client_cert = ca.issue_host_cert("workstation.pyloros.internal", eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    allowlist = ClientAllowlist({client_cert.fingerprint_sha256: "workstation.pyloros.internal"})

    token_key = ec.generate_private_key(ec.SECP256R1())
    reader = SimulatedRemoteReader(token_key, initial_state=ReaderState.EMPTY, auto_present=True)
    log = AuditLog()

    with serve_remote_reader(
        ca_pem=ca.cert_pem,
        server_cert=server_cert,
        server_dns_name=server_dns,
        allowlist=allowlist,
        reader=reader,
        audit_log=log,
    ) as (port, _):
        ok = authenticate_remote_account(
            port=port,
            server_dns_name=server_dns,
            ca_pem=ca.cert_pem,
            client_cert=client_cert,
            target_account="pilot-user",
            enrolled_public_key=token_key.public_key(),
            audit_log=log,
        )
        if not ok:
            raise SystemExit("Remote mTLS challenge verification failed")
    print("Remote mTLS TLS 1.3 PIV P-256 challenge verified with the enrolled public key.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
