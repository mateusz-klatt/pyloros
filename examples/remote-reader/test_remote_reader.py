"""Acceptance tests for the authenticated remote reader mTLS prototype."""

import http.client
from http import HTTPStatus
import socket
import ssl
import threading
import time
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from remote_reader import (
    CHALLENGE_SIZE,
    CONTENT_TYPE,
    LOOPBACK_ADDR,
    PATH,
    AuditLog,
    ClientAllowlist,
    PendingAttempt,
    PrivateCA,
    ReaderError,
    ReaderState,
    SimulatedRemoteReader,
    _LoopbackSNIHTTPSConnection,
    authenticate_remote_account,
    build_client_ssl_context,
    request_remote_signature,
    serve_remote_reader,
)


SERVER_DNS = "reader.pyloros.internal"
CLIENT_HOST = "workstation.pyloros.internal"


class RemoteReaderAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.ca = PrivateCA()
        self.other_ca = PrivateCA("Untrusted External CA")
        self.server_cert = self.ca.issue_host_cert(
            SERVER_DNS, eku=ExtendedKeyUsageOID.SERVER_AUTH, dns_names=(SERVER_DNS,)
        )
        self.client_cert = self.ca.issue_host_cert(
            CLIENT_HOST, eku=ExtendedKeyUsageOID.CLIENT_AUTH
        )
        self.allowlist = ClientAllowlist({self.client_cert.fingerprint_sha256: CLIENT_HOST})
        self.token_key = ec.generate_private_key(ec.SECP256R1())
        self.audit_log = AuditLog()

    def test_successful_mtls_tls13_authentication_and_log_hygiene(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.EMPTY, auto_present=True
        )
        target_account = "secret-account-name"
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
        ) as (port, _):
            attempt = PendingAttempt(SERVER_DNS, target_account, self.token_key.public_key())
            sig = request_remote_signature(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                challenge=attempt.challenge,
                deadline=attempt.expires_at,
            )
            self.assertTrue(attempt.verify(sig, server_dns=SERVER_DNS))
            # Duplicate / replayed response must fail (atomic single-use consumption).
            self.assertFalse(attempt.verify(sig, server_dns=SERVER_DNS))

        # Verify logs contain outcome records with zero secrets, challenges, proofs, or account names.
        serialized = repr(self.audit_log.snapshot())
        self.assertIn("ok", serialized)
        self.assertNotIn(target_account, serialized)
        self.assertNotIn(attempt.challenge.hex(), serialized)
        self.assertNotIn(sig.hex(), serialized)
        pub_pem = self.token_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self.assertNotIn(pub_pem.splitlines()[1], serialized)

    def test_untrusted_ca_client_is_rejected_at_tls_handshake(self):
        untrusted_client = self.other_ca.issue_host_cert(
            "rogue.internal", eku=ExtendedKeyUsageOID.CLIENT_AUTH
        )
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
        ) as (port, _):
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=untrusted_client,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                audit_log=self.audit_log,
            )
            self.assertFalse(ok)
            self.assertEqual(reader.reservation_attempts, 0)

    def test_unenrolled_client_from_same_ca_is_rejected_with_403(self):
        unenrolled_client = self.ca.issue_host_cert(
            "unenrolled.internal", eku=ExtendedKeyUsageOID.CLIENT_AUTH
        )
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
        ) as (port, _):
            with self.assertRaises(ReaderError) as ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=unenrolled_client,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 2.0,
                )
            self.assertEqual(ctx.exception.http_status, HTTPStatus.FORBIDDEN)
            self.assertEqual(reader.reservation_attempts, 0)

    def test_client_certificate_with_wrong_eku_is_rejected(self):
        wrong_eku_client = self.ca.issue_host_cert(
            "wrong-eku.internal", eku=ExtendedKeyUsageOID.SERVER_AUTH, dns_names=("wrong-eku.internal",)
        )
        self.allowlist.enroll(wrong_eku_client.fingerprint_sha256, "wrong-eku.internal")
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
        ) as (port, _):
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=wrong_eku_client,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                audit_log=self.audit_log,
            )
            self.assertFalse(ok)
            self.assertEqual(reader.reservation_attempts, 0)

    def test_mismatched_server_dns_name_is_rejected(self):
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
        ) as (port, _):
            with self.assertRaises(ssl.SSLCertVerificationError):
                request_remote_signature(
                    port=port,
                    server_dns_name="wrong-reader.pyloros.internal",
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 2.0,
                )
            self.assertEqual(reader.reservation_attempts, 0)

    def test_expired_server_and_client_certificates_are_rejected(self):
        expired_server = self.ca.issue_host_cert(
            SERVER_DNS,
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            dns_names=(SERVER_DNS,),
            expired=True,
        )
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=expired_server,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
        ) as (port, _):
            with self.assertRaises(ssl.SSLCertVerificationError):
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 2.0,
                )

        expired_client = self.ca.issue_host_cert(
            CLIENT_HOST, eku=ExtendedKeyUsageOID.CLIENT_AUTH, expired=True
        )
        self.allowlist.enroll(expired_client.fingerprint_sha256, CLIENT_HOST)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
        ) as (port, _):
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=expired_client,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
            )
            self.assertFalse(ok)
            self.assertEqual(reader.reservation_attempts, 0)

    def test_rotation_and_decommissioning_closes_active_connections(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.EMPTY, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=3.0,
        ) as (port, _):
            # Start an active request waiting for presentation, then revoke the client cert.
            result_box = []

            def worker():
                try:
                    request_remote_signature(
                        port=port,
                        server_dns_name=SERVER_DNS,
                        ca_pem=self.ca.cert_pem,
                        client_cert=self.client_cert,
                        challenge=bytes(CHALLENGE_SIZE),
                        deadline=time.monotonic() + 3.0,
                    )
                    result_box.append("ok")
                except Exception as exc:
                    result_box.append(type(exc).__name__)

            t = threading.Thread(target=worker)
            t.start()
            # Wait until the server has registered the active request and reserved the reader.
            deadline = time.monotonic() + 2.0
            while not reader.is_reserved() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(reader.is_reserved())

            rotated_cert = self.ca.issue_host_cert(
                CLIENT_HOST, eku=ExtendedKeyUsageOID.CLIENT_AUTH
            )
            closed = self.allowlist.rotate(
                self.client_cert.fingerprint_sha256,
                rotated_cert.fingerprint_sha256,
                CLIENT_HOST,
            )
            self.assertGreaterEqual(closed, 1)
            # Present card so the server handler finishes cleanly and releases reservation.
            reader.set_state(ReaderState.PRESENT_USABLE)
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
            self.assertNotEqual(result_box, ["ok"])

            # Wait briefly for reader release, then confirm old cert fails and rotated cert works.
            deadline = time.monotonic() + 2.0
            while reader.is_reserved() and time.monotonic() < deadline:
                time.sleep(0.01)
            reader.set_state(ReaderState.EMPTY)

            with self.assertRaises(ReaderError) as old_ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 2.0,
                )
            self.assertEqual(old_ctx.exception.http_status, HTTPStatus.FORBIDDEN)

            # Present freshly for the rotated certificate.
            reader2 = threading.Thread(
                target=lambda: (time.sleep(0.05), reader.set_state(ReaderState.PRESENT_USABLE))
            )
            reader2.start()
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=rotated_cert,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
            )
            reader2.join(timeout=2.0)
            self.assertTrue(ok)

    def test_tampered_proof_wrong_key_missing_context_and_late_response_rejected(self):
        # 1. Tampered proof ends the attempt (replaying valid proof afterwards also fails).
        now = 100.0
        attempt = PendingAttempt(
            SERVER_DNS, "pilot-user", self.token_key.public_key(), clock=lambda: now
        )
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
        ) as (port, _):
            valid_sig = request_remote_signature(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                challenge=attempt.challenge,
                deadline=time.monotonic() + 2.0,
            )
            tampered = bytes([valid_sig[0]]) + bytes([valid_sig[1] ^ 1]) + valid_sig[2:]
            self.assertFalse(attempt.verify(tampered, server_dns=SERVER_DNS))
            self.assertFalse(attempt.verify(valid_sig, server_dns=SERVER_DNS))

            # 2. Wrong enrolled public key rejected.
            other_key = ec.generate_private_key(ec.SECP256R1())
            self.assertFalse(
                authenticate_remote_account(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    target_account="pilot-user",
                    enrolled_public_key=other_key.public_key(),
                )
            )

            # 3. Late response at/past monotonic deadline rejected.
            late_attempt = PendingAttempt(
                SERVER_DNS,
                "pilot-user",
                self.token_key.public_key(),
                lifetime_seconds=5.0,
                clock=lambda: now,
            )
            late_sig = request_remote_signature(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                challenge=late_attempt.challenge,
                deadline=time.monotonic() + 2.0,
            )
            now += 5.0
            self.assertFalse(late_attempt.verify(late_sig, server_dns=SERVER_DNS))

        # 4. Raw challenge signed without versioned Pyloros context rejected.
        raw_reader = SimulatedRemoteReader(
            self.token_key,
            auto_present=True,
            sign_fn=lambda key, chal: key.sign(chal, ec.ECDSA(hashes.SHA256())),
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=raw_reader,
        ) as (port, _):
            self.assertFalse(
                authenticate_remote_account(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    target_account="pilot-user",
                    enrolled_public_key=self.token_key.public_key(),
                )
            )

    def test_malformed_and_emv_4byte_requests_rejected_before_reserving_reader(self):
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
        ) as (port, _):
            cases = [
                ("/wrong", {}, bytes(CHALLENGE_SIZE), HTTPStatus.NOT_FOUND),
                (PATH, {"Host": f"evil.internal:{port}"}, bytes(CHALLENGE_SIZE), HTTPStatus.BAD_REQUEST),
                (PATH, {"Content-Type": "text/plain"}, bytes(CHALLENGE_SIZE), HTTPStatus.UNSUPPORTED_MEDIA_TYPE),
                (PATH, {}, bytes(4), HTTPStatus.BAD_REQUEST),  # 4-byte EMV challenge rejected
                (PATH, {}, bytes(CHALLENGE_SIZE + 1), HTTPStatus.BAD_REQUEST),
            ]
            ctx = build_client_ssl_context(self.ca.cert_pem, self.client_cert)
            for path, extra_headers, body, expected_status in cases:
                with self.subTest(path=path, extra_headers=extra_headers, size=len(body)):
                    conn = _LoopbackSNIHTTPSConnection(
                        connect_addr=LOOPBACK_ADDR,
                        port=port,
                        server_dns_name=SERVER_DNS,
                        context=ctx,
                        deadline=time.monotonic() + 2.0,
                    )
                    self.addCleanup(conn.close)
                    headers = {
                        "Host": f"{SERVER_DNS}:{port}",
                        "Content-Type": CONTENT_TYPE,
                        **extra_headers,
                    }
                    conn.connect()
                    conn.request("POST", path, body, headers)
                    with conn.getresponse() as resp:
                        self.assertEqual(resp.status, expected_status)
            self.assertEqual(reader.reservation_attempts, 0)
            self.assertEqual(reader.sign_calls, 0)

    def test_already_present_card_requires_removal_and_fresh_presentation(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.PRESENT_USABLE, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=0.25,
        ) as (port, _):
            # Card remains on reader -> deadline expires with zero signing calls.
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                lifetime_seconds=0.35,
            )
            self.assertFalse(ok)
            self.assertEqual(reader.sign_calls, 0)

        # Now test removal followed by fresh presentation within deadline.
        reader2 = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.PRESENT_USABLE, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader2,
            operation_timeout=2.0,
        ) as (port, _):
            def tap_cycle():
                deadline = time.monotonic() + 2.0
                while not reader2.is_reserved() and time.monotonic() < deadline:
                    time.sleep(0.01)
                reader2.set_state(ReaderState.EMPTY)
                time.sleep(0.03)
                reader2.set_state(ReaderState.PRESENT_USABLE)

            t = threading.Thread(target=tap_cycle)
            t.start()
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                lifetime_seconds=2.0,
            )
            t.join(timeout=2.0)
            self.assertTrue(ok)
            self.assertEqual(reader2.sign_calls, 1)

    def test_overlapping_requests_return_busy_for_second_client(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.EMPTY, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=2.0,
        ) as (port, _):
            first_result = []
            t = threading.Thread(
                target=lambda: first_result.append(
                    authenticate_remote_account(
                        port=port,
                        server_dns_name=SERVER_DNS,
                        ca_pem=self.ca.cert_pem,
                        client_cert=self.client_cert,
                        target_account="pilot-user",
                        enrolled_public_key=self.token_key.public_key(),
                        lifetime_seconds=2.0,
                    )
                )
            )
            t.start()
            deadline = time.monotonic() + 2.0
            while not reader.is_reserved() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(reader.is_reserved())

            with self.assertRaises(ReaderError) as busy_ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 1.0,
                )
            self.assertEqual(busy_ctx.exception.http_status, HTTPStatus.SERVICE_UNAVAILABLE)

            reader.set_state(ReaderState.PRESENT_USABLE)
            t.join(timeout=2.0)
            self.assertEqual(first_result, [True])
            self.assertEqual(reader.sign_calls, 1)

    def test_reader_disappearance_fails_current_request_and_recovers_on_next(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.EMPTY, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=2.0,
        ) as (port, _):
            def disappear():
                deadline = time.monotonic() + 2.0
                while not reader.is_reserved() and time.monotonic() < deadline:
                    time.sleep(0.01)
                reader.set_state(ReaderState.UNAVAILABLE)

            t = threading.Thread(target=disappear)
            t.start()
            with self.assertRaises(ReaderError) as err_ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 2.0,
                )
            t.join(timeout=2.0)
            self.assertEqual(err_ctx.exception.http_status, HTTPStatus.SERVICE_UNAVAILABLE)

            # Reader becomes available again; next request succeeds on fresh presentation.
            reader.set_state(ReaderState.EMPTY)
            t2 = threading.Thread(
                target=lambda: (time.sleep(0.05), reader.set_state(ReaderState.PRESENT_USABLE))
            )
            t2.start()
            ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                lifetime_seconds=2.0,
            )
            t2.join(timeout=2.0)
            self.assertTrue(ok)

    def test_timeout_while_worker_holds_device_blocks_until_recovery_confirmed(self):
        reader = SimulatedRemoteReader(
            self.token_key,
            initial_state=ReaderState.EMPTY,
            auto_present=True,
            signing_delay=0.35,
            require_manual_recovery_on_timeout=True,
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=0.10,
        ) as (port, _):
            # First request times out while worker holds the device.
            with self.assertRaises(ReaderError) as timeout_ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 1.0,
                )
            self.assertEqual(timeout_ctx.exception.http_status, HTTPStatus.GATEWAY_TIMEOUT)
            self.assertGreaterEqual(reader.discarded_late_results, 1)
            self.assertTrue(reader.is_reserved())

            # Next request while backend recovery is unconfirmed gets busy (503).
            with self.assertRaises(ReaderError) as busy_ctx:
                request_remote_signature(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    challenge=bytes(CHALLENGE_SIZE),
                    deadline=time.monotonic() + 1.0,
                )
            self.assertEqual(busy_ctx.exception.http_status, HTTPStatus.SERVICE_UNAVAILABLE)

        # Confirm recovery and verify subsequent operation succeeds under normal deadline.
        reader.confirm_backend_recovery(ReaderState.EMPTY)
        reader._signing_delay = 0.0
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            operation_timeout=2.0,
        ) as (port, _):
            self.assertTrue(
                authenticate_remote_account(
                    port=port,
                    server_dns_name=SERVER_DNS,
                    ca_pem=self.ca.cert_pem,
                    client_cert=self.client_cert,
                    target_account="pilot-user",
                    enrolled_public_key=self.token_key.public_key(),
                )
            )

    def test_tls13_session_resumption_is_disabled(self):
        reader = SimulatedRemoteReader(self.token_key, auto_present=True)
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
        ) as (port, _):
            ctx = build_client_ssl_context(self.ca.cert_pem, self.client_cert)
            with socket.create_connection((LOOPBACK_ADDR, port), timeout=2.0) as raw1:
                with ctx.wrap_socket(raw1, server_hostname=SERVER_DNS) as tls1:
                    self.assertEqual(tls1.version(), "TLSv1.3")
                    self.assertFalse(tls1.session_reused)
                    saved_session = tls1.session

            with socket.create_connection((LOOPBACK_ADDR, port), timeout=2.0) as raw2:
                with ctx.wrap_socket(
                    raw2, server_hostname=SERVER_DNS, session=saved_session
                ) as tls2:
                    self.assertEqual(tls2.version(), "TLSv1.3")
                    self.assertFalse(tls2.session_reused)

    def test_connection_cap_rejects_excess_connections(self):
        reader = SimulatedRemoteReader(
            self.token_key, initial_state=ReaderState.EMPTY, auto_present=False
        )
        with serve_remote_reader(
            ca_pem=self.ca.cert_pem,
            server_cert=self.server_cert,
            server_dns_name=SERVER_DNS,
            allowlist=self.allowlist,
            reader=reader,
            audit_log=self.audit_log,
            max_connections=1,
            operation_timeout=2.0,
        ) as (port, _):
            holder_done = []
            t = threading.Thread(
                target=lambda: holder_done.append(
                    authenticate_remote_account(
                        port=port,
                        server_dns_name=SERVER_DNS,
                        ca_pem=self.ca.cert_pem,
                        client_cert=self.client_cert,
                        target_account="pilot-user",
                        enrolled_public_key=self.token_key.public_key(),
                        lifetime_seconds=2.0,
                    )
                )
            )
            t.start()
            deadline = time.monotonic() + 2.0
            while not reader.is_reserved() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(reader.is_reserved())

            # Second simultaneous connection exceeds max_connections=1 and fails.
            second_ok = authenticate_remote_account(
                port=port,
                server_dns_name=SERVER_DNS,
                ca_pem=self.ca.cert_pem,
                client_cert=self.client_cert,
                target_account="pilot-user",
                enrolled_public_key=self.token_key.public_key(),
                lifetime_seconds=0.5,
            )
            self.assertFalse(second_ok)

            reader.set_state(ReaderState.PRESENT_USABLE)
            t.join(timeout=2.0)
            self.assertEqual(holder_done, [True])
            self.assertTrue(
                any(ev.outcome == "cap_exceeded" for ev in self.audit_log.snapshot())
            )


if __name__ == "__main__":
    unittest.main()
