import concurrent.futures
import os
import pwd
import socket
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

from reader_deadline import (
    MAX_PACKET_BYTES,
    AccessPolicy,
    PeerCredentials,
    Result,
    authorize_caller,
    decode_reply,
    decode_request,
    encode_reply,
    encode_request,
    launch_simulated_worker,
    read_peer_credentials,
    request,
    serve,
    valid_account_name,
)


CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name


@contextmanager
def local_listener():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "reader.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(path))
            listener.listen(1)
            yield path, listener


@contextmanager
def running_supervisor(
    launch_worker,
    *,
    operation_timeout=1.0,
    policy=None,
    recovery_probe=None,
    get_peer_credentials=read_peer_credentials,
):
    with local_listener() as (path, listener):
        stop = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            service = executor.submit(
                serve,
                listener,
                launch_worker,
                stop,
                operation_timeout,
                policy=policy,
                recovery_probe=recovery_probe,
                get_peer_credentials=get_peer_credentials,
            )
            try:
                yield path
            finally:
                stop.set()
                service.result(timeout=2)


class RetiringWorker:
    def __init__(self):
        self.killed = threading.Event()
        self.reap = threading.Event()
        self.reaped = threading.Event()

    def poll(self):
        if self.reap.is_set():
            self.reaped.set()
            return -9
        return None

    def kill(self):
        self.killed.set()

    def wait(self, timeout):
        self.reaped.set()
        return -9


class ReaderDeadlineTest(unittest.TestCase):
    def test_worker_outcomes(self):
        for scenario, expected in (
            ("ok", Result.OK),
            ("disappeared", Result.UNAVAILABLE),
            ("crash", Result.SERVICE_ERROR),
        ):
            with self.subTest(scenario=scenario):
                seen = []

                def launch(attempt_id, account, timeout):
                    seen.append((attempt_id, account, timeout))
                    return launch_simulated_worker(scenario, attempt_id, account, timeout)

                with running_supervisor(launch) as path:
                    self.assertEqual(request(path, timeout=2, attempt_id="att-1"), expected)
                self.assertEqual(len(seen), 1)
                self.assertEqual(seen[0][0], "att-1")
                self.assertEqual(seen[0][1], CURRENT_USER)

    def test_launch_failure(self):
        def fail_to_launch(_attempt_id, _account, _timeout):
            raise FileNotFoundError

        with running_supervisor(fail_to_launch) as path:
            self.assertEqual(request(path), Result.SERVICE_ERROR)

    def test_delayed_worker_reaches_deadline(self):
        with running_supervisor(
            lambda a, u, t: launch_simulated_worker("delayed", a, u, t),
            operation_timeout=0.1,
        ) as path:
            self.assertEqual(request(path, timeout=2), Result.DEADLINE)

    def test_client_budget_clamps_supervisor_operation_timeout(self):
        with running_supervisor(
            lambda a, u, t: launch_simulated_worker("delayed", a, u, t),
            operation_timeout=2.0,
        ) as path:
            self.assertEqual(request(path, timeout=2.0, deadline_ms=100), Result.DEADLINE)

    def test_pre_admission_expired_deadline_does_not_launch_worker(self):
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(launch) as path:
            self.assertEqual(request(path, timeout=1.0, deadline_ms=0), Result.DEADLINE)
            self.assertEqual(request(path, timeout=1.0, deadline_ms=-50), Result.DEADLINE)
        self.assertEqual(launches, [])

    def test_client_can_time_out_without_a_supervisor_reply(self):
        with local_listener() as (path, _):
            self.assertEqual(request(path, timeout=0.05), Result.DEADLINE)

    def test_missing_supervisor(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(request(Path(directory) / "missing.sock"), Result.SERVICE_ERROR)

    def test_supervisor_disconnects_before_answering(self):
        with local_listener() as (path, listener):
            def disconnect():
                with listener.accept()[0] as conn:
                    conn.recv(MAX_PACKET_BYTES)

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                accepting = executor.submit(disconnect)
                self.assertEqual(request(path), Result.SERVICE_ERROR)
                accepting.result(timeout=1)

    def test_client_rejects_mismatched_attempt_or_account_reply(self):
        for reply_attempt, reply_account in (
            ("wrong-attempt", CURRENT_USER),
            ("expected-attempt", "other-user"),
        ):
            with self.subTest(reply_attempt=reply_attempt, reply_account=reply_account):
                with local_listener() as (path, listener):
                    def spoof_reply():
                        with listener.accept()[0] as conn:
                            conn.recv(MAX_PACKET_BYTES)
                            conn.send(encode_reply(reply_attempt, reply_account, Result.OK))

                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                        server = executor.submit(spoof_reply)
                        self.assertEqual(
                            request(path, attempt_id="expected-attempt"),
                            Result.SERVICE_ERROR,
                        )
                        server.result(timeout=1)

    def test_expired_queued_connection_does_not_launch_worker(self):
        starting = threading.Event()
        resume_launch = threading.Event()
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            if len(launches) == 1:
                starting.set()
                if not resume_launch.wait(timeout=2):
                    raise TimeoutError
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(launch) as path:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                first = executor.submit(request, path, 2)
                try:
                    self.assertTrue(starting.wait(timeout=1))
                    self.assertEqual(request(path, timeout=0.05), Result.DEADLINE)
                finally:
                    resume_launch.set()
                self.assertEqual(first.result(timeout=2), Result.OK)
                self.assertEqual(request(path), Result.OK)
                self.assertEqual(len(launches), 2)

    def test_disconnect_before_request_does_not_launch_worker(self):
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(launch) as path:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.connect(str(path))
            self.assertEqual(request(path), Result.OK)
        self.assertEqual(len(launches), 1)

    def test_disconnect_stops_worker_keeps_slot_and_quarantines_until_recovery(self):
        spawned = threading.Event()
        worker = RetiringWorker()
        recovered = threading.Event()
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            if len(launches) == 1:
                spawned.set()
                return worker
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(
            launch, operation_timeout=3, recovery_probe=recovered.is_set
        ) as path:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.connect(str(path))
                client.send(encode_request("disconnect-1", CURRENT_USER, 3000))
                self.assertTrue(spawned.wait(timeout=1))
            self.assertTrue(worker.killed.wait(timeout=1))
            self.assertEqual(request(path), Result.BUSY)
            worker.reap.set()
            self.assertTrue(worker.reaped.wait(timeout=1))
            self.assertEqual(request(path), Result.UNAVAILABLE)
            self.assertEqual(len(launches), 1)
            recovered.set()
            self.assertEqual(request(path), Result.OK)
            self.assertEqual(len(launches), 2)

    def test_timeout_quarantines_reader_until_recovery_probe_succeeds(self):
        spawned = threading.Event()
        worker = RetiringWorker()
        recovered = threading.Event()
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            if not spawned.is_set():
                spawned.set()
                return worker
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(
            launch, operation_timeout=0.2, recovery_probe=recovered.is_set
        ) as path:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                first = executor.submit(request, path, 2)
                self.assertTrue(spawned.wait(timeout=1))
                self.assertEqual(request(path), Result.BUSY)
                self.assertEqual(first.result(timeout=2), Result.DEADLINE)
                self.assertTrue(worker.killed.wait(timeout=1))
                self.assertEqual(request(path), Result.BUSY)
                worker.reap.set()
                self.assertTrue(worker.reaped.wait(timeout=1))
                # Reader stays unavailable after reaping until recovery is confirmed.
                self.assertEqual(request(path), Result.UNAVAILABLE)
                self.assertEqual(len(launches), 1)
                recovered.set()
                self.assertEqual(request(path), Result.OK)
                self.assertEqual(len(launches), 2)

    def test_timeout_without_recovery_probe_fails_closed(self):
        spawned = threading.Event()
        worker = RetiringWorker()
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            spawned.set()
            return worker

        with running_supervisor(launch, operation_timeout=0.1) as path:
            self.assertEqual(request(path, timeout=2), Result.DEADLINE)
            self.assertTrue(worker.killed.wait(timeout=1))
            worker.reap.set()
            self.assertTrue(worker.reaped.wait(timeout=1))
            self.assertEqual(request(path, timeout=1), Result.UNAVAILABLE)
        self.assertEqual(len(launches), 1)

    def test_failing_recovery_probe_keeps_reader_quarantined(self):
        worker = RetiringWorker()
        should_raise = threading.Event()
        should_raise.set()
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            if len(launches) == 1:
                return worker
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        def probe():
            if should_raise.is_set():
                raise RuntimeError("backend still wedged")
            return True

        with running_supervisor(launch, operation_timeout=0.1, recovery_probe=probe) as path:
            self.assertEqual(request(path, timeout=2), Result.DEADLINE)
            self.assertTrue(worker.killed.wait(timeout=1))
            worker.reap.set()
            self.assertTrue(worker.reaped.wait(timeout=1))
            self.assertEqual(request(path, timeout=1), Result.UNAVAILABLE)
            should_raise.clear()
            self.assertEqual(request(path, timeout=1), Result.OK)
        self.assertEqual(len(launches), 2)

    def test_peercred_real_socket_self_auth_and_cross_account_denial(self):
        other_user = "alice" if CURRENT_USER != "alice" else "bob"
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(account)
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(launch) as path:
            self.assertEqual(request(path, account=CURRENT_USER), Result.OK)
            if os.getuid() != 0:
                self.assertEqual(request(path, account=other_user), Result.UNAUTHORIZED)
                self.assertEqual(launches, [CURRENT_USER])

    def test_peercred_policy_root_delegated_and_unprivileged(self):
        policy = AccessPolicy(
            delegated_callers={999: frozenset({"alice", "bob"}), 998: None},
            resolve_uid=lambda uid: {1000: "alice", 1001: "bob"}.get(uid),
        )
        self.assertTrue(authorize_caller(PeerCredentials(1, 0, 0), "anyone", policy))
        self.assertTrue(authorize_caller(PeerCredentials(2, 1000, 1000), "alice", policy))
        self.assertFalse(authorize_caller(PeerCredentials(2, 1000, 1000), "bob", policy))
        self.assertFalse(authorize_caller(PeerCredentials(3, 1002, 1002), "alice", policy))
        self.assertTrue(authorize_caller(PeerCredentials(4, 999, 999), "alice", policy))
        self.assertFalse(authorize_caller(PeerCredentials(4, 999, 999), "charlie", policy))
        self.assertTrue(authorize_caller(PeerCredentials(5, 998, 998), "charlie", policy))
        self.assertFalse(authorize_caller(PeerCredentials(6, 0, 0), "../root", policy))

    def test_supervisor_enforces_delegated_caller_and_rejects_before_worker(self):
        launches = []
        policy = AccessPolicy(
            delegated_callers={999: frozenset({"alice"})},
            resolve_uid=lambda uid: {1000: "alice"}.get(uid),
        )
        fake_peer = PeerCredentials(pid=4242, uid=999, gid=999)

        def launch(attempt_id, account, timeout):
            launches.append(account)
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        with running_supervisor(
            launch, policy=policy, get_peer_credentials=lambda _sock: fake_peer
        ) as path:
            self.assertEqual(request(path, account="bob"), Result.UNAUTHORIZED)
            self.assertEqual(request(path, account="alice"), Result.OK)
        self.assertEqual(launches, ["alice"])

    def test_malformed_and_oversized_requests_rejected_without_worker(self):
        launches = []

        def launch(attempt_id, account, timeout):
            launches.append(attempt_id)
            return launch_simulated_worker("ok", attempt_id, account, timeout)

        bad_frames = [
            b"not json",
            b"{}",
            b'{"attempt_id":"a","account":"../root","deadline_ms":100}',
            b'{"attempt_id":"a","account":"alice","deadline_ms":true}',
            b'{"attempt_id":"a","account":"alice","deadline_ms":100,"extra":1}',
            b"x" * (MAX_PACKET_BYTES + 1),
        ]
        with running_supervisor(launch) as path:
            for frame in bad_frames:
                with self.subTest(frame_len=len(frame)):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                        client.settimeout(1)
                        client.connect(str(path))
                        client.send(frame)
                        reply = client.recv(MAX_PACKET_BYTES + 1)
                        self.assertEqual(decode_reply(reply, "", ""), Result.SERVICE_ERROR)
        self.assertEqual(launches, [])

    def test_validation_helpers(self):
        self.assertTrue(valid_account_name("_user.1-a"))
        for bad in ("", ".hidden", "-opt", "../root", "two words", "a" * 33):
            self.assertFalse(valid_account_name(bad))
        with self.assertRaises(ValueError):
            decode_request(b'{"attempt_id":"","account":"alice","deadline_ms":10}')
        with self.assertRaises(ValueError):
            decode_reply(encode_reply("a", "alice", Result.OK), "b", "alice")


if __name__ == "__main__":
    unittest.main()
