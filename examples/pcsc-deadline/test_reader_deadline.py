import concurrent.futures
import socket
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

from reader_deadline import Result, launch_simulated_worker, request, serve


@contextmanager
def local_listener():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "reader.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(path))
            listener.listen(1)
            yield path, listener


@contextmanager
def running_supervisor(launch_worker, *, operation_timeout=1.0):
    with local_listener() as (path, listener):
        stop = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            service = executor.submit(serve, listener, launch_worker, stop, operation_timeout)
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
                with running_supervisor(lambda: launch_simulated_worker(scenario)) as path:
                    self.assertEqual(request(path, timeout=2), expected)

    def test_launch_failure(self):
        def fail_to_launch():
            raise FileNotFoundError

        with running_supervisor(fail_to_launch) as path:
            self.assertEqual(request(path), Result.SERVICE_ERROR)

    def test_delayed_worker_reaches_deadline(self):
        with running_supervisor(
            lambda: launch_simulated_worker("delayed"), operation_timeout=0.1
        ) as path:
            self.assertEqual(request(path), Result.DEADLINE)

    def test_client_can_time_out_without_a_supervisor_reply(self):
        with local_listener() as (path, _):
            self.assertEqual(request(path, timeout=0.05), Result.DEADLINE)

    def test_missing_supervisor(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(request(Path(directory) / "missing.sock"), Result.SERVICE_ERROR)

    def test_supervisor_disconnects_before_answering(self):
        with local_listener() as (path, listener):
            def disconnect():
                with listener.accept()[0]:
                    pass

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                accepting = executor.submit(disconnect)
                self.assertEqual(request(path), Result.SERVICE_ERROR)
                accepting.result(timeout=1)

    def test_expired_queued_connection_does_not_launch_worker(self):
        starting = threading.Event()
        resume_launch = threading.Event()
        launches = []

        def launch():
            launches.append(None)
            if len(launches) == 1:
                starting.set()
                if not resume_launch.wait(timeout=2):
                    raise TimeoutError
            return launch_simulated_worker("ok")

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

    def test_disconnect_stops_worker_and_keeps_its_slot(self):
        spawned = threading.Event()
        worker = RetiringWorker()

        def launch():
            spawned.set()
            return worker

        with running_supervisor(launch, operation_timeout=3) as path:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.connect(str(path))
                self.assertTrue(spawned.wait(timeout=1))
            self.assertTrue(worker.killed.wait(timeout=1))
            self.assertEqual(request(path), Result.BUSY)
            worker.reap.set()
            self.assertTrue(worker.reaped.wait(timeout=1))

    def test_worker_slot_remains_reserved_until_reaped(self):
        spawned = threading.Event()
        worker = RetiringWorker()

        def launch():
            if not spawned.is_set():
                spawned.set()
                return worker
            return launch_simulated_worker("ok")

        with running_supervisor(launch, operation_timeout=0.5) as path:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                first = executor.submit(request, path, 2)
                self.assertTrue(spawned.wait(timeout=1))
                self.assertEqual(request(path), Result.BUSY)
                self.assertEqual(first.result(timeout=2), Result.DEADLINE)
                self.assertTrue(worker.killed.wait(timeout=1))
                self.assertEqual(request(path), Result.BUSY)
                worker.reap.set()
                self.assertTrue(worker.reaped.wait(timeout=1))
                self.assertEqual(request(path), Result.OK)


if __name__ == "__main__":
    unittest.main()
