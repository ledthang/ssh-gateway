"""No network listeners or physical devices are used by these Linux tests."""
import errno
import json
import os
import pty
import select
import socket
import stat
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from serial.worker import BUFFER_SIZE, MAX_HELLO, Worker, load_port_config

ENROLLMENT = "d2753586-a40a-4995-9cb9-b11297759c64"
OTHER_ENROLLMENT = "8ef9d14a-d25b-41d3-adec-698c25627791"

def hello_for(port="example-port", enrollment=ENROLLMENT):
    return f"OPEN {port} {enrollment}\n".encode("ascii")


def read_exact(read, size):
    result = bytearray()
    while len(result) < size:
        chunk = read(size - len(result))
        if not chunk:
            raise EOFError("unexpected end of fixture stream")
        result.extend(chunk)
    return bytes(result)


class LocalBoundaries(unittest.TestCase):
    def test_port_config_matches_gateway_shape_and_wire_limit(self):
        maximum_port = "p" * 32
        valid = {"id": maximum_port, "label": "Example console", "enrollment": ENROLLMENT}
        self.assertEqual(load_port_config(json.dumps(valid)), (maximum_port, ENROLLMENT))
        self.assertEqual(len(hello_for(maximum_port)), MAX_HELLO)
        for entry in (
            {**valid, "enrollment": ENROLLMENT + "\n"},
            {**valid, "id": "p" * 33}, {**valid, "label": ""}, {**valid, "device": "/dev/null"}, {},
        ):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                load_port_config(json.dumps(entry))

    def test_unbound_or_different_enrollment_does_not_enter_tty_session(self):
        worker = Worker("/tmp/example-serial.sock", "/dev/null", "example-port", ENROLLMENT, "115200", 1)
        worker.flush_device = Mock()
        for record in (b"OPEN example-port\n", hello_for(enrollment=OTHER_ENROLLMENT)):
            peer = Mock()
            peer.recv.side_effect = [bytes([value]) for value in record]
            worker.handle(None, peer)
            peer.sendall.assert_called_once_with(b"INVALID\n")
        worker.flush_device.assert_not_called()

    def test_recv_timeout_returns_invalid_without_touching_device(self):
        worker = Worker("/tmp/example-serial.sock", "/dev/null", "example", ENROLLMENT, "115200", 1)
        peer = Mock()
        peer.recv.side_effect = [b"O", TimeoutError()]
        worker.flush_device = Mock()
        worker.handle(None, peer)
        peer.sendall.assert_called_once_with(b"INVALID\n")
        worker.flush_device.assert_not_called()

    def test_disconnect_during_hello_does_not_touch_device(self):
        worker = Worker("/tmp/example-serial.sock", "/dev/null", "example", ENROLLMENT, "115200", 1)
        peer = Mock()
        peer.recv.side_effect = ConnectionResetError()
        worker.flush_device = Mock()
        worker.handle(None, peer)
        peer.sendall.assert_not_called()
        worker.flush_device.assert_not_called()

    def test_private_directory_and_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            endpoint = parent / "console.sock"
            not_a_device = parent / "fixture.txt"
            not_a_device.touch()
            with self.assertRaises(ValueError):
                Worker(endpoint, not_a_device, "../other", ENROLLMENT, "115200", 1)
            worker = Worker(endpoint, not_a_device, "example", ENROLLMENT, "115200", 1)
            with self.assertRaisesRegex(ValueError, "no enrolled TTY"):
                worker.open_device()
            parent.chmod(0o770)
            with self.assertRaisesRegex(ValueError, "unsafe socket directory"):
                worker.run()

    def test_only_enrolled_pty_can_open_and_exclusive_is_released(self):
        master, slave = pty.openpty()
        try:
            worker = Worker("/tmp/example-serial.sock", os.ttyname(slave), "example", ENROLLMENT, "115200", 1)
            fd = worker.open_device()
            try:
                with self.assertRaises(OSError) as refused:
                    os.open(os.ttyname(slave), os.O_RDWR | os.O_NOCTTY)
                self.assertEqual(refused.exception.errno, errno.EBUSY)
            finally:
                worker.close_device(fd)
            worker.close_device(worker.open_device())
        finally:
            os.close(slave)
            os.close(master)

    def test_profile_mismatch_latches_offline(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        worker = Worker("/tmp/example-serial.sock", os.ttyname(slave), "example", ENROLLMENT, "115200", 1)
        self.addCleanup(worker.disable_device)
        worker.pin_device()
        fd = worker.device_fd
        self.assertIsNotNone(fd)
        self.assertTrue(worker.flush_device(fd))
        # Simulate a changed kernel profile, not a second open of the device.
        attrs = termios.tcgetattr(slave)
        attrs[4] = attrs[5] = termios.B9600
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        self.assertFalse(worker.flush_device(fd))
        self.assertIsNone(worker.device_fd)

    def test_one_pinned_pty_is_not_reopened_after_disconnect(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, slave)
        worker = Worker("/tmp/example-serial.sock", os.ttyname(slave), "example", ENROLLMENT, "115200", 1)
        self.addCleanup(worker.disable_device)
        try:
            worker.pin_device()
            fd = worker.device_fd
            self.assertIsNotNone(fd)
            self.assertTrue(worker.flush_device(fd))
            self.assertTrue(worker.flush_device(fd))
            self.assertEqual(worker.device_fd, fd)
        finally:
            os.close(master)
        self.assertFalse(worker.flush_device(fd))
        self.assertIsNone(worker.device_fd)
        with self.assertRaisesRegex(ValueError, "pinning already attempted"):
            worker.pin_device()


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.endpoint = Path(self.directory.name) / "console.sock"
        self.master, slave = pty.openpty()
        self.device = os.ttyname(slave)
        os.close(slave)
        self.addCleanup(self.close_master)

    def close_master(self):
        if self.master is not None:
            os.close(self.master)
            self.master = None

    def start(self, device=None, idle=2):
        worker = Worker(self.endpoint, device or self.device, "example-port", ENROLLMENT, "115200", idle)
        worker.open_device = Mock(wraps=worker.open_device)
        failures = []
        def run():
            try:
                worker.run()
            except Exception as error:
                failures.append(error)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        def shutdown():
            worker.stop()
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(self.endpoint.exists())
            self.assertEqual(failures, [])
        self.addCleanup(shutdown)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.connect(str(self.endpoint))
                return worker
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.01)
        self.fail(f"worker did not start: {failures}")

    def open(self, hello=hello_for()):
        peer = socket.socket(socket.AF_UNIX)
        self.addCleanup(peer.close)
        peer.settimeout(2)
        peer.connect(str(self.endpoint))
        peer.sendall(hello)
        return peer

    def read_tty(self, n):
        def read(size):
            self.assertTrue(select.select([self.master], [], [], 2)[0], "no PTY input")
            return os.read(self.master, size)
        return read_exact(read, n)

    def test_exact_port_binary_stream_and_exclusive_controller(self):
        worker = self.start()
        self.assertEqual(stat.S_IMODE(self.endpoint.stat().st_mode), 0o660)
        for wrong_hello in (hello_for("example-other"), hello_for(enrollment=OTHER_ENROLLMENT), b"OPEN example-port\n"):
            with self.open(wrong_hello) as wrong:
                self.assertEqual(wrong.recv(16), b"INVALID\n")
        with self.open() as first:
            self.assertEqual(read_exact(first.recv, 13), b"READY 115200\n")
            with self.open() as competitor:
                self.assertEqual(read_exact(competitor.recv, 5), b"BUSY\n")
            with self.open(hello_for(enrollment=OTHER_ENROLLMENT)) as wrong:
                self.assertEqual(read_exact(wrong.recv, 8), b"INVALID\n")
            payload = b"\x00\xff\x03\r\n"
            first.sendall(payload)
            self.assertEqual(self.read_tty(len(payload)), payload)
            os.write(self.master, payload)
            self.assertEqual(read_exact(first.recv, len(payload)), payload)
        with self.open() as next_peer:
            self.assertEqual(read_exact(next_peer.recv, 13), b"READY 115200\n")
            next_peer.sendall(b"new")
            self.assertEqual(self.read_tty(3), b"new")
        worker.open_device.assert_called_once()

    def test_idle_unplug_never_reopens_the_device(self):
        worker = self.start()
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 13), b"READY 115200\n")
        self.close_master()
        with self.open() as next_peer:
            self.assertEqual(read_exact(next_peer.recv, 8), b"OFFLINE\n")
        worker.open_device.assert_called_once()

    def test_output_does_not_keep_idle_session_alive(self):
        self.start(idle=0.4)
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 13), b"READY 115200\n")
            end = time.monotonic() + 1.5
            while time.monotonic() < end:
                try:
                    os.write(self.master, b".")
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                if not peer.recv(1):
                    break
                time.sleep(0.04)
            else:
                self.fail("device output renewed idle timeout")

    def test_unplug_closes_peer_and_latches_offline(self):
        self.start()
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 13), b"READY 115200\n")
            self.close_master()
            self.assertEqual(peer.recv(1), b"")
        with self.open() as next_peer:
            self.assertEqual(read_exact(next_peer.recv, 8), b"OFFLINE\n")

    def test_no_non_tty_path_or_symlink(self):
        alias = Path(self.directory.name) / "alias"
        alias.symlink_to(self.device)
        self.start(device=alias)
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 8), b"OFFLINE\n")

    def test_incomplete_handshake_has_absolute_deadline(self):
        self.start()
        with self.open(b"O") as incomplete:
            time.sleep(0.55)
            incomplete.sendall(b"P")
            self.assertEqual(read_exact(incomplete.recv, 8), b"INVALID\n")
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 13), b"READY 115200\n")

    def test_backpressure_preserves_large_stream(self):
        self.start()
        payload = bytes(range(256)) * (3 * BUFFER_SIZE // 256)
        with self.open() as peer:
            self.assertEqual(read_exact(peer.recv, 13), b"READY 115200\n")
            receipts = []
            def delayed_read():
                time.sleep(0.10)
                receipts.append(self.read_tty(len(payload)))
            reader = threading.Thread(target=delayed_read)
            reader.start()
            peer.sendall(payload)
            reader.join(3)
            self.assertEqual(receipts, [payload])


if __name__ == "__main__":
    unittest.main()
