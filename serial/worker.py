"""Local Linux serial transport. No HTTP, shell subprocesses or browser auth."""
import fcntl
import json
import os
import re
import select
import signal
import socket
import stat
import termios
import time
from pathlib import Path

BUFFER_SIZE = 16 * 1024
PORT = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
ENROLLMENT = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
# OPEN, separators, maximum port ID, UUIDv4 and terminating LF.
MAX_HELLO = len(b"OPEN ") + 32 + 1 + 36 + 1
HELLO_TIMEOUT = 1.0
BAUDS = {str(n): getattr(termios, f"B{n}") for n in (9600, 19200, 38400, 57600, 115200)}
CLOSED = select.POLLHUP | select.POLLERR | select.POLLNVAL
PEER_EOF = select.POLLRDHUP


def load_port_config(raw):
    if not isinstance(raw, str) or len(raw) > 1024:
        raise ValueError("invalid port configuration")
    entry = json.loads(raw)
    if (not isinstance(entry, dict) or set(entry) != {"id", "label", "enrollment"}
            or not isinstance(entry["id"], str) or not PORT.fullmatch(entry["id"])
            or not isinstance(entry["enrollment"], str) or not ENROLLMENT.fullmatch(entry["enrollment"])
            or not isinstance(entry["label"], str) or not re.fullmatch(r"[ -~]{1,64}", entry["label"])
            or not entry["label"].strip()):
        raise ValueError("invalid port configuration")
    return entry["id"], entry["enrollment"]


def device_identity(info):
    if not stat.S_ISCHR(info.st_mode):
        raise ValueError("expected a character device")
    return (info.st_dev, info.st_ino, info.st_rdev)


def receive_hello(peer):
    deadline = time.monotonic() + HELLO_TIMEOUT
    line = bytearray()
    while len(line) < MAX_HELLO:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        peer.settimeout(remaining)
        try:
            char = peer.recv(1)
        except TimeoutError:
            # The same deadline can expire inside recv(), not just before it.
            return None
        if not char:
            break
        line.extend(char)
        if char == b"\n":
            return bytes(line)
    return None


def reply(peer, status):
    peer.settimeout(HELLO_TIMEOUT)
    try:
        peer.sendall(status + b"\n")
        return True
    except OSError:
        return False


class Worker:
    def __init__(self, socket_path, device, port, enrollment, baud, idle_seconds):
        if not PORT.fullmatch(port) or not ENROLLMENT.fullmatch(enrollment):
            raise ValueError("invalid configured port or enrollment")
        self.socket_path = Path(socket_path)
        self.device = Path(device)
        if not self.socket_path.is_absolute() or not self.device.is_absolute():
            raise ValueError("paths must be absolute")
        self.hello = f"OPEN {port} {enrollment}\n".encode("ascii")
        self.baud = BAUDS[baud]
        self.ready_line = f"READY {baud}".encode("ascii")
        if not 0 < idle_seconds <= 3600:
            raise ValueError("invalid idle timeout")
        self.idle_seconds = idle_seconds
        self.stopping = False
        self.device_fd = None
        self.pinning_attempted = False
        try:
            self.enrolled_device = device_identity(self.device.lstat())
        except (OSError, ValueError):
            self.enrolled_device = None

    def stop(self, *_args):
        self.stopping = True

    def run(self):
        parent = self.socket_path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_gid != os.getegid()
                or stat.S_IMODE(parent.st_mode) not in (0o700, 0o750)):
            raise ValueError("unsafe socket directory")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            mask = os.umask(0o077)
            try:
                # Never unlink a pre-existing path or take over another worker.
                listener.bind(str(self.socket_path))
            finally:
                os.umask(mask)
            endpoint = self.socket_path.lstat()
            try:
                self.socket_path.chmod(0o660)
                listener.listen(4)
                listener.setblocking(False)
                poller = select.poll()
                poller.register(listener, select.POLLIN)
                # Pin one open kernel TTY, not just the mapped major/minor.
                # A later open could address a replacement using the same node.
                self.pin_device()
                pinned = self.device_fd
                if pinned is not None:
                    poller.register(pinned, 0)
                while not self.stopping:
                    events = dict(poller.poll(250))
                    if self.device_fd is not None and events.get(self.device_fd, 0) & CLOSED:
                        poller.unregister(self.device_fd)
                        self.disable_device()
                        pinned = None
                    if events.get(listener.fileno(), 0) & select.POLLIN:
                        try:
                            peer, _ = listener.accept()
                        except BlockingIOError:
                            continue
                        with peer:
                            self.handle(listener, peer)
                        # handle() can close the pinned descriptor. Remove stale poll entries
                        # before another accept can reuse its descriptor number.
                        if pinned is not None and self.device_fd is None:
                            poller.unregister(pinned)
                            pinned = None
            finally:
                self.disable_device()
                try:
                    current = self.socket_path.lstat()
                    if (current.st_dev, current.st_ino) == (endpoint.st_dev, endpoint.st_ino):
                        self.socket_path.unlink()
                except FileNotFoundError:
                    pass

    def pin_device(self):
        if self.pinning_attempted:
            raise ValueError("TTY pinning already attempted")
        self.pinning_attempted = True
        try:
            self.device_fd = self.open_device()
        except (OSError, ValueError, termios.error):
            # Serve explicit OFFLINE without retrying or replacing the adapter.
            self.enrolled_device = None

    def disable_device(self):
        fd, self.device_fd = self.device_fd, None
        self.enrolled_device = None
        if fd is not None:
            self.close_device(fd)

    def flush_device(self, fd):
        if fd is None or self.device_fd != fd:
            return False
        try:
            if device_identity(self.device.lstat()) != self.enrolled_device:
                raise ValueError("device mapping changed")
            health = select.poll()
            health.register(fd, 0)
            if health.poll(0):
                raise OSError("device disconnected")
            # Do not give the next peer any queued bytes from the old peer or idle port.
            termios.tcflush(fd, termios.TCIOFLUSH)
            attrs = termios.tcgetattr(fd)
            framing = termios.CSIZE | termios.PARENB | termios.CSTOPB | getattr(termios, "CRTSCTS", 0)
            if (attrs[4] != self.baud or attrs[5] != self.baud
                    or (attrs[2] & framing) != termios.CS8
                    or attrs[0] & (termios.IXON | termios.IXOFF | termios.IXANY)):
                raise ValueError("TTY profile changed or not accepted")
            return True
        except (OSError, ValueError, termios.error):
            self.disable_device()
            return False

    def open_device(self):
        if self.enrolled_device is None:
            raise ValueError("no enrolled TTY")
        # Check before and after open. Never follow links or open a new mapping.
        if device_identity(self.device.lstat()) != self.enrolled_device:
            raise ValueError("device mapping changed")
        fd = os.open(self.device, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
        exclusive = False
        try:
            if device_identity(os.fstat(fd)) != self.enrolled_device or not os.isatty(fd):
                raise ValueError("not the enrolled TTY")
            fcntl.ioctl(fd, termios.TIOCEXCL)
            exclusive = True
            attrs = termios.tcgetattr(fd)
            attrs[0] = attrs[1] = attrs[3] = 0
            attrs[2] = termios.CLOCAL | termios.CREAD | termios.CS8
            attrs[4] = attrs[5] = self.baud
            attrs[6][termios.VMIN], attrs[6][termios.VTIME] = 1, 0
            termios.tcsetattr(fd, termios.TCSAFLUSH, attrs)
            return fd
        except (OSError, ValueError, termios.error):
            if exclusive:
                self.close_device(fd)
            else:
                os.close(fd)
            raise

    @staticmethod
    def close_device(fd):
        try:
            for operation in (
                lambda: termios.tcflush(fd, termios.TCIOFLUSH),
                lambda: fcntl.ioctl(fd, termios.TIOCNXCL),
            ):
                try:
                    operation()
                except (OSError, termios.error):
                    pass
        finally:
            os.close(fd)

    def handle(self, listener, peer):
        try:
            hello = receive_hello(peer)
        except OSError:
            return
        if hello != self.hello or self.stopping:
            reply(peer, b"INVALID")
            return
        fd = self.device_fd
        if not self.flush_device(fd):
            reply(peer, b"OFFLINE")
            return
        try:
            if reply(peer, self.ready_line):
                peer.setblocking(False)
                self.bridge(listener, peer, fd)
        finally:
            self.flush_device(fd)

    def bridge(self, listener, peer, fd):
        waiting = {}
        try:
            self.transfer(listener, peer, fd, waiting)
        finally:
            for other, _, _ in waiting.values():
                other.close()

    def transfer(self, listener, peer, fd, waiting):
        poller = select.poll()
        to_tty, to_peer = bytearray(), bytearray()
        deadline = time.monotonic() + self.idle_seconds
        while not self.stopping:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                return
            for other_fd, (other, _, expires) in list(waiting.items()):
                if now >= expires:
                    poller.unregister(other_fd)
                    other.close()
                    del waiting[other_fd]
            poller.register(listener, select.POLLIN if len(waiting) < 4 else 0)
            poller.register(peer, PEER_EOF | (select.POLLIN if len(to_tty) < BUFFER_SIZE else 0)
                            | (select.POLLOUT if to_peer else 0))
            poller.register(fd, (select.POLLIN if len(to_peer) < BUFFER_SIZE else 0)
                            | (select.POLLOUT if to_tty else 0))
            events = dict(poller.poll(max(1, min(250, int(remaining * 1000)))))
            p_events, d_events = events.get(peer.fileno(), 0), events.get(fd, 0)
            if d_events & CLOSED:
                self.disable_device()
                return
            if p_events & (CLOSED | PEER_EOF) or self.stopping or time.monotonic() >= deadline:
                return
            for other_fd, (other, hello, _) in list(waiting.items()):
                other_events = events.get(other_fd, 0)
                if not other_events:
                    continue
                try:
                    chunk = other.recv(MAX_HELLO - len(hello))
                    hello.extend(chunk)
                    if chunk and b"\n" not in hello and len(hello) < MAX_HELLO:
                        continue
                    other.send(b"BUSY\n" if hello == self.hello else b"INVALID\n")
                except BlockingIOError:
                    continue
                except OSError:
                    pass
                poller.unregister(other_fd)
                other.close()
                del waiting[other_fd]
            if events.get(listener.fileno(), 0) & select.POLLIN:
                try:
                    other, _ = listener.accept()
                except BlockingIOError:
                    pass
                else:
                    other.setblocking(False)
                    waiting[other.fileno()] = (other, bytearray(), time.monotonic() + HELLO_TIMEOUT)
                    poller.register(other, select.POLLIN)
            try:
                if p_events & select.POLLIN:
                    chunk = peer.recv(BUFFER_SIZE - len(to_tty))
                    if not chunk:
                        return
                    to_tty.extend(chunk)
                    deadline = time.monotonic() + self.idle_seconds
                if p_events & select.POLLOUT:
                    del to_peer[:peer.send(to_peer)]
            except BlockingIOError:
                pass
            except OSError:
                return
            try:
                if d_events & select.POLLIN:
                    chunk = os.read(fd, BUFFER_SIZE - len(to_peer))
                    if not chunk:
                        self.disable_device()
                        return
                    to_peer.extend(chunk)
                if d_events & select.POLLOUT:
                    del to_tty[:os.write(fd, to_tty)]
            except BlockingIOError:
                pass
            except OSError:
                self.disable_device()
                return


def main():
    try:
        if os.geteuid() == 0:
            raise ValueError("must not run as root")
        port, enrollment = load_port_config(os.environ["SERIAL_PORT_JSON"])
        worker = Worker(
            os.environ["SERIAL_SOCKET"], "/dev/gateway-console", port, enrollment,
            os.environ.get("SERIAL_BAUD", "115200"), int(os.environ.get("SERIAL_IDLE_SECONDS", "300")),
        )
        signal.signal(signal.SIGTERM, worker.stop)
        signal.signal(signal.SIGINT, worker.stop)
        worker.run()
    except (OSError, KeyError, ValueError, termios.error):
        raise SystemExit("Serial worker startup failed: check identity, configuration and socket directory.") from None


if __name__ == "__main__":
    main()
