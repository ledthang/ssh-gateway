"""Synthetic PTY for the cross-language Node/worker integration test."""
import errno
import os
import pty
import select
import socket
import sys
import threading
import time

from serial.worker import Worker


def main(endpoint):
    master, slave = pty.openpty()
    worker = Worker(endpoint, os.ttyname(slave), "example-port", "d2753586-a40a-4995-9cb9-b11297759c64", "115200", 5)
    os.close(slave)
    thread = threading.Thread(target=worker.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.connect(endpoint)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.01)
        else:
            raise RuntimeError("fixture worker unavailable")
        print("READY", flush=True)
        while thread.is_alive():
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                chunk = os.read(master, 1024)
                if chunk:
                    os.write(master, chunk)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                time.sleep(0.02)
    finally:
        worker.stop()
        thread.join(2)
        os.close(master)


if __name__ == "__main__":
    main(sys.argv[1])
