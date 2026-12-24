"""Reproduction tests for HttpServer/Server shutdown races, blocking accept(), TLS stop(), and rate-limit bypass."""
import selectors
import socket
import threading
import time

import pytest

from wwaa.net.http_server import HttpServer, Limits
from wwaa.testing import make_certificate


class _Desk:
    def __init__(self):
        self.asked = []

    def handle(self, operation, body):
        self.asked.append((operation, body))
        return {"type": "wwap.manifest", "version": 1, "signatures": []}


def test_admit_does_not_start_worker_after_stop():
    """A connection accepted just before stop() must not spawn an untracked worker thread after stop()."""
    desk = _Desk()
    server = HttpServer(desk)
    entered_admit = threading.Event()
    release_admit = threading.Event()
    work_started = threading.Event()
    real_admit = server._admit
    real_work = server._work

    def paused_admit(connection, ip):
        entered_admit.set()
        release_admit.wait(5.0)
        real_admit(connection, ip)

    def tracked_work(connection, ip):
        work_started.set()
        time.sleep(0.15)  # Simulates TLS handshake or handler work outliving stop()
        real_work(connection, ip)

    server._admit = paused_admit
    server._work = tracked_work
    server.start()
    try:
        client = socket.create_connection(("127.0.0.1", server.port), timeout=5.0)
        assert entered_admit.wait(2.0)

        stopper = threading.Thread(target=lambda: server.stop(seconds=2.0), daemon=True)
        stopper.start()
        deadline = time.monotonic() + 2.0
        while not server._stopping.is_set() and time.monotonic() < deadline:
            time.sleep(0.005)
        assert server._stopping.is_set()

        # Now let _admit run; it must see _stopping and close the connection instead of starting a thread.
        release_admit.set()
        stopper.join(2.0)
        assert not stopper.is_alive()

        # Currently fails: _admit starts a new worker thread AFTER stop() snapshotted open_now,
        # so stop() returns while tracked_work is still running.
        assert not work_started.is_set() and len(server._open) == 0, (
            "Worker thread was spawned after stop() set _stopping and outlived stop()"
        )
        client.close()
    finally:
        release_admit.set()
        server.stop(seconds=1.0)


def test_blocking_accept_does_not_hang_stop_on_spurious_select_readiness(monkeypatch):
    """If select() reports the listener readable when no connection is queued (e.g. aborted handshake),
    accept() must not block forever and hang server.stop()."""
    desk = _Desk()
    server = HttpServer(desk)
    injected = threading.Event()
    real_select = selectors.DefaultSelector.select

    def spurious_once(self, timeout=None):
        if not injected.is_set() and server._listener in self.get_map():
            injected.set()
            # Return a ready event for the listening socket even though nobody connected
            key = self.get_key(server._listener)
            return [(key, selectors.EVENT_READ)]
        return real_select(self, timeout)

    monkeypatch.setattr(selectors.DefaultSelector, "select", spurious_once)
    server.start()
    try:
        assert injected.wait(2.0)
        time.sleep(0.05)  # Let _accept enter self._listener.accept()
        start = time.monotonic()
        server.stop(seconds=0.3)
        elapsed = time.monotonic() - start
        alive = server._thread.is_alive()
        assert not alive and elapsed < 0.25, (
            f"Server._accept hung in blocking accept() (alive={alive}, stop took {elapsed:.2f}s)"
        )
    finally:
        # Unblock _accept if it is still stuck in blocking accept() so the test exits cleanly
        if server._thread is not None and server._thread.is_alive():
            try:
                with socket.create_connection(("127.0.0.1", server.port), timeout=0.5):
                    pass
            except OSError:
                pass
            server._thread.join(1.0)


def test_stop_cuts_stalled_tls_handshake_promptly():
    """Server.stop() must cut idle connections stuck before TLS handshake completion."""
    pytest.importorskip("cryptography")
    cert = make_certificate()
    desk = _Desk()
    server = HttpServer(desk, tls=cert.server, limits=Limits(seconds=5.0)).start()
    try:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as stalled:
            time.sleep(0.05)  # Connection is now blocked inside wrap_socket()
            start = time.monotonic()
            server.stop(seconds=0.5)
            elapsed = time.monotonic() - start
            # Currently takes full 0.5s and leaves the TLS handshake thread open in server._open
            assert elapsed < 0.35 and len(server._open) == 0, (
                f"stop() failed to cut stalled TLS handshake (elapsed={elapsed:.2f}s, open={len(server._open)})"
            )
            _ = stalled
    finally:
        server.stop(seconds=0.5)


def test_malformed_requests_are_rate_limited():
    """Malformed HTTP requests must consume the per-IP per_minute rate limit."""
    desk = _Desk()
    with HttpServer(desk, limits=Limits(per_minute=2)) as server:
        statuses = []
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as sock:
                sock.sendall(b"not-http\r\n\r\n")
                raw = b""
                while piece := sock.recv(4096):
                    raw += piece
                statuses.append(int(raw.split(b" ", 2)[1]))
        assert statuses == [400, 400, 429], f"Expected [400, 400, 429], got {statuses}"


def test_malformed_requests_behind_proxy_count_for_no_one():
    """Behind a proxy, an unreadable request must not count against the proxy's peer address."""
    desk = _Desk()
    with HttpServer(desk, behind_proxy=True, limits=Limits(per_minute=2)) as server:
        statuses = []
        for _ in range(4):
            with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as sock:
                sock.sendall(b"not-http\r\n\r\n")
                raw = b""
                while piece := sock.recv(4096):
                    raw += piece
                statuses.append(int(raw.split(b" ", 2)[1]))
        assert statuses == [400, 400, 400, 400], f"Expected all 400 behind proxy, got {statuses}"
