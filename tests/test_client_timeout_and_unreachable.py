"""Reproduction tests for Internet._open() timeout doubling and false NoReply."""
import socket
import threading
import time

import pytest

from wwaa.errors import Unreachable
from wwaa.net import Internet
from wwaa.testing import make_certificate

EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}
RECORD = {"type": "wwap.example", "version": 1, "signatures": []}
SUBMIT = {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE}


def test_tls_handshake_respects_total_timeout(monkeypatch):
    """TCP connect + TLS handshake together must not exceed the caller's timeout."""
    pytest.importorskip("cryptography")
    cert = make_certificate()
    stop = threading.Event()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]

        def stall_tls():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2.0)
                try:
                    conn.recv(4096)  # Read ClientHello, then stall
                except OSError:
                    pass
                stop.wait(2.0)

        thread = threading.Thread(target=stall_tls, daemon=True)
        thread.start()

        real_connect = socket.create_connection

        def slow_connect(address, timeout=None):
            conn = real_connect(address, timeout=timeout)
            time.sleep(0.18)  # Consumes 90% of the 0.20s budget during TCP connect
            return conn

        monkeypatch.setattr(socket, "create_connection", slow_connect)
        start = time.monotonic()
        try:
            with pytest.raises(Unreachable):
                Internet(tls=cert.client, private=True).send(
                    f"https://127.0.0.1:{port}", "submit", SUBMIT, timeout=0.20
                )
            elapsed = time.monotonic() - start
            # Currently ~0.38s because wrap_socket gets a fresh 0.20s timeout instead of ~0.02s.
            assert elapsed < 0.28, f"Total connect+TLS took {elapsed:.3f}s for timeout=0.20s"
        finally:
            stop.set()
            thread.join(2.0)


def test_deadline_expiry_during_connect_raises_unreachable_not_noreply(monkeypatch):
    """If timeout expires before any request byte is written, send() must raise Unreachable, not NoReply."""
    received = []
    done = threading.Event()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]

        def accept_one():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(1.0)
                try:
                    data = conn.recv(4096)
                    if data:
                        received.append(data)
                except OSError:
                    pass
            done.set()

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()

        real_connect = socket.create_connection

        def connect_at_deadline(address, timeout=None):
            conn = real_connect(address, timeout=timeout)
            time.sleep(0.12)  # Exceeds timeout=0.08s right as connect finishes
            return conn

        monkeypatch.setattr(socket, "create_connection", connect_at_deadline)
        try:
            # Currently raises NoReply because _open() returns an already-expired Line
            # and carry() hits TimeoutError before sending any bytes.
            with pytest.raises(Unreachable):
                Internet().send(f"http://127.0.0.1:{port}", "submit", SUBMIT, timeout=0.08)
        finally:
            done.wait(2.0)
            thread.join(2.0)
        assert received == []
