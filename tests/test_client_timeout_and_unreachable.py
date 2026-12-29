"""The connection and TLS handshake share one deadline. No request has left yet."""
import socket
import ssl
from types import SimpleNamespace

import pytest

from wwaa import net
from wwaa.errors import Unreachable
from wwaa.net import Internet

EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}
RECORD = {"type": "wwap.example", "version": 1, "signatures": []}
SUBMIT = {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE}


def connecting(monkeypatch, port, elapsed):
    """Advance only the transport's clock and keep a real loopback TCP connection."""
    now = 0.0
    connect = socket.create_connection

    def slow_connect(address, timeout):
        nonlocal now
        assert address == ("127.0.0.1", port)
        assert timeout == pytest.approx(0.20)
        connection = connect(address, timeout=timeout)
        now += elapsed
        return connection

    monkeypatch.setattr(net, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(socket, "create_connection", slow_connect)


def test_tls_handshake_respects_total_timeout(monkeypatch):
    """Measure the budget at the handshake, independently of when the OS wakes the test."""
    tls = ssl.create_default_context()
    wrap = tls.wrap_socket
    budgets = []

    def handshake(connection, **options):
        budgets.append(connection.gettimeout())
        # Nobody answers the ClientHello. The real TLS handshake times out.
        return wrap(connection, **options)

    monkeypatch.setattr(tls, "wrap_socket", handshake)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        connecting(monkeypatch, port, elapsed=0.18)
        with pytest.raises(Unreachable):
            Internet(tls=tls, private=True).send(f"https://127.0.0.1:{port}", "submit", SUBMIT, timeout=0.20)
        assert budgets == pytest.approx([0.02])


@pytest.mark.parametrize("elapsed", [0.20, 0.21])
def test_deadline_expiry_during_connect_raises_unreachable_not_noreply(monkeypatch, elapsed):
    """At or after the deadline, the peer receives no request bytes."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        connecting(monkeypatch, port, elapsed)
        with pytest.raises(Unreachable):
            Internet().send(f"http://127.0.0.1:{port}", "submit", SUBMIT, timeout=0.20)
        listener.settimeout(2)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(2)
            assert connection.recv(1) == b""
