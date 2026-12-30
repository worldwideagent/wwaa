"""Reproduction tests for upfront full-body timeout grant on HttpServer and FrameServer."""
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from wwaa import net as wire
from wwaa.net import Line
from wwaa.net.frame import FrameServer
from wwaa.net.http_server import SLOWEST, HttpServer, Limits
from wwaa.standard.encoding import MAX_MESSAGE_BYTES, canonical
from wwaa.testing import make_certificate


class _Desk:
    def __init__(self):
        self.asked = []

    def handle(self, operation, body):
        self.asked.append((operation, body))
        return {"records": [], "objects": [], "evidence": {"identity_records": [], "delegations": [], "revocations": []}}


def test_http_server_cuts_off_silent_body_within_limits_seconds():
    """Declaring a 4 MiB Content-Length without sending body bytes must not grant ~168s of idle time."""
    desk = _Desk()
    with HttpServer(desk, limits=Limits(seconds=0.15)) as server:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as sock:
            headers = (
                "POST /wwap/v1/records HTTP/1.1\r\n"
                "Host: desk.example\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 4194304\r\n\r\n"
            ).encode("ascii")
            sock.sendall(headers)
            sock.settimeout(1.0)
            start = time.monotonic()
            try:
                data = sock.recv(1024)
            except TimeoutError:
                pytest.fail(
                    f"Connection stayed open for {time.monotonic() - start:.2f}s "
                    "with 0 body bytes despite Limits(seconds=0.15)"
                )
            assert data == b""
            assert time.monotonic() - start < 1.0
    assert desk.asked == []


def test_frame_server_cuts_off_silent_body_within_limits_seconds():
    """Sending only a 12-byte WWAP header declaring 4 MiB must not grant ~168s of idle time."""
    pytest.importorskip("cryptography")
    cert = make_certificate()
    desk = _Desk()
    with FrameServer(desk, port=0, tls=cert.server, limits=Limits(seconds=0.15)) as server:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as raw:
            with cert.client.wrap_socket(raw, server_hostname="127.0.0.1") as sock:
                # 12-byte WWAP header for submit (code 38) with body size 4,194,304 and 0 body bytes sent
                sock.sendall(struct.pack(">4sBBHI", b"WWAP", 0x53, 38, 0, 4_194_304))
                sock.settimeout(1.0)
                start = time.monotonic()
                try:
                    data = sock.recv(1024)
                except TimeoutError:
                    pytest.fail(
                        f"FrameServer kept connection open for {time.monotonic() - start:.2f}s "
                        "with 0 body bytes despite Limits(seconds=0.15)"
                    )
                assert data == b""
                assert time.monotonic() - start < 1.0
    assert desk.asked == []


def test_slow_honest_peer_at_25000_bps_finishes_largest_body(monkeypatch):
    """A slow but honest peer sending 25,000 B/s gets through with a body of the largest size."""
    now = [0.0]
    monkeypatch.setattr(wire, "time", SimpleNamespace(monotonic=lambda: now[0]))

    # Build a valid submit JSON body of the exact largest size (MAX_MESSAGE_BYTES = 4,194,304).
    base = {
        "record": {"type": "wwap.example", "version": 1, "signatures": [], "pad": ""},
        "with": [],
        "objects": [],
        "evidence": {"identity_records": [], "delegations": [], "revocations": []},
    }
    base_len = len(canonical(base))
    base["record"]["pad"] = "a" * (MAX_MESSAGE_BYTES - base_len)
    body = canonical(base)
    assert len(body) == MAX_MESSAGE_BYTES

    head = (
        f"POST /wwap/v1/records HTTP/1.1\r\n"
        f"Host: desk.example\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")

    # Deliver the 4 MiB body in 25,000-byte chunks spaced 1.0 second apart (exactly SLOWEST).
    pieces = [head] + [body[i:i + SLOWEST] for i in range(0, len(body), SLOWEST)]
    timeouts = []

    class _SlowPlug:
        def __init__(self, items):
            self._items = list(items)

        def settimeout(self, seconds):
            assert seconds > 0
            timeouts.append(seconds)

        def recv(self, size):
            if len(self._items) < len(pieces):
                now[0] += 1.0
            return self._items.pop(0) if self._items else b""

        def send(self, data):
            return len(data)

        def close(self):
            pass

    desk = _Desk()
    with HttpServer(desk, limits=Limits(seconds=15.0)) as server:
        line = Line(_SlowPlug(pieces), 15.0)
        method, path, headers = (
            "POST",
            "/wwap/v1/records",
            {"host": ["desk.example"], "content-type": ["application/json"], "content-length": [str(len(body))]},
        )
        # Consume the header piece first, then read the 4 MiB body through HttpServer._read_message.
        assert line.read(len(head)) == head
        operation, parsed = server._read_message(line, method, path, headers)
        assert operation == "submit" and len(parsed["record"]["pad"]) == MAX_MESSAGE_BYTES - base_len
        assert max(timeouts) <= 15.0
        assert line._end <= 15.0 + MAX_MESSAGE_BYTES / SLOWEST + 1e-6


def test_http_server_cuts_off_mid_body_silence_after_fast_burst():
    """Even after sending fast body bytes, going silent for limits.seconds ends the connection."""
    desk = _Desk()
    with HttpServer(desk, limits=Limits(seconds=0.15)) as server:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as sock:
            headers = (
                "POST /wwap/v1/records HTTP/1.1\r\n"
                "Host: desk.example\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 4194304\r\n\r\n"
            ).encode("ascii")
            # Send headers + 250 KB immediately (which banks +10s of total budget), then go silent.
            sock.sendall(headers + b"x" * 250_000)
            sock.settimeout(1.0)
            start = time.monotonic()
            data = sock.recv(1024)
            assert data == b""
            assert time.monotonic() - start < 0.8
    assert desk.asked == []
