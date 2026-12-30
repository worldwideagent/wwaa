"""Reproduction tests for WebSocket deadline extension and body_bytes limit bypasses."""
import base64
import hashlib
import socket
import struct
from enum import IntEnum
from types import SimpleNamespace

import pytest

from wwaa import net as wire
from wwaa.net import Line
from wwaa.net import frame as framing
from wwaa.net.http_server import HttpServer, Limits


class _Desk:
    def __init__(self):
        self.asked = []

    def handle(self, operation, body):
        self.asked.append((operation, body))
        return {"records": [], "objects": [], "evidence": {"identity_records": [], "delegations": [], "revocations": []}}


class _SlowPlug:
    """Fake socket that advances a fake monotonic clock by 1 second per recv."""

    def __init__(self, pieces, now):
        self._pieces = list(pieces)
        self._now = now

    def settimeout(self, seconds):
        assert seconds > 0

    def send(self, data):
        return len(data)

    def recv(self, size):
        self._now[0] += 1.0
        return self._pieces.pop(0) if self._pieces else b""

    def close(self):
        pass


def test_websocket_pong_frames_cannot_extend_deadline_indefinitely(monkeypatch):
    """Unsolicited PONG frames must not extend receive() beyond Limits.seconds."""
    ws_frames = pytest.importorskip("websockets.frames")
    ws_proto = pytest.importorskip("websockets.protocol")

    now = [0.0]
    monkeypatch.setattr(wire, "time", SimpleNamespace(monotonic=lambda: now[0]))

    # 1,200,000 bytes of unsolicited 125-byte PONG frames (~9,160 frames), 0 bytes of WWAP message.
    one_pong = ws_frames.Frame(ws_frames.Opcode.PONG, b"x" * 125).serialize(mask=True)
    stream = one_pong * 9_200
    chunk = 30_000  # 30 KB/s > SLOWEST (25 KB/s), so each recv extends deadline by +1.2s
    pieces = [stream[i:i + chunk] for i in range(0, len(stream), chunk)]

    line = Line(_SlowPlug(pieces, now), 15.0)
    messages = framing._Messages(line, ws_proto.Protocol(ws_proto.Side.SERVER), 25_000)

    # Should stop well before 20s (rejected on >100 PONG frames or timed out at 15s).
    with pytest.raises((TimeoutError, EOFError)):
        messages.receive()
    assert now[0] <= 20.0


def test_websocket_respects_configured_body_bytes_limit():
    """serve_websocket must enforce server.limits.body_bytes before buffering up to 4 MiB."""
    ws_frames = pytest.importorskip("websockets.frames")
    desk = _Desk()

    with HttpServer(desk, limits=Limits(body_bytes=1024, seconds=2.0)) as server:
        with socket.create_connection(("127.0.0.1", server.port), timeout=5.0) as sock:
            key = base64.b64encode(b"0123456789abcdef").decode("ascii")
            upgrade = (
                f"GET /_wwap HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Protocol: wwap.v5.3\r\n\r\n"
            ).encode("ascii")
            sock.sendall(upgrade)
            response = sock.recv(4096)
            expected_accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            assert b"101 " in response and expected_accept.encode("ascii") in response

            # First fragment already exceeds server.limits.body_bytes (1024) + 12-byte header,
            # and declares a 200,000-byte WWAP body with fin=False.
            wwap_head = struct.pack(">4sBBHI", b"WWAP", 0x53, 38, 0, 200_000)
            fragment = ws_frames.Frame(ws_frames.Opcode.BINARY, wwap_head + b"a" * 2048, fin=False)
            sock.sendall(fragment.serialize(mask=True))

            # Server must reject/close promptly rather than buffering more fragments up to 4 MiB.
            sock.settimeout(0.5)
            try:
                reply = sock.recv(4096)
            except TimeoutError:
                pytest.fail("Server buffered > limits.body_bytes and kept waiting for more fragments")
            assert reply == b"" or b"TOO_LARGE" in reply or (len(reply) >= 2 and (reply[0] & 0x0F) == 8)
    assert desk.asked == []


class _FakeOpcode(IntEnum):
    CONT = 0
    TEXT = 1
    BINARY = 2
    CLOSE = 8
    PING = 9
    PONG = 10


class _FakeState(IntEnum):
    CONNECTING = 0
    OPEN = 1
    CLOSING = 2
    CLOSED = 3


def _ws_frame(opcode: int, payload: bytes, *, fin: bool = True, masked: bool = True) -> bytes:
    """Build one RFC 6455 wire frame for unit tests when `websockets` is absent."""
    b0 = (0x80 if fin else 0) | opcode
    size = len(payload)
    mask_bit = 0x80 if masked else 0
    if size < 126:
        head = bytes([b0, mask_bit | size])
    elif size < 65536:
        head = struct.pack("!BBH", b0, mask_bit | 126, size)
    else:
        head = struct.pack("!BBQ", b0, mask_bit | 127, size)
    if not masked:
        return head + payload
    key = b"\x01\x02\x03\x04"
    masked_payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
    return head + key + masked_payload


class _FakeProtocol:
    """Minimal sans-I/O WebSocket protocol stub matching the subset used by `_Messages`."""

    def __init__(self, max_size: int = 1_048_576):
        self.max_size = max_size
        self.state = _FakeState.OPEN
        self._buf = bytearray()
        self._events = []
        self._out = []
        self.failed = None

    def receive_data(self, data: bytes) -> None:
        self._buf += data
        while len(self._buf) >= 2:
            b0, b1 = self._buf[0], self._buf[1]
            opcode = _FakeOpcode(b0 & 0x0F)
            fin = bool(b0 & 0x80)
            masked = bool(b1 & 0x80)
            size = b1 & 0x7F
            pos = 2
            if size == 126:
                if len(self._buf) < 4:
                    return
                size = int.from_bytes(self._buf[2:4], "big")
                pos = 4
            elif size == 127:
                if len(self._buf) < 10:
                    return
                size = int.from_bytes(self._buf[2:10], "big")
                pos = 10
            if masked:
                if len(self._buf) < pos + 4:
                    return
                key = bytes(self._buf[pos:pos + 4])
                pos += 4
            if len(self._buf) < pos + size:
                return
            raw = bytes(self._buf[pos:pos + size])
            del self._buf[:pos + size]
            if masked:
                raw = bytes(b ^ key[i & 3] for i, b in enumerate(raw))
            self._events.append(SimpleNamespace(opcode=opcode, data=raw, fin=fin))
            if opcode is _FakeOpcode.CLOSE:
                self.state = _FakeState.CLOSED

    def receive_eof(self) -> None:
        self.state = _FakeState.CLOSED

    def events_received(self):
        events, self._events = self._events, []
        return events

    def data_to_send(self):
        out, self._out = self._out, []
        return out

    def fail(self, code: int, reason: str = "") -> None:
        self.failed = (code, reason)
        self.state = _FakeState.CLOSED
        self._out.append(_ws_frame(_FakeOpcode.CLOSE, struct.pack("!H", code), masked=False))


def _patch_ws_enums(monkeypatch):
    monkeypatch.setattr(framing, "Opcode", _FakeOpcode, raising=False)
    monkeypatch.setattr(framing, "State", _FakeState, raising=False)


def test_websocket_control_and_empty_frames_never_add_time_and_cap_at_100(monkeypatch):
    """Control and empty continuation frames add zero time and at most 100 are allowed per message."""
    _patch_ws_enums(monkeypatch)
    now = [0.0]
    monkeypatch.setattr(wire, "time", SimpleNamespace(monotonic=lambda: now[0]))

    # 1. 20 PONG frames (<= 100) spaced 1s apart must never extend the 15s deadline.
    one_pong = _ws_frame(_FakeOpcode.PONG, b"x" * 125)
    line = Line(_SlowPlug([one_pong] * 20, now), 15.0)
    messages = framing._Messages(line, _FakeProtocol(), 25_000)
    with pytest.raises(TimeoutError):
        messages.receive()
    assert now[0] == 15.0 and line._end == 15.0

    # 2. 100 extra frames (50 PONG + 50 empty CONT) in one message still pass without adding time.
    now[0] = 0.0
    stream = (
        _ws_frame(_FakeOpcode.BINARY, b"hi", fin=False)
        + _ws_frame(_FakeOpcode.PONG, b"p") * 50
        + _ws_frame(_FakeOpcode.CONT, b"", fin=False) * 50
        + _ws_frame(_FakeOpcode.CONT, b"!", fin=True)
    )
    line = Line(_SlowPlug([stream], now), 15.0)
    messages = framing._Messages(line, _FakeProtocol(), 25_000)
    assert messages.receive() == b"hi!"
    assert line._end == pytest.approx(15.0 + 3 / 25_000)

    # 3. 101 PONG frames or 101 empty CONT frames in one message are refused immediately.
    for extra_stream in (
        _ws_frame(_FakeOpcode.PONG, b"x" * 10) * 101,
        _ws_frame(_FakeOpcode.BINARY, b"a", fin=False) + _ws_frame(_FakeOpcode.CONT, b"", fin=False) * 101,
    ):
        now[0] = 0.0
        proto = _FakeProtocol()
        line = Line(_SlowPlug([extra_stream], now), 15.0)
        messages = framing._Messages(line, proto, 25_000)
        with pytest.raises(EOFError):
            messages.receive()
        assert proto.failed is not None and proto.failed[0] == 1008


def test_websocket_per_piece_wait_and_slow_largest_body(monkeypatch):
    """Per-piece wait stays <= limits.seconds; an honest 25,000 B/s peer finishes a 4 MiB body."""
    _patch_ws_enums(monkeypatch)
    now = [0.0]
    monkeypatch.setattr(wire, "time", SimpleNamespace(monotonic=lambda: now[0]))

    # 1. Even after a fast 500 KB fragment extends _end, socket settimeout stays <= limits.seconds (15s).
    timeouts = []

    class _TrackingPlug(_SlowPlug):
        def settimeout(self, seconds):
            timeouts.append(seconds)
            super().settimeout(seconds)

    frag1 = _ws_frame(_FakeOpcode.BINARY, b"a" * 500_000, fin=False)
    frag2 = _ws_frame(_FakeOpcode.CONT, b"b" * 10, fin=True)
    line = Line(_TrackingPlug([frag1, frag2], now), 15.0)
    line.allow(15.0, most=4_194_304 / 25_000)
    messages = framing._Messages(line, _FakeProtocol(max_size=4_194_316), 25_000)
    assert len(messages.receive()) == 500_010
    assert max(timeouts) <= 15.0

    # 2. Slow but honest peer at 25,000 bytes/sec with the largest body (4,194,304 + 12 header).
    now[0] = 0.0
    total_payload = 4_194_304 + 12
    raw = _ws_frame(_FakeOpcode.BINARY, b"x" * total_payload, fin=True, masked=False)
    pieces = [raw[i:i + 25_000] for i in range(0, len(raw), 25_000)]
    line = Line(_SlowPlug(pieces, now), 15.0)
    line.allow(15.0, most=4_194_304 / 25_000)
    messages = framing._Messages(line, _FakeProtocol(max_size=total_payload), 25_000)
    got = messages.receive()
    assert len(got) == total_payload
    assert line._end <= 15.0 + 4_194_304 / 25_000


def test_serve_websocket_enforces_configured_body_bytes_limit_stubbed(monkeypatch):
    """serve_websocket passes limits.body_bytes to ServerProtocol and stops oversized fragments early."""
    _patch_ws_enums(monkeypatch)
    seen_max_sizes = []
    sent_frames = []

    class _FakeServerProtocol(_FakeProtocol):
        def __init__(self, *, subprotocols=(), max_size=None, logger=None):
            seen_max_sizes.append(max_size)
            super().__init__(max_size=max_size)

        def accept(self, request):
            return b"accepted"

        def send_response(self, response):
            pass

        def send_binary(self, data):
            sent_frames.append(data)

        def send_close(self, code):
            self.state = _FakeState.CLOSED

    class _FakeRequest:
        def __init__(self, path, headers):
            pass

        def serialize(self):
            return b""

    monkeypatch.setattr(framing, "ServerProtocol", _FakeServerProtocol)
    monkeypatch.setattr(framing, "Request", _FakeRequest, raising=False)
    monkeypatch.setattr(framing, "LibraryHeaders", lambda items: items, raising=False)
    monkeypatch.setattr(framing, "WebSocketException", Exception, raising=False)

    desk = _Desk()
    with HttpServer(desk, limits=Limits(body_bytes=1024, seconds=2.0)) as server:
        # 1. Single fragment exceeding 12 + 1024 bytes is rejected with close 1009.
        wwap_head = struct.pack(">4sBBHI", b"WWAP", 0x53, 38, 0, 200_000)
        frag_big = _ws_frame(_FakeOpcode.BINARY, wwap_head + b"a" * 2048, fin=False)
        plug = _SlowPlug([frag_big], [0.0])
        plug.shutdown = lambda how: None
        framing.serve_websocket(server, Line(plug, 2.0), "127.0.0.1", "GET", {})
        assert seen_max_sizes[-1] == 12 + 1024

        # 2. 12-byte first fragment declaring size=200,000 (> 1024) gets WWAP TOO_LARGE without reading body.
        sent_frames.clear()
        frag_head = _ws_frame(_FakeOpcode.BINARY, wwap_head, fin=False)
        plug2 = _SlowPlug([frag_head], [0.0])
        plug2.shutdown = lambda how: None
        framing.serve_websocket(server, Line(plug2, 2.0), "127.0.0.1", "GET", {})
        assert len(sent_frames) == 1 and b"TOO_LARGE" in sent_frames[0]
    assert desk.asked == []
