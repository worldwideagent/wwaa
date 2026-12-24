"""Reproduction test for _over_websocket discarding a received reply on close() failure."""
import base64
import hashlib
import re
from enum import IntEnum
from types import SimpleNamespace

import pytest

from wwaa.net import Internet, Line
from wwaa.net import frame as framing
from wwaa.standard import frames

EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}
RECORD = {"type": "wwap.example", "version": 1, "signatures": []}
SUBMIT = {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE}
STATED = {"records": [RECORD], "objects": [], "evidence": EVIDENCE}


class _CloseAfterReplyPlug:
    """In-memory socket that completes a WS handshake, delivers the reply frame, then rejects Close."""

    def __init__(self, reply_frame: bytes):
        self._reply_frame = reply_frame
        self._handshake_done = False
        self._reply_queued = False
        self._reply_delivered = False
        self._incoming = []

    def settimeout(self, seconds):
        assert seconds > 0

    def send(self, data):
        raw = bytes(data)
        if self._reply_delivered:
            # Peer already closed TCP right after sending the reply frame; writing Close fails.
            raise BrokenPipeError("Peer closed TCP after sending the reply frame")
        if not self._handshake_done:
            self._handshake_done = True
            key = re.search(rb"(?i)sec-websocket-key: (\S+)", raw).group(1)
            accept = base64.b64encode(
                hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
            ).decode("ascii")
            self._incoming.append(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "Sec-WebSocket-Protocol: wwap.v5.3\r\n\r\n"
                ).encode("ascii")
            )
            return len(raw)
        if not self._reply_queued:
            self._reply_queued = True
            self._incoming.append(self._reply_frame)
        return len(raw)

    def recv(self, size):
        if not self._incoming:
            return b""
        chunk = self._incoming.pop(0)
        if chunk is self._reply_frame:
            self._reply_delivered = True
        return chunk

    def close(self):
        pass


def test_websocket_client_returns_received_reply_when_peer_closes_before_close_frame(monkeypatch):
    """A valid reply already received over wss:// must not be turned into NoReply by messages.close()."""
    ws_frames = pytest.importorskip("websockets.frames")

    wwap_reply = frames.encode("submit", STATED, response=True)
    ws_reply = ws_frames.Frame(ws_frames.Opcode.BINARY, wwap_reply, fin=True).serialize(mask=False)
    plug = _CloseAfterReplyPlug(ws_reply)

    client = Internet(private=True)
    monkeypatch.setattr(client, "_reach", lambda address, seconds: Line(plug, seconds))

    # Currently fails with NoReply because _over_websocket calls messages.close() without
    # catching OSError after messages.receive() already succeeded.
    assert client.send("wss://desk.example", "submit", SUBMIT) == STATED


def test_websocket_client_returns_received_reply_when_close_fails_stubbed(monkeypatch):
    """Stubbed unit test verifying _over_websocket ignores OSError/TimeoutError during close()."""
    class _Opcode(IntEnum):
        CONT = 0
        TEXT = 1
        BINARY = 2
        CLOSE = 8

    class _State(IntEnum):
        CONNECTING = 0
        OPEN = 1
        CLOSED = 3

    wwap_reply = frames.encode("submit", STATED, response=True)

    class _FakeClientProtocol:
        def __init__(self, uri, *, subprotocols=(), max_size=None, logger=None):
            self.state = _State.CONNECTING
            self.handshake_exc = None
            self.subprotocol = "wwap.v5.3"
            self.max_size = max_size
            self._events = []
            self._out = []

        def connect(self):
            return b"GET /_wwap HTTP/1.1\r\n\r\n"

        def send_request(self, req):
            self._out.append(req)

        def receive_data(self, data):
            if self.state is _State.CONNECTING:
                self.state = _State.OPEN
                self._events.append(SimpleNamespace(opcode=_Opcode.BINARY, data=b"handshake", fin=True))
            else:
                self._events.append(SimpleNamespace(opcode=_Opcode.BINARY, data=data, fin=True))

        def receive_eof(self):
            self.state = _State.CLOSED

        def events_received(self):
            events, self._events = self._events, []
            return events

        def data_to_send(self):
            out, self._out = self._out, []
            return out

        def send_binary(self, data):
            self._out.append(data)

        def send_close(self, code):
            self._out.append(b"CLOSE")
            self.state = _State.CLOSED

    class _CloseFailsPlug:
        def __init__(self, close_error):
            self._close_error = close_error
            self._step = 0

        def settimeout(self, seconds):
            assert seconds > 0

        def send(self, data):
            if bytes(data) == b"CLOSE":
                raise self._close_error
            return len(data)

        def recv(self, size):
            self._step += 1
            if self._step == 1:
                return b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
            if self._step == 2:
                return wwap_reply
            return b""

        def close(self):
            pass

    monkeypatch.setattr(framing, "ServerProtocol", object, raising=False)
    monkeypatch.setattr(framing, "ClientProtocol", _FakeClientProtocol, raising=False)
    monkeypatch.setattr(framing, "parse_uri", lambda uri: uri, raising=False)
    monkeypatch.setattr(framing, "Opcode", _Opcode, raising=False)
    monkeypatch.setattr(framing, "State", _State, raising=False)

    for error in (BrokenPipeError("peer closed"), TimeoutError("deadline expired")):
        client = Internet(private=True)
        monkeypatch.setattr(client, "_reach", lambda address, seconds, err=error: Line(_CloseFailsPlug(err), seconds))
        assert client.send("wss://desk.example", "submit", SUBMIT) == STATED
