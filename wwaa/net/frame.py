"""The frame binding (WWAP Core, section 9.2): the same bodies over a WebSocket or a TLS stream.

`wwaa.net.Internet` sends to `wss://` and `tls://` addresses. `HttpServer` receives over a
WebSocket at `/_wwap`, and `FrameServer` over a stream of its own:

    with FrameServer(service, port=9754, tls=("chain.pem", "key.pem")) as server:
        server.wait()

The WebSocket needs the package `websockets`, which is installed with this one.
"""
import logging
import math
import ssl
from collections import deque
from collections.abc import Callable
from typing import Any

from ..standard import frames
from ..standard.encoding import MAX_MESSAGE_BYTES
from ..standard.errors import Refused
from . import Address, Endpoint, Line, Unreachable, parse
from .http_client import Headers
from .http_server import SLOWEST, WEBSOCKET, Files, Limits, Server

try:
    from websockets.client import ClientProtocol
    from websockets.datastructures import Headers as LibraryHeaders
    from websockets.exceptions import WebSocketException
    from websockets.frames import Opcode
    from websockets.http11 import Request
    from websockets.protocol import State
    from websockets.server import ServerProtocol
    from websockets.uri import parse_uri
except ImportError:  # pragma: no cover
    ServerProtocol = None

__all__ = ["SUBPROTOCOLS", "FrameServer", "carry", "serve_websocket"]

SUBPROTOCOLS = ("wwap.v5.6.2", "wwap.v5.3")
"""Every name selects the same frame format. They are in the bindings registry."""

_LARGEST = frames.HEADER_BYTES + MAX_MESSAGE_BYTES
_ONLY_BINARY = 1003  # The close code of RFC 6455 for a type of data that is not accepted
_TOO_MANY_FRAMES = 1008  # RFC 6455 close code when a peer exceeds a frame limit
_TOO_BIG = 1009  # RFC 6455 close code when a message exceeds the size limit
_MAX_EXTRA_FRAMES = 100  # Control frames and empty continuation frames allowed in one message
_quiet = logging.getLogger("wwaa.net.websocket")
_quiet.disabled = True  # The library writes the content of messages to its log


# The side that sends

def carry(line: Line, address: Address, operation: str, raw: bytes) -> tuple[str, bytes]:
    """Send one request over a new connection. Returns an empty note, and the bytes of the reply."""
    try:
        request = frames.encode(operation, parse(operation, raw))
    except (ValueError, Refused) as error:
        raise Unreachable(f"This message does not fit into a frame, so nothing was sent. {error}.") from error
    if address.scheme == "wss":
        message = _over_websocket(line, address, request)
        head, rest = message[:frames.HEADER_BYTES], message[frames.HEADER_BYTES:]
        return "", _reply(operation, head, lambda size: rest)
    line.write_request(request)
    return "", _reply(operation, line.read(frames.HEADER_BYTES), line.read)


def _reply(operation: str, head: bytes, read: Callable[[int], bytes]) -> bytes:
    try:
        header = frames.read_header(head)
        if (header.operation, header.response) != (operation, True):
            raise ValueError("The frame that came back belongs to another request")
        raw = read(header.size)
        frames.read_body(header, raw)
    except Refused as error:
        raise ValueError(error.detail) from error
    return raw


class _FramePace:
    """Counts real data payload bytes and extra frames on an incoming WebSocket stream."""

    def __init__(self) -> None:
        self._head = bytearray()
        self._left = 0
        self._data = False
        self.extra = 0
        self.too_many = False

    def feed(self, data: bytes) -> int:
        view = memoryview(data)
        payload = 0
        while view:
            if self._left:
                take = min(len(view), self._left)
                if self._data:
                    payload += take
                self._left -= take
                view = view[take:]
                continue
            if len(self._head) < 2:
                take = min(len(view), 2 - len(self._head))
                self._head += view[:take]
                view = view[take:]
                if len(self._head) < 2:
                    break
            size = self._head[1] & 0x7F
            need = 2 + (2 if size == 126 else 8 if size == 127 else 0) + (4 if self._head[1] & 0x80 else 0)
            if len(self._head) < need:
                take = min(len(view), need - len(self._head))
                self._head += view[:take]
                view = view[take:]
                if len(self._head) < need:
                    break
            if size == 126:
                size = int.from_bytes(self._head[2:4], "big")
            elif size == 127:
                size = int.from_bytes(self._head[2:10], "big")
            opcode = self._head[0] & 0x0F
            fin = bool(self._head[0] & 0x80)
            self._head.clear()
            self._data = opcode in (0, 2)
            if opcode >= 8 or (opcode == 0 and size == 0):
                self.extra += 1
                if self.extra > _MAX_EXTRA_FRAMES:
                    self.too_many = True
            if fin and self._data:
                self.extra = 0
            self._left = size
        return payload


class _Messages:
    """Whole binary messages over one WebSocket. The library keeps the rules, and `Line` keeps the time.

    Nobody knows the size of a message before it is there. A server therefore gives the other
    side more time for each payload byte that arrived, down to `pace` in bytes per second.
    """

    def __init__(self, line: Line, protocol: Any, pace: float = math.inf):
        self._line, self._protocol, self._pace = line, protocol, pace
        self._events: deque[Any] = deque()
        self._wire = _FramePace() if math.isfinite(pace) else None

    def flush(self) -> None:
        for data in self._protocol.data_to_send():
            if data:  # An empty one says that nothing more follows.
                self._line.write(data)

    def _fail(self, code: int, reason: str) -> None:
        self._protocol.fail(code, reason)
        self.flush()
        raise EOFError(reason)

    def step(self) -> None:
        """Read the next piece from the connection."""
        data = self._line.receive()
        if data:
            if self._wire is not None:
                payload = self._wire.feed(data)
                if self._wire.too_many:
                    self._fail(_TOO_MANY_FRAMES, "Too many control or empty frames in one message")
                self._line.extend(payload / self._pace)
            self._protocol.receive_data(data)
        else:
            self._protocol.receive_eof()
        self._events.extend(self._protocol.events_received())
        self.flush()

    def receive(self) -> bytes:
        """The next message. `EOFError` when the other side closes the connection or breaks a rule."""
        max_size = getattr(self._protocol, "max_size", None) or _LARGEST
        if math.isfinite(self._pace) and not math.isfinite(self._line._most):
            self._line.cap(max_size / self._pace)
        whole = bytearray()
        extra = 0
        while True:
            while self._events:
                event = self._events.popleft()
                if event.opcode is Opcode.TEXT:
                    self._fail(_ONLY_BINARY, "Only binary messages")
                if event.opcode in (Opcode.BINARY, Opcode.CONT):
                    if event.opcode is Opcode.CONT and not event.data:
                        extra += 1
                        if extra > _MAX_EXTRA_FRAMES:
                            self._fail(_TOO_MANY_FRAMES, "Too many control or empty frames in one message")
                    whole += event.data
                    if len(whole) > max_size:
                        self._fail(_TOO_BIG, "The message is too large")
                    if event.fin:
                        return bytes(whole)
                    if (len(whole) >= frames.HEADER_BYTES and whole[:4] == b"WWAP"
                            and int.from_bytes(whole[8:12], "big") > max_size - frames.HEADER_BYTES):
                        return bytes(whole[:frames.HEADER_BYTES])
                else:
                    extra += 1
                    if extra > _MAX_EXTRA_FRAMES:
                        self._fail(_TOO_MANY_FRAMES, "Too many control or empty frames in one message")
            if self._protocol.state is not State.OPEN:
                raise EOFError("The connection was closed")
            self.step()

    def send(self, message: bytes) -> None:
        if self._protocol.state is not State.OPEN:
            raise EOFError("The connection was closed")
        self._protocol.send_binary(message)
        self.flush()

    def close(self) -> None:
        if self._protocol.state is State.OPEN:
            self._protocol.send_close(1000)
            self.flush()


def _over_websocket(line: Line, address: Address, request: bytes) -> bytes:
    if ServerProtocol is None:  # pragma: no cover
        raise Unreachable("The package websockets is missing, so nothing was sent.", "Install it, or use HTTPS.")
    protocol = ClientProtocol(parse_uri(f"{address}{WEBSOCKET}"), subprotocols=SUBPROTOCOLS, max_size=_LARGEST,
                              logger=_quiet)
    messages = _Messages(line, protocol)
    protocol.send_request(protocol.connect())
    try:
        messages.flush()
        while protocol.state is State.CONNECTING and protocol.handshake_exc is None:
            messages.step()
    except (OSError, EOFError) as error:
        raise Unreachable(f"{address} did not open a WebSocket, so nothing was sent.") from error
    if protocol.state is not State.OPEN or protocol.subprotocol is None:
        raise Unreachable(f"{address} does not offer the frame binding, so nothing was sent.",
                          "Use another address of this party.")
    messages._events.clear()  # The reply to the handshake
    messages.send(request)
    reply = messages.receive()
    try:
        messages.close()
    except OSError:
        pass
    return reply


# The side that receives

def _refusal(head: bytes, error: Refused) -> bytes | None:
    """The error object as a frame. It repeats the operation byte of the request, also an unknown one."""
    if len(head) < frames.HEADER_BYTES:
        return None
    reply = frames.encode("manifest", error.problem(), response=True)
    return reply[:5] + head[5:6] + reply[6:]


def _answer(server: Server, ip: str, head: bytes, read: Callable[[int], bytes]) -> tuple[bytes | None, bool]:
    """The reply to one frame, and whether another frame can follow it."""
    try:
        server._count(ip)
        try:
            header = frames.read_header(head)
        except Refused as error:
            if (error.code == "MALFORMED" and len(head) == frames.HEADER_BYTES
                    and int.from_bytes(head[8:12], "big") > server.limits.body_bytes):
                raise Refused("TOO_LARGE", f"The limit is {server.limits.body_bytes} bytes") from None
            raise
        if header.size > server.limits.body_bytes:
            raise Refused("TOO_LARGE", f"The limit is {server.limits.body_bytes} bytes")
        if header.response:
            raise Refused("MALFORMED", "This frame is a response, and nobody asked for it")
    except Refused as error:
        return _refusal(head, error), False  # Nobody knows where the next frame begins.
    raw = read(header.size)
    try:
        body = frames.read_body(header, raw)
    except Refused as error:
        return _refusal(head, error), True
    reply = server._ask(ip, header.operation, body,
                        lambda done, reply: frames.encode(header.operation, reply, response=True))
    return reply, reply is not None


class FrameServer(Server):
    """The frame binding over TLS. One connection can carry many requests, one after the other."""

    scheme = "tls"

    def __init__(self, endpoint: Endpoint, host: str = "127.0.0.1", port: int = 9754, *,
                 tls: ssl.SSLContext | Files, reached: Callable[[], Any] | None = None, limits: Limits = Limits()):
        """See `Server`. This binding always uses TLS."""
        super().__init__(endpoint, host, port, tls=tls, reached=reached, limits=limits)

    def _serve(self, line: Line, ip: str) -> None:
        def read(size: int) -> bytes:
            self._allow(line, size)
            return line.read(size)

        more = True
        while more:
            with self._waiting(line):
                head = line.read(frames.HEADER_BYTES)
            reply, more = _answer(self, ip, head, read)
            if reply is not None:
                self._allow(line, len(reply))
                line.write(reply)
        line.finish()


def serve_websocket(server: Server, line: Line, ip: str, method: str, headers: Headers) -> None:
    """Take over a connection whose HTTP request asks for a WebSocket."""
    if ServerProtocol is None or method != "GET":
        raise Refused("UNSUPPORTED_RECORD", "The frame binding is not available here")
    limit = min(_LARGEST, frames.HEADER_BYTES + server.limits.body_bytes)
    protocol = ServerProtocol(subprotocols=SUBPROTOCOLS, max_size=limit, logger=_quiet)
    request = Request(WEBSOCKET, LibraryHeaders([(name, value) for name in headers for value in headers[name]]))
    protocol.receive_data(request.serialize())
    protocol.events_received()
    protocol.send_response(protocol.accept(request))
    messages = _Messages(line, protocol, SLOWEST)
    messages.flush()
    more = protocol.state is State.OPEN
    try:
        while more:
            with server._waiting(line, server.limits.body_bytes / SLOWEST):
                message = messages.receive()
            head, rest = message[:frames.HEADER_BYTES], message[frames.HEADER_BYTES:]
            reply, more = _answer(server, ip, head, lambda size: rest)
            if reply is not None:
                server._allow(line, len(reply))
                messages.send(reply)
        messages.close()
    except (OSError, EOFError, WebSocketException):
        pass
    line.finish()
