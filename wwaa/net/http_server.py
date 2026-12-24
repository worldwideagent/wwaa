"""A small server for one endpoint over HTTPS (WWAP Core, section 9.1).

    with HttpServer(service, port=8443, tls=("chain.pem", "key.pem")) as server:
        print(server.locator)
        server.wait()

An endpoint with a method `tick`, such as a service, does its regular work in it: the server calls
it when it starts and then every 15 seconds. One with a method `reached`, such as a record keeper,
hears of each message from the public internet, except requests for the manifest, before anything
looks at that message.

It also serves the frame binding over a WebSocket on the same port, when the package
`websockets` is installed. It uses one thread for each connection, and limits their number, the
time that each can take, the size of a message and how often one address can ask. For a public
service with many callers, put a web server in front of it and use `behind_proxy=True`.
"""
import ipaddress
import logging
import re
import selectors
import socket
import ssl
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from os import PathLike, fspath
from typing import Any

from ..standard.bodies import status_of
from ..standard.encoding import MAX_MESSAGE_BYTES, canonical
from ..standard.errors import Refused
from . import Address, Endpoint, Line, answer, is_public, parse
from .http_client import MANIFEST, MAX_LINE, PATHS, Headers, body_size, read_headers

__all__ = ["HttpServer", "Limits", "Server"]

Files = tuple[str | PathLike[str], str | PathLike[str]]

WEBSOCKET = "/_wwap"
"""The path of the frame binding over a WebSocket, from the bindings registry."""

_log = logging.getLogger("wwaa.net")
_REQUEST = re.compile(rb"([A-Z]{1,16}) (?:https?://[^/ ?]*)?(/[!->@-~]*)(?:\?[!-~]*)? HTTP/1\.[01]")
_OPERATIONS = {path: operation for operation, path in PATHS.items()}
_MANIFESTS = (MANIFEST, "/.well-known/wwap.json")
_JSON = re.compile(r"application/json[ \t]*(?:;.*)?", re.IGNORECASE)
_REASONS = {200: "OK", 202: "Accepted", 400: "Bad Request", 402: "Payment Required", 403: "Forbidden",
            404: "Not Found", 409: "Conflict", 413: "Content Too Large", 422: "Unprocessable Content",
            429: "Too Many Requests"}
SLOWEST = 25_000  # Bytes in a second that a slow connection still has to reach
_REMEMBERED = 10_000
_TICK = 15.0  # Seconds. A service needs its tick at least every 20 seconds.
_at_work: set[int] = set()  # The `id` of each endpoint that does its regular work now. Two servers can share one.
_work_turn = threading.Lock()


@dataclass(frozen=True)
class Limits:
    """What strangers can use of this computer. The numbers fit a small service on one machine."""

    connections: int = 64
    """How many connections are open at one time. More are closed at once."""
    per_address: int = 16
    """How many of them one IP address can have. A network of IPv6 addresses counts as one."""
    per_minute: int = 240
    """How many messages one IP address can send in a minute. More are answered with BUSY."""
    seconds: float = 15.0
    """How long a caller can take to send its message, or to receive the reply. A large one gets more time."""
    body_bytes: int = MAX_MESSAGE_BYTES
    """The largest message. State the same number as `max_body_bytes` in the manifest."""


class _Rate:
    """How many messages each address may still send. Each address gets its messages back over a minute."""

    def __init__(self, per_minute: int, now: Callable[[], float] = time.monotonic):
        self._most, self._now = per_minute, now
        self._left: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._turn = threading.Lock()

    def take(self, address: str) -> None:
        """Count one message. `Refused` with BUSY and the time to wait when there were too many."""
        with self._turn:
            now = self._now()
            left, at = self._left.pop(address, (float(self._most), now))
            left = min(self._most, left + (now - at) * self._most / 60)
            allowed = left >= 1
            self._left[address] = (left - 1 if allowed else left, now)
            while len(self._left) > _REMEMBERED:
                self._left.popitem(last=False)
        if not allowed:
            wait = int((1 - left) * 60 / self._most) + 1
            raise Refused("BUSY", "Too many messages from this address", retry_after_seconds=wait)


def _group(ip: str) -> str:
    """One name for all addresses that one party can easily use."""
    address = ipaddress.ip_address(ip)
    if address.version == 6 and not address.ipv4_mapped:
        return str(ipaddress.IPv6Network((int(address) >> 64 << 64, 64)))
    return str(address if address.version == 4 else address.ipv4_mapped)


def _context(tls: ssl.SSLContext | Files) -> ssl.SSLContext:
    if isinstance(tls, ssl.SSLContext):
        return tls
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(fspath(tls[0]), fspath(tls[1]))
    return context


class Server:
    """What the servers of this package share: connections, their limits, start and stop."""

    scheme = ""

    def __init__(self, endpoint: Endpoint, host: str = "127.0.0.1", port: int = 0, *,
                 tls: ssl.SSLContext | Files | None = None, behind_proxy: bool = False,
                 reached: Callable[[], Any] | None = None, limits: Limits = Limits()):
        """`port=0` takes a free port. `tls` is a ready context, or the files with the chain of
        certificates and with its secret key. Without it, only this computer can connect.

        `behind_proxy=True` says that a web server in front of this one ends TLS and writes the
        address of the caller into the header `X-Forwarded-For`. Its last entry is used then, so
        nobody else may be able to reach this port.

        `reached` is called before each message from the public internet is looked at, except
        requests for the manifest. It is the method `reached` of the endpoint, when it has one
        and you name no other. A party that decides by its own clock learns by it when others
        could reach it (WIR-057).
        """
        if tls is None and not behind_proxy and not _is_loopback(host):
            raise ValueError("Without TLS everybody on the way can read the messages. Give tls=(chain, key), or say "
                             "behind_proxy=True when a web server in front of this one does it.")
        self.endpoint, self.limits = endpoint, limits
        self._tls = None if tls is None else _context(tls)
        self._behind_proxy = behind_proxy
        self._reached = reached if reached is not None else getattr(endpoint, "reached", None)
        self._rate = _Rate(limits.per_minute)
        self._turn = threading.Lock()
        self._open: dict[threading.Thread, str] = {}
        self._idle: set[Line] = set()
        self._stopping = threading.Event()
        self._stopped = threading.Event()
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._listener = socket.create_server((host, port), family=family, backlog=limits.connections)
        self._listener.setblocking(False)
        self._wake, self._sleeper = socket.socketpair()
        self._thread: threading.Thread | None = None
        self._regular: threading.Thread | None = None
        self.host, self.port = host, self._listener.getsockname()[1]

    @property
    def locator(self) -> str:
        """The address of this server on this computer. The manifest needs the one that others can use."""
        return str(Address(self.scheme if self._tls else "http", self.host, self.port))

    def start(self) -> "Server":
        """Receive messages in the background until `stop`."""
        if self._thread is not None:
            raise RuntimeError("This server was started already")
        self._thread = threading.Thread(target=self._accept, name="wwaa-server", daemon=True)
        self._thread.start()
        act = getattr(self.endpoint, "tick", None)
        if act is not None:
            self._regular = threading.Thread(target=self._tick, args=(act,), name="wwaa-tick", daemon=True)
            self._regular.start()
        return self

    def _tick(self, act: Callable[[], Any]) -> None:
        this = id(self.endpoint)
        while not self._stopping.is_set():
            with _work_turn:
                free = this not in _at_work
                _at_work.add(this)
            if free:
                try:
                    act()
                except Exception:
                    _log.exception("The endpoint made a mistake with its regular work")
                finally:
                    with _work_turn:
                        _at_work.discard(this)
            self._stopping.wait(_TICK)

    def wait(self) -> None:
        """Return when the server has stopped. Ctrl+C ends the wait."""
        while not self._stopped.wait(1):  # A bare wait would hold back Ctrl+C on Windows
            pass

    def stop(self, seconds: float = 10.0) -> None:
        """Take no new message, and give those that are being answered so many seconds to finish."""
        end = time.monotonic() + seconds
        with self._turn:
            if self._stopping.is_set():
                return
            self._stopping.set()
            for line in self._idle:
                line.cut()
            open_now = [thread for thread in (self._thread, self._regular, *self._open) if thread is not None]
        try:
            self._wake.send(b"x")
            for thread in open_now:
                thread.join(max(0.0, end - time.monotonic()))
            if self._thread is None:
                self._close()
        finally:
            self._stopped.set()

    def __enter__(self) -> "Server":
        return self if self._thread is not None else self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()

    def _close(self) -> None:
        for item in (self._listener, self._wake, self._sleeper):
            item.close()

    def _accept(self) -> None:
        with selectors.DefaultSelector() as ready:
            ready.register(self._listener, selectors.EVENT_READ)
            ready.register(self._sleeper, selectors.EVENT_READ)
            while (events := ready.select()) and not self._stopping.is_set():
                if not any(key.fileobj is self._listener for key, _ in events):
                    continue
                try:
                    connection, peer = self._listener.accept()
                except BlockingIOError:
                    continue
                except OSError:  # The caller has gone again, or this process can open no more files.
                    time.sleep(0.01)
                    continue
                connection.setblocking(True)
                self._admit(connection, peer[0])
        self._close()

    def _admit(self, connection: socket.socket, ip: str) -> None:
        group = _group(ip)
        with self._turn:
            # Behind a proxy every connection comes from the proxy, which has limits of its own.
            same = 0 if self._behind_proxy else sum(held == group for held in self._open.values())
            if self._stopping.is_set() or len(self._open) >= self.limits.connections or same >= self.limits.per_address:
                connection.close()
                return
            thread = threading.Thread(target=self._work, args=(connection, ip), name="wwaa-connection", daemon=True)
            self._open[thread] = group
        try:
            thread.start()
        except RuntimeError:  # The system gives this process no more threads. The next caller can have better luck.
            connection.close()
            with self._turn:
                del self._open[thread]

    def _work(self, connection: socket.socket, ip: str) -> None:
        try:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self._tls is not None:
                connection = self._tls.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
            line = Line(connection, self.limits.seconds)
            if self._tls is not None:
                with self._waiting(line):
                    connection.settimeout(self.limits.seconds)
                    connection.do_handshake()
            self._serve(line, ip)
        except (OSError, EOFError, ValueError):
            pass  # The other side has gone, was too slow or does not speak this protocol.
        except Exception:
            _log.exception("A connection ended because of a mistake in this program")
        finally:
            connection.close()
            with self._turn:
                del self._open[threading.current_thread()]

    def _time_for(self, size: int) -> float:
        return self.limits.seconds + size / SLOWEST

    def _allow(self, line: Line, size: int) -> None:
        """Give a connection time for `size` bytes, growing only as bytes really move."""
        line.allow(self.limits.seconds, most=size / SLOWEST, pace=SLOWEST)

    @contextmanager
    def _waiting(self, line: Line, most: float = 0.0) -> Iterator[None]:
        """For the time until the next message is there. `stop` can end such a connection at once."""
        line.allow(self.limits.seconds, most=most)
        with self._turn:
            if self._stopping.is_set():
                raise EOFError("The server stops")
            self._idle.add(line)
        try:
            yield
        finally:
            with self._turn:
                self._idle.discard(line)

    def _count(self, ip: str) -> None:
        """Count one message of this address. `Refused` when there were too many."""
        self._rate.take(_group(ip))

    def _ask(self, ip: str, operation: str, body: dict[str, Any],
             write: Callable[[bool, dict[str, Any]], bytes]) -> bytes | None:
        """The reply of the endpoint in the form of `write`. None when the program made a mistake.

        `write` gets whether the request succeeded, and the success body or the error object.
        """
        try:
            return write(*answer(self.endpoint, operation, body, self._reached if is_public(ip) else None))
        except Exception:
            _log.exception("The endpoint made a mistake with %s. The caller gets no readable reply.", operation)
            return None

    def _serve(self, line: Line, ip: str) -> None:
        raise NotImplementedError


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _need(holds: bool, detail: str, code: str = "MALFORMED") -> None:
    if not holds:
        raise Refused(code, detail)


def _read_head(line: Line) -> tuple[str, str, Headers]:
    """The method, the path and the headers of a request."""
    try:
        first = _REQUEST.fullmatch(line.readline(MAX_LINE))
        _need(first is not None, "This is not a request of HTTP/1.1")
        return first[1].decode("ascii"), first[2].decode("ascii"), read_headers(line)
    except ValueError as error:
        raise Refused("MALFORMED", str(error)) from None


def _response(done: bool, body: dict[str, Any]) -> bytes:
    raw = canonical(body)
    _need(len(raw) <= MAX_MESSAGE_BYTES, "The reply is too large", "TOO_LARGE")
    status = status_of(body) if done else body["status"]
    again = "" if done or "retry_after_seconds" not in body else f"Retry-After: {body['retry_after_seconds']}\r\n"
    return (f"HTTP/1.1 {status} {_REASONS.get(status, 'Error')}\r\n"
            f"Content-Type: application/{'json' if done else 'problem+json'}\r\nContent-Length: {len(raw)}\r\n"
            f"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{again}"
            "Connection: close\r\n\r\n").encode("ascii") + raw


_MISTAKE = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class HttpServer(Server):
    """HTTPS for one endpoint. The top of this module shows how to use it, and `Server` has the arguments."""

    scheme = "https"

    def _serve(self, line: Line, ip: str) -> None:
        counted = False
        try:
            with self._waiting(line):
                method, path, headers = _read_head(line)
            ip = self._caller(headers, ip)
            counted = True
            self._count(ip)
            if path == WEBSOCKET:
                from .frame import serve_websocket
                return serve_websocket(self, line, ip, method, headers)
            operation, body = self._read_message(line, method, path, headers)
        except Refused as error:
            if not counted and not self._behind_proxy:
                try:
                    self._count(ip)
                except Refused as busy:
                    error = busy
            reply = _response(False, error.problem())
        else:
            reply = self._ask(ip, operation, body, _response) or _MISTAKE
        self._allow(line, len(reply))
        line.write(reply)
        line.finish()

    def _caller(self, headers: Headers, ip: str) -> str:
        """The address of the caller. Only the proxy can write the last entry of the header."""
        if self._behind_proxy and "x-forwarded-for" in headers:
            last = headers["x-forwarded-for"][-1].split(",")[-1].strip()
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                pass
        return ip

    def _read_message(self, line: Line, method: str, path: str, headers: Headers) -> tuple[str, dict[str, Any]]:
        """The operation and its body. Every cheap check comes before the body is read (WIR-047)."""
        _need(len(headers.get("host", ())) == 1, "The request does not name one host")
        if path in _MANIFESTS:
            _need(method == "GET", "The manifest is read with GET")
            return "manifest", {}
        _need(path in _OPERATIONS, "There is no operation with this path", "UNSUPPORTED_RECORD")
        _need(method == "POST", "This operation is sent with POST")
        _need(len(headers.get("content-type", ())) == 1 and bool(_JSON.fullmatch(headers["content-type"][0])),
              "The body has to have the type application/json")
        _need(not headers.keys() & {"transfer-encoding", "content-encoding"},
              "The body has to come as it is, with its length in Content-Length")
        try:
            size = body_size(headers)
        except ValueError as error:
            raise Refused("MALFORMED", str(error)) from None
        _need(size is not None, "The request does not state the length of its body")
        _need(size <= self.limits.body_bytes, f"The limit is {self.limits.body_bytes} bytes", "TOO_LARGE")
        if [value.lower() for value in headers.get("expect", ())] == ["100-continue"]:
            line.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        self._allow(line, size)
        operation = _OPERATIONS[path]
        return operation, parse(operation, line.read(size))
