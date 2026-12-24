"""How records travel. The way that carries a record never changes what it means.

A `Transport` sends one message and returns the reply. An `Endpoint` receives one message and
returns the reply. Everything in this package stands between the two:

- `wwaa.net.local.LocalNetwork` joins agents in one process, and can lose, delay and repeat
  messages on purpose.
- `Internet` sends over HTTPS and over the frame binding, by the scheme of the address.
- `wwaa.net.http_server.HttpServer` and `wwaa.net.frame.FrameServer` receive.

A transport sends each message once and never repeats it by itself. It raises `Unreachable` only
when the message certainly did not leave, and `NoReply` whenever that is not certain. `Refused`
is the error that the other side stated. It is not signed. None of the three says what became of
an acceptance (WIR-037).
"""
import ipaddress
import logging
import math
import queue
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NamedTuple, Protocol

from ..errors import NoReply, Unreachable
from ..standard import bodies, encoding
from ..standard.errors import Refused

__all__ = ["TIMEOUT", "Address", "Endpoint", "Internet", "Line", "NoReply", "Refused", "Transport", "Unreachable",
           "answer", "is_public", "locators", "pack", "parse", "parse_address", "unpack"]

TIMEOUT = 30.0
"""Seconds for one message and its reply, when the caller names no other number."""

_log = logging.getLogger("wwaa.net")
_ADDRESS = re.compile(r"(https|http|wss|tls)://"
                      r"(?:\[([0-9A-Fa-f:.]{2,45})\]|([A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?))"
                      r"(?::([0-9]{1,5}))?/?")
_PORTS = {"https": 443, "http": 80, "wss": 443, "tls": 9754}
_LOCAL_HTTP = frozenset({"127.0.0.1", "::1", "localhost"})
_BINDINGS = ("https", "frame-websocket", "frame-stream")
_WITH_IPV4 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("::/96"))
_PIECE = 65_536
_MOST_ADDRESSES = 8
_MAX_LOOKUPS = 32
_lookups = threading.BoundedSemaphore(_MAX_LOOKUPS)


class Transport(Protocol):
    """Sends one message to one address."""

    def send(self, locator: str, operation: str, body: Mapping[str, Any], *,
             timeout: float = TIMEOUT) -> dict[str, Any]:
        """Send the body of an operation (WIR-043) and return the success body of the reply.

        The operations are `manifest`, `quote`, `accept`, `lookup`, `close`, `open-operations`
        and `submit`. The body of `manifest` is `{}`, and its reply is the manifest itself. The
        form of the reply is checked. The records in it are not.

        Raises `Unreachable` when the message certainly did not leave, `NoReply` when nobody
        knows whether it arrived, and `Refused` when the other side answered with an error.
        """
        ...


class Endpoint(Protocol):
    """Receives messages. A service is one, and everything here that receives calls this method.

    Two more methods are optional. A server and the local network call them when they are there:

    - `tick()` does the regular work, every 15 seconds, and never twice at the same time.
    - `reached()` says that a message has arrived from outside the own network, before anything
      looks at that message. A party that decides by its own clock whether others met a date
      needs this (WIR-057): `KeeperClock.note`. A message from the own network is no such proof.
      Neither is a request for the manifest, because the party tests its own public address with
      it, and this test counts only when its reply comes back.
    """

    def handle(self, operation: str, body: dict[str, Any]) -> dict[str, Any]:
        """Return the success body for a request, or raise `Refused`.

        The form of the body is checked already. The records in it are not. Several threads can
        call this at the same time. Any other exception is a mistake in the program. The other
        side then gets no readable reply and looks the operation up.
        """
        ...


# What every binding does with a body

def parse(operation: str, raw: bytes) -> dict[str, Any]:
    """Read the bytes of a body. A manifest is a record, and the others carry records, which adds levels (WIR-047)."""
    return encoding.parse(raw, max_depth=encoding.MAX_DEPTH if operation == "manifest" else encoding.MAX_MESSAGE_DEPTH)


def pack(operation: str, body: Mapping[str, Any]) -> bytes:
    """The bytes of a request. A body that no receiver would take is stopped before it leaves."""
    try:
        if operation in bodies.OPERATIONS:
            bodies.check_request(operation, body)
        raw = encoding.canonical(body)
        if len(raw) > encoding.MAX_MESSAGE_BYTES:
            raise Refused("TOO_LARGE", f"The limit is {encoding.MAX_MESSAGE_BYTES} bytes")
    except Refused as error:
        raise Unreachable(f"This message has the wrong form and was not sent. {error}.", "Correct it.") from error
    return raw


def unpack(operation: str, raw: bytes, *, note: str = "") -> dict[str, Any]:
    """The success body in the bytes of a reply. Raises `Refused` for an error, and `NoReply` for the rest.

    `note` says what else is known about the reply, such as its HTTP status.
    """
    try:
        body = parse(operation, raw)
    except Refused as error:
        raise _unreadable(error.detail, note) from error
    if operation not in bodies.OPERATIONS and "code" not in body:
        return body  # The document that defines this operation has the rules for its success body.
    try:
        # An error object has one form for every operation.
        return bodies.read_reply(operation if operation in bodies.OPERATIONS else "manifest", body)
    except bodies.Unreadable as error:
        raise _unreadable(str(error), note) from error


def _unreadable(reason: str, note: str) -> NoReply:
    return NoReply(" ".join(filter(None, ["The reply cannot be read, so nobody knows what the request did.",
                                          note, f"{reason.rstrip('.')}."])))


_WITHOUT_DEADLINE = ("lookup", "close")


def answer(endpoint: Endpoint, operation: str, body: Any,
           reached: Callable[[], Any] | None = None) -> tuple[bool, dict[str, Any]]:
    """Give a request to an endpoint. Returns whether it succeeded, and the success body or the error object.

    `reached` is given for a message from outside the own network. It is called first, unless the
    message asks for the manifest (see `Endpoint`). When it fails, for example because the clock
    of this computer is wrong, nothing with a deadline is decided. Lookups and closes are still
    answered (WIR-009).
    """
    if reached is not None and operation != "manifest":
        try:
            reached()
        except Exception:
            if operation not in _WITHOUT_DEADLINE:
                raise
            _log.exception("It could not be noted that others reach this party. The %s goes on", operation)
    try:
        if operation in bodies.OPERATIONS:
            bodies.check_request(operation, body)
        return True, endpoint.handle(operation, body)
    except Refused as error:
        return False, error.problem()


# Addresses

class Address(NamedTuple):
    """Where a party receives messages, as its manifest states it (WIR-025)."""

    scheme: str
    host: str
    port: int

    @property
    def authority(self) -> str:
        """Host and port as they stand in a URL. The usual port of the scheme is left out."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == _PORTS[self.scheme] else f"{host}:{self.port}"

    def __str__(self) -> str:
        return f"{self.scheme}://{self.authority}"


def parse_address(locator: str) -> Address:
    """Read `https://host[:port]`, `wss://host[:port]` or `tls://host[:port]`.

    Beside these three, `http://` works for this computer alone, which is useful while you write
    a service. A manifest cannot contain such an address.
    """
    match = _ADDRESS.fullmatch(locator) if isinstance(locator, str) else None
    port = int(match[4] or _PORTS[match[1]]) if match else 0
    if match is None or not 1 <= port <= 65_535:
        raise Unreachable(f"This is not the address of a provider: {str(locator)[:200]!r}.",
                          "Write it as https://host or https://host:port, without a path.")
    return Address(match[1], (match[2] or match[3]).lower(), port)


def locators(endpoints: Mapping[str, Sequence[str]]) -> list[str]:
    """The addresses in the `endpoints` of a manifest that this package can use, the preferred ones first.

    Try the next one only after `Unreachable`. After `NoReply` the first one can have acted.
    """
    return [locator for binding in _BINDINGS for locator in endpoints.get(binding, ())]


def is_public(ip: str) -> bool:
    """Whether everybody on the internet can use this IP address. False for this computer and private networks."""
    address = ipaddress.ip_address(ip)
    if address.version == 6:
        # Some IPv6 addresses only wrap an IPv4 address, and that one decides.
        inner = address.ipv4_mapped or address.sixtofour
        if any(address in network for network in _WITH_IPV4):
            inner = ipaddress.ip_address(int(address) & 0xFFFF_FFFF)
        address = inner or address
    return (address.is_global and not address.is_multicast and not address.is_reserved
            and not getattr(address, "is_site_local", False))


# Connections

class Line:
    """One connection on which everything has to happen before a deadline, however slowly the other side sends."""

    def __init__(self, connection: socket.socket, seconds: float):
        self._socket = connection
        self._held = bytearray()
        self.allow(seconds)

    def allow(self, seconds: float, *, most: float | None = None, pace: float = math.inf) -> None:
        """Move the deadline to `seconds` from now, and wait at most `seconds` for each piece.

        When `pace` (bytes per second) is finite, each piece read or written extends the deadline
        by its length divided by `pace`, never past `seconds + most` from now.
        """
        now = time.monotonic()
        self._step = seconds
        self._end = now + seconds
        self._most = math.inf if most is None else self._end + most
        self._pace = pace

    def cap(self, most: float) -> None:
        """Limit later `extend` calls to `most` seconds past the current deadline."""
        self._most = min(self._most, self._end + most)

    def extend(self, seconds: float) -> None:
        """Move the deadline by so many seconds, never past its cap."""
        if seconds > 0:
            self._end = min(self._end + seconds, self._most)

    def _wait(self) -> None:
        left = self._end - time.monotonic()
        if left <= 0:
            raise TimeoutError("The time for this connection is over")
        self._socket.settimeout(min(left, self._step) if self._step > 0 else left)

    def _more(self) -> bool:
        self._wait()
        piece = self._socket.recv(_PIECE)
        if piece:
            self.extend(len(piece) / self._pace)
        self._held += piece
        return bool(piece)

    def _take(self, size: int) -> bytes:
        taken = bytes(self._held[:size])
        del self._held[:size]
        return taken

    def receive(self) -> bytes:
        """What has arrived, or the next piece. Empty when the other side has closed the connection."""
        if not self._held:
            self._more()
        return self._take(len(self._held))

    def read(self, size: int) -> bytes:
        """Exactly so many bytes, or `EOFError`."""
        while len(self._held) < size:
            if not self._more():
                raise EOFError("The connection was closed in the middle of a message")
        return self._take(size)

    def readline(self, limit: int) -> bytes:
        """One line without its end. `ValueError` when it is longer than the limit."""
        while (end := self._held.find(b"\n")) < 0 and len(self._held) <= limit:
            if not self._more():
                raise EOFError("The connection was closed in the middle of a message")
        if not 0 <= end <= limit:
            raise ValueError(f"A line is longer than {limit} bytes")
        return self._take(end + 1).rstrip(b"\r\n")

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            self._wait()
            sent = self._socket.send(view[:_PIECE])
            self.extend(sent / self._pace)
            view = view[sent:]

    def write_request(self, data: bytes) -> None:
        """Send a request whose reply is read next. The other side can refuse it, for example as too large,
        and close the connection before it has read everything. Its reply can still be there."""
        try:
            self.write(data)
        except (ConnectionError, ssl.SSLError):
            pass

    def finish(self) -> None:
        """Close after the last reply. What still arrives is read for a moment, because the other side
        can lose the reply when the connection is closed over unread data."""
        try:
            self._socket.shutdown(socket.SHUT_WR)
            self.allow(1)
            while self._more():
                self._held.clear()
        except (OSError, ValueError):
            pass
        self.close()

    def cut(self) -> None:
        """End the connection from another thread, also while this one waits for it."""
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        self._socket.close()

    def __enter__(self) -> "Line":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _look_up(address: Address, seconds: float) -> list[str]:
    """The IP addresses of a host. The system can take minutes for this, so it runs beside."""
    try:
        return [str(ipaddress.ip_address(address.host))]
    except ValueError:
        pass
    if not _lookups.acquire(blocking=False):
        raise OSError("Too many name lookups are running at once")
    found: queue.SimpleQueue[Any] = queue.SimpleQueue()

    def look() -> None:
        try:
            found.put(socket.getaddrinfo(address.host, address.port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as error:
            found.put(error)
        finally:
            _lookups.release()

    try:
        threading.Thread(target=look, name="wwaa-look-up", daemon=True).start()
    except RuntimeError as error:
        _lookups.release()
        raise OSError("No thread could be started for the name lookup") from error
    try:
        result = found.get(timeout=max(seconds, 0))
    except queue.Empty:
        raise TimeoutError("The name service did not answer in time") from None
    if isinstance(result, Exception):
        raise OSError("The host name was not found") from result
    return list(dict.fromkeys(entry[4][0] for entry in result))[:_MOST_ADDRESSES]


class Internet:
    """The transport for other computers: HTTPS and the frame binding (WWAP Core, section 9).

    Each message has a connection of its own. A redirect is never followed, and the settings of
    this computer for a web proxy are not used. The certificate of the other side is checked,
    and it proves only that you reached this address: compare the identity in the manifest too
    (WIR-044).

    `tls` replaces the usual settings, for example to accept the certificate of your own
    network. Addresses come from the manifests of other parties. So that none of them can send
    this agent to the machines around it, an address of this computer or of a private network is
    refused unless `private=True`. Plain `http://` always means this computer.
    """

    def __init__(self, *, tls: ssl.SSLContext | None = None, private: bool = False):
        self._tls = tls or _usual_tls()
        self._private = private

    def send(self, locator: str, operation: str, body: Mapping[str, Any], *,
             timeout: float = TIMEOUT) -> dict[str, Any]:
        """See `Transport.send`. `timeout` counts for the whole message with its reply."""
        address = parse_address(locator)
        raw = pack(operation, body)
        if address.scheme in ("https", "http"):
            from .http_client import carry
        else:
            from .frame import carry
        with self._reach(address, timeout) as line:
            try:
                note, reply = carry(line, address, operation, raw)
            except (OSError, EOFError, ValueError) as error:
                raise NoReply(f"No readable reply came from {address}, so nobody knows whether the request arrived. "
                              f"{_reason(error)}") from error
        return unpack(operation, reply, note=note)

    def _allowed(self, address: Address, ip: str) -> bool:
        if address.scheme == "http":
            return address.host in _LOCAL_HTTP and ipaddress.ip_address(ip).is_loopback
        return self._private or is_public(ip)

    def _reach(self, address: Address, seconds: float) -> Line:
        """A connection to the address. Until this returns, nothing of the message has left."""
        end = time.monotonic() + seconds
        try:
            found = _look_up(address, seconds)
        except OSError as error:
            raise Unreachable(f"{address} cannot be reached. {_reason(error)}") from error
        # The IP address that was checked is the one that is used. The name is not looked up again.
        allowed = [ip for ip in found if self._allowed(address, ip)]
        if not allowed:
            raise Unreachable(*(
                (f"{address} cannot use http://, because http:// sends without protection and only works for "
                 "127.0.0.1, [::1] or localhost.",
                 "Use its https:// address, or use http://127.0.0.1 on this computer.")
                if address.scheme == "http" else
                (f"{address} is an address of this computer or of a private network.",
                 "If you know it and want to use it, make the transport with Internet(private=True).")))
        failed: OSError | None = None
        for number, ip in enumerate(allowed):
            share = (end - time.monotonic()) / (len(allowed) - number)
            try:
                return self._open(address, ip, share, end)
            except OSError as error:
                failed = error
        raise Unreachable(f"{address} cannot be reached. {_reason(failed)}") from failed

    def _open(self, address: Address, ip: str, share: float, end: float) -> Line:
        if share <= 0:
            raise TimeoutError
        share_end = min(time.monotonic() + share, end)
        connection = socket.create_connection((ip, address.port), timeout=share)
        try:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if address.scheme != "http":
                left = share_end - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                connection.settimeout(left)
                connection = self._tls.wrap_socket(connection, server_hostname=address.host)
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            return Line(connection, left)
        except BaseException:
            connection.close()
            raise


def _usual_tls() -> ssl.SSLContext:
    places = ssl.get_default_verify_paths()
    context = ssl.create_default_context()
    if places.cafile is None and places.capath is None and not context.cert_store_stats()["x509_ca"]:
        # Some installations of Python for macOS know no certificate authority. httpx brings a list.
        import certifi
        context.load_verify_locations(certifi.where())
    return context


def _reason(error: BaseException | None) -> str:
    """What went wrong with a connection, in words that do not depend on the system."""
    if isinstance(error, ssl.SSLCertVerificationError):
        return f"Its certificate is not accepted: {error.verify_message}."
    if isinstance(error, TimeoutError):
        return "It did not answer in time."
    if isinstance(error, ConnectionRefusedError):
        return "Nothing listens there."
    if isinstance(error, (ConnectionError, EOFError)):
        return "The connection was closed."
    if isinstance(error, ssl.SSLError):
        return "The protected connection failed."
    return f"{str(error).rstrip('.')}." if type(error) in (OSError, ValueError) else "The network reports an error."
