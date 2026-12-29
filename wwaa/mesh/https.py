"""The binding `https` of the mesh (MSH-009, MSH-019, MSH-026, MSH-057 to MSH-059).

The name of a host, its certificate and whoever issued that prove nothing here. The key does,
because a signed node record names it. So a node needs no domain and no certificate authority,
and somebody who takes over a name or an address gets no question that is private.

Nothing outside the encrypted part of a connection says what it carries: the TLS settings, the
certificate and the port are ordinary ones.
"""
import asyncio
import logging
import os
import re
import secrets
import socket
import ssl
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from threading import Event, Lock
from typing import Any, NamedTuple, TypeVar

from ..errors import NoReply, Unreachable
from ..net import Address, Line, _look_up, _reason, parse
from ..net.http_client import Headers, _read_reply, body_size
from ..net.http_server import SLOWEST, HttpServer, Limits, _read_head, _response
from ..standard.encoding import MAX_MESSAGE_BYTES, b64, canonical, raw_digest, unb64
from ..standard.errors import Refused
from ..standard.mesh import rules
from ..standard.mesh.addresses import HostPort, host_port
from ..standard.mesh.bundled import read_problem
from .asking import Carried, WrongKey

__all__ = ["Certificate", "Https", "MeshServer", "certificate", "secret_prefix"]

_log = logging.getLogger("wwaa.mesh")
_T = TypeVar("_T")
_BELOW = "/wwap/v1/mesh/"
_OBJECT = re.compile(r"objects/([a-z0-9-]{1,64})/([0-9a-f]{1,256})")
_NAME = re.compile(r"([a-z0-9-]{1,64}):([0-9a-f]{1,256})")
_OPERATIONS = {"find", "put", "report"}
_LONGEST = 120.0
"""Seconds. A reply that comes byte by byte must not keep a place for longer."""


# Key agreement, MSH-059

_GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448", 4587: "SecP256r1MLKEM768",
           4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024"}
_UNKNOWN = "not told by this TLS library"


def _group_in(hello: bytes) -> str | None:
    """The key agreement in the bytes of a ServerHello (RFC 8446, sections 4.1.3 and 4.2.8)."""
    at = 4 + 2 + 32  # The header of the message, the version and the random bytes.
    at += 1 + hello[at] + 2 + 1  # The session identifier, the cipher suite and the compression.
    end = at + 2 + int.from_bytes(hello[at:at + 2], "big")
    at += 2
    while at + 4 <= end:
        kind, size = int.from_bytes(hello[at:at + 2], "big"), int.from_bytes(hello[at + 2:at + 4], "big")
        if kind == 51:
            group = int.from_bytes(hello[at + 4:at + 6], "big")
            return _GROUPS.get(group, f"group {group}")
        at += 4 + size
    return None


class _Agreement:
    """Notes the key agreement of connections. Python itself shows it only since version 3.15."""

    def __init__(self, context: ssl.SSLContext):
        self.name = _UNKNOWN
        try:
            context._msg_callback = self._look  # type: ignore[attr-defined]
        except (AttributeError, TypeError):
            pass

    def _look(self, _connection: Any, _way: str, _version: Any, _content: Any, kind: Any, data: bytes) -> None:
        if getattr(kind, "name", "") == "SERVER_HELLO":
            try:
                self.name = _group_in(data) or self.name
            except IndexError:
                pass


# The key and the certificate of a node, MSH-058

class Certificate(NamedTuple):
    """What a node shows in TLS."""
    context: ssl.SSLContext
    pin: str
    """The digest of its public key, for the `pins` of its locators (MSH-009)."""


def certificate(path: str | os.PathLike[str], hosts: Sequence[str]) -> Certificate:
    """The TLS key of a node with an ordinary self-made certificate. Both are kept in one private file.

    The key stays when the certificate is renewed, so the pin in cards and records stays right.
    Take a new key by moving the file away.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    file = Path(path)
    if file.exists():
        key = serialization.load_pem_private_key(file.read_bytes(), None)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    beside = file.with_name(f".{file.name}.{secrets.token_hex(4)}")
    handle = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "wb") as out:
        out.write(pem + _self_made(key, hosts))
    os.replace(beside, file)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(file)
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return Certificate(context, raw_digest(public))


def _self_made(key: Any, hosts: Sequence[str]) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, (hosts[0] if hosts else "localhost")[:64])])

    def alternative(host: str) -> x509.GeneralName:
        try:
            return x509.IPAddress(ip_address(host))
        except ValueError:
            return x509.DNSName(host)

    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=397))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([alternative(host) for host in hosts or ("localhost",)]),
                           critical=False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))


def secret_prefix() -> str:
    """A path for a node that does not want to be listed. It has 128 random bits (MSH-058)."""
    return f"/{secrets.token_hex(16)}"


def _pin_of(der: bytes) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    key = x509.load_der_x509_certificate(der).public_key()
    return raw_digest(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


# Asking

class _Slow(Line):
    """A connection that ends when the other side is silent, and not when a slow link needs longer."""

    def __init__(self, connection: socket.socket, silence: float):
        super().__init__(connection, silence)
        self._silence, self._last = silence, time.monotonic() + max(silence, _LONGEST)

    def _more(self) -> bool:
        self.allow(min(self._silence, self._last - time.monotonic()))
        return super()._more()


class Https:
    """Asks other nodes over HTTPS. Each message has its own connection, and no TLS session is taken up again."""

    bindings = frozenset({"https"})

    def __init__(self) -> None:
        # One thread for each place of MSH-028, and as many for the names of hosts and for what a person asks.
        self._threads = ThreadPoolExecutor(2 * rules.ATTEMPTS_AT_ONCE, "wwaa-mesh")
        self._count = Lock()
        self.agreements: Counter[str] = Counter()
        """How many connections used which key agreement. Never call a connection stronger than this (MSH-059)."""

    def close(self) -> None:
        self._threads.shutdown(wait=False, cancel_futures=True)

    def _beside(self, work: Callable[..., _T], *given: Any) -> Awaitable[_T]:
        return asyncio.get_running_loop().run_in_executor(self._threads, work, *given)

    async def carry(self, place: Mapping[str, Any], operation: str, body: Mapping[str, Any], *,
                    pins: Sequence[str], seconds: float, check: Callable[[str], None]) -> Carried:
        """See `Carrier.carry`."""
        where = host_port(place["binding"], place["address"])
        if where is None or place["binding"] not in self.bindings:
            raise Unreachable("This binding opens no connection over HTTPS.")
        raw = _request(where, operation, body)
        try:
            found = [str(where.literal)] if where.literal is not None else await self._beside(
                _look_up, Address("https", where.host, where.port), seconds)
        except OSError as error:
            raise Unreachable(f"{where.host} cannot be reached. {_reason(error)}") from error
        # A line must never be the result of a cancelled future. The same worker
        # opens and closes it even when the event loop has already stopped.
        cancelled = Event()

        def visit(address: str) -> Carried:
            key, agreement, line = self._open(where, address, tuple(pins), seconds)
            with line:
                with self._count:
                    self.agreements[agreement] += 1
                if cancelled.is_set():
                    raise asyncio.CancelledError
                reply = self._exchange(line, operation, raw, body)
            return Carried(reply, address, key, len(raw) + len(canonical(reply)))

        failed: Unreachable | None = None
        for address in found:
            check(address)
            try:
                return await self._beside(visit, address)
            except asyncio.CancelledError:
                cancelled.set()
                raise
            except WrongKey:
                raise
            except Unreachable as error:
                failed = error
        raise failed or Unreachable(f"{where.host} has no address.")

    def _open(self, where: HostPort, address: str, pins: Sequence[str], seconds: float) -> tuple[str, str, Line]:
        """Connect, and check the key before anything is sent."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # The pin decides, and the name, the issuer and the dates of the certificate say nothing (MSH-009).
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["http/1.1"])
        agreement = _Agreement(context)
        plain: socket.socket | None = None
        try:
            plain = socket.create_connection((address, where.port), timeout=seconds)
            plain.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            secure = context.wrap_socket(plain, server_hostname=where.host)
            plain = secure
            shown = secure.getpeercert(binary_form=True)
            key = _pin_of(shown) if shown else ""
        except (OSError, ValueError) as error:
            if plain is not None:
                plain.close()
            raise Unreachable(f"{address} cannot be reached. {_reason(error)}") from error
        if pins and key not in pins:
            secure.close()
            raise WrongKey("Somebody else answers at this address. Nothing was sent.")
        return key, agreement.name, _Slow(secure, seconds)

    def _exchange(self, line: Line, operation: str, raw: bytes, body: Mapping[str, Any]) -> dict[str, Any]:
        try:
            line.write_request(raw)
            status, _, reply = _read_reply(line)
        except (OSError, EOFError, ValueError) as error:
            raise NoReply(f"The node gave no readable answer. {_reason(error)}") from error
        if 300 <= status < 400:
            raise NoReply("The node named another address, and nothing is ever sent on to one.")
        if operation == "get" and status == 200:
            return {"name": body["name"], "bytes": b64(reply)}
        try:
            answered = parse(operation, reply)
            problem = read_problem(answered) if status != 200 else None
        except Refused as error:
            raise NoReply(f"The node gave no readable answer. The HTTP status is {status}. {error.detail}.") from error
        if problem is not None:
            raise problem
        return answered


def _request(where: HostPort, operation: str, body: Mapping[str, Any]) -> bytes:
    host = f"[{where.host}]" if ":" in where.host else where.host
    host = host if where.port == 443 else f"{host}:{where.port}"
    common = f"Host: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    if operation == "get":
        name = _NAME.fullmatch(body["name"])
        if name is None:
            raise Unreachable("This is not the name of an object.")
        return f"GET {where.path}{_BELOW}objects/{name[1]}/{name[2]} HTTP/1.1\r\n{common}\r\n".encode("ascii")
    if operation not in _OPERATIONS:
        raise Unreachable(f"The mesh has no operation {operation!r}.")
    raw = canonical(body)
    if len(raw) > MAX_MESSAGE_BYTES:
        raise Unreachable("This message is too large and was not sent.")
    return (f"POST {where.path}{_BELOW}{operation} HTTP/1.1\r\n{common}Content-Type: application/json\r\n"
            f"Content-Length: {len(raw)}\r\n\r\n").encode("ascii") + raw


# Answering

class _Page(Exception):
    """The answer of an ordinary web server."""

    def __init__(self, status: int):
        self.status = status


_TITLES = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 429: "Too Many Requests",
           500: "Internal Server Error"}


def _page(status: int, text: bytes | None = None) -> bytes:
    title = _TITLES[status]
    if text is None:
        text = (f"<html>\n<head><title>{status} {title}</title></head>\n<body>\n<h1>{status} {title}</h1>\n"
                "</body>\n</html>\n").encode()
    return (f"HTTP/1.1 {status} {title}\r\nContent-Type: text/html\r\nContent-Length: {len(text)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + text


class _Nobody:
    """`Server` wants an endpoint. The node gets the address of the caller as well, so it is asked directly."""


class MeshServer(HttpServer):
    """The door of a node: `find`, `get` and `put` below `prefix`, and an ordinary web server everywhere else.

    `answer` gets the operation, the body and the IP address of the caller. It is called in the
    thread of the connection. `pages` are the texts that the web server shows, by their path.
    """

    def __init__(self, answer: Callable[[str, dict[str, Any], str], dict[str, Any]], host: str = "0.0.0.0",
                 port: int = 0, *, tls: ssl.SSLContext | None = None, prefix: str = "", behind_proxy: bool = False,
                 pages: Mapping[str, bytes] | None = None, limits: Limits = Limits(seconds=rules.ATTEMPT_SILENCE)):
        super().__init__(_Nobody(), host, port, tls=tls, behind_proxy=behind_proxy,  # type: ignore[arg-type]
                         limits=limits)
        self._node, self._prefix, self._pages = answer, prefix, dict(pages or {})
        self._agreement = _Agreement(tls) if tls is not None else None

    @property
    def last_agreement(self) -> str:
        """The key agreement of the newest connection from outside (MSH-059)."""
        return self._agreement.name if self._agreement is not None else _UNKNOWN

    def _serve(self, line: Line, ip: str) -> None:
        try:
            reply = self._reply(line, ip)
        except _Page as page:
            reply = _page(page.status)
        line.allow(self._time_for(len(reply)))
        line.write(reply)
        line.finish()

    def _reply(self, line: Line, ip: str) -> bytes:
        """Whoever does not know the path learns nothing, so every error before that is a plain page."""
        try:
            with self._waiting(line):
                method, path, headers = _read_head(line)
            ip = self._caller(headers, ip)
            self._count(ip)
        except Refused as error:
            raise _Page(429 if error.code == "BUSY" else 400) from None
        if path in self._pages:
            return _page(200, self._pages[path])
        if not path.startswith(self._prefix + _BELOW):
            raise _Page(404)
        what = path.removeprefix(self._prefix + _BELOW)
        try:
            if (name := _OBJECT.fullmatch(what)) is not None and method == "GET":
                reply = self._node("get", {"name": f"{name[1]}:{name[2]}"}, ip)
                return _bytes(unb64(reply["bytes"]))
            if what not in _OPERATIONS or method != "POST":
                raise Refused("UNSUPPORTED_RECORD", "There is no operation with this path")
            return _response(True, self._node(what, parse(what, self._body(line, headers)), ip))
        except Refused as error:
            return _response(False, error.problem())
        except (OSError, EOFError):
            raise
        except Exception:
            _log.exception("The node made a mistake with a message")
            raise _Page(500) from None

    def _body(self, line: Line, headers: Headers) -> bytes:
        try:
            size = body_size(headers)
        except ValueError as error:
            raise Refused("MALFORMED", str(error)) from None
        if size is None or headers.keys() & {"transfer-encoding", "content-encoding"}:
            raise Refused("MALFORMED", "The body has to come as it is, with its length in Content-Length")
        if size > self.limits.body_bytes:
            raise Refused("TOO_LARGE", f"The limit is {self.limits.body_bytes} bytes")
        line.allow(self.limits.seconds + size / SLOWEST)
        return line.read(size)


def _bytes(data: bytes) -> bytes:
    return (f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len(data)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii") + data
