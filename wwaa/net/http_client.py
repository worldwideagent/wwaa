"""HTTPS as the sender of a message sees it (WWAP Core, section 9.1), and the parts of HTTP that both sides use.

`wwaa.net.Internet` is the way in. Nothing here follows a redirect, stores a cookie or unpacks
a compressed reply, and every size is limited before anything is read.
"""
import re

from ..standard.encoding import MAX_MESSAGE_BYTES
from . import Address, Line, Unreachable

__all__ = ["MANIFEST", "PATHS", "Headers", "carry", "read_headers"]

MANIFEST = "/wwap/manifest"
PATHS = {
    "quote": "/wwap/v1/quotes",
    "accept": "/wwap/v1/consultations",
    "lookup": "/wwap/v1/operations/lookup",
    "open-operations": "/wwap/v1/operations/open",
    "submit": "/wwap/v1/records",
    "close": "/wwap/v1/operations/close",
}
"""Where each operation goes with POST. The manifest is read with GET."""

Headers = dict[str, list[str]]
"""The values of each header by its name in small letters."""

MAX_LINE = 8_192
_MAX_HEADERS = 32_768
_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: .*)?")
_NUMBER = re.compile(r"[0-9]{1,15}")
_CHUNK = re.compile(rb"([0-9A-Fa-f]{1,8})[ \t]*(?:;.*)?")


def read_headers(line: Line) -> Headers:
    """The header lines up to the empty one. `ValueError` when they are too long or have a wrong form."""
    headers: Headers = {}
    left = _MAX_HEADERS
    while text := line.readline(MAX_LINE):
        left -= len(text) + 2
        name, colon, value = text.partition(b":")
        if left < 0 or not colon or not _NAME.fullmatch(name) or _CONTROL.search(value):
            raise ValueError("The headers are too long or have a wrong form")
        headers.setdefault(name.decode("ascii").lower(), []).append(value.strip(b" \t").decode("latin-1"))
    return headers


def body_size(headers: Headers) -> int | None:
    """The number in `Content-Length`, or None when it is missing. Several values are an error."""
    values = headers.get("content-length", [])
    if not values:
        return None
    if len(values) != 1 or not _NUMBER.fullmatch(values[0]):
        raise ValueError("The length of the body is not clear")
    return int(values[0])


def _chunk_size(text: bytes) -> int:
    size = _CHUNK.fullmatch(text)
    if size is None:
        raise ValueError("A part of the reply has no length")
    return int(size[1], 16)


def _chunks(line: Line) -> bytes:
    whole = bytearray()
    while size := _chunk_size(line.readline(MAX_LINE)):
        if len(whole) + size > MAX_MESSAGE_BYTES:
            raise ValueError("The reply is too large")
        whole += line.read(size)
        if line.readline(2):
            raise ValueError("A part of the reply has the wrong length")
    return bytes(whole)


def _to_the_end(line: Line) -> bytes:
    whole = bytearray()
    while piece := line.receive():
        whole += piece
        if len(whole) > MAX_MESSAGE_BYTES:
            raise ValueError("The reply is too large")
    return bytes(whole)


def _read_body(line: Line, headers: Headers) -> bytes:
    if any(value.lower() != "identity" for value in headers.get("content-encoding", [])):
        raise ValueError("The reply is compressed, although nobody asked for this")
    coding = [value.lower() for value in headers.get("transfer-encoding", [])]
    if coding:
        if coding != ["chunked"]:
            raise ValueError("The reply has a coding that is not known here")
        return _chunks(line)
    size = body_size(headers)
    if size is None:
        return _to_the_end(line)
    if size > MAX_MESSAGE_BYTES:
        raise ValueError("The reply is too large")
    return line.read(size)


def _read_reply(line: Line) -> tuple[int, Headers, bytes]:
    status = 0
    while status < 200:  # A server can send short notes with a status below 200 before its reply.
        first = _STATUS.fullmatch(line.readline(MAX_LINE))
        if first is None:
            raise ValueError("This is not a reply of a web server")
        status, headers = int(first[1]), read_headers(line)
    return status, headers, b"" if status in (204, 304) else _read_body(line, headers)


def carry(line: Line, address: Address, operation: str, raw: bytes) -> tuple[str, bytes]:
    """Send one request over a new connection. Returns a note about the reply, and its bytes."""
    if operation != "manifest" and operation not in PATHS:
        raise Unreachable(f"The operation {operation!r} has no path in the HTTPS binding, so nothing was sent.")
    first, head = f"GET {MANIFEST}", ""
    if operation != "manifest":
        first, head = f"POST {PATHS[operation]}", f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n"
    head = (f"{first} HTTP/1.1\r\nHost: {address.authority}\r\nUser-Agent: wwaa-sdk\r\n"
            f"Accept: application/json, application/problem+json\r\nAccept-Encoding: identity\r\n"
            f"Connection: close\r\n{head}\r\n")
    line.write_request(head.encode("ascii") + (raw if operation != "manifest" else b""))
    status, _, reply = _read_reply(line)
    if 300 <= status < 400:
        raise ValueError("The server names another address, and a record is never sent on to another one")
    return f"The HTTP status is {status}.", reply
