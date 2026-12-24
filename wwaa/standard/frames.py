"""The frame that carries the bodies over a WebSocket or a byte stream (WWAP Core, section 9.2).

Over a WebSocket, one binary message is one frame: use `encode` and `decode`. On a byte
stream read `HEADER_BYTES` bytes, call `read_header`, read the `size` that it gives, and
pass those bytes to `read_body`. A body that is too large is refused before it is read.
"""
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .data import registry
from .encoding import MAX_MESSAGE_DEPTH, canonical, parse
from .records import Record, require

__all__ = ["HEADER_BYTES", "Frame", "Header", "decode", "encode", "read_body", "read_header"]

_HEADER = struct.Struct(">4sBBHI")
_MAGIC = b"WWAP"
_VERSION = 0x53
_REQUEST, _RESPONSE = 0, 1
HEADER_BYTES = _HEADER.size


@dataclass(frozen=True)
class Header:
    operation: str
    response: bool
    size: int
    """The length of the body that follows, already compared with the limit of the operation."""


@dataclass(frozen=True)
class Frame:
    operation: str
    response: bool
    body: Record


def _operations(more: Iterable[str]) -> dict[int, tuple[str, int]]:
    """Name and largest body by operation byte: those of section 9.1, and `more` of the registry."""
    chosen = set(more)
    return {entry["code"]: (name, entry["max_body"]) for name, entry in registry("frame-operations").items()
            if entry["status"] == "active" or name in chosen}


def encode(operation: str, body: Mapping[str, Any], *, response: bool = False, more: Iterable[str] = ()) -> bytes:
    """Write one frame. A response repeats the operation of its request."""
    code, limit = next(((code, limit) for code, (name, limit) in _operations(more).items() if name == operation),
                       (None, 0))
    if code is None:
        raise ValueError(f"There is no frame operation {operation!r}")
    require(isinstance(body, Mapping), "MALFORMED", "The body of a frame is an object")
    data = canonical(body)
    require(len(data) <= limit, "TOO_LARGE", f"The limit of this operation is {limit} bytes")
    return _HEADER.pack(_MAGIC, _VERSION, code, _RESPONSE if response else _REQUEST, len(data)) + data


def read_header(raw: bytes, *, more: Iterable[str] = ()) -> Header:
    """Read the first 12 bytes of a frame (WIR-045).

    `more` names operations that the application serves beside those of section 9.1, from
    the entries of the registry that were deployed before.
    """
    require(len(raw) == HEADER_BYTES, "MALFORMED", f"The header of a frame has {HEADER_BYTES} bytes")
    magic, version, code, flags, size = _HEADER.unpack(raw)
    operations = _operations(more)
    require(code in operations, "UNSUPPORTED_RECORD", f"This operation is not implemented: {code}")
    name, limit = operations[code]
    require(size <= limit, "TOO_LARGE", f"The limit of this operation is {limit} bytes")
    require(magic == _MAGIC, "MALFORMED", "This is not a WWAP frame")
    require(version == _VERSION, "MALFORMED", "This is another frame version")
    require(flags in (_REQUEST, _RESPONSE), "MALFORMED", "A flag has no meaning here")
    return Header(name, flags == _RESPONSE, size)


def read_body(header: Header, raw: bytes) -> Record:
    """Read the body that follows a header. It has to be in canonical form."""
    require(len(raw) == header.size, "MALFORMED", "The body does not have the length in the header")
    body = parse(raw, max_bytes=header.size, max_depth=MAX_MESSAGE_DEPTH)
    require(canonical(body) == bytes(raw), "MALFORMED", "The body is not in canonical form")
    return body


def decode(message: bytes, *, more: Iterable[str] = ()) -> Frame:
    """Read one whole frame."""
    header = read_header(message[:HEADER_BYTES], more=more)
    return Frame(header.operation, header.response, read_body(header, message[HEADER_BYTES:]))
