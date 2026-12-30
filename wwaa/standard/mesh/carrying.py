"""Packs, lists of what was taken, and bundles of the Bundle Protocol (MSH-048, MSH-049, MSH-051)."""
import struct
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Any

from .. import frames
from ..encoding import format_time, raw_digest
from ..errors import Refused
from ..records import Record, counter
from . import rules
from .bundled import frame, read_header, require
from .forms import build, check, check_put, object_names
from .slots import next_revision
from .tree import RunningRoot

Read = Callable[[int], bytes]


# Lists of names

def held_set(issuer: str, names: Iterable[str], at: datetime, *, state: str = "held", last_revision: int = 0) -> Record:
    """An unsigned `wwap.held` record over these names in their order (MSH-012, MSH-022, MSH-048, MSH-049).

    `state` is `delivered` when the recipient of parcels says that they arrived. The slot
    contains the root, so `last_revision` matters only for the same list again.
    """
    root = RunningRoot()
    for name in names:
        root.add(name)
    revision = next_revision(at, last_revision)
    require(revision is not None, "BUSY", "This revision was used already. Wait for the next second")
    return build("wwap.held", issuer=issuer, of={"kind": "set", "name": None}, root=root.root,
                 count=counter(root.count), size=None, **{"from": "0"}, to=counter(root.count), state=state,
                 revision=counter(revision), withdrawn=False, issued_at=format_time(at),
                 expires_at=format_time(at + timedelta(seconds=rules.RECORD_LIFE)))


def is_list(body: Record) -> bool:
    """Whether the body of a `put` contains only a `wwap.held` record of kind `set`."""
    if body["objects"] or len(body["records"]) != 1 or body["records"][0].get("type") != "wwap.held":
        return False
    try:
        return check(body["records"][0], "wwap.held")["of"]["kind"] == "set"
    except Refused:
        return False


# Packs

def write_pack(bodies: Iterable[Record], closing: Record | None = None) -> Iterator[bytes]:
    """The frames of a pack, one after another (MSH-049).

    `closing` is the body with the signed list of `held_set`. The names for it are those of
    `forms.object_names` of each body before, in order.
    """
    for body in bodies:
        yield frame("put", check_put(body))
    if closing is not None:
        require(is_list(closing), "MALFORMED", "A pack ends with a list of names alone")
        yield frame("put", closing)


class PackReader:
    """Reads a pack from a stranger, frame by frame, and never a frame that is too long.

    Go through it once. It gives each complete `put` body except the list at the end. Then
    `state` is `complete`, `incomplete` or `unknown`, `code` is the reason when a damaged
    frame ended it, and `frames` says how far it came. Verify every record as if it came
    from the network, and the one in `closing` too, which is the body with the list.
    """

    def __init__(self, read: Read | bytes):
        self._read = BytesIO(read).read if isinstance(read, bytes) else read
        self._names = RunningRoot()
        self.frames = 0
        self.state = "unknown"
        self.code: str | None = "MALFORMED" if isinstance(read, bytes) and not read else None
        self.closing: Record | None = None

    def __iter__(self) -> Iterator[Record]:
        waiting: Record | None = None
        while True:
            try:
                body = self._next()
            except Refused as refusal:
                self.code = refusal.code
                body = None
            if waiting is not None and (body is not None or self.code is not None):
                # Something follows, so this was no list at the end but a record like others.
                self._count(waiting)
                yield waiting
                waiting = None
            if body is None:
                break
            self.frames += 1
            if is_list(body):
                waiting = body
            else:
                self._count(body)
                yield body
        if waiting is not None:
            self.closing, there = waiting, waiting["records"][0]
            fits = (there["root"], there["count"]) == (self._names.root, str(self._names.count))
            self.state = "complete" if fits else "incomplete"

    def _count(self, body: Record) -> None:
        for name in object_names(body):
            self._names.add(name)

    def _next(self) -> Record | None:
        raw = self._read(frames.HEADER_BYTES)
        if not raw:
            return None
        header = read_header(raw)
        require(header.operation == "put", "UNSUPPORTED_RECORD", "A pack contains only put requests")
        require(not header.response, "MALFORMED", "A pack contains no responses")
        return check_put(frames.read_body(header, self._read(header.size)))


def read_payload(raw: bytes) -> list[Record]:
    """Every `put` body of a payload. Refuses it whole when a frame is damaged."""
    reader = PackReader(raw)
    bodies = list(reader)
    require(reader.code is None, reader.code or "", "A frame in the payload is damaged")
    # Here a list is a record like others, for example that parcels were delivered.
    return bodies if reader.closing is None else [*bodies, reader.closing]


# Bundles, RFC 9171

_EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)
_PAYLOAD, _AGE, _HOPS = 1, 7, 10
_CRC32C = 2
_FRAGMENT, _DELETE_IF_UNKNOWN = 0x01, 0x04
_UINT, _BYTES, _TEXT, _ARRAY = 0, 2, 3, 4
_BREAK = 0xFF


def crc32c(raw: bytes, polynomial: int = 0x82F6_3B78, ones: int = 0xFFFF_FFFF) -> int:
    """The CRC-32C of RFC 4960, or CRC-16 X-25 with the other parameters."""
    value = ones
    for byte in raw:
        value ^= byte
        for _ in range(8):
            value = value >> 1 ^ (polynomial if value & 1 else 0)
    return value ^ ones


def _head(kind: int, value: int) -> bytes:
    if value < 24:
        return bytes((kind << 5 | value,))
    size = next(size for size in (1, 2, 4, 8) if value < 1 << 8 * size)
    return bytes((kind << 5 | 23 + size.bit_length(),)) + value.to_bytes(size, "big")


def _write(value: Any) -> bytes:
    """The deterministic CBOR encoding of the few kinds that a bundle needs."""
    if isinstance(value, int):
        return _head(_UINT, value)
    if isinstance(value, bytes):
        return _head(_BYTES, len(value)) + value
    if isinstance(value, str):
        return _head(_TEXT, len(value.encode())) + value.encode()
    return _head(_ARRAY, len(value)) + b"".join(map(_write, value))


class _Reader:
    """Reads the same few kinds. Nothing nests deeper than the parts of a bundle do."""

    def __init__(self, raw: bytes, start: int = 0):
        self.raw, self.at = raw, start

    def take(self, size: int) -> bytes:
        require(size <= len(self.raw) - self.at, "MALFORMED", "The bundle ends too early")
        self.at += size
        return self.raw[self.at - size:self.at]

    def head(self) -> tuple[int, int]:
        first = self.take(1)[0]
        kind, value = first >> 5, first & 31
        if value >= 24:
            require(value <= 27, "MALFORMED", "The bundle has a length that is not allowed")
            size = 1 << value - 24
            value = int.from_bytes(self.take(size), "big")
            least = 24 if size == 1 else 1 << 4 * size
            require(value >= least, "MALFORMED", "The bundle is not in deterministic encoding")
        return kind, value

    def value(self, expected: int) -> Any:
        kind, value = self.head()
        require(kind == expected, "MALFORMED", "A part of the bundle has another kind")
        if kind == _BYTES:
            return self.take(value)
        if kind == _TEXT:
            try:
                return self.take(value).decode()
            except UnicodeDecodeError:
                raise Refused("MALFORMED", "A name in the bundle is not text") from None
        return value


@dataclass(frozen=True)
class Bundle:
    """What a bundle says about itself. `source` is a hint and never a proof. Times are in milliseconds."""
    destination: str
    source: str | None
    created: int
    number: int
    lifetime: int
    age: int | None
    hops: int | None
    payload: bytes
    fragment: tuple[int, int] | None = None
    payload_name: str = ""

    @property
    def copy_of(self) -> tuple[str | None, int, int, tuple[int, int] | None, str]:
        """The same for a second copy (MSH-048). That saves only work."""
        return self.source, self.created, self.number, self.fragment, self.payload_name or raw_digest(self.payload)


def dtn_time(at: datetime) -> int:
    """Milliseconds since 2000. Without a trusted clock use 0, and a stored number that never starts again."""
    return (at - _EPOCH) // timedelta(milliseconds=1)


def endpoint(identity: str, service: str = "msg") -> str:
    """The name of a node in the Bundle Protocol, for example as an address of the binding `bpv7`."""
    return f"dtn://{identity.replace(':', '.')}/{service}"


def _with_crc(parts: list[Any]) -> bytes:
    empty = _write([*parts, bytes(4)])
    return empty[:-4] + struct.pack(">I", crc32c(empty))


def _block(kind: int, number: int, content: bytes) -> bytes:
    return _with_crc([kind, number, 0, _CRC32C, content])


def write_bundle(to: str, sender: str, payload: bytes, *, created: int, number: int, lifetime: int, age: int = 0,
                 hops: int = 0) -> bytes:
    """Make a bundle for the next node. `payload` is one or more `put` frames, unchanged.

    `lifetime` is not longer than the period of what is inside. Begin with 0 `hops` again
    when a parcel is sent on.
    """
    primary = [7, 0, _CRC32C, [1, endpoint(to)[4:]], [1, endpoint(sender, "")[4:]], [1, 0], [created, number], lifetime]
    blocks = (_block(_AGE, 2, _write(age)), _block(_HOPS, 3, _write([rules.BUNDLE_HOPS, hops])),
              _block(_PAYLOAD, 1, payload))
    return b"\x9f" + _with_crc(primary) + b"".join(blocks) + b"\xff"


def _name(reader: _Reader) -> str | None:
    """An endpoint of the scheme `dtn`. None for `dtn:none` and for one of another scheme."""
    require(reader.value(_ARRAY) == 2, "MALFORMED", "An endpoint has a scheme and a name")
    scheme = reader.value(_UINT)
    kind, value = reader.head()
    if scheme == 1 and kind == _TEXT:
        reader.at -= len(_head(kind, value))
        return "dtn:" + reader.value(_TEXT)
    if kind == _ARRAY and scheme != 1:
        require(value <= 3, "MALFORMED", "An endpoint has a name that is not allowed")
        for _ in range(value):
            reader.value(_UINT)
        return None
    require((scheme, kind, value) == (1, _UINT, 0), "MALFORMED", "An endpoint has a name that is not allowed")
    return None


def _check_crc(raw: bytes, start: int, reader: _Reader, kind: int = _CRC32C) -> None:
    there = reader.value(_BYTES)
    require(len(there) == 2 * kind, "MALFORMED", "A checksum has the wrong length")
    blank = raw[start:reader.at - 2 * kind] + bytes(2 * kind)
    if kind == 1:
        crc = crc32c(blank, 0x8408, 0xFFFF)
        require(there == crc.to_bytes(2, "big"), "MALFORMED", "A block of the bundle is damaged")
    else:
        require(there == struct.pack(">I", crc32c(blank)), "MALFORMED", "A block of the bundle is damaged")


def _primary(raw: bytes, reader: _Reader) -> dict[str, Any]:
    start = reader.at
    require(reader.value(_ARRAY) in (9, 11) and reader.value(_UINT) == 7, "MALFORMED",
            "This is not a whole bundle of version 7")
    flags = reader.value(_UINT)
    crc = reader.value(_UINT)
    require(crc in (0, _CRC32C), "MALFORMED", "The first block has another checksum")
    names = [_name(reader) for _ in range(3)]
    require(reader.value(_ARRAY) == 2, "MALFORMED", "A creation time has two parts")
    created, number = reader.value(_UINT), reader.value(_UINT)
    lifetime = reader.value(_UINT)
    fragment = (reader.value(_UINT), reader.value(_UINT)) if flags & _FRAGMENT else None
    if crc:
        _check_crc(raw, start, reader, crc)
    return {"destination": names[0] or "", "source": names[1], "created": created, "number": number,
            "lifetime": lifetime, "fragment": fragment}


def _next_block(raw: bytes, reader: _Reader) -> tuple[int, bytes]:
    start = reader.at
    parts = reader.value(_ARRAY)
    kind, _, flags, crc = (reader.value(_UINT) for _ in range(4))
    require(crc in (0, 1, _CRC32C), "MALFORMED", "A block has another kind of CRC")
    require(parts == (5 if crc == 0 else 6), "MALFORMED", "A block has another number of parts")
    require(kind in (1, 6, 7, 10) or not flags & _DELETE_IF_UNKNOWN, "MALFORMED",
            "An unknown block asks to delete the bundle")
    content = reader.value(_BYTES)
    if crc:
        _check_crc(raw, start, reader, crc)
    return kind, content


def _hops(content: bytes) -> int:
    reader = _Reader(content)
    require(reader.value(_ARRAY) == 2, "MALFORMED", "A hop count has two parts")
    limit, count = reader.value(_UINT), reader.value(_UINT)
    require(reader.at == len(content), "MALFORMED", "A block of the bundle has further bytes")
    require(count <= limit, "NOT_CURRENT", "The bundle made too many hops")
    return count


def _age(content: bytes) -> int:
    reader = _Reader(content)
    age = reader.value(_UINT)
    require(reader.at == len(content), "MALFORMED", "A block of the bundle has further bytes")
    return age


def _parse_bundle(raw: bytes) -> tuple[dict[str, Any], dict[int, bytes]]:
    require(raw[:1] == b"\x9f", "MALFORMED", "This is not a bundle")
    reader = _Reader(raw, 1)
    members = _primary(raw, reader)
    blocks: dict[int, bytes] = {}
    while _PAYLOAD not in blocks:
        kind, content = _next_block(raw, reader)
        require(kind not in blocks or kind not in (_AGE, _HOPS), "MALFORMED", "A block of the bundle is there twice")
        blocks[kind] = content
    require(raw[reader.at:] == bytes((_BREAK,)), "MALFORMED", "The payload is not the end of the bundle")
    return members, blocks


def _checked_bundle(members: dict[str, Any], blocks: dict[int, bytes], me: str, at: datetime | None) -> Bundle:
    require(members["destination"] == endpoint(me), "BINDING_MISMATCH", "The bundle is for another node")
    age = _age(blocks[_AGE]) if _AGE in blocks else None
    hops = _hops(blocks[_HOPS]) if _HOPS in blocks else None
    elapsed = dtn_time(at) - members["created"] if at is not None and members["created"] else age or 0
    require(elapsed <= members["lifetime"], "NOT_CURRENT", "The lifetime of the bundle has ended")
    return Bundle(**members, payload=blocks[_PAYLOAD], age=age, hops=hops, payload_name=raw_digest(blocks[_PAYLOAD]))


def read_bundle(raw: bytes, me: str, at: datetime | None = None) -> Bundle:
    """Read a bundle that reached the node `me`, checking hops and lifetime (MSH-051)."""
    members, blocks = _parse_bundle(raw)
    require(members["fragment"] is None, "EVIDENCE_MISSING", "The other fragments are missing")
    return _checked_bundle(members, blocks, me, at)


def read_fragments(raws: Iterable[bytes], me: str, at: datetime | None = None) -> Bundle:
    """Read a whole bundle or all its fragments in any order (MSH-051)."""
    parsed = [_parse_bundle(raw) for raw in raws]
    bundles = [_checked_bundle(members, blocks, me, at) for members, blocks in parsed]
    first = bundles[0]
    if first.fragment is None:
        require(len(bundles) == 1, "MALFORMED", "These are separate bundles")
        return first
    require(all((bundle.source, bundle.created, bundle.number, bundle.fragment[1])
                == (first.source, first.created, first.number, first.fragment[1]) for bundle in bundles),
            "BINDING_MISMATCH", "These fragments belong to different bundles")
    payload = b""
    for bundle in sorted(bundles, key=lambda bundle: bundle.fragment[0]):
        offset = bundle.fragment[0]
        require(offset <= len(payload), "EVIDENCE_MISSING", "A fragment is missing")
        payload += bundle.payload[len(payload) - offset:]
    require(len(payload) == first.fragment[1], "EVIDENCE_MISSING", "The last fragment is missing")
    return replace(first, payload=payload)


def copy_name(raw: bytes) -> tuple[Any, ...]:
    """The fields by which a second copy of a bundle is recognised (MSH-048)."""
    members, blocks = _parse_bundle(raw)
    return (members["source"], members["created"], members["number"], members["fragment"],
            raw_digest(blocks[_PAYLOAD]))
