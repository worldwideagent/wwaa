"""Bytes, digests, identifiers and instants of WWAP Core, sections 3 and 4.

Everything that comes from another party goes through `parse` first. It bounds the
size and the nesting before it builds any object.
"""
import base64
import binascii
import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping

from .errors import Refused

MAX_INTEGER = 9007199254740991
MAX_DEPTH = 64
MAX_RECORD_BYTES = 262_144
MAX_MESSAGE_BYTES = 4_194_304
# A record inside a message counts its own levels, and the message adds up to 4 (WIR-047).
MAX_MESSAGE_DEPTH = MAX_DEPTH + 4
DIGEST_ALGORITHM = "shake256-512"
_DIGEST_ALGORITHMS = frozenset({DIGEST_ALGORITHM})

_BRACKETS_AND_STRINGS = re.compile(r'"(?:[^"\\]++|\\.)*+"?|[\[{]+|[\]}]+', re.DOTALL)
_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]{0,15})")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
_INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9._~-]{1,128}")


def _malformed(detail: str) -> Refused:
    return Refused("MALFORMED", detail)


def _deeper(text: str, most: int) -> bool:
    level = 0
    for match in _BRACKETS_AND_STRINGS.finditer(text):
        mark = text[match.start()]
        if mark in "[{":
            level += match.end() - match.start()
            if level > most:
                return True
        elif mark in "]}":
            level -= match.end() - match.start()
    return False


def _members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _malformed("A member name occurs twice")
    return result


def _integer(text: str) -> int:
    if text == "-0" or not _INTEGER.fullmatch(text) or abs(int(text)) > MAX_INTEGER:
        raise _malformed("A number is outside the range of exact integers")
    return int(text)


def _no_number(text: str) -> Any:
    raise _malformed("A number is not an integer")


def parse(raw: bytes, *, max_bytes: int = MAX_MESSAGE_BYTES, max_depth: int = MAX_DEPTH) -> dict[str, Any]:
    """Read one JSON object from received bytes (WIR-001).

    Pass `max_bytes=MAX_RECORD_BYTES` for a single record. Pass
    `max_depth=MAX_MESSAGE_DEPTH` for the body of a binding, which carries records.
    """
    if len(raw) > max_bytes:
        raise Refused("TOO_LARGE", f"The limit is {max_bytes} bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise _malformed("The text is not UTF-8") from None
    if text.startswith("\ufeff"):
        raise _malformed("The text begins with a byte order mark")
    if _deeper(text, max_depth):
        raise _malformed(f"The nesting is deeper than {max_depth} levels")
    try:
        value = json.loads(text, object_pairs_hook=_members, parse_int=_integer,
                           parse_float=_no_number, parse_constant=_no_number)
        if "\\u" in text:
            json.dumps(value, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        raise _malformed("A string has an unpaired surrogate") from None
    except ValueError:
        raise _malformed("The text is not JSON") from None
    if not isinstance(value, dict):
        raise _malformed("The text is not a JSON object")
    return value


def _ordered(value: Any, room: int) -> Any:
    """Copy a value with the member order of RFC 8785, and refuse what JSON cannot say exactly."""
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        if abs(value) > MAX_INTEGER:
            raise _malformed("A number is outside the range of exact integers")
        return int(value)
    if room == 0:
        raise _malformed("The nesting is too deep")
    if isinstance(value, Mapping):
        if not all(isinstance(name, str) for name in value):
            raise _malformed("A member name is not text")
        return {name: _ordered(value[name], room - 1)
                for name in sorted(value, key=lambda name: name.encode("utf-16-be"))}
    if isinstance(value, (list, tuple)):
        return [_ordered(item, room - 1) for item in value]
    raise _malformed(f"A record cannot contain a value of type {type(value).__name__}")


def canonical(value: Any, *, max_depth: int = MAX_MESSAGE_DEPTH) -> bytes:
    """`C(x)`: the serialization of RFC 8785 (WIR-002)."""
    try:
        return json.dumps(_ordered(value, max_depth), ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        raise _malformed("A string has an unpaired surrogate") from None


def signed_bytes(record: Mapping[str, Any]) -> bytes:
    """`P` of WIR-011. Check first that `type` and `version` are the expected ones."""
    kind, version = record.get("type"), record.get("version")
    if not isinstance(kind, str) or not kind.isascii() or type(version) is not int:
        raise _malformed("A record needs a type and a version")
    body = {name: value for name, value in record.items() if name != "signatures"}
    return f"{kind}/{version}".encode("ascii") + b"\x00" + canonical(body)


def supports_digest(algorithm: str) -> bool:
    return algorithm in _DIGEST_ALGORITHMS


def other_digest_algorithms() -> tuple[str, ...]:
    """Supported ways of naming a record besides the one used for new records."""
    return tuple(sorted(_DIGEST_ALGORITHMS - {DIGEST_ALGORITHM}))


def _digest(data: bytes, algorithm: str) -> str:
    if algorithm not in _DIGEST_ALGORITHMS:
        raise Refused("UNSUPPORTED_SUITE", f"The digest algorithm {algorithm} is not implemented here")
    whole = algorithm.encode("ascii") + b"\x00" + data
    return f"{algorithm}:{hashlib.shake_256(whole).hexdigest(64)}"


def digest(record: Mapping[str, Any], algorithm: str = DIGEST_ALGORITHM) -> str:
    """The name of a record under the named algorithm. Signatures do not change it (WIR-012, 013)."""
    return _digest(signed_bytes(record), algorithm)


def raw_digest(data: bytes, algorithm: str = DIGEST_ALGORITHM) -> str:
    """The digest of exact bytes under the named algorithm (WIR-012, 013)."""
    return _digest(b"wwap.raw/1\x00" + bytes(data), algorithm)


def b64(data: bytes) -> str:
    """base64url without padding (WIR-014)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(text: str, size: int | None = None) -> bytes:
    """Read base64url. Padding, unused bits that are not zero and another size are refused."""
    if not isinstance(text, str) or not _BASE64URL.fullmatch(text):
        raise _malformed("The text is not base64url without padding")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise _malformed("The text is not base64url") from None
    if b64(data) != text:
        raise _malformed("The unused bits of the base64url text are not zero")
    if size is not None and len(data) != size:
        raise _malformed(f"Expected {size} bytes and got {len(data)}")
    return data


def new_identifier() -> str:
    """A new identifier with 128 random bits (WIR-010)."""
    return secrets.token_urlsafe(16)


def is_identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER.fullmatch(value))


def format_time(instant: datetime) -> str:
    """Write an instant (WIR-008). A part of a second is cut off."""
    if instant.tzinfo is None:
        raise ValueError("An instant needs a time zone")
    utc = instant.astimezone(timezone.utc)
    return f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}Z"


def parse_time(text: str) -> datetime:
    """Read an instant (WIR-008). The result is aware and in UTC."""
    match = _INSTANT.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise _malformed("An instant has the form YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime(*map(int, match.groups()), tzinfo=timezone.utc)
    except ValueError:
        raise _malformed("This date or time does not exist") from None
