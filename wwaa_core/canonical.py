"""Strict, interoperable WWAA JSON and domain separated identifiers."""

import base64
import hashlib
import json
import re

import rfc8785


class ProtocolError(ValueError):
    """Untrusted input broke a protocol rule. Decide by `code`, never by the text."""

    def __init__(self, message: str, code: str = "MALFORMED"):
        super().__init__(message)
        self.code = code


class _ProtocolTypeError(ProtocolError, TypeError):
    """Keep TypeError handlers for unsupported Python input types working."""


def _validate(value, depth=1):
    if isinstance(value, (dict, list, tuple)):
        if depth > 64:
            raise ProtocolError("JSON nesting limit exceeded")
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise _ProtocolTypeError("object keys must be strings")
                _validate(item, depth + 1)
        else:
            for item in value:
                _validate(item, depth + 1)
    elif isinstance(value, float):
        raise _ProtocolTypeError("floating-point protocol fields are forbidden")
    elif isinstance(value, int) and abs(value) > 9007199254740991:
        raise ProtocolError("wire integers larger than 53 bits must be decimal strings")


def canonical_bytes(obj) -> bytes:
    _validate(obj)
    try:
        return rfc8785.dumps(obj)
    except ValueError as error:
        raise ProtocolError(str(error)) from error


def _pairs(pairs):
    d = {}
    for key, value in pairs:
        if key in d:
            raise ProtocolError("duplicate JSON member")
        d[key] = value
    return d


def strict_loads(raw):
    """Parse one JSON value from a peer. Every refusal is a ProtocolError."""
    if not isinstance(raw, (str, bytes, bytearray)):
        raise _ProtocolTypeError("expected text or UTF-8 bytes")
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf8")
        parsed = json.loads(raw, object_pairs_hook=_pairs)
    except ProtocolError:
        raise
    except RecursionError as error:
        raise ProtocolError("JSON nesting limit exceeded") from error
    except ValueError as error:
        raise ProtocolError("input is not valid UTF-8 JSON") from error
    canonical_bytes(parsed)
    return parsed


def shake(tag: str, data: bytes) -> bytes:
    if not tag or "\x00" in tag:
        raise ValueError("missing or ambiguous domain")
    return hashlib.shake_256(tag.encode() + b"\x00" + data).digest(32)


def digest(tag: str, obj) -> str:
    return shake(tag, canonical_bytes(obj)).hex()


def root_fingerprint(pk: bytes) -> str:
    if len(pk) != 32:
        raise ValueError("invalid root key length")
    return shake("WWAA-ROOT-PK-v5.3", pk).hex()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(s: str, size: int | None = None) -> bytes:
    if (
        not isinstance(s, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]*", s)
        or len(s) % 4 == 1
        or (size is not None and len(s) != (8 * size + 5) // 6)
    ):
        raise ProtocolError("invalid base64url or size")
    value = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64(value) != s or (size is not None and len(value) != size):
        raise ProtocolError("non-canonical base64url")
    return value
