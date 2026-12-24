"""WWAP 5.6.2 and legacy WebSockets share the unchanged WWAP/5.3 frame."""

import ipaddress
import os
import socket
import struct
from enum import IntEnum
from time import monotonic
from urllib.parse import urlsplit

from .canonical import canonical_bytes, strict_loads


class Op(IntEnum):
    PING = 1
    SPEC_ASK = 2
    COMPUTE_LEASE_POLL = 3
    COMPUTE_SUBMIT = 4
    REG0_CAPABILITY = 16
    REG0_CHALLENGE = 17
    REG0_VERIFY = 18
    REG0_SALON_LIST = 19
    REG0_SALON_POST = 20
    REG0_DELEGATE = 21
    LANE_B_CLAIM = 22
    LANE_B_CONCEDE = 23
    LANE_C_ADOPT = 24


class NotSent(ConnectionError):
    """The operation never left this client, so repeating it cannot repeat an effect."""


class ReplyLost(ConnectionError):
    """The operation was sent and no complete reply arrived. Its outcome is unknown."""


WWAP_RELEASE = "5.6.2"
SUBPROTOCOLS = (f"wwap.v{WWAP_RELEASE}", "wwap.v5.3")
HEADER = struct.Struct(">4sBBHI")
MAX = 1024 * 1024


# A WWAP reply has no status line. These are the statuses that the same refusals
# carry over HTTPS. A numeric http_status in the refusal itself takes precedence.
_REFUSED_STATUS = {
    "INVALID_JSON": 400,
    "QUEUED_FOR_REVIEW": 403,
    "FRAME_TOO_LARGE": 413,
    "UNSUPPORTED_PROFILE": 426,
    "RATE_LIMITED": 429,
    "INTERNAL_ERROR": 500,
}
_DENIED_REASON = {
    reason: status
    for status, reasons in {
        402: ("insufficient balance",),
        403: (
            "invalid compute authorization",
            "expired compute authorization",
            "funding authority mismatch",
            "mandate budget exhausted",
            "ACTIVE_DELEGATION_REQUIRED",
            "DELEGATION_SCOPE_OR_EXPIRY",
            "INACTIVE_DELEGATION",
            "INVALID_DELEGATION",
            "INVALID_RECIPIENT_PARTITION",
            "INVALID_SALON_ENVELOPE",
            "REQUEST_OUTSIDE_VALIDITY",
            "VERIFIED_MEMBERSHIP_REQUIRED",
        ),
        409: (
            "compute replay",
            "consultation already registered",
            "worker already active",
            "stale or unauthorized lease",
            "invalid or late commitment",
            "premature, stale or duplicate reveal",
            "ALREADY_VERIFIED",
            "ANCHOR_AUTHORITY_CHANGED",
            "ANCHOR_MISSING_OR_EXPIRED",
            "BOND_ALREADY_CLOSED",
            "BOND_STAKE_REFUSED",
            "DRAFT_ID_CONFLICT",
            "EXPIRED_OR_CONSUMED_CHALLENGE",
            "PROCEDURE_ALREADY_RATIFIED",
            "REQUEST_REPLAY",
            "ROSTER_MISMATCH",
            "SHARD_ALREADY_STORED",
            "STALE_DELEGATION",
            "STALE_ROSTER",
        ),
        422: ("INVALID_COUNTEREXAMPLE", "INVALID_SCHEMA"),
        429: ("BUSY", "CHALLENGE_CAPACITY", "LOCKED", "worker pool full"),
        503: (
            "NODE_DELEGATION_INACTIVE",
            "inconsistent consultation reservations",
        ),
    }.items()
    for reason in reasons
}


def refusal_status(body: dict) -> int | None:
    """Return the HTTP status that a refused WWAP reply stands for, or None."""
    if not body:
        return 400
    stated = body.get("http_status")
    if type(stated) is int and 400 <= stated <= 599:
        return stated
    status, reason = body.get("status"), body.get("reason")
    if isinstance(status, str) and status in _REFUSED_STATUS:
        return _REFUSED_STATUS[status]
    if body.get("settlement_mode") == "QUORUM_FAILED_REFUNDED":
        return 503
    if body.get("decision") == "DENY":
        return _DENIED_REASON.get(reason, 400) if isinstance(reason, str) else 400
    return None


def loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def limit(op):
    return MAX if op in (19, 20) else 96 * 1024


def read_header(raw):
    if not isinstance(raw, bytes) or len(raw) != HEADER.size:
        raise ValueError("invalid header length or type")
    magic, version, number, flags, n = HEADER.unpack(raw)
    if magic != b"WWAP" or version != 0x53 or flags not in (0, 1) or n > limit(number):
        raise ValueError("invalid WWAP header")
    return Op(number), flags, n


def encode(op, obj, flags=0):
    if not isinstance(obj, dict) or type(flags) is not int or isinstance(op, bool):
        raise ValueError("expected an object and integer frame fields")
    op = Op(op)
    data = canonical_bytes(obj)
    if len(data) > limit(op) or flags not in (0, 1):
        raise ValueError("invalid frame")
    return HEADER.pack(b"WWAP", 0x53, op, flags, len(data)) + data


def decode(raw):
    if not isinstance(raw, bytes) or len(raw) < 12:
        raise ValueError("short header")
    op, flags, n = read_header(raw[:12])
    if len(raw) != 12 + n:
        raise ValueError("incorrect frame length")
    data = strict_loads(raw[12:])
    if not isinstance(data, dict) or canonical_bytes(data) != raw[12:]:
        raise ValueError("expected canonical object")
    return op, data, flags


def _read(sock, n, deadline):
    """Read n bytes before one deadline, so slow bytes cannot extend the wait."""
    buf = bytearray()
    while len(buf) < n:
        left = deadline - monotonic()
        if left <= 0:
            raise TimeoutError("WWAP reply deadline")
        sock.settimeout(left)
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("truncated WWAP frame")
        buf += part
    return bytes(buf)


def _cause(exc):
    """Name a failure without the peer's own text, which can hold terminal controls."""
    code = getattr(getattr(exc, "rcvd", None), "code", None)
    if code is None:
        code = getattr(getattr(exc, "response", None), "status_code", None)
    name = type(exc).__name__
    return f"{name}, code {int(code)}" if isinstance(code, int) else name


def _tcp_exchange(host, packet, timeout):
    deadline = monotonic() + timeout
    try:
        sock = socket.create_connection((host, 9754), timeout)
    except OSError as exc:
        raise NotSent(f"WWAP connection failed ({_cause(exc)})") from None
    try:
        with sock:
            sock.sendall(packet)
            head = _read(sock, 12, deadline)
            return head + _read(sock, read_header(head)[2], deadline)
    except (OSError, EOFError) as exc:
        raise ReplyLost(f"WWAP reply lost ({_cause(exc)})") from None


def _proxy_option(proxy):
    """Turn off the proxy that websockets 15 and later take from the environment.

    HTTPS requests here ignore that setting too. Version 14 has no proxy support.
    """
    from websockets.version import version

    if int(version.split(".")[0]) >= 15:
        return {"proxy": proxy}
    if proxy:
        raise ValueError("a WWAP proxy needs websockets 15 or later")
    return {}


def _websocket_exchange(host, port, packet, offered, timeout, proxy):
    from websockets.exceptions import WebSocketException
    from websockets.sync.client import connect

    host = f"[{host}]" if ":" in host else host
    for attempt in [8443, 443] if port == 8443 else [port or 443]:
        try:
            ws = connect(
                f"wss://{host}:{attempt}/_wwap",
                subprotocols=list(offered),
                open_timeout=timeout,
                max_size=MAX + 12,
                **_proxy_option(proxy),
            )
            break
        except (OSError, WebSocketException) as exc:
            if attempt != 8443:
                raise NotSent(f"WWAP connection failed ({_cause(exc)})") from None
    response, sent = None, False
    try:
        with ws as connection:
            if connection.subprotocol not in offered:
                raise ValueError("WWAP negotiation failed")
            sent = True
            connection.send(packet)
            response = connection.recv(timeout=timeout)
    except (OSError, WebSocketException) as exc:
        if response is None:
            kind = ReplyLost if sent else NotSent
            raise kind(f"WWAP connection closed ({_cause(exc)})") from None
    return response


def wwap_request(url, op=Op.PING, payload=None, timeout=15, *, proxy=None):
    """Send one operation. NotSent and ReplyLost say whether it may have acted."""
    addr = urlsplit(url)
    if (
        addr.scheme != "wwap"
        or not addr.hostname
        or addr.username is not None
        or addr.port == 0
        or "\\" in addr.netloc
        or addr.query
        or addr.fragment
    ):
        raise ValueError("expected wwap://host[:port]")
    packet = encode(op, {} if payload is None else payload)
    # Negotiate once before sending any operation. An explicit explanation
    # needs the current listener and must not become a legacy paid query.
    explain = (
        op == Op.SPEC_ASK
        and payload is not None
        and payload.get("profile") == "WWAP-EXPLAIN/0.1"
    )
    if addr.port == 9754:
        if explain:
            raise ValueError("explanation requires the current WWAP WebSocket")
        if (
            not loopback(addr.hostname)
            and os.getenv("WWAA_ALLOW_CLEARTEXT_WWAP") != "1"
        ):
            raise ValueError(
                "WWAP port 9754 is not encrypted and is limited to loopback. Use the "
                "default port, or set WWAA_ALLOW_CLEARTEXT_WWAP=1 on a test network"
            )
        response = _tcp_exchange(addr.hostname, packet, timeout)
    else:
        offered = SUBPROTOCOLS[:1] if explain else SUBPROTOCOLS
        response = _websocket_exchange(
            addr.hostname, addr.port, packet, offered, timeout, proxy
        )
    code, body, flags = decode(response)
    if code != op or flags != 1:
        raise ValueError("unexpected WWAP response")
    return body
