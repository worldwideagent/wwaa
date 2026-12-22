"""WWAP 5.6.2 and legacy WebSockets share the unchanged WWAP/5.3 frame."""

import socket
import struct
from enum import IntEnum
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


WWAP_RELEASE = "5.6.2"
SUBPROTOCOLS = (f"wwap.v{WWAP_RELEASE}", "wwap.v5.3")
HEADER = struct.Struct(">4sBBHI")
MAX = 1024 * 1024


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


def _read(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("truncated WWAP frame")
        buf += part
    return bytes(buf)


def wwap_request(url, op=Op.PING, payload=None, timeout=15):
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
        with socket.create_connection((addr.hostname, 9754), timeout) as sock:
            sock.sendall(packet)
            h = _read(sock, 12)
            response = h + _read(sock, read_header(h)[2])
    else:
        from websockets.exceptions import InvalidHandshake
        from websockets.sync.client import connect

        offered = SUBPROTOCOLS[:1] if explain else SUBPROTOCOLS
        host = f"[{addr.hostname}]" if ":" in addr.hostname else addr.hostname
        for port in [8443, 443] if addr.port == 8443 else [addr.port or 443]:
            try:
                ws = connect(
                    f"wss://{host}:{port}/_wwap",
                    subprotocols=list(offered),
                    open_timeout=timeout,
                    max_size=MAX + 12,
                )
                break
            except (OSError, InvalidHandshake):
                if port != 8443:
                    raise
        with ws as connection:
            if connection.subprotocol not in offered:
                raise ValueError("WWAP negotiation failed")
            connection.send(packet)
            response = connection.recv(timeout=timeout)
    code, body, flags = decode(response)
    if code != op or flags != 1:
        raise ValueError("unexpected WWAP response")
    return body
