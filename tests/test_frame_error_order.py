"""Reproduction test for WIR-045 error-code precedence when Limits.body_bytes < MAX_MESSAGE_BYTES."""
import json
import struct

from wwaa.net import frame as framing
from wwaa.net.http_server import HttpServer, Limits


class _Desk:
    def handle(self, operation, body):
        return {"records": [], "objects": [], "evidence": {"identity_records": [], "delegations": [], "revocations": []}}


def test_frame_too_large_precedes_malformed_under_lower_body_limit():
    """WIR-045 requires UNSUPPORTED_RECORD, then TOO_LARGE, then MALFORMED (version/flags)."""
    with HttpServer(_Desk(), limits=Limits(body_bytes=1_048_576)) as server:
        # Known operation (38=submit), size 2,000,000 (> server limit 1,048,576, < 4,194,304),
        # and wrong frame version (0x54 instead of 0x53).
        head = struct.pack(">4sBBHI", b"WWAP", 0x54, 38, 0, 2_000_000)
        reply, more = framing._answer(server, "127.0.0.1", head, lambda size: b"")
        assert reply is not None and more is False
        error = json.loads(reply[12:])
        # Currently returns MALFORMED because frames.read_header checks version before
        # _answer checks server.limits.body_bytes.
        assert error["code"] == "TOO_LARGE", f"Expected TOO_LARGE per WIR-045, got {error['code']}"
