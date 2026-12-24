"""Reproduction tests for private/non-public IP bypasses in is_public() and Internet._allowed()."""
import pytest

from wwaa import net as wire
from wwaa.errors import Unreachable
from wwaa.net import Internet, is_public, parse_address
from wwaa.net.http_server import HttpServer


class _Desk:
    def __init__(self):
        self.asked = []

    def handle(self, operation, body):
        self.asked.append((operation, body))
        return {"type": "wwap.manifest", "version": 1, "signatures": []}


@pytest.mark.parametrize("ip", [
    "fec0::1",       # RFC 3879 deprecated site-local private IPv6 (is_site_local=True)
    "fec0::ffff",    # RFC 3879 site-local
    "fe00::1",       # IETF-reserved non-global IPv6 (is_reserved=True)
    "0200::1",       # IETF-reserved non-global IPv6 (is_reserved=True)
])
def test_is_public_rejects_site_local_and_reserved_ipv6(ip):
    """Site-local and IETF-reserved IPv6 addresses must not be treated as public internet addresses."""
    assert is_public(ip) is False


def test_internet_allows_http_for_explicit_local_names():
    """http:// stays allowed without private=True when the locator says 127.0.0.1, [::1] or localhost."""
    desk = _Desk()
    client = Internet(private=False)
    with HttpServer(desk) as server:
        reply = client.send(f"http://127.0.0.1:{server.port}", "manifest", {})
        assert reply["type"] == "wwap.manifest"
    assert client._allowed(parse_address("http://localhost:8080"), "127.0.0.1") is True
    assert client._allowed(parse_address("http://[::1]:8080"), "::1") is True
    assert client._allowed(parse_address("http://localhost:8080"), "93.184.216.34") is False


def test_internet_blocks_http_other_name_resolving_to_loopback(monkeypatch):
    """http:// with any name other than 127.0.0.1, [::1] or localhost is refused even when it resolves to 127.0.0.1."""
    desk = _Desk()
    with HttpServer(desk) as server:
        monkeypatch.setattr(wire, "_look_up", lambda address, seconds: ["127.0.0.1", "::1"])
        for private in (False, True):
            with pytest.raises(Unreachable, match="without protection"):
                Internet(private=private).send(f"http://evil.example:{server.port}", "manifest", {})
        with pytest.raises(Unreachable, match="without protection"):
            Internet(private=False).send(f"http://127.0.0.2:{server.port}", "manifest", {})
    assert desk.asked == []
