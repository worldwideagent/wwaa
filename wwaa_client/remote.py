"""Transport policy shared by the CLI, HTTP service calls and native WWAP."""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

import httpx

from wwaa_core.canonical import canonical_bytes, strict_loads
from wwaa_core.identity import verify_genesis
from wwaa_core.wwap_wire import Op, wwap_request

DEFAULT_REMOTE = "https://worldwideagent.ai"

_OPS = {
    ("GET", "/api/ping"): Op.PING,
    ("POST", "/api/spec-ask"): Op.SPEC_ASK,
    ("POST", "/api/compute/leases"): Op.COMPUTE_LEASE_POLL,
    ("POST", "/api/compute/submit"): Op.COMPUTE_SUBMIT,
    ("GET", "/register/0/capability"): Op.REG0_CAPABILITY,
    ("POST", "/register/0/challenge"): Op.REG0_CHALLENGE,
    ("POST", "/register/0/verify"): Op.REG0_VERIFY,
    ("GET", "/register/0/salon"): Op.REG0_SALON_LIST,
    ("POST", "/register/0/salon"): Op.REG0_SALON_POST,
    ("POST", "/register/0/delegate"): Op.REG0_DELEGATE,
    ("POST", "/register/0/lane-b/claim"): Op.LANE_B_CLAIM,
    ("POST", "/register/0/lane-b/concede"): Op.LANE_B_CONCEDE,
    ("POST", "/register/0/lane-c/adopt"): Op.LANE_C_ADOPT,
}


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def normalize_remote(url: str) -> str:
    if any(ord(char) < 33 or char in "\\%?#" for char in url):
        raise ValueError("remote must be a clean origin")
    parsed = urlsplit(url)
    host = parsed.hostname
    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.port == 0
    ):
        raise ValueError("remote must be an origin without credentials")
    if parsed.scheme not in ("https", "wwap") and not (
        parsed.scheme == "http" and _loopback(host)
    ):
        raise ValueError("use HTTPS or WWAP, HTTP is restricted to loopback")
    return f"{parsed.scheme}://{parsed.netloc}"


class Remote:
    """WWAP operations are framed. Auxiliary document reads always use HTTPS."""

    def __init__(self, remote=DEFAULT_REMOTE):
        self.url = normalize_remote(remote)
        parsed = urlsplit(self.url)
        self.host, self.wire = parsed.hostname, parsed.scheme == "wwap"
        host = f"[{self.host}]" if ":" in self.host else self.host
        self.http_url = f"https://{host}" if self.wire else self.url
        self.http = httpx.Client(
            timeout=40,
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json"},
        )

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.http.close()

    def request(self, method, url, *, params=None, content=None, headers=None):
        if not url.startswith(self.http_url + "/"):
            raise ValueError("cross-origin request")
        path = url[len(self.http_url) :]
        op = _OPS.get((method, path))
        if self.wire and op:
            body = strict_loads(content) if content is not None else (params or {})
            result = wwap_request(self.url, op, body, timeout=40)
            failed = result.get("decision") == "DENY" or result.get("status") in (
                "FRAME_TOO_LARGE",
                "INTERNAL_ERROR",
                "RATE_LIMITED",
            )
            return httpx.Response(
                400 if failed else 200,
                content=canonical_bytes(result),
                request=httpx.Request(method, url),
            )
        if self.wire and method != "GET":
            raise ValueError("no WWAP opcode for this request")
        with self.http.stream(
            method, url, params=params, headers=headers, content=content
        ) as response:
            raw = bytearray()
            for chunk in response.iter_bytes():
                if len(raw) + len(chunk) > 2 * 1024 * 1024:
                    raise ValueError("response exceeds 2 MiB")
                raw.extend(chunk)
            return httpx.Response(
                response.status_code, content=bytes(raw), request=response.request
            )

    def call(self, path, data=None):
        method = "GET" if data is None else "POST"
        response = self.request(
            method,
            self.http_url + path,
            headers={"Content-Type": "application/json"},
            content=canonical_bytes(data) if data is not None else None,
        )
        response.raise_for_status()
        return strict_loads(response.content)

    def _genesis_document(self, expected=None):
        identity = self.call("/genesis_block.json")
        if not _loopback(self.host) and identity["domain"] != self.host:
            raise ValueError("genesis domain mismatch")
        # Keep the preflight pin even if it is cleared during the request.
        pin = os.getenv("WWAA_FOUNDER_FINGERPRINT", expected)
        if expected is not None and pin != expected:
            raise ValueError("untrusted founder fingerprint")
        return identity, pin

    def genesis(self):
        """Authenticate the receipt anchor, including past signing epochs."""
        identity, pin = self._genesis_document()
        return identity, verify_genesis(identity, pin)

    def current_genesis(self, expected, *, now):
        """Require live delegations at response time for new operations."""
        identity, pin = self._genesis_document(expected)
        verify_genesis(identity, pin, active_at=int(now()))
        return identity
