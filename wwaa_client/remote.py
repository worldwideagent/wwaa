"""Transport policy shared by the CLI, HTTP service calls and native WWAP."""

from __future__ import annotations

import os
import time
from urllib.parse import urlsplit

import httpx

from wwaa_core.canonical import canonical_bytes, strict_loads
from wwaa_core.identity import verify_genesis
from wwaa_core.wwap_wire import NotSent, Op, ReplyLost, refusal_status, wwap_request
from wwaa_core.wwap_wire import loopback as _loopback

from . import nodes

DEFAULT_REMOTE = "https://worldwideagent.ai"
MAX_REPLY = 2 * 1024 * 1024
# One reply body may take this long in total, however slowly its bytes arrive.
REPLY_DEADLINE = 120
# Failures after which the request certainly did not reach the node.
UNSENT = (httpx.ConnectError, httpx.ConnectTimeout, NotSent)
# Any failure of the connection itself, sent or not.
CONNECTION = (httpx.TransportError, NotSent, ReplyLost)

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


def refusal_body(response: httpx.Response) -> dict:
    """The refusal's JSON object, or an empty one if the reply holds none."""
    try:
        body = strict_loads(response.content)
    except (ValueError, TypeError):
        return {}
    return body if isinstance(body, dict) else {}


def refusal_reason(response: httpx.Response) -> str:
    """The node's own words, escaped and shortened for a terminal."""
    body = refusal_body(response)
    reason = next(
        (body[k] for k in ("reason", "status") if isinstance(body.get(k), str)), ""
    )
    fields = body.get("fields")
    if reason and isinstance(fields, list) and fields:
        reason += " (" + ", ".join(str(f) for f in fields[:4]) + ")"
    return ascii(reason)[1:-1][:180]


def retry_after(response: httpx.Response) -> int:
    """Seconds the node asked to wait. At most one hour, 0 if it did not say."""
    value = response.headers.get("retry-after", "")
    if not (value.isascii() and value.isdigit()):
        return 0
    return min(int(value[:9]), 3600) if len(value) < 10 else 3600


class Refused(httpx.HTTPStatusError):
    """The node answered and declined the request, over HTTPS or WWAP."""

    def __init__(self, response: httpx.Response):
        self.code = response.status_code
        self.reason = refusal_reason(response)
        self.retry_after = retry_after(response)
        self.body = refusal_body(response)
        super().__init__(
            f"Request refused (HTTP {self.code})"
            + (f": {self.reason}" if self.reason else ""),
            request=response.request,
            response=response,
        )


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
    """WWAP operations are framed. Auxiliary document reads always use HTTPS.

    No proxy is read from the environment. Pass proxy= to use one.
    `trust` is PINNED or FIRST_USE once the node's identity has been verified.
    """

    def __init__(self, remote=DEFAULT_REMOTE, *, proxy=None):
        self.url = normalize_remote(remote)
        self.trust = None
        self._wire_options = {"proxy": proxy} if proxy else {}
        parsed = urlsplit(self.url)
        self.host, self.wire = parsed.hostname, parsed.scheme == "wwap"
        host = f"[{self.host}]" if ":" in self.host else self.host
        self.http_url = f"https://{host}" if self.wire else self.url
        self.http = httpx.Client(
            timeout=40,
            proxy=proxy,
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
            result = wwap_request(
                self.url, op, body, timeout=40, **self._wire_options
            )
            wait = result.get("retry_after")
            return httpx.Response(
                refusal_status(result) or 200,
                headers={"Retry-After": str(wait)} if type(wait) is int else None,
                content=canonical_bytes(result),
                request=httpx.Request(method, url),
            )
        if self.wire and method != "GET":
            raise ValueError("no WWAP opcode for this request")
        end = time.monotonic() + REPLY_DEADLINE
        with self.http.stream(
            method, url, params=params, headers=headers, content=content
        ) as response:
            raw = bytearray()
            for chunk in response.iter_bytes():
                if len(raw) + len(chunk) > MAX_REPLY:
                    raise ValueError("response exceeds 2 MiB")
                raw.extend(chunk)
                if time.monotonic() > end:
                    raise httpx.ReadTimeout(
                        "reply deadline exceeded", request=response.request
                    )
            wait = response.headers.get("retry-after")
            return httpx.Response(
                response.status_code,
                headers={"Retry-After": wait} if wait else None,
                content=bytes(raw),
                request=response.request,
            )

    def call(self, path, data=None):
        method = "GET" if data is None else "POST"
        response = self.request(
            method,
            self.http_url + path,
            headers={"Content-Type": "application/json"},
            content=canonical_bytes(data) if data is not None else None,
        )
        if not response.is_success:
            raise Refused(response)
        return strict_loads(response.content)

    def _genesis_document(self, expected=None):
        identity = self.call("/genesis_block.json")
        if not _loopback(self.host) and identity["domain"] != self.host:
            raise ValueError("genesis domain mismatch")
        # Keep the preflight pin even if it is cleared during the request.
        pin = os.getenv(nodes.FOUNDER_ENV, expected)
        if expected is not None and pin != expected:
            raise ValueError("untrusted founder fingerprint")
        return identity, pin

    def genesis(self):
        """Authenticate the receipt anchor, including past signing epochs."""
        identity, pin = self._genesis_document()
        key = verify_genesis(identity, pin)
        self.trust = nodes.accept(self.host, identity, pin)
        return identity, key

    def current_genesis(self, expected, *, now):
        """Require live delegations at response time for new operations."""
        identity, pin = self._genesis_document(expected)
        verify_genesis(identity, pin, active_at=int(now()))
        self.trust = nodes.accept(self.host, identity, pin)
        return identity

    def remember_block(self, genesis_id, receipt):
        """Refuse a verified receipt that contradicts an earlier signed block."""
        nodes.check_block(genesis_id, receipt)
