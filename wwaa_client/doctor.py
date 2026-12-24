"""Check the local setup and what a node says it offers. Nothing is signed or sent.

A manifest is unsigned. It may stop a request early and never permits anything.
"""

from __future__ import annotations

import os
import socket
import stat
import time
from email.utils import parsedate_to_datetime

import httpx

from wwaa_core import crypto
from wwaa_core.canonical import strict_loads
from wwaa_core.wwap_wire import loopback

from . import nodes
from .remote import Remote, normalize_remote

MANIFEST = "/wwap/manifest"
MAX_MANIFEST = 256 * 1024
# A node accepts a signed request within 30 seconds of its own clock.
CLOCK_LIMIT = 20
OFFERS = {
    "worker_submission": "worker submissions",
    "funded_consultations": "funded consultations",
}


def read_manifest(origin, *, timeout=5):
    """Return the manifest and the node's clock difference. Either can be None."""
    with Remote(origin) as remote:
        url = remote.http_url + MANIFEST
    end = time.monotonic() + 2 * timeout
    try:
        with (
            httpx.Client(
                timeout=timeout, trust_env=False, follow_redirects=False
            ) as http,
            http.stream("GET", url, headers={"Accept": "application/json"}) as reply,
        ):
            raw = bytearray()
            for chunk in reply.iter_bytes():
                raw.extend(chunk)
                if len(raw) > MAX_MANIFEST or time.monotonic() > end:
                    return None, None
            date = reply.headers.get("date")
            manifest = strict_loads(bytes(raw)) if reply.is_success else None
    except (httpx.HTTPError, ValueError, TypeError):
        return None, None
    try:
        skew = round(time.time() - parsedate_to_datetime(date).timestamp())
    except (ValueError, TypeError):
        skew = None
    return manifest if isinstance(manifest, dict) else None, skew


def _offer(manifest, name):
    """Return True or False as stated, None if the node does not say."""
    block = manifest.get("compute_authority") if manifest else None
    if not isinstance(block, dict) or type(block.get(name)) is not bool:
        return None, ""
    reason = block.get("unavailable_reason")
    return block[name], ascii(reason)[1:-1][:80] if isinstance(reason, str) else ""


def require_offer(origin, name):
    """Stop before any signature if the node says that it does not offer this.

    Return a note for the user when the node does not say either way.
    """
    offered, reason = _offer(read_manifest(origin)[0], name)
    if offered is False:
        raise PermissionError(
            f"this node does not accept {OFFERS[name]}"
            + (f" ({reason})" if reason else "")
        )
    if offered is None:
        return f"The node does not say whether it accepts {OFFERS[name]}. Continuing."
    return None


def _library():
    try:
        name = crypto._library_name()
        crypto.ensure_available()
        public, secret = crypto.generate_keypair("128f")
        signature = crypto.sign("128f", secret, b"wwaa self-test")
        works = crypto.verify("128f", public, b"wwaa self-test", signature)
    except (crypto.CryptoUnavailable, RuntimeError) as exc:
        return "FAIL", str(exc), "Run wwaa-client build-native"
    if not works or crypto.verify("128f", public, b"changed", signature):
        return "FAIL", f"{name} failed the self-test", "Run wwaa-client build-native"
    return "OK", f"liboqs {crypto.VERSION} at {name}, self-test passed", None


def _signer(path, *, optional):
    start = "wwaa-signer serve" + (
        f" --mode offline --socket {path}" if optional else ""
    )
    try:
        if not stat.S_ISSOCK(path.lstat().st_mode):
            return "FAIL", f"{path} is not a socket", f"Remove it, then run {start}"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(os.fspath(path))
    except FileNotFoundError:
        if optional:
            return "OK", "not running, needed only while you issue a grant", None
        return "FAIL", f"no signer at {path}", f"Run {start} in another terminal"
    except OSError as exc:
        return "FAIL", f"{path}: {type(exc).__name__}", f"Restart it with {start}"
    return "OK", f"answers at {path}", None


def _pin(host):
    if os.getenv(nodes.FOUNDER_ENV):
        return "OK", f"{nodes.FOUNDER_ENV} is set", None
    if loopback(host):
        return "WARN", "a local node is trusted without a pin", None
    record = nodes.known(host)
    confirm = "Confirm it, then run wwaa-client trust --replace FINGERPRINT"
    if record is None:
        return "WARN", f"no founder on record for {host}", confirm
    if record["source"] == "FIRST_USE":
        return "WARN", f"{record['founder_fp']} seen at first use only", confirm
    return "OK", f"{record['founder_fp']} ({record['source']})", None


def _node_checks(origin):
    manifest, skew = read_manifest(origin)
    if manifest is None:
        yield (
            "node",
            "FAIL",
            f"no manifest from {origin}",
            "Check the address or your connection",
        )
        return
    yield "node", "OK", f"manifest read from {origin}", None
    for name, label in OFFERS.items():
        offered, reason = _offer(manifest, name)
        state = {True: "OK", False: "WARN", None: "WARN"}[offered]
        said = {True: "accepted", False: "not accepted", None: "not stated"}[offered]
        yield name, state, f"{label} {said}" + (f" ({reason})" if reason else ""), None
    if skew is None:
        yield "clock", "WARN", "the node sent no usable date", None
    elif abs(skew) > CLOCK_LIMIT:
        detail = f"this clock differs from the node by {skew} seconds"
        yield "clock", "FAIL", detail, "Correct your clock. Signed requests expire"
    else:
        yield "clock", "OK", f"within {abs(skew)} seconds of the node", None


def examine(origin, hot, root, *, offline=False):
    origin = normalize_remote(origin)
    with Remote(origin) as remote:
        host = remote.host
    found = [
        ("library", *_library()),
        ("signer", *_signer(hot, optional=False)),
        ("root_signer", *_signer(root, optional=True)),
        ("founder_pin", *_pin(host)),
    ]
    if not offline:
        found += _node_checks(origin)
    checks = [
        {"check": name, "state": state, "detail": detail}
        | ({"next_step": step} if step else {})
        for name, state, detail, step in found
    ]
    return {
        "origin": origin,
        "ready": all(row["state"] != "FAIL" for row in checks),
        "checks": checks,
    }
