"""A refusal keeps its code and reason. A failure says what happened and what to do."""

import json
import socket

import httpx
import pytest

from wwaa_client import cli, remote
from wwaa_client.remote import Refused, Remote
from wwaa_core.canonical import ProtocolError, canonical_bytes
from wwaa_core.crypto import CryptoUnavailable
from wwaa_core.wwap_wire import NotSent, ReplyLost, refusal_status

ORIGIN = "https://node.invalid"


@pytest.fixture(params=["https", "wwap"])
def answer(request, monkeypatch, tmp_path):
    """Serve one refusal over either transport."""
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    real, wire = httpx.Client, request.param == "wwap"

    def answer(status, body, headers=None):
        reply = httpx.Response(status, headers=headers, content=canonical_bytes(body))
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda **kw: real(transport=httpx.MockTransport(lambda _: reply)),
        )
        monkeypatch.setattr(remote, "wwap_request", lambda *a, **k: body)
        return f"{request.param}://node.invalid"

    answer.wire = wire
    return answer


@pytest.mark.parametrize(
    "status, body, reason",
    [
        (402, {"decision": "DENY", "reason": "insufficient compute budget"}, None),
        (403, {"decision": "DENY", "reason": "invalid compute signatures"}, None),
        (409, {"decision": "DENY", "reason": "compute replay"}, None),
        (429, {"status": "RATE_LIMITED"}, "RATE_LIMITED"),
        (400, {"status": "INVALID_JSON"}, "INVALID_JSON"),
        (400, {}, ""),
    ],
)
def test_refusal_keeps_its_code_and_reason(answer, capsys, status, body, reason):
    # A WWAP node that states the code is believed. Others are mapped by reason.
    if answer.wire and refusal_status(body) != status:
        body = {**body, "http_status": status}
    origin = answer(status, body)
    with Remote(origin) as node, pytest.raises(Refused) as refused:
        node.call("/api/spec-ask", {"q": "x"})
    expected = body.get("reason", "") if reason is None else reason
    assert (refused.value.code, refused.value.reason) == (status, expected)
    assert cli.main(["spec-ask", "--remote", origin, "x"]) == 1
    shown = capsys.readouterr()
    assert not shown.out
    assert f"Request refused (HTTP {status})" in shown.err and expected in shown.err


def test_refusal_text_is_escaped_and_short(answer, capsys):
    hostile = "\x1b[2Jreceipt verified: true " + "A" * 5000
    origin = answer(403, {"decision": "DENY", "reason": hostile})
    assert cli.main(["spec-ask", "--remote", origin, "x"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and len(err) < 300


def test_waiting_time_reaches_the_caller(answer):
    body = {"status": "RATE_LIMITED", "retry_after": 7}
    origin = answer(429, body, {"Retry-After": "7"})
    with Remote(origin) as node, pytest.raises(Refused) as refused:
        node.call("/api/spec-ask", {"q": "x"})
    assert refused.value.retry_after == 7


@pytest.mark.parametrize("value", ["-1", "soon", "", "\u0667", "1.5"])
def test_unusable_waiting_time_is_ignored(value):
    raw = [(b"retry-after", value.encode())]
    assert remote.retry_after(httpx.Response(429, headers=raw)) == 0
    for digits in (9, 5000):
        long = httpx.Response(429, headers={"Retry-After": "9" * digits})
        assert remote.retry_after(long) == 3600


def test_invalid_fields_are_named(answer):
    if answer.wire:
        pytest.skip("same helper")
    body = {"status": "INVALID_REQUEST", "fields": ["q", "local"]}
    with Remote(answer(422, body)) as node, pytest.raises(Refused, match="q, local"):
        node.call("/api/spec-ask", {"q": "x"})


@pytest.fixture
def fail(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))

    def fail(exc, *command):
        def broken(*_, **__):
            raise exc

        monkeypatch.setattr(cli, "execute", broken)
        command = command or ("spec-ask", "x")
        assert cli.main([command[0], "--remote", ORIGIN, *command[1:]]) == 1
        shown = capsys.readouterr()
        assert not shown.out and "Traceback" not in shown.err
        return shown.err

    return fail


@pytest.mark.parametrize(
    "exc",
    [httpx.ConnectError("x"), httpx.ConnectTimeout("x"), NotSent("connection failed")],
)
def test_unreachable_node_is_named_with_offline_help(fail, exc):
    err = fail(exc)
    assert f"could not reach {ORIGIN}" in err and "not sent" in err
    assert "wwaa-client spec-ask --offline" in err


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ReadTimeout("x"),
        httpx.ReadError("x"),
        httpx.RemoteProtocolError("x"),
        ReplyLost("connection closed"),
    ],
)
def test_lost_reply_is_not_called_unreachable(fail, exc):
    err = fail(exc)
    assert "no complete reply" in err and "may have received" in err
    assert "could not reach" not in err


def test_missing_library_says_how_to_build_it(fail):
    err = fail(CryptoUnavailable("liboqs was not found"))
    assert "liboqs was not found" in err
    assert "wwaa-client build-native" in err and "wwaa-client doctor" in err


def test_own_messages_are_shown_and_foreign_ones_are_not(fail):
    assert "code 1008" in fail(ReplyLost("connection closed (code 1008)"))
    assert "floats are not allowed" in fail(ProtocolError("floats are not allowed"))
    assert "peer text" not in fail(httpx.InvalidURL("peer text"))
    assert "peer text" not in fail(json.JSONDecodeError("peer text", "", 0))


def test_unexpected_error_has_no_traceback_unless_asked(fail, monkeypatch, capsys):
    class Surprise(Exception):
        pass

    err = fail(Surprise("\x1b[2J peer text"))
    assert "Surprise" in err and "peer text" not in err and "\x1b" not in err
    monkeypatch.setenv("WWAA_DEBUG", "1")
    monkeypatch.setattr(cli, "execute", lambda _: 1 / 0)
    assert cli.main(["scope"]) == 1
    assert "Traceback" in capsys.readouterr().err


def test_stopped_signer_is_explained(fail):
    err = fail(ConnectionRefusedError(61, "refused"), "worker")
    assert "wwaa-signer serve" in err and "retry" in err


def test_system_errors_are_named(fail):
    assert "No space left on device" in fail(OSError(28, "peer text"))
    assert "peer text" not in fail(OSError(28, "peer text"))
    assert "peer text" not in fail(OSError("peer text"))
    # The number 8 means something else to a resolver than to the system.
    assert fail(socket.gaierror(8, "x")).strip().endswith("gaierror")


def test_command_line_loads_without_file_locks():
    """Reading and the offline guide do not need locks, which some systems lack."""
    import subprocess
    import sys

    code = "import sys; sys.modules['fcntl'] = None; import wwaa_client.cli"
    subprocess.run([sys.executable, "-c", code], check=True)
