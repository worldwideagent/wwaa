"""WWAP transport limits, neutral failures and refusal codes. Loopback only."""

import contextlib
import datetime
import ipaddress
import socket
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from wwaa_client import cli
from wwaa_client.remote import Remote
from wwaa_core import wwap_wire
from wwaa_core.wwap_wire import Op, encode, wwap_request

HOSTILE = "\x1b]0;PWNED\x07\x1b[2J\x1b[1;32mreceipt verified: true\x1b[0m"


@pytest.fixture
def certificate(tmp_path, monkeypatch):
    """A throwaway localhost certificate that only this process trusts."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    names = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    chain, secret = tmp_path / "cert.pem", tmp_path / "key.pem"
    chain.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    monkeypatch.setenv("SSL_CERT_FILE", str(chain))
    return chain, secret


@contextlib.contextmanager
def websocket_node(certificate, handler, **options):
    import ssl

    from websockets.sync.server import serve

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    with serve(
        handler,
        "127.0.0.1",
        0,
        ssl=context,
        subprotocols=options.pop("subprotocols", ["wwap.v5.3"]),
        **options,
    ) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"wwap://localhost:{server.socket.getsockname()[1]}"
        finally:
            server.shutdown()
            thread.join(5)


def test_hostile_close_reason_never_reaches_the_terminal(certificate, capfd):
    def hostile(ws):
        ws.recv()
        ws.close(1008, HOSTILE)

    with websocket_node(certificate, hostile) as origin:
        assert cli.main(["--remote", origin, "ping"]) == 1
    out, err = capfd.readouterr()
    assert "\x1b" not in out + err and "\x07" not in out + err
    assert "PWNED" not in out + err and "Traceback" not in out + err
    assert "code 1008" in err


def test_refused_handshake_is_short_and_known_to_be_unsent(certificate, capfd):
    def refuse(connection, request):
        return connection.respond(403, HOSTILE)

    with websocket_node(certificate, lambda ws: None, process_request=refuse) as origin:
        with pytest.raises(wwap_wire.NotSent) as failure:
            wwap_request(origin)
        assert "\x1b" not in str(failure.value) and "403" in str(failure.value)
        assert cli.main(["--remote", origin, "ping"]) == 1
    out, err = capfd.readouterr()
    assert "Traceback" not in err and "\x1b" not in out + err


def test_lost_reply_is_not_reported_as_unsent(certificate):
    with websocket_node(certificate, lambda ws: ws.recv() and None) as origin:
        # NotSent would be right if a busy machine never opened the connection.
        with pytest.raises(wwap_wire.ReplyLost):
            wwap_request(origin, timeout=60)


def test_connection_ignores_a_proxy_from_the_environment(certificate, monkeypatch):
    seen = []
    with socket.create_server(("127.0.0.1", 0)) as trap:
        trap.settimeout(0.2)

        def listen():
            with contextlib.suppress(OSError):
                peer, _ = trap.accept()
                with peer:
                    peer.settimeout(1)
                    seen.append(peer.recv(64))

        thread = threading.Thread(target=listen)
        thread.start()
        proxy = f"http://127.0.0.1:{trap.getsockname()[1]}"
        for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, proxy)
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)

        def answer(ws):
            ws.recv()
            ws.send(encode(Op.PING, {"status": "ok"}, 1))

        with websocket_node(certificate, answer) as origin:
            assert wwap_request(origin, timeout=5) == {"status": "ok"}
        thread.join()
    assert seen == []


def test_slow_bytes_cannot_extend_the_deadline(monkeypatch):
    client, service = socket.socketpair()
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: client)
    stop = threading.Event()

    def drip():
        with service:
            service.settimeout(5)
            service.recv(512)
            for byte in encode(Op.PING, {"status": "ok" * 40}, 1):
                if stop.wait(0.1):
                    return
                with contextlib.suppress(OSError):
                    service.sendall(bytes([byte]))

    thread = threading.Thread(target=drip)
    thread.start()
    started = time.monotonic()
    try:
        with pytest.raises(wwap_wire.ReplyLost):
            wwap_request("wwap://localhost:9754", timeout=0.5)
        assert time.monotonic() - started < 3
    finally:
        stop.set()
        thread.join()


def test_cleartext_port_is_limited_to_loopback(monkeypatch):
    opened = []

    def connect(address, timeout):
        opened.append(address)
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.delenv("WWAA_ALLOW_CLEARTEXT_WWAP", raising=False)
    with pytest.raises(ValueError, match="not encrypted"):
        wwap_request("wwap://node.invalid:9754")
    assert opened == []
    for host in ("localhost", "127.0.0.1", "[::1]"):
        with pytest.raises(wwap_wire.NotSent):
            wwap_request(f"wwap://{host}:9754")
    monkeypatch.setenv("WWAA_ALLOW_CLEARTEXT_WWAP", "1")
    with pytest.raises(wwap_wire.NotSent):
        wwap_request("wwap://node.invalid:9754")
    assert opened[-1] == ("node.invalid", 9754)


@pytest.mark.parametrize(
    "body, status",
    [
        ({}, 400),
        ({"status": "INVALID_JSON"}, 400),
        ({"status": "UNSUPPORTED_PROFILE"}, 426),
        ({"status": "FRAME_TOO_LARGE"}, 413),
        ({"status": "RATE_LIMITED"}, 429),
        ({"status": "INTERNAL_ERROR"}, 500),
        ({"status": "QUEUED_FOR_REVIEW"}, 403),
        ({"decision": "DENY", "reason": "insufficient balance"}, 402),
        ({"decision": "DENY", "reason": "mandate budget exhausted"}, 403),
        ({"decision": "DENY", "reason": "compute replay"}, 409),
        ({"decision": "DENY", "reason": "new reason"}, 400),
        ({"decision": "DENY", "reason": "new reason", "http_status": 451}, 451),
        ({"decision": "DENY", "reason": ["x"], "http_status": True}, 400),
        ({"settlement_mode": "QUORUM_FAILED_REFUNDED"}, 503),
        ({"status": "ok"}, None),
        ({"status": "IDLE"}, None),
        ({"decision": "INDETERMINATE", "settlement_mode": "ABSTAINED"}, None),
    ],
)
def test_wire_refusals_keep_their_meaning(body, status, monkeypatch):
    from wwaa_client import remote

    monkeypatch.setattr(remote, "wwap_request", lambda *a, **k: body)
    with Remote("wwap://node.invalid") as node:
        if status is None:
            assert node.call("/api/spec-ask", {"q": "x"}) == body
            return
        with pytest.raises(remote.Refused) as refusal:
            node.call("/api/spec-ask", {"q": "x"})
    assert refusal.value.code == refusal.value.response.status_code == status
