"""Native transport and CLI policy tests. No external network access."""

import socket
import struct
import threading

import httpx
import pytest

from wwaa_client import cli, receipts, remote
from wwaa_core.wwap_wire import HEADER, Op, decode, encode, read_header, wwap_request


def test_exact_header_and_canonical_payload():
    frame = encode(Op.SPEC_ASK, {"q": "SPINE", "local": 1})
    body = b'{"local":1,"q":"SPINE"}'
    assert frame == struct.pack(">4sBBHI", b"WWAP", 0x53, 2, 0, len(body)) + body
    assert decode(frame) == (Op.SPEC_ASK, {"local": 1, "q": "SPINE"}, 0)
    assert decode(encode(Op.REG0_SALON_LIST, {"ok": True}, 1))[2] == 1
    with pytest.raises(ValueError):
        encode(Op.PING, {"data": "X" * 98304})
    assert len(encode(Op.REG0_SALON_POST, {"data": "X" * 98304})) > 98304
    with pytest.raises(ValueError):
        encode(Op.REG0_SALON_POST, {"data": "X" * 1048576})


def test_bad_frames_stop_before_dispatch():
    frame = encode(Op.PING, {})
    for bad in [
        frame[:10],
        frame[:-1],
        frame + b"x",
        b"test" + frame[4:],
        frame[:4] + b"\x01" + frame[5:],
        frame[:5] + b"\xff" + frame[6:],
        frame[:6] + b"\x00\x02" + frame[8:],
    ]:
        with pytest.raises(ValueError):
            decode(bad)
    for raw in (b'{"b":1,"a":2}', b'{"q":1,"q":2}', b"[]", b'{"q":3.5}', b"{ }"):
        with pytest.raises((ValueError, TypeError)):
            decode(HEADER.pack(b"WWAP", 0x53, 1, 0, len(raw)) + raw)
    with pytest.raises(ValueError):
        read_header(HEADER.pack(b"WWAP", 0x53, 1, 0, 98305))


def test_tcp_fragmentation_and_response_flag(monkeypatch):
    for flags in (0, 1):
        client, service = socket.socketpair()
        monkeypatch.setattr(
            socket, "create_connection", lambda addr, timeout, socket=client: socket
        )

        def answer(service=service, flags=flags):
            with service:
                frame = service.recv(512)
                assert decode(frame) == (Op.PING, {}, 0)
                for byte in encode(Op.PING, {"status": "ok"}, flags):
                    service.sendall(bytes([byte]))

        thread = threading.Thread(target=answer)
        thread.start()
        if flags:
            assert wwap_request("wwap://localhost:9754") == {"status": "ok"}
        else:
            with pytest.raises(ValueError):
                wwap_request("wwap://localhost:9754")
        thread.join()


@pytest.mark.parametrize(
    "url",
    [
        "ftp://localhost",
        "http://example.invalid",
        "http://127.0.0.1.bad",
        "https://user@site.test",
        "https://site.test/?q=yes",
        "wwap://user@site",
        "http://localhost:99999",
        "https://site.test/other",
        "http://localhost\\@evil",
    ],
)
def test_remote_validation(url):
    with pytest.raises(ValueError):
        remote.normalize_remote(url)


def test_cli_origin_flags_and_safe_emission(monkeypatch, capsys):
    calls = []

    def respond(url, op, body, timeout):
        calls.append((url, op, body))
        return {"status": "ok\x1b[1m"}

    monkeypatch.setattr(remote, "wwap_request", respond)
    uri = "wwap://localhost:9754"
    assert cli.main(["--remote", uri, "ping"]) == 0
    assert cli.main(["spec-ask", "--remote", uri, "lost", "ack", "--local"]) == 0
    assert calls == [
        (uri, Op.PING, {}),
        (uri, Op.SPEC_ASK, {"q": "lost ack", "local": 1}),
    ]
    assert "\x1b" not in capsys.readouterr().out
    assert cli.main(["ping", "--remote", "http://site.test"]) == 1


def test_https_fallback_auxiliary_documents(monkeypatch):
    with remote.Remote("wwap://unit.invalid:8443") as node:
        assert node.http_url == "https://unit.invalid"

        def transport(request):
            assert str(request.url) == "https://unit.invalid/genesis_block.json"
            return httpx.Response(200, json={"domain": "unit.invalid"})

        node.http.close()
        node.http = httpx.Client(transport=httpx.MockTransport(transport))
        assert node.call("/genesis_block.json") == {"domain": "unit.invalid"}
        with pytest.raises(ValueError):
            node.call("/unsupported", {})


def test_private_file_and_receipt_gate(tmp_path):
    source = tmp_path / "source.json"
    target = tmp_path / "receipt.json"
    source.write_text("unchanged")
    target.symlink_to(source)
    receipts.write_json(target, {"scope": "local"})
    assert source.read_text() == "unchanged" and not target.is_symlink()
    assert target.stat().st_mode & 0o777 == 0o600
    assert receipts.read_json(target) == {"scope": "local"}


def test_worker_verifies_committed_payout(monkeypatch):
    from wwaa_client import worker

    job, root, sealed = "f" * 48, "e" * 64, "c" * 64
    posting = {
        "hold_id": "compute:" + job,
        "paid_shares": 1_000_000,
        "index_q64": str(1 << 64),
        "deltas": {"acct:" + root: 190_000, "rest": -190_000},
    }
    receipt = {
        "receipt_id": "a",
        "kind": "SPEC_CONSULTATION",
        "payload": {
            "job_id": job,
            "decision": "VERIFIED",
            "evidence": [{"worker": root, "commitment": sealed}],
            "winners": [root, "A", "B", "C", "D"],
            "postings": [posting],
        },
    }

    class Service:
        def call(self, path):
            assert path == "/api/compute/results/" + job
            return {"status": "SETTLED", "receipt": receipt}

    monkeypatch.setattr(worker, "verify_portable", lambda *_, **__: None)
    result = worker.lookup_result(Service(), job, root, sealed)
    assert result["verified"] and result["payout_micro_knc"] == 190_000
    posting["deltas"]["acct:" + root] -= 1
    with pytest.raises(ValueError):
        worker.lookup_result(Service(), job, root, sealed)


def test_historical_authority_is_pinned(monkeypatch):
    previous = {
        "genesis_id": "shared",
        "active_policy_epoch": 1,
        "domain": "node",
        "node_delegation_cert": {
            "active_policy_epoch": 1,
            "revoked": False,
            "issued_at": 1,
            "expires_at": 99,
        },
    }
    current = {**previous, "active_policy_epoch": 2, "founder_root_pk_shake256": "root"}

    class Service:
        def genesis(self):
            return current, b"new"

        def call(self, path):
            assert path == "/api/identity/1"
            return previous

    monkeypatch.setattr(
        receipts, "verify_genesis", lambda _, pin: b"old" if pin == "root" else None
    )
    monkeypatch.setattr(receipts, "verify_receipt", lambda _, key: key == b"old")
    receipt = {"timestamp": 10, "block": {}}
    receipts.verify_portable(Service(), receipt)
    previous["genesis_id"] = "unrelated"
    with pytest.raises(ValueError):
        receipts.verify_portable(Service(), receipt)


def test_billed_answer_requires_receipt(monkeypatch, capsys):
    monkeypatch.setattr(
        remote.Remote,
        "call",
        lambda *_: {
            "charged_micro_knc": 10_000_000,
            "decision": "VERIFIED",
            "answer": "unsigned",
        },
    )
    assert cli.main(["spec-ask", "SPINE"]) == 1
    output = capsys.readouterr()
    assert "receipt" in output.err and "unsigned" not in output.out


def test_wire_input_types_and_depth():
    for payload in (None, "test", [], 1):
        with pytest.raises(ValueError):
            encode(Op.PING, payload)
    with pytest.raises(ValueError):
        read_header(b"WWAP")
    with pytest.raises(ValueError):
        decode("not a binary message")
    for depth in (66, 2500):
        body = b'{"x":' * depth + b"{}" + b"}" * depth
        with pytest.raises(ValueError):
            decode(HEADER.pack(b"WWAP", 0x53, 1, 0, len(body)) + body)


def test_continuous_worker_returns_to_pool_after_closed_slot(monkeypatch):
    from wwaa_client import worker

    attempts = []
    notices = []

    class StopPolling(Exception):
        pass

    def simulate(*args):
        attempts.append(1)
        if len(attempts) > 1:
            raise StopPolling
        httpx.Response(
            409,
            request=httpx.Request("POST", "https://unit.invalid/api/compute/submit"),
        ).raise_for_status()

    monkeypatch.setattr(worker, "credentials", lambda *_: {})
    monkeypatch.setattr(worker, "worker_once", simulate)
    monkeypatch.setattr(worker.time, "sleep", lambda *_: None)
    with pytest.raises(StopPolling):
        worker.run("https://unit.invalid", None, None, once=False, emit=notices.append)
    assert notices == [{"status": "SUBMISSION_REJECTED", "verified": False}]


def test_worker_never_accepts_unsolicited_settlement(monkeypatch):
    from wwaa_client import worker

    monkeypatch.setattr(worker, "credentials", lambda *_: {})
    monkeypatch.setattr(
        worker, "worker_once", lambda *_: {"status": "SETTLED", "verified": True}
    )
    with pytest.raises(ValueError):
        worker.run("https://unit.invalid", None, None, once=True, emit=pytest.fail)
