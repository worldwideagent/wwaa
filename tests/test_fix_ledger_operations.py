"""Repeats, kept openings and clock steps of the receipt ledger."""

import json
import sqlite3
from pathlib import Path

import pytest

from wwaa_core import ledger as module
from wwaa_core.book import LocalBook
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.ledger import Ledger, verify_receipt

SECRET = {"client": "private name", "result": 7}


@pytest.fixture
def host(tmp_path, monkeypatch):
    # The checks here concern storage, so a digest stands in for a signature.
    def seal(message):
        return digest("test/signature", message.hex())

    monkeypatch.setattr(
        module, "verify", lambda _a, _k, message, sig: sig.hex() == seal(message)
    )
    monkeypatch.setattr(module, "unb64", bytes.fromhex)

    class Time:
        at = 100

    def sign(payload, purpose):
        return seal(canonical_bytes({**payload, "purpose": purpose}))

    with LocalBook(tmp_path / "l.db", clock=lambda: Time.at, sign=sign) as book:
        book.time = Time
        yield book


def append(ledger, *args, **kwargs):
    with ledger.db.tx() as conn:
        return ledger.append(conn, *args, **kwargs)


def height(ledger):
    return ledger.blocks()[0]["height"]


def test_repeat_returns_the_saved_receipt(host):
    ledger = Ledger(host)
    for number, options in enumerate(
        ({"public": True}, {"public": False, "keep_opening": True}), start=1
    ):
        op = f"job-{number}"
        first = append(ledger, "JOB", SECRET, op_id=op, **options)
        host.time.at += 5
        assert append(Ledger(host), "JOB", SECRET, op_id=op, **options) == first
        assert verify_receipt(first, b"") and first["payload"] == SECRET
        assert height(ledger) == number
        for kind, payload in (("JOB", {"client": "x"}), ("OTHER", SECRET)):
            with pytest.raises(ValueError, match="different payload"):
                append(ledger, kind, payload, op_id=op, **options)
    with pytest.raises(ValueError, match="different payload"):
        append(ledger, "JOB", SECRET, op_id="job-2")
    with pytest.raises(ValueError, match="different payload"):
        append(ledger, "JOB", SECRET, op_id="job-1", public=False, keep_opening=True)


def test_repeat_works_while_the_clock_is_behind(host):
    ledger = Ledger(host)
    first = append(ledger, "JOB", SECRET, op_id="job")
    host.time.at -= 50
    assert append(ledger, "JOB", SECRET, op_id="job") == first
    with pytest.raises(ValueError, match="rollback"):
        append(ledger, "JOB", SECRET, op_id="next")


def test_calls_without_an_id_behave_as_before(host):
    ledger = Ledger(host)
    first = append(ledger, "JOB", SECRET, public=False)
    second = append(ledger, "JOB", SECRET, public=False)
    assert first["receipt_id"] != second["receipt_id"]
    assert ledger.opening(first["receipt_id"]) is None
    assert "private name" not in "\n".join(host.conn.iterdump())


def test_opening_is_kept_only_on_request_and_can_be_forgotten(host):
    ledger = Ledger(host)
    options = {"public": False, "op_id": "job", "keep_opening": True}
    first = append(ledger, "JOB", SECRET, **options)
    cid = first["receipt_id"]
    assert ledger.opening(cid) == {"payload": SECRET, "salt": first["salt"]}
    assert "payload" not in ledger.receipt(cid)
    with host.tx() as conn:
        assert ledger.forget_opening(conn, cid) is True
        assert ledger.forget_opening(conn, cid) is False
    assert ledger.opening(cid) is None
    closed = append(ledger, "JOB", SECRET, **options)
    assert closed == ledger.receipt(cid) and verify_receipt(closed, b"")
    assert height(ledger) == 1
    # What stays behind does not let a reader test guesses of the payload.
    left = "\n".join(host.conn.iterdump())
    for guess in ([SECRET], ["JOB", SECRET], ["", "JOB", SECRET]):
        assert digest("WWAA-OMNI-REQUEST", guess) not in left
    assert first["salt"] not in left and "private name" not in left


def test_private_repeat_needs_a_place_for_the_opening(host):
    ledger = Ledger(host)
    with pytest.raises(ValueError, match="keep_opening=True"):
        append(ledger, "JOB", SECRET, public=False, op_id="job")
    for op_id in ("", 5):
        with pytest.raises(ValueError, match="nonempty string"):
            append(ledger, "JOB", SECRET, op_id=op_id)
    with pytest.raises(ValueError, match="ledger transaction"):
        ledger.append(host.conn, "JOB", SECRET, op_id="job")
    assert height(ledger) == 0


def test_failed_write_leaves_no_half_receipt(host):
    ledger = Ledger(host)
    with host.tx() as conn:
        conn.execute("""CREATE TEMP TRIGGER stop BEFORE INSERT ON omni_openings
                        BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic failure"):
            ledger.append(
                conn, "JOB", SECRET, public=False, op_id="job", keep_opening=True
            )
    assert height(ledger) == 0
    assert not host.conn.execute("SELECT 1 FROM omni_ops").fetchone()


def test_bounded_clock_step(host):
    ledger = Ledger(host, max_step_seconds=86_400)
    append(ledger, "JOB", {})
    host.time.at += 10 * 365 * 86_400
    with pytest.raises(ValueError, match="clock step refused"):
        append(ledger, "JOB", {})
    assert height(ledger) == 1
    host.time.at = 160
    append(ledger, "JOB", {})
    host.time.at += 30 * 86_400
    append(Ledger(host), "PAUSE", {})
    append(ledger, "JOB", {})
    assert height(ledger) == 4
    for limit in (0, True, "1"):
        with pytest.raises(ValueError):
            Ledger(host, max_step_seconds=limit)


def test_header_walk_described_in_the_module_shows_an_extension(host):
    ledger = Ledger(host)
    for number in range(5):
        append(ledger, "JOB", {"n": number})
    headers = [ledger.block(n) for n in range(2, 6)]
    for earlier, later in zip(headers, headers[1:]):
        assert later["height"] == earlier["height"] + 1
        assert later["previous_hash"] == earlier["block_hash"]
        assert later["history_root"] == digest(
            "WWAA-HISTORY-v5.3",
            [earlier["history_root"], later["receipt_id"], later["height"]],
        )
        body = {
            k: v for k, v in later.items() if k not in ("block_hash", "signature")
        }
        assert later["block_hash"] == digest("WWAA-OMNI-BLOCK-v5.3", body)


def test_disclosure_is_whole_and_the_scope_says_so(host):
    receipt = append(Ledger(host), "JOB", SECRET, public=False)
    assert verify_receipt(receipt, b"")
    part = json.loads(json.dumps(receipt))
    del part["payload"]["client"]
    assert not verify_receipt(part, b"")
    scope = (Path(__file__).resolve().parents[1] / "SCOPE.md").read_text()
    (line,) = (row for row in scope.splitlines() if row.startswith("| 14. "))
    assert "Whole-payload disclosure only" in line and "no holder binding" in line
