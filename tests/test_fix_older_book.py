"""Books of earlier SDKs, lost replies, killed writers and competing processes."""

import json
import multiprocessing
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

import pytest

from wwaa_core.book import LocalBook, add_table
from wwaa_core.ledger import Ledger
from wwaa_core.liquidity_book import read_book
from wwaa_core.vouch import (
    AUDIT_POOL,
    MICRO,
    SHARE_ASSET,
    SPEC_POOL,
    ShareClaim,
    Vouch,
    advance_index,
)

SCRIPT = Path(__file__).parent / "vectors" / "book-5.6.2.sql"
START, DISPUTED_AT = {"t0": 100}, 7007
NEW_TABLES = ("vouch_hold_terms", "omni_ops", "omni_openings")


def claim(name):
    return ShareClaim(name, "buyer", "author", SHARE_ASSET, 103, 1, "terms")


def allow(*_):
    return True


def do(book, method, *args, **kwargs):
    with book.tx() as conn:
        return getattr(book.vouch, method)(conn, *args, **kwargs)


def read(path, **scope):
    names = ["buyer", "author", "host"]
    return read_book(path, genesis_stamp=100, operating=names, **scope)


@pytest.fixture
def old_file(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as raw:
        raw.executescript(SCRIPT.read_text())
    raw.close()
    return path


def journal(book):
    return [tuple(row) for row in book.conn.execute("SELECT * FROM vouch_ops")]


def test_book_of_the_previous_sdk_replays_and_settles(old_file):
    before = read(old_file)
    assert before["stop_reasons"] == ["UNCHECKPOINTED_CLOCK"]
    with LocalBook(old_file, clock=lambda: 9200, genesis=START) as book:
        assert read(old_file) == before
        saved = journal(book)
        receipts = {row[1]: json.loads(row[5]) for row in saved}
        split = {"host": 98, AUDIT_POOL: 2}
        repeats = [
            ("prefund", "transfer", (SPEC_POOL, "buyer", 2000 * MICRO, "prefund"), {}),
            ("lock:paid", "open_hold", ("paid", "buyer", "host", 7 * MICRO), {}),
            ("close:paid", "settle", ("paid",), {"allocations": split}),
            (
                "lock:stay",
                "open_hold",
                ("stay", "buyer", "host", 40 * MICRO, 1_000_000),
                {},
            ),
            (
                "clear:PREPARE:b1",
                "clear",
                ("b1", claim("invoice-1"), "PREPARE", allow),
                {},
            ),
        ]
        for op_id, method, args, options in repeats:
            assert do(book, method, *args, **options) == receipts[op_id]
        repeated = do(book, "clear", "b1", claim("invoice-1"), "DISPUTE", allow)
        assert repeated["phase"] == "DISPUTED"
        assert journal(book) == saved
        assert do(book, "settle", "stay", require_full=True)["coverage"] == "FULL"
        assert do(book, "settle", "taken")["op_id"] == "close#2:taken"
        do(book, "clear", "b1", claim("invoice-1"), "RESOLVE_ABORT", allow)
        assert book.vouch.balance("hold:clear:b1")["shares"] == 0
        assert len(Ledger(book).blocks()) == 2
        last = [json.loads(row[5]) for row in saved if row[3] < DISPUTED_AT][-1]
    index = advance_index(int(last["index_q64"]), DISPUTED_AT - last["stamp"])
    repaired = read(old_file, clock_checkpoints=[(DISPUTED_AT, str(index))])
    assert repaired["stop_reasons"] == []


def test_reservation_whose_decision_id_was_taken_is_not_stranded(old_file):
    with LocalBook(old_file, clock=lambda: 9200, genesis=START) as book:
        done = do(book, "clear", "b2", claim("invoice-2"), "COMMIT", allow)
        assert done["op_id"] == "clear#2:COMMIT:b2"
        assert do(book, "clear", "b2", claim("invoice-2"), "COMMIT", allow) == done
        with pytest.raises(ValueError, match="invalid clearing transition"):
            do(book, "clear", "b2", claim("invoice-2"), "ABORT", allow)
        assert book.vouch.balance("author")["shares"] == 103 + 5
        assert book.vouch.balance("hold:clear:b2")["shares"] == 0


def test_taken_dispute_id_still_leaves_a_checkpoint(old_file):
    with LocalBook(old_file, clock=lambda: 9200, genesis=START) as book:
        with book.tx() as conn:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            for table in ("vouch_ops", "vouch_postings"):
                conn.execute(
                    f"UPDATE {table} SET op_id='clear:DISPUTE:b2' "
                    "WHERE op_id='clear:COMMIT:b2'"
                )
            conn.execute(
                "UPDATE vouch_ops SET result=replace(result,'clear:COMMIT:b2',op_id)"
            )
        done = do(book, "clear", "b2", claim("invoice-2"), "DISPUTE", allow)
        assert done["op_id"] == "clear#2:DISPUTE:b2" and done["stamp"] == 9200
        assert do(book, "clear", "b2", claim("invoice-2"), "DISPUTE", allow) == done
        do(book, "clear", "b2", claim("invoice-2"), "RESOLVE_ABORT", allow)


class Name(str):
    """Text types of web frameworks and enums are often subclasses of str."""


def test_reserved_names_cannot_be_taken_through_other_types(tmp_path):
    with LocalBook(tmp_path / "book.db") as book:
        book.faucet("buyer", MICRO)
        for op_id in (Name("close:order"), "clear#2:COMMIT:batch"):
            with pytest.raises(ValueError, match="reserved operation ID"):
                do(book, "transfer", "buyer", "buyer", 1, op_id)
        # 5 and "5" would become two operations and so two payments.
        with pytest.raises(ValueError, match="op_id must be a nonempty string"):
            do(book, "transfer", "buyer", "shop", 1, 5, principal="buyer")


def test_messages_say_what_to_do(tmp_path):
    with LocalBook(tmp_path / "book.db", clock=lambda: 1000) as book:
        book.faucet("buyer", MICRO)
        with pytest.raises(ValueError, match="earlier than the book time 1000"):
            do(book, "open_hold", "order", "buyer", "seller", 5, 999)
        do(book, "transfer", "buyer", "shop", 1, "pay")
        with pytest.raises(ValueError, match="^operation ID reused") as caught:
            do(book, "transfer", "buyer", "shop", 2, "pay")
        assert "Use a new ID" in caught.value.__notes__[0]


def test_repeat_of_a_short_settlement_returns_the_saved_receipt(tmp_path):
    now = [1000]
    with LocalBook(tmp_path / "book.db", clock=lambda: now[0]) as book:
        book.faucet("buyer", 10 * MICRO)
        do(book, "open_hold", "late", "buyer", "seller", 5 * MICRO, 1001)
        now[0] += 86_400 * 365
        short = do(book, "settle", "late")
        assert short["coverage"] == "SHORT"
        assert do(book, "settle", "late", require_full=True) == short


# Read-only files


class Reader:
    """A host that opens a snapshot and cannot write to it."""

    def __init__(self, path):
        self.conn = sqlite3.connect(
            path.as_uri() + "?mode=ro", uri=True, isolation_level=None
        )
        self.conn.row_factory = sqlite3.Row
        self.genesis = START
        self.vouch = Vouch(self)

    def now(self):
        return 9300

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN")
        with self.conn:
            yield self.conn


def test_older_snapshot_opens_read_only(old_file):
    data = old_file.read_bytes()
    host = Reader(old_file)
    try:
        assert host.vouch.snapshot()["timestamp"] == 9300
        assert len(Ledger(host).blocks()) == 2
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            do(host, "transfer", "buyer", "author", 1, "never")
    finally:
        host.conn.close()
    assert old_file.read_bytes() == data


def test_other_errors_while_adding_a_table_are_not_hidden():
    raw = sqlite3.connect(":memory:")
    with pytest.raises(sqlite3.OperationalError, match="syntax"):
        add_table(raw, "CREATE TABEL x (y)")
    raw.close()


# The start of a local book


def test_refused_genesis_does_not_spoil_the_file(tmp_path):
    for number, wrong in enumerate(
        ({"node": "x"}, {"t0": "5"}, {"t0": True}, {"t0": 5, "genesis_supply": 7})
    ):
        path = tmp_path / f"{number}.db"
        with pytest.raises(ValueError, match="t0|supply"):
            LocalBook(path, genesis=wrong)
        LocalBook(path, genesis={"t0": 5, "members": ("a", "b")}).close()
        LocalBook(path, genesis={"t0": 5, "members": ["a", "b"]}).close()


# Processes


def _pay(path):
    with LocalBook(path) as book:
        return [
            do(book, "transfer", "buyer", "shop", 7, f"order-{number}")
            for number in range(20)
        ]


def _close(path, method):
    with LocalBook(path) as book:
        try:
            return do(book, method, "order")["status"]
        except ValueError as error:
            return str(error)


def _die(path, committed):
    book = LocalBook(path)
    if committed:
        do(book, "settle", "order")
    else:
        book.conn.execute("BEGIN IMMEDIATE")
        book.vouch.settle(book.conn, "order")
    os._exit(9)


def test_processes_that_repeat_a_payment_pay_once(tmp_path):
    path = tmp_path / "book.db"
    with LocalBook(path) as book:
        book.faucet("buyer", MICRO)
    with multiprocessing.get_context("spawn").Pool(3) as pool:
        first, *others = pool.map(_pay, [path] * 3, chunksize=1)
    assert others == [first, first]
    with LocalBook(path) as book:
        assert sum(row[1].startswith("order-") for row in journal(book)) == 20


def test_local_transaction_takes_the_write_lock_before_it_reads(tmp_path):
    path = tmp_path / "book.db"
    with LocalBook(path) as book:
        rival = sqlite3.connect(path, isolation_level=None, timeout=0)
        with book.tx():
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                rival.execute("BEGIN IMMEDIATE")
        rival.execute("BEGIN IMMEDIATE")
        rival.close()


def test_settle_and_cancel_in_two_processes_decide_once(tmp_path):
    path = tmp_path / "book.db"
    with LocalBook(path) as book:
        book.faucet("buyer", MICRO)
        do(book, "open_hold", "order", "buyer", "seller", 500)
    with multiprocessing.get_context("spawn").Pool(2) as pool:
        answers = pool.starmap(_close, [(path, "settle"), (path, "cancel")], 1)
    assert "operation ID reused with different terms" in answers
    with LocalBook(path) as book:
        paid = book.vouch.balance("seller")["shares"]
        assert (paid > 0) == ("SETTLED" in answers)
        assert book.vouch.balance("hold:order")["shares"] == 0


@pytest.mark.parametrize("committed", [False, True])
def test_killed_writer_leaves_all_or_nothing(tmp_path, committed):
    path = tmp_path / "book.db"
    with LocalBook(path) as book:
        book.faucet("buyer", MICRO)
        do(book, "open_hold", "order", "buyer", "seller", 500)
    process = multiprocessing.get_context("spawn").Process(
        target=_die, args=(path, committed)
    )
    process.start()
    process.join(120)
    assert process.exitcode == 9
    with LocalBook(path) as book:
        assert (book.vouch.balance("seller")["shares"] > 0) == committed
        assert do(book, "settle", "order")["status"] == "SETTLED"
        closed = [row for row in journal(book) if row[1] == "close:order"]
        assert len(closed) == 1
