"""VOUCH-LIQUIDITY/0.1 fixed-book tests. Only fixture owners have write access."""

import json
import multiprocessing
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from threading import Barrier

import pytest

from wwaa_core.liquidity_book import (
    Lot,
    checked_product,
    decay_numerator,
    read_book,
    replay_ticks,
    validate_book,
)
from wwaa_core.vouch import (
    ENDOWMENT,
    MICRO,
    Q64,
    SPEC_POOL,
    SUPPLY,
    Vouch,
    advance_index,
)


class Host:
    def __init__(self, path):
        self.path = path
        self.genesis = {"t0": 100}
        self.time = 100
        self.conn = sqlite3.connect(path, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.vouch = Vouch(self)

    def now(self):
        return self.time

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            yield self.conn


@pytest.fixture
def host(tmp_path):
    db = Host(tmp_path / "private ?#.sqlite")
    try:
        yield db
    finally:
        db.conn.close()


def test_liq_t01_cold_start(host, tmp_path):
    from wwaa_core.liquidity import observe

    before = host.path.read_bytes()
    cut = read_book(host.path)
    assert cut["total_shares"] == "10000000000000"
    assert cut["shares"] == {"F": "0", "B": "0", "H": "0", "X": str(SUPPLY)}
    assert cut["index_q64"] == str(Q64)
    assert cut["hce_numerator"] == cut["hce_display_micro_knc"] == "0"
    assert cut["stop_reasons"] == []
    validate_book(json.loads(json.dumps(cut)))
    report = observe(cut)
    assert report["state"] == "UNKNOWN"
    assert report["posting_authority"] is False
    assert host.path.read_bytes() == before
    assert host.vouch.snapshot()["total_shares"] == SUPPLY
    with pytest.raises(ValueError):
        validate_book(dict(cut, posting_authority=True))
    with pytest.raises(ValueError):
        validate_book(dict(cut, sequence=1))
    missing = tmp_path / "absent.sqlite"
    with pytest.raises(FileNotFoundError):
        read_book(missing)
    assert not missing.exists()


@pytest.mark.parametrize("category", ["H", "B"])
def test_lot_cannot_reclassify_excluded_balances(host, category):
    with host.tx() as c:
        host.vouch.transfer(c, SPEC_POOL, "outside", MICRO, "prefund")
    scope = {"excluded": ["outside"], "genesis_stamp": 100}
    before = host.path.read_bytes()
    for account in (SPEC_POOL, "outside", ENDOWMENT):
        lot = Lot("restricted", account, MICRO, category)
        with pytest.raises(ValueError, match="excluded source"):
            read_book(host.path, lots=[lot], **scope)
    assert read_book(host.path, **scope)["shares"]["X"] == str(SUPPLY)
    assert host.path.read_bytes() == before


def test_liq_t05_offline_bond_lien_is_one_slice(host):
    with host.tx() as c:
        host.vouch.open_hold(c, "border", SPEC_POOL, "supplier", 40 * MICRO)
        host.vouch.transfer(c, SPEC_POOL, "buyer-private", 15 * MICRO, "topup")
    # The same source epoch and lot ID travel with all certified offline mirrors.
    lien = Lot("border:3/portion:1", "hold:border", 30 * MICRO, "B")
    channel = Lot("branch:5/channel:1", "buyer-private", 5 * MICRO, "H")
    args = {"operating": ["buyer-private"], "genesis_stamp": 100}
    prior = read_book(host.path, lots=[lien, channel], **args)
    merged = read_book(host.path, lots=[channel, lien, lien, channel], **args)
    assert prior == merged
    assert merged["shares"] == {
        "F": str(10 * MICRO),
        "H": str(15 * MICRO),
        "B": str(30 * MICRO),
        "X": str(SUPPLY - 55 * MICRO),
    }
    assert not merged["stop_reasons"]
    assert "buyer-private" not in json.dumps(merged)
    with pytest.raises(ValueError, match="conflicting source"):
        read_book(host.path, lots=[lien, replace(lien, category="H")], **args)
    with pytest.raises(ValueError, match="overlapping"):
        read_book(host.path, lots=[lien, replace(lien, lot_id="bad")], **args)


def test_liq_t06_unresolved_beyond_funded_horizon(host):
    from wwaa_core.liquidity import observe

    with host.tx() as c:
        host.vouch.transfer(c, SPEC_POOL, "buyer", MICRO + 1, "fund")
        receipt = host.vouch.open_hold(c, "order", "buyer", "seller", MICRO, 110)
    assert receipt["shares"] == MICRO + 1
    # The dispute owner attests an outstanding restriction on the original
    # lot. Its evidence cannot create an extra balance or close the hold.
    dispute = Lot("dispute:order:unresolved", "hold:order", receipt["shares"], "H")
    scope = {"genesis_stamp": 100, "lots": [dispute], "operating": ["buyer"]}
    safe = read_book(host.path, as_of_stamp=110, **scope)
    assert not safe["stop_reasons"]
    # A delayed observer cannot release the disputed lot or advance the index by reading.
    before = host.path.read_bytes()
    late = read_book(host.path, as_of_stamp=111, **scope)
    report = observe(late)
    assert report["state"] == "UNKNOWN" and report["posting_authority"] is False
    assert "COVERAGE_BREACH" in report["stop_reasons"]
    assert late["shares"] == safe["shares"]
    assert late["shares"]["H"] == str(receipt["shares"])
    assert host.path.read_bytes() == before
    assert (
        host.conn.execute(
            "SELECT status FROM vouch_holds WHERE hold_id='order'"
        ).fetchone()[0]
        == "OPEN"
    )
    host.time = 111
    with pytest.raises(ValueError, match="insufficient shares"), host.tx() as c:
        host.vouch.open_hold(c, "replacement", "buyer", "seller", MICRO)
    host.time += 31_536_000
    with host.tx() as c:
        host.vouch.transfer(c, SPEC_POOL, "reserve", MICRO, "tick")
    cut = read_book(host.path, excluded=["reserve"], **scope)
    assert "COVERAGE_BREACH" in cut["stop_reasons"]
    assert int(cut["hce_numerator"]) > 0
    assert cut["shares"]["H"] == late["shares"]["H"]
    with pytest.raises(ValueError, match="exempt"), host.tx() as c:
        host.vouch.transfer(c, ENDOWMENT, "reserve", 1, "unavailable")


def test_liq_t07_fixed_arithmetic_and_clock(host):
    single = Q64
    for _ in range(4):
        single = advance_index(single, 1)
    assert single == 18446744003516461663
    assert advance_index(Q64, 4) == 18446744003516461662
    a = 18446742669847803383
    assert replay_ticks(Q64, a, 43200) == 18386196828133723619
    assert replay_ticks(replay_ticks(Q64, a, 234), a, 43200 - 234) == replay_ticks(
        Q64, a, 43200
    )
    research = 18446743020813230425
    day = replay_ticks(Q64, research, 1440)
    assert day == replay_ticks(replay_ticks(Q64, research, 777), research, 663)
    assert day != advance_index(Q64, 86400)
    assert decay_numerator(1, Q64, Q64 - 1) == 1
    assert Q64 // Q64 - (Q64 - 1) // Q64 == 1
    assert checked_product(2**64 - 1, 2**64 + 1) == 2**128 - 1
    with pytest.raises(ValueError):
        checked_product(Q64, Q64)
    with pytest.raises(ValueError):
        decay_numerator(1, Q64, 0)
    with pytest.raises(ValueError):
        replay_ticks(1, 1, 1)
    with pytest.raises(ValueError, match="reversed"):
        read_book(host.path, as_of_stamp=99)
    host.time += 4
    with host.tx() as c:
        host.vouch.transfer(c, SPEC_POOL, "external", MICRO, "one")
    cut = read_book(host.path, genesis_stamp=100)
    assert cut["stop_reasons"] == ["UNCLASSIFIED_BALANCE"]
    assert cut["index_q64"] == str(advance_index(Q64, 4))
    assert int(cut["active_numerator"]) + int(cut["hce_numerator"]) == SUPPLY * Q64
    assert "UNPINNED_ORIGIN" in read_book(host.path)["stop_reasons"]
    with pytest.raises(ValueError, match="checkpoint"):
        read_book(host.path, genesis_stamp=101)
    with host.tx() as c:
        c.execute("UPDATE vouch_clock SET idx='0'")
    with pytest.raises(ValueError):
        read_book(host.path)


def _interrupt(path, commit):
    """Exit a writer process at a definite point, without SQLite cleanup."""
    owner = Host(path)
    owner.conn.execute("BEGIN IMMEDIATE")
    owner.vouch.open_hold(owner.conn, "a", "buyer", "provider", 101)
    if commit:
        owner.conn.commit()
    os._exit(43 if commit else 42)


def _race(path, batch, gate):
    owner = Host(path)
    try:
        gate.wait(timeout=10)
        with owner.tx() as c:
            owner.vouch.open_hold(c, batch, "buyer", "provider", 101)
    except ValueError as error:
        if "insufficient shares" not in str(error):
            raise
        return None
    finally:
        owner.conn.close()
    return batch


def test_liq_t08_competing_writers_and_crash_recovery(tmp_path):
    # The read-only profile has no retirement endpoint. Compete for a real
    # fully funded buyer balance on two SQLite writer connections instead.
    for committed in (False, True):
        path = tmp_path / f"book-{committed}.sqlite"
        funder = Host(path)
        with funder.tx() as c:
            funder.vouch.transfer(c, SPEC_POOL, "buyer", 101, "fund")
        funder.conn.close()
        crash = multiprocessing.get_context("spawn").Process(
            target=_interrupt, args=(path, committed)
        )
        crash.start()
        crash.join(15)
        assert crash.exitcode == (43 if committed else 42)
        # It is the host's responsibility to recover any hot rollback journal.
        host = Host(path)
        try:
            prior = read_book(path, genesis_stamp=100, operating=["buyer"])
            assert prior["sequence"] == 1 + int(committed)
            assert prior["shares"]["F"] == ("0" if committed else "101")
            gate = Barrier(2)
            with ThreadPoolExecutor(max_workers=2) as pool:
                attempts = [
                    pool.submit(_race, path, batch, gate) for batch in ("a", "b")
                ]
                winners = [a.result() for a in attempts if a.result() is not None]
            assert len(winners) == 1
            if committed:
                assert winners == ["a"]
            reserved = read_book(path, genesis_stamp=100)
            assert reserved["sequence"] == 2 and reserved["shares"]["H"] == "101"
            for _ in range(2):
                with host.tx() as c:
                    host.vouch.settle(c, winners[0])
            paid = read_book(path, genesis_stamp=100, operating=["provider"])
            assert paid["sequence"] == 3 and paid["shares"]["H"] == "0"
            assert paid["shares"]["F"] == "101"
        finally:
            host.conn.close()


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("UPDATE vouch_holds SET expected_end=999", "hold terms changed"),
        (
            "UPDATE vouch_postings SET delta_shares=0 WHERE delta_shares>0",
            "posting mismatch",
        ),
        ("UPDATE vouch_ops SET seq=2", "journal gap"),
        ("UPDATE vouch_accounts SET shares=0 WHERE shares>0", "account mismatch"),
    ],
)
def test_book_isolates_uncommitted_writes_and_rejects_drift(host, change, reason):
    with host.tx() as c:
        host.vouch.open_hold(c, "stay", SPEC_POOL, "seller", 1000, 120)
    baseline = read_book(host.path, genesis_stamp=100)
    with host.tx() as c:
        c.execute(change)
        # Concurrent uncommitted work cannot leak through a second reader.
        assert read_book(host.path, genesis_stamp=100) == baseline
    with pytest.raises(ValueError, match=reason):
        read_book(host.path, genesis_stamp=100)
