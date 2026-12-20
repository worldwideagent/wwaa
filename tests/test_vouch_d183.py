import random
import sqlite3
from contextlib import contextmanager

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from wwaa_core.vouch import (
    AUDIT_POOL,
    BUILTINS,
    ENDOWMENT,
    GAMMA_Q64,
    MICRO,
    Q64,
    RIGHTS_POOL,
    SPEC_POOL,
    SUPPLY,
    TREASURY,
    Vouch,
    advance_index,
    live_value,
    pow_q64,
    shares_for,
)


class Clock:
    def __init__(self):
        self.t = 100
        self.genesis = {"t0": self.t}
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.vouch = Vouch(self)

    def now(self):
        return self.t

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN")
        with self.conn:
            yield self.conn


def test_vectors_and_initial_supply():
    db = Clock()
    assert GAMMA_Q64 == 18446744056161279103
    assert pow_q64(GAMMA_Q64, 0) == Q64
    assert advance_index(Q64, 3600) == 18446680900036646747
    assert advance_index(Q64, 31_536_000) == 17901560394804066523
    assert db.vouch.balance(SPEC_POOL)["shares"] == 8_000_000 * MICRO
    assert db.vouch.balance(TREASURY)["shares"] == 1_000_000 * MICRO
    assert db.vouch.balance(BUILTINS[-1])["shares"] == 125_000 * MICRO
    assert db.vouch.balance(ENDOWMENT)["shares"] == 0
    assert db.vouch.snapshot()["total_shares"] == SUPPLY
    with pytest.raises(ValueError):
        advance_index(Q64, -1)


@given(st.integers(min_value=0, max_value=2**32 - 1))
@settings(max_examples=35, deadline=None)
def test_random_self_holds_cannot_shelter_shares(seed):
    rng, db = random.Random(seed), Clock()
    before = db.vouch.balance(SPEC_POOL)["shares"]
    for n in range(18):
        db.t += rng.randrange(100_000)
        principal, duration = (
            rng.randrange(1, 1000 * MICRO),
            rng.randrange(1, 2_000_000),
        )
        with db.tx() as conn:
            lock = db.vouch.open_hold(
                conn, str(n), SPEC_POOL, SPEC_POOL, principal, db.t + duration
            )
        idx = int(lock["index_q64"])
        assert lock["shares"] == shares_for(principal + lock["buyer_buffer"], idx)
        assert live_value(lock["shares"], advance_index(idx, duration)) >= principal
        db.t += rng.randrange(duration * 3)
        active = db.vouch.snapshot()
        assert active["active_holds_value"] >= 0
        assert (
            active["active_liquid_value"]
            + active["active_holds_value"]
            + active["human_continuity_endowment"]
            + active["sub_unit_account_floor_dust"]
        ) == SUPPLY
        with db.tx() as conn:
            close = db.vouch.settle if rng.choice([False, True]) else db.vouch.cancel
            result = close(conn, str(n))
            assert close(conn, str(n)) == result
        balance = db.vouch.balance(SPEC_POOL)
        assert balance["shares"] == before
        assert balance["micro_knc"] == live_value(before, int(balance["index_q64"]))
    assert not db.conn.execute(
        "SELECT op_id FROM vouch_postings GROUP BY op_id HAVING SUM(delta_shares)!=0"
    ).fetchall()


def test_early_late_cancel_and_bounty_once():
    db = Clock()
    with db.tx() as conn:
        award = db.vouch.bounty(conn, "recipient")
        assert db.vouch.bounty(conn, "recipient") == award
        assert award["amount_micro_knc"] == 25 * MICRO
        db.vouch.open_hold(
            conn, "early", SPEC_POOL, "seller", 100 * MICRO, db.t + 31_536_000
        )
        db.vouch.open_hold(
            conn, "late", SPEC_POOL, "seller", 100 * MICRO, db.t + 31_536_000
        )
        opened = db.vouch.open_hold(conn, "void", SPEC_POOL, "seller", 10 * MICRO)
    db.t += 3600
    with db.tx() as conn:
        early = db.vouch.settle(conn, "early")
        assert early["refund_shares"] > 0 and early["paid_micro_knc"] == 100 * MICRO
        assert db.vouch.cancel(conn, "void")["refund_shares"] == opened["shares"]
    db.t += 2 * 31_536_000
    with db.tx() as conn:
        late = db.vouch.settle(conn, "late")
        assert late["refund_shares"] == 0 and late["seller_shortfall_micro_knc"] > 0
    with pytest.raises(ValueError), db.tx() as conn:
        db.vouch.cancel(conn, "early")
    with pytest.raises(ValueError), db.tx() as conn:
        db.vouch.open_hold(conn, "bad", TREASURY, "seller", 1)


def test_tariff_floors_with_repeated_authors_and_bond():
    db = Clock()
    with db.tx() as conn:
        db.vouch.open_hold(conn, "a", SPEC_POOL, AUDIT_POOL, 10_000_003)
        db.vouch.open_hold(conn, "b", SPEC_POOL, AUDIT_POOL, 2_000_005)
        db.vouch.open_hold(conn, "c", TREASURY, TREASURY, 1_000_001, founder_stake=True)
        a = db.vouch.settle(conn, "a", tariff="compute", recipients=BUILTINS[:7])
        b = db.vouch.settle(
            conn, "b", tariff="rights", recipients=[TREASURY, "user", TREASURY]
        )
        c = db.vouch.settle(conn, "c", allocations={"user": 98, AUDIT_POOL: 2})
    assert a["deltas"][BUILTINS[1]] == (10_000_003 * 95 // 100) // 7
    assert a["deltas"][RIGHTS_POOL] == 10_000_003 * 3 // 100
    assert b["deltas"][TREASURY] == 2 * ((2_000_005 * 70 // 100) // 3)
    assert b["deltas"][RIGHTS_POOL] == 2_000_005 * 28 // 100
    assert c["deltas"]["user"] == 980_000 and c["deltas"][AUDIT_POOL] == 20_001
    assert all(sum(op["deltas"].values()) == 0 for op in (a, b, c))


def test_postings_require_transaction_and_unambiguous_tariff():
    db = Clock()
    with pytest.raises(ValueError, match="transaction"):
        db.vouch.transfer(db.conn, SPEC_POOL, "receiver", MICRO, "direct")
    with db.tx() as conn:
        db.vouch.open_hold(conn, "compute", SPEC_POOL, AUDIT_POOL, MICRO)
        for recipients in ("worker", ["worker", "worker"], [AUDIT_POOL], [""]):
            with pytest.raises(ValueError):
                db.vouch.settle(
                    conn, "compute", tariff="compute", recipients=recipients
                )
        with pytest.raises(ValueError):
            db.vouch.settle(
                conn,
                "compute",
                tariff="compute",
                recipients=["worker"],
                allocations={"worker": 1},
            )
        db.vouch.cancel(conn, "compute")
    assert db.vouch.balance(SPEC_POOL)["shares"] == 8_000_000 * MICRO
