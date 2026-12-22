"""Proposed WWAA v5.6.2 LIQ-T07 and LIQ-T11. Synthetic owner observations only."""

from dataclasses import replace

import pytest

from wwaa_client.liquidity_math import (
    MAX_U128,
    CostLot,
    IndexCheckpoint,
    IndexPolicy,
    close_accrual,
    coalition_gain,
    replay_index,
)

Q = 1 << 64
SDK = IndexPolicy.GENESIS
CH39 = IndexPolicy.CHAPTER_39
LAB = IndexPolicy.RESEARCH


def test_liq_t07_sdk_preserves_write_order():
    # Published folio 495a. The owner's fourth checkpoint differs by one.
    single = [
        IndexCheckpoint(SDK, 0, 11, Q, "g", None),
        IndexCheckpoint(SDK, 1, 15, 18446744003516461662, "single", "g"),
    ]
    split = [single[0]]
    for step in range(1, 5):
        index = (split[-1].index * 18446744056161279103) // Q
        split.append(
            IndexCheckpoint(
                SDK, step, 11 + step, index, str(step), split[-1].checkpoint_id
            )
        )
    assert replay_index(SDK, 11, split, head="4") == 18446744003516461663
    assert replay_index(SDK, 11, single, head="single") == 18446744003516461662
    with pytest.raises(ValueError):
        replay_index(SDK, 11, split[:-1], head="4")


def test_liq_t07_minute_vectors_and_partitions():
    def ticks(policy, index, count):
        for _ in range(count):
            index = policy.advance(index, 60)
        return index

    assert ticks(CH39, Q, 43_200) == 18386196828133723619
    day = ticks(LAB, Q, 1440)
    assert day == ticks(LAB, ticks(LAB, Q, 777), 663)
    assert LAB.advance(Q, 60) == 18446743020813230425
    with pytest.raises(ValueError):
        LAB.advance(1, 60)


@pytest.mark.parametrize(
    "change",
    [
        {"accepted_at": 9},
        {"accepted_at": 130},
        {"index": 0},
        {"index": 18446742669847803383},
        {"sequence": 2},
        {"sequence": True},
        {"prior_id": "somewhere-else"},
        {"checkpoint_id": "root"},
        {"policy": CH39},
        {"policy": "unrecognized"},
    ],
)
def test_liq_t07_invalid_checkpoint(change):
    root = IndexCheckpoint(LAB, 0, 10, Q, "root", None)
    row = IndexCheckpoint(LAB, 1, 70, 18446743020813230425, "cut", "root")
    assert replay_index(LAB, 10, [root, row], head="cut") == row.index
    with pytest.raises(ValueError):
        replay_index(LAB, 10, [root, replace(row, **change)], head="cut")


def test_liq_t07_close_before_display_rounding_and_split_once():
    assert close_accrual(SDK, [(1, Q, Q - 1)], rate_bps=10_000) == (1, 0)
    with pytest.raises(ValueError):
        close_accrual(SDK, [(1, Q, Q - 1)], eligible=1, rate_bps=10_000)

    # Three shares lose one numerator unit each, then two shares leave.
    # One further unit accrues. Splitting twice would lose a program unit.
    intervals = [(3, Q, Q - 1), (1, Q - 1, Q - 2)]
    assert close_accrual(LAB, intervals, eligible=4, rate_bps=5000) == (2, 2)
    assert close_accrual(LAB, intervals, eligible=2, rate_bps=5000) == (3, 1)
    for free, rate in [(5, 100), (0, 10_001), (-1, 10), (True, 1)]:
        with pytest.raises(ValueError):
            close_accrual(LAB, intervals, eligible=free, rate_bps=rate)
    with pytest.raises(ValueError):
        close_accrual(LAB, intervals * 2)


def test_liq_t07_checked_products():
    shares = MAX_U128 // Q
    assert close_accrual(CH39, [(shares, Q, Q - 1)]) == (shares, 0)
    with pytest.raises(ValueError):
        close_accrual(CH39, [(shares + 1, Q, Q - 1)])
    with pytest.raises(ValueError):
        close_accrual(LAB, [(shares, Q, 1)], eligible=shares * (Q - 1), rate_bps=2)


FEE = CostLot("a", "independent-final-external-fee", 2_000_000)
BOUND = {
    "previously_used": frozenset(),
    "grant": 4_000_000,
    "recapture_bps": 6000,
    "other_benefits": 0,
}


def test_liq_t11_recapture_and_credited_costs():
    assert coalition_gain([FEE], **BOUND) == 400_000
    others = [
        CostLot(kind, kind, 1_000_000)
        for kind in (
            "pooled-rights",
            "audit",
            "subsidy",
            "internal",
            "unresolved",
            "reversible",
        )
    ]
    credited = replace(FEE, fee_credit=500_000)
    assert coalition_gain([credited, *others], **BOUND) == 900_000
    assert coalition_gain([FEE], **dict(BOUND, other_benefits=1)) == 400_001
    assert coalition_gain([FEE], **dict(BOUND, grant=1)) == 1 - FEE.amount
    for field in ("recapture_bps", "other_benefits"):
        assert coalition_gain([FEE], **{**BOUND, field: None}) is None


def test_liq_t11_duplicate_and_invalid_lots():
    for bad in [
        [FEE, FEE],
        [replace(FEE, fee_credit=2_000_001)],
        [replace(FEE, amount=True)],
    ]:
        with pytest.raises(ValueError):
            coalition_gain(bad, **BOUND)
    with pytest.raises(ValueError):
        coalition_gain([FEE], **dict(BOUND, previously_used=frozenset({"a"})))
    with pytest.raises(ValueError):
        coalition_gain([FEE], **dict(BOUND, recapture_bps=10_001))
