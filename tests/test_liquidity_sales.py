"""Normalized private evidence. No fixture below is an executable receipt."""

from copy import deepcopy
from itertools import permutations

import pytest

from wwaa_core.liquidity_sales import incentive_stress, qualify, revision_digest


def sale(i=1, **overrides):
    """An already verified unit, one closed operation, eight independent reveals."""
    row = {
        "kind": "SALE",
        "series": "KNC-GENESIS",
        "benchmark": "SVU-REF/0",
        "authority": "market",
        "root": f"order-{i}",
        "unit": "item-1",
        "buyer": f"buyer-{i}",
        "provider": f"provider-{i}",
        "venue": f"venue-{i}",
        "time": 1,
        "revision": 0,
        "prior": None,
        "funding": [],
        "sponsored": False,
        "operators": [f"operator-{i}-{j}" for j in range(8)],
        "builtin": False,
        "agreement": True,
        "citation": True,
        "independent": True,
        "open_market": True,
        "booking": "FINAL",
        "inventory": "FINAL",
        "rights": "FINAL",
        "payment": "CAPTURED",
        "delivered": True,
        "paid_micro": 12_000_000,
        "refund_micro": 0,
        "fee_micro": 240_000,
        "offset_micro": 0,
        "rights_micro": 0,
        "audit_micro": 240_000,
        "reversible_micro": 0,
        "returns_micro": 0,
        "cost_lot": None,
    }
    return {**row, **overrides}


def market(n=4, **overrides):
    return [sale(i, **overrides) for i in range(1, n + 1)]


def revision(previous, time, **changes):
    return dict(
        previous,
        time=time,
        revision=previous["revision"] + 1,
        prior=revision_digest(previous),
        **changes,
    )


def measure(rows, **extra):
    return qualify(rows, **dict({"cut": 100, "fee_floor": 1, "maturity": 2}, **extra))


def test_LIQ_T02_same_activity():
    root = sale()
    linked = {
        "authority": "market",
        "root": root["root"],
        "unit": root["unit"],
        "time": 1,
    }
    rows = [
        root,
        dict(linked, kind="COMPUTE", id="a"),
        dict(linked, kind="COMPUTE", id="b"),
        dict(linked, kind="RIGHTS", id="c"),
        deepcopy(root),
    ]
    original = deepcopy(rows)
    reference = measure(rows)
    assert reference["units"] == 1 and reference["turnover_micro"] == 12_000_000
    assert reference["excluded"] == {"AUXILIARY": 3}
    assert reference["price_micro"] is None  # insufficient depth
    assert "buyer-1" not in str(reference)
    for permutation in permutations(rows):
        assert measure(list(permutation)) == reference
    assert rows == original
    assert measure(rows[1:-1])["stop_reasons"]
    assert measure([root, sale(paid_micro=13_000_000)])["units"] == 0


def test_LIQ_T03_subsidy_lineage():
    source = {
        "kind": "FUNDING",
        "time": 0,
        "id": "grant",
        "group": "sponsor",
        "parents": [],
        "sponsored": True,
    }
    relay = dict(
        source, id="relay", group="new-payer", parents=["grant"], sponsored=False
    )
    linked = sale(1, funding=["relay"])
    rows = [
        linked,
        sale(2, builtin=True),
        relay,
        source,
        sale(3, buyer="provider-3"),
        sale(4, operators=["operator"] * 8),
        sale(5, funding=["missing"]),
    ]
    result = measure(rows)
    assert result["units"] == 0
    assert result["excluded"] == {
        "SPONSORED": 1,
        "BUILTIN": 1,
        "RELATED": 1,
        "INVALID_COMMITTEE": 1,
        "MISSING_ANCESTRY": 1,
    }
    assert "MISSING_ANCESTRY" in result["stop_reasons"]
    assert (
        measure([linked, relay, dict(source, sponsored=False, group="provider-1")])[
            "units"
        ]
        == 0
    )
    assert (
        measure([linked, relay, dict(source, sponsored=False, parents=["relay"])])[
            "units"
        ]
        == 0
    )
    assert (
        measure([sale(1, buyer="p", provider="q"), sale(2, buyer="q", provider="p")])[
            "units"
        ]
        == 0
    )


def test_LIQ_T04_reversal_and_late_correction():
    first = sale(paid_micro=6_000_000)
    second = sale(paid_micro=6_000_000, unit="item-2", payment="PENDING")
    captured = revision(second, 5, payment="CAPTURED", inventory="PENDING")
    final = revision(captured, 9, inventory="FINAL")
    refunded = revision(final, 104, refund_micro=6_000_000)
    rows = [refunded, final, first, captured, second, refunded]
    assert measure(rows, cut=4)["units"] == 1
    assert measure(rows, cut=8)["units"] == 1
    assert measure(rows, cut=10)["units"] == 1  # maturity
    assert measure(rows, cut=12)["units"] == 2
    earlier = measure(rows)
    assert earlier["turnover_micro"] == 12_000_000
    corrected = measure(rows, as_of=108)
    assert corrected["turnover_micro"] == 6_000_000 and corrected["units"] == 1
    assert corrected["evidence_digest"] != earlier["evidence_digest"]
    assert measure(rows, start=100, cut=108)["units"] == 0
    assert measure(rows) == earlier
    assert measure([second, revision(second, 4, payment="VOID")])["units"] == 0
    assert "BROKEN_REVISION" in measure([second, final])["stop_reasons"]


def test_LIQ_T11_incentive_stress():
    fee = 2_000_000
    row = sale(fee_micro=fee, audit_micro=0, cost_lot="unique")
    assert measure([row])["irreversible_micro"] == fee
    outcome = incentive_stress(fee, award_micro=2 * fee, capture_bps=6000)
    assert outcome["possible_gain_micro"] == 400_000 and not outcome["bounded_loss"]
    assert not incentive_stress(fee, award_micro=fee, capture_bps=None)["bounded_loss"]
    assert (
        measure(
            [
                dict(
                    row,
                    rights_micro=800_000,
                    offset_micro=900_000,
                    returns_micro=300_000,
                )
            ]
        )["irreversible_micro"]
        == 0
    )
    assert measure([row, dict(row, root="other")])["irreversible_micro"] == 0
    assert measure([dict(row, offset_micro=fee)])["units"] == 0
    assert measure(market())["irreversible_micro"] == 0


def test_matched_price_and_robustness():
    rows = market()
    rows[0]["paid_micro"] = 8_000_000
    rows[1]["paid_micro"] = 9_000_000
    stats = measure(rows)
    assert stats["stop_reasons"] == [] and stats["price_micro"] == 9_000_000
    assert (
        stats["price_low_micro"] == 9_000_000
        and stats["price_high_micro"] == 12_000_000
    )
    assert measure(market(venue="single"))["price_micro"] is None
    assert measure(market(open_market=False))["price_micro"] is None
    assert measure(market(builtin=True))["price_micro"] is None
    for field in (
        {"unknown": 1},
        {"time": False},
        {"paid_micro": 1.5},
        {"series": "OTHER"},
        {"refund_micro": 13_000_000},
    ):
        with pytest.raises(ValueError):
            measure([sale(**field)])


def test_public_accounts_ancestor_fences_and_overlapping_operators():
    spoofed = sale(operators=[f"worker_builtin_{i}" for i in range(8)])
    assert measure([spoofed])["excluded"] == {"BUILTIN": 1}
    assert measure([sale(buyer="SPEC_COMMONS_BOUNTY_POOL")])["units"] == 0
    funding = {
        "kind": "FUNDING",
        "id": "f",
        "time": 2,
        "group": "external",
        "parents": [],
        "sponsored": False,
    }
    row = sale(funding=["f"])
    assert "MISSING_ANCESTRY" in measure([row, funding])["stop_reasons"]
    assert (
        "FUNDING_CONFLICT"
        in measure([row, dict(funding, time=0), funding])["stop_reasons"]
    )
    assert "UNKNOWN_CONTROL" in measure([sale(independent=None)])["stop_reasons"]
    overlapping = market(operators=[f"shared-{i}" for i in range(8)])
    assert "CONCENTRATION" in measure(overlapping)["stop_reasons"]


def test_cycles_do_not_require_all_services_to_qualify():
    chain = [sale(i, buyer=f"p{i}", provider=f"p{i + 1}") for i in range(25)]
    assert measure(chain)["units"] == 25
    branch = sale(30, buyer="p10", provider="uncoupled")
    back = sale(31, buyer="p25", provider="p10", sponsored=True)
    stats = measure([*chain, branch, back])
    assert stats["units"] == 11 and stats["excluded"] == {"RELATED": 16}


def test_correction_cannot_change_maturity_origin_or_create_fee_coverage():
    future = {
        "kind": "FUNDING",
        "id": "f",
        "time": 12,
        "group": "external",
        "parents": [],
        "sponsored": False,
    }
    first = sale(funding=["f"])
    amended = revision(first, 14, fee_micro=250_000)
    assert "MISSING_ANCESTRY" in measure([first, amended, future])["stop_reasons"]
    assert (
        "UNATTRIBUTED_FEE" in measure([sale(refund_micro=11_900_000)])["stop_reasons"]
    )
    assert measure(market(3), group_cap_bps=3333)["price_micro"] is None
    assert measure(market(3), group_cap_bps=3334)["price_micro"] == 12_000_000


def test_correction_cannot_flip_payment_or_erase_a_refund():
    void = sale(payment="VOID")
    pending = revision(void, 3, payment="PENDING")
    charged = sale()
    partial = revision(charged, 4, refund_micro=2_000_000)
    full = revision(partial, 5, refund_micro=12_000_000)
    for chain in (
        [void, revision(void, 2, payment="CAPTURED")],
        [void, pending, revision(pending, 4, payment="CAPTURED")],
        [charged, revision(charged, 2, payment="VOID")],
        [charged, partial, revision(partial, 6, refund_micro=1_000_000)],
        [charged, partial, full, revision(full, 6, refund_micro=0)],
    ):
        # Enough unrelated work to expose a missing stop, even in a deep market.
        result = measure([*reversed(chain), *market()[1:]])
        assert "BROKEN_REVISION" in result["stop_reasons"]
        assert result["price_micro"] is None and result["units"] == 3
    assert measure([void, pending])["excluded"] == {"PENDING": 1}
    assert measure([charged, partial])["turnover_micro"] == 10_000_000
    assert measure([charged, partial, full])["excluded"] == {"REVERSED": 1}


def test_zero_fee_use_is_distinct_from_positive_fees_below_the_floor():
    free = sale(1, fee_micro=0, audit_micro=0)
    fully_credited = sale(2, offset_micro=240_000)
    below = sale(3, offset_micro=239_999)
    at_floor = sale(4, offset_micro=239_990)
    result = measure([free, fully_credited, below, at_floor], fee_floor=10)
    assert result["excluded"] == {"ZERO_FEE": 2, "LOW_FEE": 1}
    assert result["units"] == 1
    assert measure([fully_credited], fee_floor=0)["units"] == 0
