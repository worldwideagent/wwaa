"""Synthetic verified owner summaries used only for a read-only benchmark."""

from dataclasses import replace
from itertools import permutations

import pytest

from wwaa_client.liquidity_sales import SaleEvent, measure_sales

KNC = 1_000_000
POLICY = {
    "series": "KNC",
    "service": "svu-v1",
    "start": 0,
    "end": 100,
    "as_of": 100,
    "fee_floor": 1,
    "min_groups": 2,
    "min_trades": 2,
    "group_cap": 1,
}


def sale(i=1):
    return SaleEvent(
        series="KNC",
        authority="owner",
        root="order",
        unit=str(i),
        event_id=f"sale{i}",
        vintage=50,
        kind="sale",
        origin="independent",
        service="svu-v1",
        buyer=f"buyer{i}",
        provider=f"provider{i}",
        venue=f"venue{i}",
        operators=[f"external{slot}" for slot in range(8)],
        completed_at=40,
        mature_at=100,
        settled=True,
        rights_final=True,
        delivered=True,
        quality_passed=True,
        market_price=True,
        amount=5 * KNC,
        fee=KNC,
    )


def item(kind, event_id, **changes):
    return replace(
        SaleEvent("KNC", "owner", "order", "1", event_id, 50, kind, "independent"),
        **changes,
    )


def measure(events, **policy):
    return measure_sales(events, **(POLICY | policy))


def test_LIQ_T02_same_activity():
    root = sale()
    rows = [
        root,
        item("compute", "c1"),
        item("compute", "c2"),
        item("rights", "r"),
        root,
    ]
    invoices = [item("invoice", "i1"), item("invoice", "i2")]
    for history in permutations(rows):
        report = measure([*history, *invoices])
        assert (report.units, report.turnover) == (1, 6 * KNC)
        assert report.price is None and report.price_reason == "thin_groups"
    with pytest.raises(ValueError, match="Conflicting"):
        measure([root, replace(root, amount=3)])


def test_LIQ_T03_subsidy_lineage():
    for origin in ("sponsored", "related", "builtin", "unknown"):
        child = item("compute", "child", origin=origin)
        report = measure([child, sale(), child])
        assert report.excluded == {origin: 1}
        assert (report.units, report.turnover) == (0, 0)
    unknown = item("compute", "child", origin="unknown")
    flagged = measure([sale(), unknown, sale(2), sale(3)])
    assert flagged.price is None and flagged.price_reason == "unknown_lineage"
    assert measure([replace(sale(), provider="buyer1")]).excluded == {"related": 1}
    assert measure([replace(sale(), buyer="external3")]).excluded == {"related": 1}
    assert measure([replace(sale(), operators=("one",) * 8)]).excluded == {"overlap": 1}
    assert measure([replace(sale(), operators=sale().operators[:5])]).excluded == {
        "incomplete": 1
    }


def test_LIQ_T04_reversal_by_unit_and_vintage():
    # Folio 178b. One 12 KNC order, one of two units later reversed.
    a, b = sale(), sale(2)
    loss = item("refund", "refund-1", amount=5 * KNC, fee=KNC, vintage=101)
    journal = [loss, a, b, loss]
    before = measure(journal)
    after = measure(journal, as_of=101)
    assert (before.units, before.turnover) == (2, 12 * KNC)
    assert (after.units, after.turnover) == (1, 6 * KNC)
    assert before == measure(journal)
    with pytest.raises(ValueError, match="allocation"):
        measure([a, replace(loss, unit="no-attribution")], as_of=101)
    assert measure([a, replace(loss, fee=0)], as_of=101).units == 0


def test_LIQ_T04_wait_for_owner_decisions_and_maturity():
    for change in (
        {"settled": False},
        {"rights_final": False},
        {"delivered": False},
        {"mature_at": 101},
    ):
        report = measure([replace(sale(), **change), sale(2)])
        assert report.excluded == {"pending": 1}
        assert report.turnover == 6 * KNC
    assert measure([sale(), sale(2)]).units == 2


def test_LIQ_T11_credits_and_reversals_reduce_the_fee_once():
    a = replace(sale(), fee_credit=KNC - 10, discount=KNC, optional=KNC)
    refund = item("refund", "partial", fee=4, amount=KNC)
    report = measure([a, refund, refund], fee_floor=6)
    assert (report.turnover, report.optional) == (3 * KNC + 6, KNC)
    assert measure([a, refund], fee_floor=7).excluded == {"below_floor": 1}
    zero = measure([a, replace(refund, fee=10)])
    assert zero.units == 0 and zero.zero_fee == 1
    with pytest.raises(ValueError, match="Unreconciled"):
        measure([a, replace(refund, fee=11)])


def test_matched_price_caps_each_group_and_ignores_posted_tariffs():
    low = replace(sale(), amount=KNC)
    mid = sale(2)
    tariff = replace(sale(3), market_price=False)
    for dimension in ("buyer", "provider", "venue"):
        high = [
            replace(sale(i), amount=50 * KNC, **{dimension: "shared"})
            for i in (4, 5, 6)
        ]
        history = [low, mid, tariff, *high]
        report = measure(history)
        assert report.groups[dimension] == 3 and report.price_trades == 5
        assert report.price == 6 * KNC and report.price_reason == "observed"
        assert report == measure(reversed(history))
        assert measure(history, min_trades=4).price_reason == "thin_depth"
    assert measure([mid, tariff]).price is None


def test_malformed_terms_and_mismatched_evidence_stop_the_cut():
    for change in (
        {"vintage": True},
        {"amount": -1},
        {"fee": True},
        {"settled": 1},
        {"mature_at": 20},
        {"unit": ""},
        {"service": "other"},
        {"series": "other"},
    ):
        with pytest.raises(ValueError):
            measure([replace(sale(), **change)])
    for policy in (
        {"fee_floor": 0},
        {"group_cap": True},
        {"as_of": 99},
        {"min_groups": 1},
    ):
        with pytest.raises(ValueError):
            measure([sale()], **policy)
