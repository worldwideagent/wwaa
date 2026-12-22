"""Adverse cut, observer, recovery and CLI checks for the v5.6.2 proposal."""

import json
import shutil
from fractions import Fraction

import pytest

from wwaa_client import cli
from wwaa_client.liquidity import (
    DAY,
    SERIES,
    archive,
    diagnostic,
    example,
    observe,
    partition,
    read_cut,
)
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.vouch import Q64, SUPPLY


def cut():
    return dict(
        example(),
        start=DAY,
        end=2 * DAY,
        as_of=2 * DAY,
        positions=[
            {"backing": "float", "bucket": "F", "shares": 20},
            {"backing": "outside", "bucket": "X", "shares": SUPPLY - 20},
        ],
        owners={"fixture": [2, 2, "verified-head"]},
        calibration={
            "cohort": "independent",
            "version": "prior-day",
            "through": DAY,
            "prior_turnover": [10, 10],
            "mean_free": 10,
            "target_holds": [0, 0],
            "target_bonds": [0, 0],
            "reference_price": 10,
            "price_error": 0,
        },
        sales=[
            {
                "series": SERIES,
                "authority": "fixture",
                "root": f"private-order-{n}",
                "unit": "unit",
                "event_id": f"item-{n}",
                "vintage": DAY + 50,
                "kind": "sale",
                "origin": "independent",
                "service": "citation-v1",
                "buyer": f"buyer-{n}",
                "provider": f"provider-{n}",
                "venue": f"venue-{n}",
                "operators": [f"op-{n}-{j}" for j in range(8)],
                "completed_at": DAY + 40,
                "mature_at": DAY + 100,
                "settled": True,
                "rights_final": True,
                "delivered": True,
                "quality_passed": True,
                "market_price": True,
                "amount": 9,
                "fee": 1,
            }
            for n in range(2)
        ],
    )


def test_LIQ_T01_cold_start(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        pytest.fail("observer reached external authority")

    for obj, name in [
        (cli, "Remote"),
        (cli, "SignerClient"),
        (cli.receipts, "state_dir"),
    ]:
        monkeypatch.setattr(obj, name, fail)
    assert cli.main(["liquidity", "--example", "--journal", str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)
    r = result["record"]
    assert (
        r["state"] == "UNKNOWN" and r["mode"] == "OBSERVE" and r["posting_rights"] == 0
    )
    assert int(r["total_shares"]) == 10**13
    assert int(r["stocks_micro_q64"]["X"]) == 10**13 * (1 << 64)
    assert r["service"]["price"] is None and r["stops"] == ["THIN_GROUPS"]
    assert "deltas" not in r
    assert (
        read_cut(None, None, tmp_path) == result and len(list(tmp_path.iterdir())) == 1
    )


def test_LIQ_T05_disjoint_restrictions():
    row = {"backing": "parent:1", "bucket": "B", "shares": 5}
    mirrored = [
        row,
        row.copy(),
        row.copy(),
        {"backing": "free", "bucket": "F", "shares": SUPPLY - 5},
    ]
    stocks = partition(mirrored, str(Q64 - 1))
    assert stocks["B"] == 5 * (Q64 - 1) and stocks["C"] == SUPPLY
    assert sum(stocks.values()) == SUPPLY * Q64
    for bad in [dict(row, bucket="H"), dict(row, shares=6), dict(row, shares=True)]:
        r = observe(dict(cut(), positions=mirrored + [bad]))
        assert r["state"] == "UNKNOWN" and "BALANCE_PROOF_FAILED" in r["stops"]


def test_LIQ_T09_publisher_grid():
    # Independent nominal interval oracle, also exercise endpoints and uncertainty.
    for g in range(80, 121):
        for p in range(80, 121):

            def outcome(*signals, g=g, p=p):
                return diagnostic(
                    [Fraction(g, 100)] * 2, [Fraction(p, 100)] * 2, list(signals)
                )

            assert (outcome("scarce") == "TIGHT_REVIEW") == (g > 105 and p < 90)
            assert (outcome("idle") == "LOOSE_REVIEW") == (g < 95 and p > 110)
            assert (outcome() == "IN_BAND") == (95 <= g <= 105 and 90 <= p <= 110)
            assert outcome("capacity") == "CAPACITY_REVIEW"
            assert outcome("idle", "scarce") == "MIXED"
    assert diagnostic([1, 2], [Fraction(1, 2)] * 2, ["scarce"]) == "MIXED"
    assert diagnostic([2, 2], [Fraction(1, 2), 1], ["scarce"]) == "MIXED"


def test_LIQ_T10_market_shocks():
    c = cut()
    baseline = observe(c)
    assert baseline["state"] == "IN_BAND" and baseline["service"]["turnover"] == "20"
    assert b"private-order" not in canonical_bytes(baseline)
    cheap = [dict(s, amount=6) for s in c["sales"]]
    assert observe(dict(c, sales=cheap))["state"] == "MIXED"
    assert observe(dict(c, pressures=["capacity"]))["state"] == "CAPACITY_REVIEW"
    stock = [
        dict(c["positions"][0], shares=10),
        dict(c["positions"][1], shares=SUPPLY - 10),
    ]
    tight = observe(dict(c, positions=stock, sales=cheap, pressures=["scarce"]))
    assert (
        tight["state"] == "TIGHT_REVIEW" and tight["ratios"]["need"] == [["2", "1"]] * 2
    )
    delayed = observe(dict(c, sales=[dict(s, settled=False) for s in cheap]))
    assert delayed["state"] == "UNKNOWN" and delayed["service"]["excluded"] == {
        "pending": 2
    }
    assert observe(dict(c, positions=stock, pressures=["idle"]))["state"] == "MIXED"
    assert (
        observe(
            dict(
                c,
                positions=stock,
                sales=cheap,
                pressures=["scarce"],
                calibration=dict(c["calibration"], price_error=2),
            )
        )["state"]
        == "MIXED"
    )


@pytest.mark.parametrize(
    "stop",
    [
        "STALE",
        "CENSORED",
        "POLICY_MISMATCH",
        "UNKNOWN_OVERLAP",
        "COVERAGE_BREACH",
        "EVIDENCE_EXPIRED",
        "BALANCE_PROOF_FAILED",
    ],
)
def test_stop_precedes_capacity_or_direction(stop):
    r = observe(dict(cut(), stops=[stop], pressures=["capacity"]))
    assert r["state"] == "UNKNOWN" and stop in r["stops"] and r["service"] is None


def test_untrusted_inputs(tmp_path):
    c = cut()
    for change in [
        {"cohort": "wrong"},
        {"version": " "},
        {"through": DAY + 1},
        {"mean_free": False},
        {"prior_turnover": [0, 10]},
        {"target_bonds": [2, 1]},
    ]:
        r = observe(dict(c, calibration=dict(c["calibration"], **change)))
        assert r["state"] == "UNKNOWN" and "CALIBRATION_UNAVAILABLE" in r["stops"]
    for field in ("mature_at", "completed_at"):
        s = c["sales"][0].copy()
        s.pop(field)
        with pytest.raises(ValueError):
            observe(dict(c, sales=[s]))
    for invalid in (
        {"scope": "wider"},
        {"series": "KNC"},
        {"start": 1},
        {"schema": True},
    ):
        with pytest.raises(ValueError):
            observe(dict(c, **invalid))
    for owners in ({}, {"fixture": [1, 2, "cp"]}, {"fixture": [2, 2, " "]}):
        r = observe(dict(c, owners=owners))
        assert r["state"] == "UNKNOWN" and r["service"] is None
    file = tmp_path / "input"
    file.write_bytes(canonical_bytes(c))
    with pytest.raises(ValueError):
        read_cut(file, "bad", tmp_path)
    assert len(list(tmp_path.iterdir())) == 1
    assert read_cut(file, digest("WWAA-LIQ-CUT/1", c), None)["record"] == observe(c)
    file.write_bytes(b'{"schema":0,"schema":1}')
    with pytest.raises(ValueError):
        read_cut(file, "bad", tmp_path)


def test_LIQ_T12_restore_correct_and_replay(tmp_path):
    c = cut()
    prior_dir = tmp_path / "prior"
    blocked = observe(dict(c, owners={"fixture": [1, 2, "cp"]}))
    prior = archive(prior_dir, blocked)
    frozen = next(prior_dir.iterdir()).read_bytes()
    restored = tmp_path / "restored"
    shutil.copytree(prior_dir, restored)
    updated = observe(
        dict(c, prior=prior, correction="owner reply", as_of=c["end"] + 1)
    )
    assert updated["state"] == "IN_BAND"
    key = archive(restored, updated)
    assert archive(restored, updated) == key and len(list(restored.iterdir())) == 2
    assert next(prior_dir.iterdir()).read_bytes() == frozen
    for changed in [{"policy": "new"}, {"as_of": c["end"]}, {"prior": "0" * 64}]:
        with pytest.raises(ValueError):
            archive(
                restored, dict(updated, identity=dict(updated["identity"], **changed))
            )


def test_conflicting_readers_preserve_both_and_pause(tmp_path):
    c = cut()
    original = observe(c)
    prior = archive(tmp_path, original)
    second = observe(dict(c, observer="second"))
    archive(tmp_path, second)
    with pytest.raises(ValueError, match="conflicting"):
        archive(tmp_path, dict(second, state="LOOSE_REVIEW"))
    assert len(list(tmp_path.iterdir())) == 3
    for report in (
        original,
        observe(dict(c, prior=prior, correction="update", as_of=c["end"] + 1)),
    ):
        with pytest.raises(ValueError, match="conflicting"):
            archive(tmp_path, report)
