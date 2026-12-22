"""Integrated observer against a real local VOUCH book and synthetic external owners."""

import json
from copy import deepcopy

import pytest
from test_liquidity_book import Host
from test_liquidity_sales import market, revision

from wwaa_client import cli
from wwaa_core.canonical import canonical_bytes, digest, strict_loads
from wwaa_core.liquidity import DAY, ROLES, evidence_pin, observe
from wwaa_core.liquidity_book import read_book
from wwaa_core.vouch import MICRO, SPEC_POOL, SUPPLY


@pytest.fixture
def payer(tmp_path):
    db = Host(tmp_path / "local.sqlite")
    try:
        with db.tx() as c:
            db.vouch.transfer(c, SPEC_POOL, "operator", 40 * MICRO, "prefund")
        yield db
    finally:
        db.conn.close()


def cut(db, day=1, price=10, units=4, prior=None, **changes):
    end = day * DAY
    book = read_book(
        db.path, operating=["operator"], genesis_stamp=100, as_of_stamp=end
    )
    owners = {
        role: {
            "root": digest("test/owner", [role, day]),
            "head": day * 10,
            "contiguous": day * 10,
            "through": end,
        }
        for role in ROLES
    }
    owners["ledger"].update(
        root=book["journal_digest"], head=book["sequence"], contiguous=book["sequence"]
    )
    c = {
        "hold_low": 0,
        "hold_high": 0,
        "bond_low": 0,
        "bond_high": 0,
        "spare_slots": 8,
        "funding_refusals": 1,
        "capacity_refusals": 0,
        "delayed": 0,
        "oldest_pending_seconds": 0,
        "queue_p50_seconds": 5,
        "queue_p95_seconds": 12,
        "unserved_seconds": 60,
        "backfill_bps": 0,
        "covered_liabilities_micro": 0,
        "min_headroom_micro": 0,
        "actual_cost_micro": units * 8 * MICRO,
        "idle_float": False,
        "payer_depleted": False,
        "cost_decline": False,
        "censored": False,
        "controls_disagree": False,
        "covered": True,
    }
    c.update(changes)
    manifest = {
        "series": "KNC-GENESIS",
        "benchmark": "SVU-REF/0",
        "branch": "a" * 64,
        "observer": "b" * 64,
        "book_digest": book["book_digest"],
        "end": end,
        "as_of": end,
        "vintage": 0,
        "previous": prior,
        "corrects": None,
        "policy": {
            "basket": "c" * 64,
            "reference_micro": 12 * MICRO,
            "turns_low_ppm": MICRO,
            "turns_high_ppm": MICRO,
            "min_fee_micro": 1,
            "maturity_seconds": 3600,
            "max_lag_seconds": day_limit,
            "group_cap_bps": 5000,
            "calibration_end": 0,
        },
        "owners": owners,
        "conditions": c,
        "events": market(units, paid_micro=price * MICRO, time=end - 7200),
    }
    for event in manifest["events"]:
        event["root"] = f"{day}-{event['root']}"
    return book, manifest


# This synthetic history deliberately reuses a checkpoint without new postings.
day_limit = 15 * DAY


def run(book, manifest, previous=None):
    return observe(
        book, manifest, expected_digest=evidence_pin(manifest), previous=previous
    )


def test_LIQ_T09_conflicting_price_and_controls(payer):
    # 4 units * 12 / 40 = 120% of stock. Price 14 exceeds 110% of reference.
    book, high = cut(payer, price=14)
    report = run(book, high)
    assert report["need_ratio_low"] == ["6", "5"]
    assert report["state"] == "MIXED" and not report["review_due"]
    assert run(*cut(payer, controls_disagree=True))["state"] == "MIXED"
    assert run(*cut(payer))["state"] == "TIGHT_REVIEW"
    assert (
        run(*cut(payer, price=14, units=3, funding_refusals=0, idle_float=True))[
            "state"
        ]
        == "LOOSE_REVIEW"
    )
    mixed = cut(payer)[1]
    mixed["policy"]["turns_high_ppm"] = 2 * MICRO
    assert run(book, mixed)["state"] == "MIXED"
    # Removing one controller can change the price diagnosis.
    mixed = cut(payer)[1]
    for event in mixed["events"][:2]:
        event["paid_micro"] = 14 * MICRO
    assert run(book, mixed)["state"] == "MIXED"
    assert observe(book, high)["state"] == "UNKNOWN"
    assert run(*cut(payer, censored=True))["state"] == "UNKNOWN"


def test_LIQ_T10_market_shocks(payer):
    cases = [
        ({"cost_decline": True}, "LOWER_INPUT_COST", "MIXED"),
        (
            {"spare_slots": 0, "capacity_refusals": 8},
            "WORKER_OUTAGE",
            "CAPACITY_REVIEW",
        ),
        ({"payer_depleted": True}, "ONE_WAY_DEPLETION", "TIGHT_REVIEW"),
        ({"delayed": 2}, "SETTLEMENT_DELAY", "MIXED"),
    ]
    before = payer.path.read_bytes()
    for change, reason, state in cases:
        report = run(*cut(payer, **change))
        assert report["trace"] == [reason, "FUNDING_REFUSALS"]
        assert report["state"] == state and report["posting_authority"] is False
        assert report["review_due"] is False
    assert payer.path.read_bytes() == before


def test_LIQ_T12_checkpoint_missing_owner_and_replay(payer, tmp_path):
    # A posted award and a held price are independent of every observation.
    with payer.tx() as c:
        payer.vouch.transfer(c, SPEC_POOL, "operator", MICRO, "award:fixed")
        payer.vouch.open_hold(
            c, "customer", "operator", "merchant", 2 * MICRO, 10 * DAY
        )
    before = payer.path.read_bytes()
    budget = payer.vouch.snapshot()
    book, manifest = cut(payer)
    incomplete = deepcopy(manifest)
    incomplete["owners"]["settlement"]["contiguous"] -= 1
    blocked = run(book, incomplete)
    assert blocked["state"] == "UNKNOWN" and "OWNER_GAP" in blocked["stop_reasons"]
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_bytes(canonical_bytes(blocked))
    correction = dict(
        manifest,
        vintage=1,
        previous=blocked["report_digest"],
        corrects=blocked["report_digest"],
    )
    restored = strict_loads(checkpoint.read_bytes())
    complete = run(book, correction, restored)
    assert complete["state"] == "TIGHT_REVIEW" and complete["vintage"] == 1
    assert complete["streak"] == 0 and not complete["review_due"]
    assert complete == run(book, correction, restored)
    assert complete["service"]["units"] == 4
    assert complete["work_ppm"] == "4000000"
    changed = deepcopy(correction)
    changed["policy"]["reference_micro"] += 1
    with pytest.raises(ValueError):
        run(book, changed, restored)
    with pytest.raises(ValueError):
        run(book, correction, dict(restored, work_ppm="99999"))
    assert payer.path.read_bytes() == before
    assert payer.vouch.snapshot() == budget and budget["total_shares"] == SUPPLY
    assert (
        payer.conn.execute(
            "SELECT count(*) FROM vouch_ops WHERE op_id='award:fixed'"
        ).fetchone()[0]
        == 1
    )
    assert tuple(
        payer.conn.execute("SELECT principal,status FROM vouch_holds").fetchone()
    ) == (2 * MICRO, "OPEN")


def test_no_silent_repin_and_no_persistent_commands(payer):
    book, manifest = cut(payer)
    expected = evidence_pin(manifest)
    manifest["events"].reverse()
    manifest["events"].append(deepcopy(manifest["events"][0]))
    assert expected == evidence_pin(manifest)
    manifest["conditions"]["idle_float"] = True
    assert observe(book, manifest, expected_digest=expected)["state"] == "UNKNOWN"
    with pytest.raises(ValueError):
        evidence_pin(dict(manifest, enable_mint=True))
    manifest["owners"].pop("rights")
    assert "MISSING_OWNER" in run(book, manifest)["stop_reasons"]


def test_daily_persistence_pause_and_ewma(payer):
    previous = None
    reviews = []
    for day in range(1, 14):
        previous = run(
            *cut(payer, day=day, prior=previous["report_digest"] if previous else None),
            previous,
        )
        if previous["review_due"]:
            reviews.append(day)
        assert previous["posting_authority"] is False
    assert reviews == [3, 13]
    second = run(
        *cut(payer, day=14, units=8, prior=previous["report_digest"]), previous
    )
    assert second["work_ppm"] == "5000000"
    with pytest.raises(ValueError):
        run(*cut(payer, day=16, prior=second["report_digest"]), second)


def test_offline_cli_uses_only_supplied_files(payer, tmp_path, capsys, monkeypatch):
    def forbid(*args, **kwargs):
        pytest.fail("observer used operational capability")

    for target in ("Remote", "SignerClient"):
        monkeypatch.setattr(cli, target, forbid)
    monkeypatch.setattr(cli.receipts, "state_dir", forbid)
    book, manifest = cut(payer)
    meta = tmp_path / "manifest.json"
    meta.write_bytes(canonical_bytes(manifest))
    scope = tmp_path / "scope.json"
    scope.write_bytes(
        canonical_bytes({"operating": ["operator"], "genesis_stamp": 100})
    )
    args = [
        "observe",
        str(payer.path),
        "--manifest",
        str(meta),
        "--scope",
        str(scope),
        "--expected-digest",
        evidence_pin(manifest),
    ]
    before = payer.path.read_bytes()
    assert cli.main(args) == 0
    result = capsys.readouterr().out
    assert json.loads(result) == run(book, manifest)
    directory = tmp_path / "journal"
    assert cli.main(args + ["--journal", str(directory)]) == 0
    assert capsys.readouterr().out == result
    (saved,) = directory.glob("*.json")
    assert json.loads(saved.read_bytes()) == json.loads(result)
    assert "buyer-1" not in result and "operator-1" not in result
    assert cli.main(["observe", str(payer.path)]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "UNKNOWN"
    meta.write_text('{"amount":1,"amount":2}')
    assert cli.main(args) == 1 and "amount" not in capsys.readouterr().err
    assert payer.path.read_bytes() == before


@pytest.mark.parametrize("field", ["root", "cost_lot"])
def test_series_rejects_reused_sale_or_sacrifice(payer, field):
    book, original = cut(payer)
    original["events"][0]["cost_lot"] = "unique-fee-lot"
    first = run(book, original)
    book, second = cut(payer, day=2, prior=first["report_digest"])
    second["events"][0][field] = original["events"][0][field]
    blocked = run(book, second, first)
    assert blocked["state"] == "UNKNOWN"
    assert "CROSS_DAY_REUSE" in blocked["stop_reasons"]
    assert blocked["work_ppm"] is None and not blocked["review_due"]


def test_append_only_vintage_and_freshness(payer):
    book, original = cut(payer)
    first = run(book, original)
    fixed = deepcopy(original)
    pin = first["report_digest"]
    fixed.update(previous=pin, corrects=pin, vintage=1, as_of=DAY + 7200)
    for position in fixed["owners"].values():
        position["through"] = fixed["as_of"]
    fixed["owners"]["settlement"].update(root="d" * 64, head=11, contiguous=11)
    fixed["events"].append(
        revision(fixed["events"][0], DAY + 1, refund_micro=10 * MICRO)
    )
    revised = run(book, fixed, first)
    assert revised["service"]["units"] == 3
    assert revised["work_ppm"] == "3000000" and revised["streak"] == 0
    changed = deepcopy(fixed)
    changed["events"][1]["paid_micro"] += 1
    with pytest.raises(ValueError, match="rewrites"):
        run(book, changed, first)
    fixed["as_of"] += day_limit
    stale = run(book, fixed, first)
    assert stale["state"] == "UNKNOWN" and "STALE_MARKET" in stale["stop_reasons"]


def test_conflicting_readers_preserve_both_and_pause(payer, tmp_path):
    from wwaa_client.observation_journal import append

    book, manifest = cut(payer)
    first = run(book, manifest)
    archive = tmp_path / "history"
    path = append(archive, manifest, first)
    assert append(archive, manifest, first) == path
    assert json.loads(path.read_bytes()) == first
    other = dict(manifest, observer="a" * 64)
    second = run(book, other)
    assert second["report_digest"] != first["report_digest"]
    append(archive, other, second)
    next_book, following = cut(payer, day=2, prior=first["report_digest"])
    later = run(next_book, following, first)
    with pytest.raises(ValueError, match="predecessor"):
        append(tmp_path / "empty", following, later)
    append(archive, following, later)
    # A second implementation returned a conflicting, internally sealed result.
    bad = dict(second, state="MIXED")
    del bad["report_digest"]
    bad["report_digest"] = digest("VOUCH-LIQUIDITY/0.1/report", bad)
    with pytest.raises(ValueError, match="disagreement"):
        append(archive, other, bad)
    assert len(list(archive.glob("*.json"))) == 4
    for source, result in [(manifest, first), (following, later)]:
        with pytest.raises(ValueError, match="disagreement"):
            append(archive, source, result)
    with pytest.raises(ValueError, match="pinned"):
        append(archive, manifest, observe(book, manifest))


def test_diagnostic_grid_and_inclusive_endpoints(payer):
    from fractions import Fraction

    from wwaa_core.liquidity import Window, _classify

    _, manifest = cut(payer)
    windows = []
    for changes in (
        {"funding_refusals": 0},
        {"funding_refusals": 1},
        {"funding_refusals": 0, "idle_float": True},
        {"funding_refusals": 0, "spare_slots": 0, "capacity_refusals": 1},
    ):
        windows.append(
            Window.model_validate(
                dict(manifest, conditions=dict(manifest["conditions"], **changes))
            )
        )
    for g in range(80, 121):
        ratio = Fraction(g, 100)
        for price in range(80, 121):
            amount = manifest["policy"]["reference_micro"] * price // 100
            sales = {"price_low_micro": amount, "price_high_micro": amount}
            neutral, scarce, idle, exhausted = [
                _classify(w, ratio, ratio, sales, set()) for w in windows
            ]
            assert (neutral == "IN_BAND") == (95 <= g <= 105 and 90 <= price <= 110)
            assert (scarce == "TIGHT_REVIEW") == (g > 105 and price < 90)
            assert (idle == "LOOSE_REVIEW") == (g < 95 and price > 110)
            assert exhausted == "CAPACITY_REVIEW"
            assert (
                _classify(windows[-1], ratio, ratio, sales, {"OWNER_GAP"}) == "UNKNOWN"
            )
