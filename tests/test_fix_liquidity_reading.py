"""Dispute checkpoints, sponsored reservations, unsettled sales and observer pauses."""

import json
import sqlite3
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_liquidity_book import Host
from test_liquidity_observer import cut, run
from test_liquidity_sales import market, measure, sale

from wwaa_client import cli
from wwaa_client.observation_journal import ObservationDisagreement, append
from wwaa_client.observatory import inspect_local
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.liquidity import DAY, PROFILE, SCHEMA, evidence_pin
from wwaa_core.liquidity_book import Lot, read_book
from wwaa_core.vouch import (
    MICRO,
    Q64,
    SHARE_ASSET,
    SPEC_POOL,
    ShareClaim,
    advance_index,
)

CLAIM = ShareClaim("invoice", "buyer", "author", SHARE_ASSET, 103, 1, "terms")


def _path_depends_on_the_split():
    """Find a dispute time at which two steps differ from one step."""
    for at in range(5000, 6000):
        split = advance_index(advance_index(Q64, at - 1000), 9001 - at)
        if split != advance_index(Q64, 8001):
            return at
    raise AssertionError("no path-dependent example")


DISPUTED_AT = _path_depends_on_the_split()


@pytest.fixture
def host(tmp_path):
    db = Host(tmp_path / "book.sqlite")
    db.time = 100
    try:
        with db.tx() as conn:
            db.vouch.transfer(conn, SPEC_POOL, "buyer", 2000 * MICRO, "prefund")
        yield db
    finally:
        db.conn.close()


def clear(db, action, at, batch="b1"):
    db.time = at
    with db.tx() as conn:
        return db.vouch.clear(conn, batch, CLAIM, action, lambda *_: True)


def read(db, **scope):
    return read_book(
        db.path, genesis_stamp=100, operating=["buyer", "author"], **scope
    )


def test_a_dispute_leaves_a_checkpoint_and_the_book_stays_readable(host):
    clear(host, "PREPARE", 1000)
    disputed = clear(host, "DISPUTE", DISPUTED_AT)
    assert disputed["stamp"] == DISPUTED_AT and disputed["index_q64"]
    assert set(disputed["deltas"].values()) == {0}
    assert read(host)["stop_reasons"] == []
    clear(host, "RESOLVE_COMMIT", 9001)
    assert clear(host, "DISPUTE", 9002) == disputed
    host.time = 400 * DAY
    with host.tx() as conn:
        host.vouch.transfer(conn, "buyer", "author", 5, "later")
    assert read(host)["stop_reasons"] == []


def _old_dispute(db):
    """Reproduce what an earlier SDK stored: the clock moved, no journal row."""
    clear(db, "PREPARE", 1000)
    clear(db, "DISPUTE", DISPUTED_AT)
    with db.tx() as conn:
        conn.execute("DELETE FROM vouch_postings WHERE op_id='clear:DISPUTE:b1'")
        conn.execute("DELETE FROM vouch_ops WHERE op_id='clear:DISPUTE:b1'")
    return db.conn.execute("SELECT idx FROM vouch_clock").fetchone()[0]


def test_an_attested_checkpoint_repairs_an_older_disputed_book(host):
    index = _old_dispute(host)
    # A repeat of the old dispute still works.
    assert clear(host, "DISPUTE", DISPUTED_AT)["phase"] == "DISPUTED"
    clear(host, "RESOLVE_COMMIT", 9001)
    plain = read(host)
    assert plain["stop_reasons"] == ["UNCHECKPOINTED_CLOCK"]
    repaired = read(host, clock_checkpoints=[(DISPUTED_AT, index)])
    assert repaired["stop_reasons"] == []
    assert repaired["journal_digest"] != plain["journal_digest"]
    assert read(host, clock_checkpoints=[]) == plain
    for wrong in (
        [(DISPUTED_AT, str(int(index) - 1))],
        [(DISPUTED_AT - 1, index)],
        [(DISPUTED_AT, index), (DISPUTED_AT, index)],
        [(DISPUTED_AT, int(index))],
        [DISPUTED_AT],
    ):
        with pytest.raises(ValueError, match="checkpoint|decimal"):
            read(host, clock_checkpoints=wrong)


def test_clock_drift_without_an_old_dispute_is_still_refused(host):
    clear(host, "PREPARE", 1000)
    clear(host, "DISPUTE", DISPUTED_AT)
    with host.tx() as conn:
        conn.execute("UPDATE vouch_clock SET stamp=stamp+5")
    with pytest.raises(ValueError, match="unexplained clock change"):
        read(host)


def test_scope_file_can_carry_clock_checkpoints(host, tmp_path):
    index = _old_dispute(host)
    clear(host, "RESOLVE_COMMIT", 9001)
    scope = tmp_path / "scope.json"
    scope.write_bytes(
        canonical_bytes(
            {
                "genesis_stamp": 100,
                "operating": ["buyer", "author"],
                "clock_checkpoints": [[DISPUTED_AT, index]],
            }
        )
    )
    args = SimpleNamespace(
        book=host.path,
        scope=scope,
        manifest=None,
        previous=None,
        journal=None,
        expected_digest=None,
    )
    assert inspect_local(args)["stop_reasons"] == ["NO_MARKET_EVIDENCE"]


# Sponsored reservations


def test_reservation_paid_by_an_excluded_account_is_not_operating_stock(host):
    with host.tx() as conn:
        host.vouch.transfer(conn, SPEC_POOL, "sponsor", 1000 * MICRO, "grant")
        host.vouch.open_hold(conn, "own", "buyer", "shop", 7 * MICRO)
        plain = {"operating": ["buyer"], "genesis_stamp": 100}
        host.vouch.open_hold(conn, "gift", "sponsor", "shop", 900 * MICRO)
        host.vouch.open_hold(conn, "commons", SPEC_POOL, "shop", 1000 * MICRO)
        claim = ShareClaim("grant", "sponsor", "shop", SHARE_ASSET, 50, 1, "terms")
        host.vouch.clear(conn, "b2", claim, "PREPARE", lambda *_: True)
    everything = str(1907 * MICRO + 50)
    # Accounts that the host does not exclude keep the earlier classification.
    before = read_book(host.path, **plain)
    assert before["shares"]["H"] == everything
    after = read_book(host.path, excluded=["sponsor", SPEC_POOL], **plain)
    assert after["shares"]["H"] == str(7 * MICRO)
    assert after["shares"]["F"] == before["shares"]["F"]
    assert after["stop_reasons"] == []
    # Shares that the host names in a lot keep the category of the lot.
    lot = Lot("bond", "hold:gift", 30 * MICRO, "B")
    named = read_book(host.path, excluded=["sponsor", SPEC_POOL], lots=[lot], **plain)
    assert named["shares"]["B"] == str(30 * MICRO)
    assert named["shares"]["H"] == str(7 * MICRO)


# Unsettled sales


def test_unsettled_sales_report_their_value_and_age():
    free = {"fee_micro": 0, "audit_micro": 0}
    rows = [
        *market(3),
        sale(4, booking="PENDING", time=10, paid_micro=5, **free),
        sale(5, payment="PENDING", time=40, paid_micro=6, **free),
        sale(6, time=99, paid_micro=7, **free),
        sale(7, booking="PENDING", sponsored=True, paid_micro=8, **free),
    ]
    result = measure(rows)
    assert result["units"] == 3
    assert result["excluded"] == {"IMMATURE": 1, "PENDING": 2, "SPONSORED": 1}
    assert result["pending_units"] == 2 and result["pending_micro"] == 11
    assert result["oldest_pending_seconds"] == 90
    assert result["immature_units"] == 1 and result["immature_micro"] == 7
    empty = measure(market(3))
    assert empty["pending_units"] == empty["oldest_pending_seconds"] == 0


@pytest.fixture
def payer(tmp_path):
    db = Host(tmp_path / "local.sqlite")
    try:
        with db.tx() as conn:
            db.vouch.transfer(conn, SPEC_POOL, "operator", 40 * MICRO, "prefund")
        yield db
    finally:
        db.conn.close()


def _backlog(db, delayed):
    book, manifest = cut(
        db,
        price=14,
        units=43,
        funding_refusals=0,
        idle_float=True,
        delayed=delayed,
    )
    for event in manifest["events"][3:]:
        event["booking"] = "PENDING"
    return run(book, manifest)


def test_a_backlog_cannot_look_like_low_demand(payer):
    report = _backlog(payer, delayed=0)
    assert report["state"] == "UNKNOWN"
    assert report["stop_reasons"] == ["CONDITION_MISMATCH"]
    assert report["service"]["pending_units"] == 40
    honest = _backlog(payer, delayed=40)
    assert honest["state"] == "MIXED" and honest["stop_reasons"] == []


# Reports and disagreement


def _sealed(report, **changes):
    body = dict(report, **changes)
    body.pop("report_digest")
    body["report_digest"] = digest(PROFILE + "/report", body)
    return body


def test_reports_are_compared_within_one_schema(payer, tmp_path):
    book, manifest = cut(payer)
    report = run(book, manifest)
    assert report["schema"] == SCHEMA == "WWAA-LIQ-OBSERVATION/0.2"
    archive = tmp_path / "history"
    earlier = _sealed(report, schema="WWAA-LIQ-OBSERVATION/0.1", state="MIXED")
    append(archive, manifest, earlier)
    append(archive, manifest, report)
    assert len(list(archive.glob("*.json"))) == 2
    with pytest.raises(ObservationDisagreement):
        append(archive, manifest, _sealed(report, state="MIXED"))
    with pytest.raises(ValueError, match="unknown observation schema"):
        append(tmp_path / "other", manifest, _sealed(report, schema="mine/9"))


def test_an_earlier_report_can_precede_a_new_one(payer):
    first = _sealed(run(*cut(payer)), schema="WWAA-LIQ-OBSERVATION/0.1")
    second = run(*cut(payer, day=2, prior=first["report_digest"]), first)
    assert second["previous"] == first["report_digest"] and second["streak"] == 2


def test_operator_can_tell_a_disagreement_from_a_bad_file(payer, tmp_path, capsys):
    book, manifest = cut(payer)
    scope = tmp_path / "scope.json"
    scope.write_bytes(
        canonical_bytes({"operating": ["operator"], "genesis_stamp": 100})
    )
    meta = tmp_path / "manifest.json"
    meta.write_bytes(canonical_bytes(manifest))
    archive = tmp_path / "history"
    other = dict(deepcopy(manifest), observer="a" * 64)
    conflicting = _sealed(run(book, other), state="MIXED")
    append(archive, other, conflicting)
    args = ["observe", str(payer.path), "--scope", str(scope), "--manifest", str(meta)]
    args += ["--expected-digest", evidence_pin(manifest), "--journal", str(archive)]
    with pytest.raises(SystemExit) as stopped:
        cli.main(args)
    assert stopped.value.code == 3
    shown = capsys.readouterr()
    assert json.loads(shown.out) == {
        "state": "UNKNOWN",
        "stop_reasons": ["OBSERVER_DISAGREEMENT"],
    }
    assert shown.err.startswith("Observers disagree. Both reports were kept.")
    files = list(archive.glob("*.json"))
    assert len(files) == 2
    for path in files:
        for part in path.name.split("."):
            assert part == "json" or part not in shown.out + shown.err
    meta.write_text("{")
    assert cli.main(args) == 1
    assert "Invalid liquidity snapshot" in capsys.readouterr().err


def test_older_book_without_the_new_table_is_readable(host):
    with host.tx() as conn:
        host.vouch.open_hold(conn, "stay", "buyer", "seller", 1000, 200)
    before = read(host)
    with sqlite3.connect(host.path) as raw:
        raw.execute("DROP TABLE vouch_hold_terms")
    assert read(host) == before
