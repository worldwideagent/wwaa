"""What the journal files promise: durability, bounded work, old files, clocks."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from test_commerce import Rig, allowed

from wwaa_core import commerce
from wwaa_core.commerce import (
    RECEIPT,
    ClosureBroker,
    OwnerJournal,
    Refused,
    signed,
    statement,
    transaction,
)

KEY = bytes(range(32))
MEMORY = [":memory:", "", Path(":memory:"), "file::memory:", b":memory:"]


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path)


def query(path, sql):
    with closing(sqlite3.connect(path)) as db:
        return db.execute(sql).fetchall()


def test_commits_survive_a_power_cut_after_the_folder_is_synced(tmp_path):
    for writable in (True, False):
        with transaction(tmp_path / "x.db", writable) as db:
            assert db.execute("PRAGMA synchronous").fetchone()[0] == 3


@pytest.mark.parametrize("path", MEMORY, ids=map(repr, MEMORY))
def test_a_journal_in_memory_is_refused_with_the_way_out(r, path):
    with pytest.raises(Refused, match="tmp_path"):
        ClosureBroker(path, r.auth, r.sign("guest"), r.verify, lambda: True)
    with pytest.raises(Refused, match="tmp_path"):
        OwnerJournal(path, r.p.owners[0], r.sign("order"), r.verify, allowed)


# Status polls


def poll(r, index, now, reason=None):
    owner = r.p.owners[index]
    packet = statement(r.p, owner, "PENDING", 0, now, reason=reason)
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign(owner.issuer))
    return packet


def counted_verifier(r):
    calls = []

    def verify(*args):
        calls.append(args[0])
        return r.verify(*args)

    r.b.verify = verify
    return calls


def test_polling_costs_the_same_on_the_last_day_as_on_the_first(r):
    r.start()
    calls = counted_verifier(r)
    for now in range(3, 63):
        assert r.b.receive("A", poll(r, 0, now)) == "UNKNOWN"
    assert len(calls) <= 2 * 60
    calls.clear()
    status = r.b.status("A", 70)
    assert len(calls) == 1
    assert status["outcomes"][0]["effective_at"] == "1970-01-01T00:01:02Z"
    assert query(r.b.path, "SELECT count(*) FROM observations") == [(1,)]
    assert query(r.b.path, "SELECT count(*) FROM superseded_polls") == [(59,)]
    # An old poll that arrives late does not replace the newer one.
    r.b.receive("A", poll(r, 0, 5, "delayed"))
    assert r.b.status("A", 70)["outcomes"][0]["effective_at"].endswith("01:02Z")
    assert query(r.b.path, "SELECT count(*) FROM superseded_polls") == [(60,)]


def test_a_poll_with_an_unknown_child_is_evidence_and_stays(r):
    r.start()
    owner = r.p.owners[0]
    packet = statement(r.p, owner, "PENDING", 0, 3, children=["surprise"])
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign(owner.issuer))
    assert r.b.receive("A", packet) == "REVIEW"
    r.b.receive("A", poll(r, 0, 4))
    assert r.b.status("A", 5)["evidence"] == "CONFLICT"
    assert query(r.b.path, "SELECT count(*) FROM observations") == [(2,)]


def test_a_status_reason_has_a_limit_but_a_final_statement_is_never_lost(r):
    r.start()
    with pytest.raises(Refused, match="too long"):
        r.b.receive("A", poll(r, 0, 3, "x" * 513))
    r.all(r.close())
    owner = r.p.owners[2]
    packet = statement(r.p, owner, "EFFECT_FINAL", 2, 6, reason="y" * 5000)
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign(owner.issuer))
    assert r.b.receive("A", packet) == "REVIEW"


def test_stored_statements_are_checked_before_the_write_lock(r):
    r.start()
    r.b.receive("A", poll(r, 0, 3))

    def verify(*args):
        with closing(sqlite3.connect(r.b.path, timeout=0)) as other:
            other.execute("BEGIN IMMEDIATE")  # fails if receive holds the lock
        return r.verify(*args)

    r.b.verify = verify
    assert r.b.receive("A", poll(r, 1, 4)) == "UNKNOWN"


# The seller's clock


def test_an_order_that_waited_past_the_deadline_is_not_accepted(r):
    order = r.start()
    clock = [99]

    def owner(i):
        ref = r.p.owners[i]
        return OwnerJournal(
            r.path / (ref.issuer + ".db"),
            ref,
            r.sign(ref.issuer),
            r.verify,
            lambda _: True,
            clock=lambda: clock[0],
        )

    late, real = owner(0), commerce.transaction

    def slow_lock(path, writable=True):
        clock[0] = 150
        return real(path, writable)

    commerce.transaction = slow_lock
    try:
        packet = late.process(r.p, order, 99)
    finally:
        commerce.transaction = real
    assert packet["receipt"]["disposition"] == "FENCED_UNUSED"
    assert packet["receipt"]["effective_at"] == "1970-01-01T00:02:30Z"
    clock[0] = 50
    assert owner(1).process(r.p, order, 99)["receipt"]["effective_at"].endswith("39Z")


# The buyer's clock


def test_an_existing_journal_can_get_a_clock_once(r):
    r.start()
    clock = [500]
    with pytest.raises(Refused, match="mismatch"):
        r.options = {"decision_clock": lambda: clock[0]}
        r.broker()
    with pytest.raises(Refused, match="not authorized"):
        r.b.add_clock(lambda: clock[0], lambda _: False)
    r.b.add_clock(lambda: clock[0], allowed)
    with pytest.raises(Refused, match="already has a clock"):
        r.b.add_clock(lambda: 0, allowed)
    with pytest.raises(Refused, match="retry window|expired"):
        r.b.execute("A", r.auth, 3, retry=True)
    assert r.broker().remaining == 2
    r.options = {}
    with pytest.raises(Refused, match="mismatch"):
        r.broker()


# Files written by the previous SDK


def make_format_2(path):
    """Turn a journal back into what the previous SDK wrote."""
    with closing(sqlite3.connect(path)) as db:
        names = db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
        for (name,) in names.fetchall():
            db.execute(f"DROP TRIGGER {name}")
        for table in commerce.ADDED_TABLES:
            db.execute(f"DROP TABLE {table}")
        for table in commerce.FIRST_TABLES[1:]:
            for event in ("INSERT", "UPDATE"):
                db.execute(f"""CREATE TRIGGER closure_v2_{table}_{event}
                    BEFORE {event} ON {table}
                    BEGIN SELECT wwaa_closure_writer_v2(); END""")
        db.execute("DELETE FROM closure_format")
        db.execute("INSERT INTO closure_format VALUES (2)")
        db.commit()


def test_a_format_2_journal_opens_with_everything_it_had(r):
    r.start()
    r.b.receive("A", poll(r, 0, 3))
    r.b.reserve(r.p, "need", r.auth, 1, review_at=120)
    make_format_2(r.b.path)
    tables = {t: query(r.b.path, f"SELECT * FROM {t}") for t in commerce.FIRST_TABLES}
    r.b = r.broker()
    assert tables == {
        t: query(r.b.path, f"SELECT * FROM {t}") for t in commerce.FIRST_TABLES
    }
    assert query(r.b.path, "SELECT version FROM closure_format") == [(3,)]
    assert query(r.b.path, "SELECT * FROM choices") == [("need", '["whole"]', 1)]
    assert r.b.remaining == 2
    r.all(r.close())
    assert r.b.remaining == 10 and r.replace() == "RESERVED"


def test_a_running_program_of_the_previous_sdk_cannot_write_any_more(r):
    r.start()
    make_format_2(r.b.path)
    with closing(sqlite3.connect(r.b.path)) as old:
        old.create_function("wwaa_closure_writer_v2", 0, lambda: 1)
        old.execute("UPDATE purchases SET spent=8")
        old.commit()
        r.broker()
        with pytest.raises(sqlite3.DatabaseError):
            old.execute("UPDATE purchases SET spent=0")
    assert r.broker().remaining == 2


def test_a_bundle_from_the_previous_sdk_still_matches_until_something_changes(r):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from wwaa_core.canonical import canonical_bytes, strict_loads

    r.start()
    bundle = r.b.export(KEY)
    raw = AESGCM(KEY).decrypt(bundle[:12], bundle[12:], commerce.PROFILE.encode())
    first = {t: strict_loads(raw)[t] for t in commerce.FIRST_TABLES}
    nonce = os.urandom(12)
    old = nonce + AESGCM(KEY).encrypt(
        nonce, canonical_bytes(first), commerce.PROFILE.encode()
    )
    client = r.broker()
    client.resume(old, KEY)
    client.grant(
        commerce.Mandate("guest", "helper", {"book"}, {"hotel-A"}, set(), 1, 9),
        authorize=allowed,
    )
    with pytest.raises(Refused, match="stale"):
        client.resume(old, KEY)
    client.resume(client.export(KEY), KEY)


def test_a_divided_choice_from_the_previous_sdk_can_name_its_parts(r):
    from dataclasses import replace

    from test_commerce import stay

    r.auth = replace(r.auth, budget=100)
    r.path = r.path / "parts"
    r.path.mkdir()
    r.b = r.broker()
    first = replace(stay("A"), slice_id="night-1")
    second = replace(stay("B"), slice_id="night-2")
    r.b.reserve(first, "need", r.auth, 1, review_at=120, slices=("night-1",))
    make_format_2(r.b.path)
    r.b = r.broker()
    with pytest.raises(Refused, match="slices"):
        r.b.reserve(second, "need", r.auth, 1, review_at=120)
    with pytest.raises(Refused, match="already has a purchase"):
        r.b.reserve(
            second, "need", r.auth, 1, review_at=120, slices=("night-2", "night-3")
        )
    parts = ("night-1", "night-2")
    assert (
        r.b.reserve(second, "need", r.auth, 1, review_at=120, slices=parts)
        == "RESERVED"
    )


def test_an_outage_during_the_first_open_changes_nothing(r):
    r.start()
    r.all(r.close())
    with closing(sqlite3.connect(r.b.path)) as db:
        db.execute("DROP TABLE closure_format")
        db.commit()
    before = query(r.b.path, "SELECT * FROM purchases")
    good = r.verify
    r.verify = lambda issuer, *rest: issuer != "order" and good(issuer, *rest)
    with pytest.raises(Refused, match="nothing changed") as refused:
        r.broker()
    assert refused.value.code == "EVIDENCE_UNVERIFIABLE"
    assert query(r.b.path, "SELECT * FROM purchases") == before
    assert not query(
        r.b.path, "SELECT 1 FROM sqlite_master WHERE name='closure_format'"
    )
    r.verify = good
    assert r.broker().status("A", 9)["status"] == "RELEASED"
