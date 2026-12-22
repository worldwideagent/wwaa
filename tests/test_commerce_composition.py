"""Small defect witnesses, independently runnable against the v5.6.1 input tree."""

import sqlite3

import pytest
from test_commerce import Rig, allowed, stay

from wwaa_core.commerce import Q64, RECEIPT, Coverage, Refused, signed, statement


def test_only_the_payment_effect_receives_the_refund_amount(tmp_path):
    r = Rig(tmp_path)
    r.all(r.start())
    remedy = r.close(refund=6)
    applied = []
    for i in range(3):
        owner = r.owner(i, apply=lambda db, p, kind, value: applied.append(value))
        owner.process(r.p, remedy, 5)
    assert applied == [0, 0, 6]


def test_owner_loses_current_lease_during_local_effect(tmp_path):
    r = Rig(tmp_path)
    command = r.start()

    def lose_lease(db, *args):
        db.execute("CREATE TABLE attempted (amount INTEGER)")
        r.current = 2

    owner = r.owner(2, apply=lose_lease)
    with pytest.raises(Refused):
        owner.process(r.p, command, 3)
    r.current = 1
    assert owner.status(r.p, 4)["receipt"]["disposition"] == "PENDING"
    with sqlite3.connect(owner.path) as db:
        assert not db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='attempted'"
        ).fetchone()


def test_lease_lost_during_successor_check_does_not_claim_generation(tmp_path):
    r = Rig(tmp_path)
    r.start()
    r.all(r.close())

    def stale(*args):
        r.writer = False
        return True

    with pytest.raises(Refused):
        r.b.reserve(
            stay("B"),
            "need",
            r.auth,
            7,
            predecessor="A",
            generation=1,
            review_at=120,
            remaining_need=stale,
        )
    r.writer = True
    assert r.replace(op="C") == "RESERVED"


def test_successor_without_current_need_cannot_dispatch(tmp_path):
    r = Rig(tmp_path)
    r.start()
    r.all(r.close())
    r.replace()
    with pytest.raises(Refused):
        r.broker().execute("B", r.auth, 8)


def test_outbox_loses_funding_before_signature(tmp_path, monkeypatch):
    funded = [True]
    r = Rig(
        tmp_path, verify_funding=lambda *_: funded[0], funding_clock=lambda: (2, Q64)
    )
    cover = Coverage("backing", "lien", "6", "2", str(Q64), 6, 50)
    command = r.b._command

    def interrupt(*args, **kwargs):
        funded[0] = False
        return command(*args, **kwargs)

    monkeypatch.setattr(r.b, "_command", interrupt)
    with pytest.raises(Refused):
        r.start(coverage=cover)
    assert r.b.remaining == 2
    with sqlite3.connect(r.b.path) as db:
        assert not db.execute("SELECT 1 FROM signed_commands").fetchone()


def test_unissued_close_cannot_supply_authority(tmp_path):
    r = Rig(tmp_path)
    r.start()

    def offline(_):
        raise OSError("signer offline")

    r.b.signer = offline
    with pytest.raises(OSError):
        r.b.close("A", "never-signed", allowed)
    for owner in r.p.owners:
        item = statement(r.p, owner, "FENCED_UNUSED", 1, 5, close_id="never-signed")
        item["receipt"] = signed(item["receipt"], RECEIPT, r.sign(owner.issuer))
        r.b.receive("A", item)
    assert r.b.status("A", 6)["status"] == "REVIEW"
    assert r.b.remaining == 2


def test_authenticated_unknown_remedy_is_preserved_and_blocks_choice(tmp_path):
    r = Rig(tmp_path)
    r.start()
    r.all(r.close())
    payment = r.p.owners[2]
    item = statement(
        r.p, payment, "EFFECT_REVERSED", 2, 7, close_id="unrecognized", refund=6
    )
    item["receipt"] = signed(item["receipt"], RECEIPT, r.sign(payment.issuer))
    assert r.b.receive("A", item) == "REVIEW"
    assert r.b.remaining == 2
    with sqlite3.connect(r.b.path) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM observations WHERE slot='A-PAYMENT'"
            ).fetchone()[0]
            == 2
        )


def test_authenticated_conflict_survives_unrelated_verifier_outage(tmp_path):
    r = Rig(tmp_path)
    r.start()
    r.all(r.close())
    r.replace()
    opposite = r.signed_receipt(2, "EFFECT_FINAL", 1)
    r.b.verify = lambda issuer, msg, sig: (
        issuer != "inventory" and r.verify(issuer, msg, sig)
    )
    assert r.b.receive("A", opposite) == "REVIEW"
    incident = r.b.status("A", 8)
    assert incident["next_action"] == "REVIEW" and incident["exposure"] == 8
    assert "inventory" in {
        o["issuer"] for o in incident["outcomes"] if o["observed"] == "UNKNOWN"
    }
    fresh = r.broker()
    assert fresh.status("A", 9)["status"] == "REVIEW"
    assert fresh.status("B", 9)["status"] == "REVIEW"
    assert fresh.remaining == -5
    with pytest.raises(Refused):
        fresh.execute("B", r.auth, 9, remaining_need=allowed)
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT count(*) FROM observations").fetchone() == (4,)


def test_reason_is_descriptive_and_cannot_hide_a_contradiction(tmp_path):
    r = Rig(tmp_path)
    r.start()
    r.all(r.close())
    r.replace()
    owner = r.p.owners[2]
    packet = statement(r.p, owner, "EFFECT_FINAL", 1, 6)
    packet["receipt"]["reason"] = "CAPTURED"
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign(owner.issuer))
    assert r.b.receive("A", packet) == "REVIEW"
    with pytest.raises(Refused):
        r.broker().execute("B", r.auth, 8, remaining_need=allowed)


@pytest.mark.parametrize("valid", [False, True])
def test_pre_upgrade_release_checked_before_budget_can_be_reused(tmp_path, valid):
    r = Rig(tmp_path)
    r.start()
    cmd = r.close()
    r.all(cmd)
    # Reconstruct the pre-upgrade journal. Old releases could reference an
    # outbox row whose signer had failed before depositing its envelope.
    with sqlite3.connect(r.b.path) as db:
        db.execute("DROP TABLE IF EXISTS closure_format")
        if not valid:
            db.execute("DELETE FROM signed_commands WHERE id=?", (cmd["command_id"],))
    key = bytes(range(32))
    handoff = r.b.export(key)
    current = r.broker()
    if valid:
        current.resume(handoff, key)
        assert current.remaining == 10
        assert r.replace(current) == "RESERVED"
        return
    assert current.status("A", 9)["status"] == "REVIEW"
    assert current.remaining == 2
    with pytest.raises(Refused):
        current.reserve(stay("C", 10), "other", r.auth, 10, review_at=120)
    assert (
        current.reserve(stay("C", 2), "other", r.auth, 10, review_at=120) == "RESERVED"
    )
    with pytest.raises(Refused):
        current.resume(handoff, key)


def test_old_sql_writer_cannot_dispatch_through_a_cutover(tmp_path):
    r = Rig(tmp_path)
    r.start()
    with sqlite3.connect(r.b.path) as old:
        with pytest.raises(sqlite3.DatabaseError):
            old.execute("UPDATE purchases SET spent=0 WHERE op='A'")
    assert r.b.remaining == 2
