"""Small defect witnesses, independently runnable against the v5.6.1 input tree."""

import sqlite3

import pytest
from test_commerce import Rig, allowed, stay

from wwaa_core import commerce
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
    with sqlite3.connect(r.b.path) as old, pytest.raises(sqlite3.DatabaseError):
        old.execute("UPDATE purchases SET spent=0 WHERE op='A'")
    assert r.b.remaining == 2


@pytest.mark.parametrize("observe", ["poll", "retry", "after_signing"])
def test_funding_loss_sticks_without_a_receipt(tmp_path, observe):
    funded = [True]
    r = Rig(
        tmp_path, verify_funding=lambda *_: funded[0], funding_clock=lambda: (2, Q64)
    )
    cover = Coverage("backing", "lien", "6", "2", str(Q64), 6, 50)

    def lose_funding(payload):
        funded[0] = False
        return r.sign("guest")(payload)

    if observe == "after_signing":
        r.b.signer = lose_funding
        with pytest.raises(Refused):
            r.start(coverage=cover)
    else:
        r.start(coverage=cover)
        funded[0] = False
        if observe == "poll":
            r.b.check_horizon("A", 3, Q64)
        else:
            with pytest.raises(Refused):
                r.b.execute("A", r.auth, 3, retry=True)
    funded[0] = True
    r.b = r.broker()
    assert r.b.status("A", 4)["coverage"] == "COVERAGE_BREACH"
    with pytest.raises(Refused):
        r.b.execute("A", r.auth, 4, retry=True)
    r.all(r.close())
    assert r.b.remaining == 2
    assert r.b.status("A", 6)["next_action"] == "REVIEW"


@pytest.mark.parametrize("indexed", [False, True])
@pytest.mark.parametrize("expiry", ["mandate", "retry"])
def test_recheck_live_time_after_signing(tmp_path, indexed, expiry):
    from dataclasses import replace

    clock = [1]
    options = (
        {"funding_clock": lambda: (clock[0], Q64), "verify_funding": allowed}
        if indexed
        else {"decision_clock": lambda: clock[0]}
    )
    r = Rig(tmp_path, **options)
    grant = replace(r.auth, expires_at=4) if expiry == "mandate" else r.auth
    cover = Coverage("backing", "lien", "6", "2", str(Q64), 6, 120) if indexed else None
    r.b.reserve(r.p, "need", grant, 1, review_at=120, coverage=cover)

    def pause(payload):
        clock[0] = 4 if expiry == "mandate" else 90
        return r.sign("guest")(payload)

    r.b.signer = pause
    clock[0] = 2
    with pytest.raises(Refused):
        r.b.execute("A", grant, 2)
    with sqlite3.connect(r.b.path) as db:
        assert not db.execute("SELECT 1 FROM signed_commands").fetchone()
    assert r.b.status("A", clock[0])["exposure"] == 8
    with pytest.raises(Refused):
        r.broker().execute("A", grant, 2, retry=True)


def last_owner_reports(r, reason, disposition=None):
    """Close A at every owner. The payment owner signs last, with its own reason."""
    cmd = r.close()
    for i in (0, 1):
        r.send(i, cmd)
    packet = r.owner(2).process(r.p, cmd, 5)
    body = {k: v for k, v in packet["receipt"].items() if k != "signature"}
    packet["receipt"] = signed(dict(body, reason=reason), RECEIPT, r.sign("payment"))
    return r.b.receive("A", packet)


def test_unfamiliar_reason_on_a_final_receipt_blocks_automatic_use(tmp_path):
    r = Rig(tmp_path)
    r.start()
    assert last_owner_reports(r, "UNNEGOTIATED_V99") == "REVIEW"
    assert r.b.remaining == 2
    with pytest.raises(Refused):
        r.replace()
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT count(*) FROM observations").fetchone() == (3,)


def test_reason_that_all_parties_agreed_on_releases_the_choice(tmp_path):
    r = Rig(tmp_path, agreed_reasons=("ACQUIRER_EXPIRED",))
    r.start()
    assert last_owner_reports(r, "ACQUIRER_EXPIRED") == "RELEASED"
    r.replace()
    # The agreement belongs to the journal. Another client cannot widen or drop it.
    for other in ((), ("ACQUIRER_EXPIRED", "UNNEGOTIATED_V99")):
        r.options = dict(agreed_reasons=other)
        with pytest.raises(Refused):
            r.broker()


def test_unfamiliar_reason_on_a_pending_receipt_changes_nothing(tmp_path):
    r = Rig(tmp_path)
    r.start()
    owner = r.p.owners[2]
    packet = statement(r.p, owner, "PENDING", 0, 4)
    packet["receipt"] = signed(dict(packet["receipt"], reason="BANK_CLOSED"), RECEIPT, r.sign(owner.issuer))
    assert r.b.receive("A", packet) != "REVIEW"
    r.all(r.close())
    r.replace()


@pytest.mark.parametrize("changed", [dict(review_channel="other"), dict(poll_seconds=3600)])
def test_successor_keeps_the_agreed_review_route(tmp_path, changed):
    agreed = dict(review_channel="agreed", poll_seconds=2)
    r = Rig(tmp_path, **agreed)
    r.start()
    key = bytes(range(32))
    bundle = r.b.export(key)
    r.options = agreed | changed
    with pytest.raises(Refused, match="review route or interval"):
        r.broker()
    # The export carries them as well, for a copy whose record was altered.
    with sqlite3.connect(r.b.path) as db:
        db.execute("DROP TABLE closure_review")
    successor = r.broker()
    with pytest.raises(Refused, match="handoff"):
        successor.resume(bundle, key)
    with pytest.raises(Refused):
        successor.close("A", "close-early", allowed)
    with sqlite3.connect(r.b.path) as db:
        db.execute("DROP TABLE closure_review")
    r.options = agreed
    successor = r.broker()
    successor.resume(bundle, key)
    assert successor.status("A", 120)["review_channel"] == "agreed"
    successor.close("A", "close-late", allowed)


def released_by_an_earlier_version(r, monkeypatch, reason="UNNEGOTIATED_V99"):
    """Earlier versions released a choice whatever the final reason said."""
    r.start()
    with monkeypatch.context() as earlier:
        earlier.setitem(commerce.REASONS, "FENCED_UNUSED", reason)
        r.all(r.close())
        assert r.b.status("A", 6)["status"] == "RELEASED" and r.b.remaining == 10


def test_opening_reviews_an_old_release_with_an_unfamiliar_reason(tmp_path, monkeypatch):
    r = Rig(tmp_path)
    released_by_an_earlier_version(r, monkeypatch)
    opened = r.broker()
    assert opened.status("A", 6)["status"] == "REVIEW" and opened.remaining == 2
    with pytest.raises(Refused):
        opened.reserve(stay("C", price=7), "other", r.auth, 7, review_at=120)
    with sqlite3.connect(r.b.path) as db:
        before = list(db.iterdump())
    assert r.broker().remaining == 2
    with sqlite3.connect(r.b.path) as db:
        assert list(db.iterdump()) == before


def test_client_without_a_lease_reviews_old_releases_before_its_first_write(tmp_path, monkeypatch):
    r = Rig(tmp_path)
    released_by_an_earlier_version(r, monkeypatch)
    r.writer = False
    opened = r.broker()
    assert opened.status("A", 6)["next_action"] == "REVIEW"
    with pytest.raises(Refused):
        opened.reserve(stay("C", price=7), "other", r.auth, 7, review_at=120)
    r.writer = True
    with pytest.raises(Refused):
        opened.reserve(stay("C", price=7), "other", r.auth, 7, review_at=120)
    assert opened.reserve(stay("C", price=2), "small", r.auth, 7, review_at=120) == "RESERVED"
    assert opened.status("A", 7)["status"] == "REVIEW" and opened.remaining == 0


def test_opening_keeps_releases_with_native_or_agreed_reasons(tmp_path, monkeypatch):
    for folder, reason, options in (
        ("native", commerce.REASONS["FENCED_UNUSED"], {}),
        ("agreed", "ACQUIRER_EXPIRED", dict(agreed_reasons=("ACQUIRER_EXPIRED",))),
    ):
        (tmp_path / folder).mkdir()
        r = Rig(tmp_path / folder, **options)
        released_by_an_earlier_version(r, monkeypatch, reason)
        assert r.broker().remaining == 10


@pytest.mark.parametrize("kind", ["EXECUTE", "REVERSE"])
@pytest.mark.parametrize("how", ["commit", "rollback", "script"])
def test_effect_hook_cannot_end_the_journal_transaction(tmp_path, kind, how):
    r = Rig(tmp_path)
    command, state = r.start(), "PENDING"
    if kind == "REVERSE":
        r.owner(0).process(r.p, command, 3)
        command, state = r.close(refund=0), "EFFECT_FINAL"

    def hook(db, *args):
        db.execute("CREATE TABLE business (id TEXT)")
        if how == "script":
            db.executescript("INSERT INTO business VALUES('x')")
        else:
            getattr(db, how)()
        return answer

    for answer in (False, None, True):
        with pytest.raises((Refused, sqlite3.DatabaseError)):
            r.owner(0, apply=hook).process(r.p, command, 4)
    owner = r.owner(0)
    with sqlite3.connect(owner.path) as db:
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='business'").fetchone()
    assert owner.status(r.p, 4)["receipt"]["disposition"] == state


def test_effect_hook_may_use_a_savepoint(tmp_path):
    r = Rig(tmp_path)

    def hook(db, *args):
        db.execute("CREATE TABLE business (id TEXT)")
        db.execute("SAVEPOINT part")
        db.execute("INSERT INTO business VALUES('dropped')")
        db.execute("ROLLBACK TO part")
        db.execute("RELEASE part")
        db.execute("INSERT INTO business VALUES('kept')")

    owner = r.owner(0, apply=hook)
    assert owner.process(r.p, r.start(), 3)["receipt"]["disposition"] == "EFFECT_FINAL"
    with sqlite3.connect(owner.path) as db:
        assert db.execute("SELECT id FROM business").fetchall() == [("kept",)]


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("goes_on", [False, True])
def test_no_receipt_and_no_row_after_sqlite_rolls_back_by_itself(tmp_path, strict, goes_on):
    r = Rig(tmp_path)
    ref, now = r.p.owners[0], 3
    path = tmp_path / "order.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE rooms (id TEXT PRIMARY KEY)")
        db.execute("INSERT INTO rooms VALUES('taken')")

    def hook(db, *args):
        insert = "INSERT INTO rooms VALUES(?)"
        db.execute(insert, ("first",))
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT OR ROLLBACK INTO rooms VALUES('taken')")
        if goes_on:
            db.execute(insert, ("later",))
        return True

    def read(db, p, owner):
        found = db.execute("SELECT 1 FROM rooms WHERE id IN ('first','later')").fetchone()
        return commerce.LocalEffect(p.cid, owner.key, "EXECUTE", p.asset, 8, 0) if found else commerce.LOCAL_ABSENT

    owner = commerce.OwnerJournal(
        path, ref, r.sign(ref.issuer), r.verify, lambda o: True, hook,
        read_effect=read if strict else None,
    )
    with pytest.raises((Refused, sqlite3.DatabaseError)):
        owner.process(r.p, r.start(), now)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT id FROM rooms").fetchall() == [("taken",)]
    assert owner.status(r.p, now)["receipt"]["disposition"] == "PENDING"


def test_a_reader_never_fixes_the_review_route_of_a_journal(tmp_path):
    agreed = dict(review_channel="agreed", poll_seconds=2)
    r = Rig(tmp_path, **agreed)
    r.start()
    with sqlite3.connect(r.b.path) as db:
        db.execute("DROP TABLE closure_review")  # as in a journal of an earlier version
    r.writer, r.options = False, {}
    r.broker()
    r.writer, r.options = True, agreed
    r.broker()
    r.writer, r.options = False, {}
    with pytest.raises(Refused, match="review route"):
        r.broker()


def test_a_later_writer_records_the_review_route_with_its_first_write(tmp_path):
    r = Rig(tmp_path, review_channel="agreed", poll_seconds=2)
    with sqlite3.connect(r.b.path) as db:
        db.execute("DROP TABLE closure_review")
    r.writer = False
    r.b = r.broker()
    r.writer = True
    r.start()
    r.options = {}
    with pytest.raises(Refused, match="review route"):
        r.broker()


def test_opening_reviews_every_old_release_and_only_with_the_lease(tmp_path, monkeypatch):
    r = Rig(tmp_path)
    released_by_an_earlier_version(r, monkeypatch)
    first, r.p = r.p, stay("C", price=7)
    r.b.reserve(r.p, "other", r.auth, 7, review_at=120)
    command = r.b.execute("C", r.auth, 7)
    with monkeypatch.context() as earlier:
        earlier.setitem(commerce.REASONS, "FENCED_UNUSED", "UNNEGOTIATED_V99")
        close = r.b.close("C", "close-C", allowed)
        for owner in range(3):
            r.b.receive("C", r.owner(owner).process(r.p, close, 8))
        assert r.b.remaining == 10
    assert command["kind"] == "EXECUTE"
    answers = iter([True, False])
    r_writer, commerce_writer = r.broker, lambda: next(answers)
    with pytest.raises(Refused, match="stale writer"):
        commerce.ClosureBroker(r.b.path, r.auth, r.sign("guest"), r.verify, commerce_writer)
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT DISTINCT state FROM purchases").fetchall() == [("RELEASED",)]
    opened = r_writer()
    assert opened.remaining == -5
    assert {opened.status(p.op, 9)["status"] for p in (first, r.p)} == {"REVIEW"}


def test_opening_ignores_the_reason_of_a_pending_receipt(tmp_path):
    r = Rig(tmp_path)
    r.start()
    owner = r.p.owners[2]
    packet = statement(r.p, owner, "PENDING", 0, 4)
    packet["receipt"] = signed(dict(packet["receipt"], reason="BANK_CLOSED"), RECEIPT, r.sign(owner.issuer))
    r.b.receive("A", packet)
    r.all(r.close())
    assert r.b.remaining == 10 and r.broker().remaining == 10


def test_a_reversal_closes_a_purchase_whose_first_answer_was_lost(tmp_path):
    """CLS-013: an owner repeats only its newest receipt, so waiting for the first
    one would hold the money for ever."""
    r = Rig(tmp_path)
    command = r.start()
    for index in (0, 1):
        r.b.receive("A", r.owner(index).process(r.p, command, 3))
    r.owner(2).process(r.p, command, 3)  # this answer never arrives
    close = r.close(refund=6)
    for index in range(3):
        r.b.receive("A", r.owner(index).process(r.p, close, 6))
    assert r.b.remaining == 8


@pytest.mark.parametrize(
    "late, expected", [("EFFECT_FINAL", ("RELEASED", 8)), ("FENCED_UNUSED", ("REVIEW", 2))]
)
def test_a_late_first_answer_is_compared_with_the_reversal(tmp_path, late, expected):
    r = Rig(tmp_path)
    command = r.start()
    first = [r.owner(index).process(r.p, command, 3) for index in range(3)]
    for item in first[:2]:
        r.b.receive("A", item)
    close = r.close(refund=6)
    for index in range(3):
        r.b.receive("A", r.owner(index).process(r.p, close, 6))
    item = first[2]
    if late == "FENCED_UNUSED":
        owner = r.p.owners[2]
        item = statement(r.p, owner, late, 1, 95)
        item["receipt"] = signed(item["receipt"], RECEIPT, r.sign(owner.issuer))
    assert (r.b.receive("A", item), r.b.remaining) == expected
