"""Opt-in, local business effect verification. No remote owner or funds."""
import sqlite3
from contextlib import closing

import pytest
from test_commerce import Rig

from wwaa_core.commerce import (
    LOCAL_ABSENT, LocalEffect, OwnerJournal, Refused, probe_reader, validate,
)


@pytest.fixture
def r(tmp_path):
    rig = Rig(tmp_path)
    rig.path_db = rig.owner(2).path
    with closing(sqlite3.connect(rig.path_db)) as db:
        db.executescript("""
            CREATE TABLE payments (
                action TEXT, owner TEXT PRIMARY KEY, kind TEXT,
                asset TEXT, amount INTEGER, refund INTEGER
            );
            CREATE TABLE queue (action TEXT);
        """)
    rig.cmd = rig.start()
    rig.signed = []
    return rig


def read(db, p, owner):
    row = db.execute("SELECT * FROM payments WHERE owner=?", (owner.key,)).fetchone()
    if row is not None:
        return LocalEffect(*row)
    if db.execute("SELECT 1 FROM queue WHERE action=?", (p.cid,)).fetchone():
        raise Refused("dispatch still possible")
    return LOCAL_ABSENT


def write(db, p, kind, refund):
    slot = p.owners[2].key
    if kind == "EXECUTE":
        db.execute(
            "INSERT INTO payments VALUES (?,?,?,?,?,?)",
            (p.cid, slot, kind, p.asset, p.intent.amount, refund),
        )
    else:
        db.execute("UPDATE payments SET kind=?, refund=? WHERE owner=?", (kind, refund, slot))
    db.execute("INSERT INTO queue VALUES (?)", (p.cid,))
    return True


def strict(r, apply=write, read_effect=read):
    owner = r.p.owners[2]

    def sign(data):
        r.signed.append(data)
        return r.sign(owner.issuer)(data)

    return OwnerJournal(
        r.path_db, owner, sign, r.verify, lambda o: o.epoch == r.current,
        apply=apply, read_effect=read_effect,
    )


def snapshot(r):
    with closing(sqlite3.connect(r.path_db)) as db:
        return tuple(
            db.execute(f"SELECT * FROM {table}").fetchall()
            for table in ("payments", "queue", "commerce_slots", "commerce_commands")
        )


def reject(r, handler, command, error=Refused, *, now=5):
    state, signatures = snapshot(r), len(r.signed)
    with pytest.raises(error):
        handler.process(r.p, command, now)
    assert snapshot(r) == state
    assert len(r.signed) == signatures


@pytest.mark.parametrize("answer", [None, False, 1, "True"])
@pytest.mark.parametrize("reverse", [False, True])
def test_strict_rollback_and_same_command_retry(r, answer, reverse):
    def ambiguous(db, *args):
        write(db, *args)
        return answer

    command = r.cmd
    if reverse:
        strict(r).process(r.p, r.cmd, 3)
        command = r.close(refund=6)
    reject(r, strict(r, ambiguous), command)
    item = strict(r).process(r.p, command, 6)
    validate(item, r.p, r.p.owners[2], r.verify)
    assert item["receipt"]["disposition"] == ("EFFECT_REVERSED" if reverse else "EFFECT_FINAL")
    assert len(snapshot(r)[1]) == (2 if reverse else 1)


def test_strict_true_cannot_certify_noop_or_queue_only(r):
    def queue_only(db, p, *args):
        db.execute("INSERT INTO queue VALUES (?)", (p.cid,))
        return True

    reject(r, strict(r, lambda *args: True), r.cmd)
    reject(r, strict(r, queue_only), r.cmd)
    reject(r, strict(r, read_effect=lambda *args: None), r.cmd)


@pytest.mark.parametrize("column,value", [
    ("action", "another purchase"), ("owner", "another owner"),
    ("asset", "other"), ("amount", 9), ("kind", "REVERSE"), ("refund", 2),
])
def test_strict_wrong_effect_rolls_back(r, column, value):
    def wrong(db, *args):
        write(db, *args)
        db.execute(f"UPDATE payments SET {column}=?", (value,))
        return True

    reject(r, strict(r, wrong), r.cmd)


def test_strict_must_observe_reversal_amount_and_preserve_historical_replay(r):
    first = strict(r).process(r.p, r.cmd, 3)
    command = r.close(refund=6)
    reject(r, strict(r, lambda db, p, kind, value: write(db, p, kind, 8)), command)
    reversed_item = strict(r).process(r.p, command, 6)
    assert reversed_item["proof"]["refund"] == 6
    assert reversed_item["receipt"]["disposition"] == "EFFECT_REVERSED"
    before = snapshot(r)
    assert strict(r).process(r.p, r.cmd, 7) == first
    assert strict(r).process(r.p, command, 8) == reversed_item
    assert r.owner(2).status(r.p, 9) == reversed_item
    assert snapshot(r) == before


def test_strict_existing_business_state_cannot_be_claimed_by_noop(r):
    with closing(sqlite3.connect(r.path_db)) as db:
        write(db, r.p, "EXECUTE", 0)
        db.commit()
    reject(r, strict(r, lambda *args: True), r.cmd)


def test_strict_does_not_upgrade_legacy_history_or_reverse_without_business_row(r):
    legacy = r.owner(2).process(r.p, r.cmd, 3)
    assert strict(r).process(r.p, r.cmd, 4) == legacy
    reject(r, strict(r), r.close(refund=6))


def test_strict_enrollment_blocks_new_effects_through_other_handles(r):
    old = r.owner(2)
    with pytest.raises(Refused):
        strict(r, apply=None)
    receiver = strict(r)
    reject(r, old, r.cmd)
    reject(r, r.owner(2, apply=write), r.cmd)
    original = receiver.process(r.p, r.cmd, 6)
    assert old.process(r.p, r.cmd, 7) == original
    assert old.status(r.p, 8) == original
    reject(r, r.owner(2), r.close(refund=6))


def test_strict_callback_failure_rolls_back(r):
    def abort(db, *args):
        write(db, *args)
        raise RuntimeError("app failed")

    def premature_commit(db, *args):
        write(db, *args)
        db.commit()
        return True

    def mutating_reader(db, *args):
        db.execute("INSERT INTO queue VALUES ('oops')")

    reject(r, strict(r, abort), r.cmd, RuntimeError)
    reject(r, strict(r, premature_commit), r.cmd, sqlite3.DatabaseError)
    reject(r, strict(r, read_effect=mutating_reader), r.cmd, sqlite3.DatabaseError)


def test_strict_no_self_attestation_and_no_stale_writer(r):
    def read_journal(db, p, owner):
        db.execute("SELECT record FROM commerce_slots")

    def lose_lease(db, *args):
        write(db, *args)
        r.current += 1
        return True

    reject(r, strict(r, read_effect=read_journal), r.cmd, sqlite3.DatabaseError)
    reject(r, strict(r, lose_lease), r.cmd)


def test_strict_final_check_after_journal_writes(r):
    with closing(sqlite3.connect(r.path_db)) as db:
        db.executescript("""
            CREATE TRIGGER bad_projection AFTER INSERT ON commerce_commands
            BEGIN
                DELETE FROM payments;
            END;
        """)
    reject(r, strict(r), r.cmd)


@pytest.mark.parametrize("expired", [False, True])
def test_strict_new_unused_fence_requires_proven_absence(r, expired):
    command, now = (r.cmd, r.p.accept_until) if expired else (r.close(), 5)
    old = r.owner(2)
    receiver = strict(r)
    reject(r, old, command, now=now)
    reject(r, r.owner(2), command, now=now)
    def missing_return(db, p, owner):
        read(db, p, owner)

    reject(r, strict(r, read_effect=lambda *args: LOCAL_ABSENT), command, now=now)
    reject(r, strict(r, read_effect=missing_return), command, now=now)
    with closing(sqlite3.connect(r.path_db)) as db:
        write(db, r.p, "EXECUTE", 0)
        db.commit()
    reject(r, receiver, command, now=now)
    assert old.status(r.p, now)["receipt"]["disposition"] == "PENDING"


@pytest.mark.parametrize("expired", [False, True])
def test_strict_fence_checks_queue_before_and_after_journal_write(r, expired):
    command, now = (r.cmd, r.p.accept_until) if expired else (r.close(), 5)
    receiver = strict(r)
    with closing(sqlite3.connect(r.path_db)) as db:
        db.execute("INSERT INTO queue VALUES (?)", (r.p.cid,))
        db.commit()
        reject(r, receiver, command, now=now)
        db.executescript("""
            DELETE FROM queue;
            CREATE TRIGGER late_job AFTER INSERT ON commerce_slots
            BEGIN
                INSERT INTO queue VALUES (NEW.action);
            END;
        """)
        reject(r, receiver, command, now=now)
        db.execute("DROP TRIGGER late_job")
    fence = receiver.process(r.p, command, now)
    assert fence["receipt"]["disposition"] == "FENCED_UNUSED"
    validate(fence, r.p, r.p.owners[2], r.verify)
    assert r.owner(2).process(r.p, command, now + 1) == fence
    assert r.owner(2).status(r.p, now + 2) == fence
    assert snapshot(r)[:2] == ([], [])


def test_probe_reader_notices_one_row_change(r):
    owner = r.p.owners[2]
    db = sqlite3.connect(r.path_db, isolation_level=None)
    db.execute("BEGIN")
    try:
        def mutate(connection):
            connection.execute(
                "INSERT INTO payments VALUES (?,?,?,?,?,?)",
                ("other-action", owner.key, "EXECUTE", "TEST", 8, 0),
            )

        assert probe_reader(read, db, r.p, owner, mutate) is LOCAL_ABSENT
        assert db.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 0

        def constant(connection, purchase, slot):
            connection.execute("SELECT owner FROM payments").fetchall()
            return LOCAL_ABSENT

        def from_arguments(connection, purchase, slot):
            connection.execute("SELECT owner FROM payments").fetchall()
            return LocalEffect(purchase.cid, slot.key, "EXECUTE", purchase.asset, purchase.intent.amount, 0)

        def wrong_table(connection, purchase, slot):
            connection.execute("SELECT action FROM queue").fetchall()
            return LOCAL_ABSENT

        db.execute("CREATE VIEW hidden_payments AS SELECT * FROM payments WHERE 0")

        def hiding_view(connection, purchase, slot):
            row = connection.execute(
                "SELECT * FROM hidden_payments WHERE owner=?", (slot.key,)
            ).fetchone()
            return LOCAL_ABSENT if row is None else LocalEffect(*row)

        for reader in (constant, from_arguments, wrong_table, hiding_view):
            with pytest.raises(Refused, match="ignored"):
                probe_reader(reader, db, r.p, owner, mutate)
        assert db.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 0
    finally:
        db.rollback()
        db.close()


def test_probe_reader_cannot_run_inside_the_journal_hook(r):
    def reader(db, purchase, owner):
        def mutate(connection):
            connection.execute("UPDATE payments SET amount=1")

        probe_reader(read, db, purchase, owner, mutate)
        return LOCAL_ABSENT

    reject(r, strict(r, read_effect=reader), r.cmd, sqlite3.DatabaseError)


def test_writer_change_count_is_not_replaced_by_a_journal_trigger(r):
    with sqlite3.connect(r.path_db) as db:
        db.execute(f"""CREATE TRIGGER late_effect AFTER INSERT ON commerce_commands
            BEGIN
                INSERT INTO payments VALUES (
                    '{r.p.cid}', '{r.p.owners[2].key}', 'EXECUTE',
                    '{r.p.asset}', {r.p.intent.amount}, 0);
            END""")
    reject(r, strict(r, lambda *args: True), r.cmd)


def test_effect_precondition_cannot_be_rewritten_by_the_writer(r):
    with sqlite3.connect(r.path_db) as db:
        write(db, r.p, "EXECUTE", 0)
        db.commit()

    def rewrite(db, p, kind, refund):
        db.execute("DELETE FROM payments")
        db.execute("DELETE FROM queue")
        return write(db, p, kind, refund)

    reject(r, strict(r, rewrite), r.cmd)


def test_fence_precondition_cannot_be_erased_by_a_journal_trigger(r):
    with sqlite3.connect(r.path_db) as db:
        write(db, r.p, "EXECUTE", 0)
        db.executescript("""CREATE TRIGGER erase_effect AFTER INSERT ON commerce_slots
            BEGIN
                DELETE FROM payments;
                DELETE FROM queue;
            END""")
    reject(r, strict(r), r.close())


def test_probe_requires_the_original_answer_after_rollback(r):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE payments (id TEXT)")
    owner = r.p.owners[2]
    effect = LocalEffect(r.p.cid, owner.key, "EXECUTE", r.p.asset, r.p.intent.amount, 0)
    answers = iter((LOCAL_ABSENT, effect, effect))

    def unstable(connection, purchase, slot):
        connection.execute("SELECT id FROM payments").fetchall()
        return next(answers)

    def mutate(connection):
        connection.execute("INSERT INTO payments VALUES ('changed')")

    with pytest.raises(Refused, match="changed its answer"):
        probe_reader(unstable, db, r.p, owner, mutate)
    db.close()
