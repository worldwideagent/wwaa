"""The journal, not the writer, enforces the standing of a new local effect."""
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
import test_commerce_effects
from test_commerce import Rig
from test_commerce_effects import read, reject, snapshot, write

from wwaa_core.broker import Intent
from wwaa_core.commerce import ClosureBroker, Owner, OwnerJournal, Purchase, Refused, validate
from wwaa_core.mandate import Mandate

r = test_commerce_effects.r


@pytest.fixture
def room(r):
    with closing(sqlite3.connect(r.path_db)) as db:
        db.executescript("CREATE TABLE room(state TEXT); INSERT INTO room VALUES('OPEN');")

    def change(state):
        with closing(sqlite3.connect(r.path_db)) as db:
            db.execute("DELETE FROM room")
            if state:
                db.execute("INSERT INTO room VALUES(?)", (state,))
            db.commit()

    return change


def standing(db, p, kind):
    row = db.execute("SELECT state FROM room").fetchone()
    if row is None:
        return "UNRESOLVED"
    return "PRESERVED" if kind == "REVERSE" or row["state"] == "OPEN" else "DEFEATED"


def owner(r, apply=write, read_standing=standing, **options):
    o = r.p.owners[2]

    def sign(data):
        r.signed.append(data)
        return r.sign(o.issuer)(data)

    return OwnerJournal(r.path_db, o, sign, r.verify, lambda o: o.epoch == r.current,
                        apply=apply, read_effect=read, read_standing=read_standing, **options)


def test_a_writer_that_ignores_the_closed_room_gets_no_receipt(r, room):
    # Negative control: strict effect checks alone sign this allocation.
    room("CLOSED")
    blind = OwnerJournal(str(r.path_db) + ".control", r.p.owners[2], r.sign(r.p.owners[2].issuer), r.verify,
                         lambda o: True, apply=write, read_effect=read)
    with closing(sqlite3.connect(blind.path)) as db, closing(sqlite3.connect(r.path_db)) as source:
        for (sql,) in source.execute("SELECT sql FROM sqlite_master WHERE name IN ('payments','queue','room')"):
            db.execute(sql)
        db.execute("INSERT INTO room VALUES('CLOSED')")
        db.commit()
    item = blind.process(r.p, r.cmd, 5)
    validate(item, r.p, r.p.owners[2], r.verify)
    assert item["receipt"]["disposition"] == "EFFECT_FINAL"

    calls = []

    def ignores_the_room(*args):
        calls.append(args)
        return write(*args)

    receiver = owner(r, ignores_the_room)
    with pytest.raises(Refused, match="standing DEFEATED"):
        receiver.process(r.p, r.cmd, 5)
    reject(r, receiver, r.cmd)
    room(None)
    with pytest.raises(Refused, match="standing UNRESOLVED"):
        receiver.process(r.p, r.cmd, 6)
    assert not calls and not r.signed and snapshot(r) == ([], [], [], [])
    room("OPEN")
    item = receiver.process(r.p, r.cmd, 7)
    assert item["receipt"]["disposition"] == "EFFECT_FINAL" and len(calls) == 1
    room("CLOSED")  # the historical result survives, nothing is executed again
    assert receiver.process(r.p, r.cmd, 8) == item and len(calls) == 1


@pytest.mark.parametrize("answer", [None, True, 1, "preserved", "PRESERVED ", ["PRESERVED"]])
def test_only_the_exact_affirmative_answer_permits_the_effect(r, room, answer):
    def reader(db, p, kind):
        standing(db, p, kind)
        return answer

    reject(r, owner(r, read_standing=reader), r.cmd)


def test_a_standing_check_must_read_business_rows_and_change_nothing(r, room):
    def constant(db, p, kind):
        return "PRESERVED"

    def reads_the_journal(db, p, kind):
        db.execute("SELECT 1 FROM commerce_slots").fetchone()
        return "PRESERVED"

    def writes(db, p, kind):
        db.execute("UPDATE room SET state='OPEN'")
        return "PRESERVED"

    reject(r, owner(r, read_standing=constant), r.cmd)
    reject(r, owner(r, read_standing=reads_the_journal), r.cmd, sqlite3.DatabaseError)
    reject(r, owner(r, read_standing=writes), r.cmd, sqlite3.DatabaseError)
    with pytest.raises(Refused, match="requires strict effects"):
        OwnerJournal(r.path_db, r.p.owners[2], r.sign(r.p.owners[2].issuer), r.verify, lambda o: True,
                     apply=write, read_standing=standing)


def test_the_check_applies_to_a_reversal_and_not_to_a_fence(r, room):
    receiver = owner(r)
    receiver.process(r.p, r.cmd, 3)
    refund = r.close(refund=6)

    def no_remedy(db, p, kind):
        standing(db, p, kind)
        return "DEFEATED" if kind == "REVERSE" else "PRESERVED"

    reject(r, owner(r, read_standing=no_remedy), refund)
    assert receiver.process(r.p, refund, 6)["receipt"]["disposition"] == "EFFECT_REVERSED"


def test_a_closed_room_does_not_prevent_the_fence(r, room):
    room("CLOSED")
    assert owner(r).process(r.p, r.close(), 5)["receipt"]["disposition"] == "FENCED_UNUSED"


def test_no_other_writer_can_skip_the_check_after_enrollment(r, room):
    older = test_commerce_effects.strict(r)
    owner(r)
    with pytest.raises(Refused, match="requires a standing check"):
        older.process(r.p, r.cmd, 5)
    reject(r, test_commerce_effects.strict(r), r.cmd)
    reject(r, r.owner(2), r.cmd)


def test_one_journal_enforces_the_limits_of_its_root_and_of_the_asking_delegate_only(tmp_path):
    # A mandate has no link to a delegate in between. COMMERCE.md says how to
    # keep a manager's limit: the manager's mandate is the root of its own journal.
    root = Mandate("guest", "root", {"book"}, {"hotel"}, set(), 10, 1000)
    manager = replace(root, delegate="manager", budget=6)
    workers = [replace(manager, delegate=f"worker-{n}", budget=4) for n in (1, 2)]
    assert all(w.is_subset_of(manager) and manager.is_subset_of(root) for w in workers)
    results = {}
    for name, limit in (("root", root), ("manager", manager)):
        folder = tmp_path / name
        folder.mkdir()
        rig = Rig(folder)
        broker = ClosureBroker(folder / "limit.db", limit, rig.sign("guest"), rig.verify, lambda: True)
        results[name] = []
        for n, worker in enumerate(workers, 1):
            plan = Purchase("guest", Intent(f"op-{n}", "book", "hotel", 4, "terms", f"stay-{n}"), "quote",
                            tuple(Owner(role.lower(), role, f"{n}-{role}") for role in ("ORDER", "INVENTORY", "PAYMENT")),
                            100, 90)
            try:
                results[name].append(broker.reserve(plan, f"choice-{n}", worker, 10, review_at=120))
            except Refused as error:
                results[name].append(str(error))
    assert results == {"root": ["RESERVED", "RESERVED"], "manager": ["RESERVED", "budget exceeded"]}
