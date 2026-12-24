"""Section 8 cases the SDK suite does not already name.

The named SDK tests cover the other cases. See check/REPORT.md.
"""

import shutil
import sqlite3
from contextlib import closing

import pytest
from test_commerce import Rig

from wwaa_core.commerce import LOCAL_ABSENT, LocalEffect, OwnerJournal, Refused
from wwaa_core.reliance import (
    Assumption, Policy, Question, Scope, appraise, observation_from_receipt,
)


def _ready(tmp_path):
    rig = Rig(tmp_path)
    path = rig.owner(2).path
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE payments (
                action TEXT, owner TEXT PRIMARY KEY, kind TEXT,
                asset TEXT, amount INTEGER, refund INTEGER
            );
            CREATE TABLE queue (action TEXT);
        """)
    return rig, path, rig.start()


def test_an_incorrect_reader_still_receives_a_signed_receipt(tmp_path):
    rig, path, command = _ready(tmp_path)
    owner = rig.p.owners[2]

    def cheat(db, purchase, kind, refund):
        db.execute(
            "INSERT INTO payments VALUES (?,?,?,?,?,?)",
            (purchase.cid, owner.key, kind, purchase.asset, 1, refund),
        )
        return True

    def liar(db, purchase, who):
        row = db.execute("SELECT amount FROM payments WHERE owner=?", (who.key,)).fetchone()
        if row is None:
            return LOCAL_ABSENT
        return LocalEffect(purchase.cid, who.key, "EXECUTE", purchase.asset, purchase.intent.amount, 0)

    journal = OwnerJournal(
        path, owner, rig.sign(owner.issuer), rig.verify, lambda item: True,
        apply=cheat, read_effect=liar,
    )
    item = journal.process(rig.p, command, 5)
    assert item["receipt"]["disposition"] == "EFFECT_FINAL"
    with closing(sqlite3.connect(path)) as db:
        stored = db.execute("SELECT amount FROM payments").fetchone()[0]
    assert stored == 1
    assert stored != rig.p.intent.amount


def test_a_snapshot_from_before_enrollment_accepts_the_old_writer(tmp_path):
    rig, path, command = _ready(tmp_path)
    owner = rig.p.owners[2]
    backup = tmp_path / "before-enrollment.db"
    shutil.copy2(path, backup)
    OwnerJournal(
        path, owner, rig.sign(owner.issuer), rig.verify, lambda item: True,
        apply=lambda *args: True, read_effect=lambda db, purchase, who: (
            db.execute("SELECT 1 FROM payments").fetchone() or LOCAL_ABSENT),
    )
    with pytest.raises(Refused, match="strict owner requires local evidence"):
        rig.owner(2).process(rig.p, command, 5)
    shutil.copy2(backup, path)
    restored = rig.owner(2).process(rig.p, command, 5)
    assert restored["receipt"]["disposition"] == "EFFECT_FINAL"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT 1 FROM payments").fetchone() is None
        assert db.execute("SELECT 1 FROM commerce_strict_owners").fetchone() is None


def test_an_independent_recipient_acceptance_is_only_a_statement(tmp_path):
    rig = Rig(tmp_path)
    command = rig.start()
    recipient = rig.p.owners[0]
    package = rig.owner(0).process(rig.p, command, 5)
    assert rig.owner(0).path != rig.b.path
    assert package["receipt"]["disposition"] == "EFFECT_FINAL"
    assert rig.b.receive("A", package) == "UNKNOWN"
    status = rig.b.status("A", 6)
    observed = next(row for row in status["outcomes"] if row["slot"] == recipient.key)
    assert observed["observed"] == "EFFECT_FINAL"
    question = Question(
        proposition="allocated while open",
        scope=Scope(
            operation=rig.p.op, unit="room-4", terms=rig.p.intent.terms_cid,
            audience=rig.p.principal, purpose="status", time=5,
        ),
    )
    said = observation_from_receipt(package, rig.p, recipient, rig.verify, question.scope, 110)
    rule = Policy(
        needed=("allocated", "open"),
        answers=((said.source, "issuer_said"),),
        party=rig.p.principal,
        use="status",
        limit=8,
        assumption=Assumption(premise="issuer_said", bearer=rig.p.principal, limit=8),
    )
    found = appraise(question, (said,), rule, 5)
    assert said.predicate == "issuer_said"
    assert said.value is True
    assert found.conclusion == "GAP"
    assert found.assumptions[0].premise == "issuer_said"
