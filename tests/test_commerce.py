"""Chapter 40 acceptance suite against file-backed native SQLite adapters.

Use disposable fixture signatures. No live rooms, bank funds or remote signer.
"""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from itertools import count
from threading import Barrier

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wwaa_core.broker import Intent
from wwaa_core.canonical import b64, unb64
from wwaa_core.commerce import (
    Q64,
    RECEIPT,
    ClosureBroker,
    Coverage,
    Owner,
    OwnerJournal,
    Purchase,
    Refused,
    signed,
    statement,
)
from wwaa_core.mandate import Mandate

AUTH = Mandate(
    "guest", "desk", {"book"}, {"hotel-A", "hotel-B", "hotel-C"}, set(), 10, 1000
)


def stay(op="A", price=8):
    owners = tuple(
        Owner(role.lower(), role, f"{op}-{role}")
        for role in ("ORDER", "INVENTORY", "PAYMENT")
    )
    return Purchase(
        "guest",
        Intent(op, "book", f"hotel-{op}", price, "terms", "one night"),
        f"quote-{op}",
        owners,
        100,
        90,
    )


def allowed(*args):
    return True


class Rig:
    def __init__(self, path, budget=10, **options):
        self.path = path
        self.options = options
        self.auth = replace(AUTH, budget=budget)
        self.keys = {
            k: Ed25519PrivateKey.generate()
            for k in ("guest", "order", "inventory", "payment", "child")
        }
        self.writer = True
        self.current = 1
        self.b = self.broker()
        self.p = stay()
        self.ids = count()

    def sign(self, key):
        return lambda msg: b64(self.keys[key].sign(msg))

    def verify(self, key, msg, sig):
        try:
            self.keys[key].public_key().verify(unb64(sig, 64), msg)
        except (ValueError, InvalidSignature, KeyError):
            return False
        return True

    def broker(self):
        return ClosureBroker(
            self.path / "broker.db",
            self.auth,
            self.sign("guest"),
            self.verify,
            lambda: self.writer,
            **self.options,
        )

    def owner(self, i, **kwargs):
        ref = self.p.owners[i]
        return OwnerJournal(
            self.path / (ref.issuer + ".db"),
            ref,
            kwargs.get("signer", self.sign(ref.issuer)),
            self.verify,
            lambda o: self.current == o.epoch,
            kwargs.get("apply"),
        )

    def start(self, **kwargs):
        self.b.reserve(self.p, "need", self.auth, 1, review_at=120, **kwargs)
        return self.b.execute("A", self.auth, 2)

    def close(self, **kwargs):
        return self.b.close("A", f"close-{next(self.ids)}", allowed, **kwargs)

    def send(self, i, cmd, t=5):
        r = self.owner(i).process(self.p, cmd, t)
        self.b.receive("A", r)
        return r

    def all(self, cmd):
        return [self.send(i, cmd) for i in range(len(self.p.owners))]

    def replace(self, broker=None, op="B", price=7):
        return (broker or self.b).reserve(
            stay(op, price),
            "need",
            self.auth,
            7,
            predecessor="A",
            generation=1,
            review_at=120,
            remaining_need=allowed,
        )

    def signed_receipt(self, index, state, version):
        ref = self.p.owners[index]
        pack = statement(self.p, ref, state, version, 6)
        pack["receipt"] = signed(pack["receipt"], RECEIPT, self.sign(ref.issuer))
        return pack


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path)


def test_CLS_T01_delayed_first_arrival(r):
    delayed = r.start()
    for i in range(3):
        obs = r.owner(i).status(r.p, 3)
        assert r.b.receive("A", obs) == "UNKNOWN"
    assert r.b.remaining == 2
    with pytest.raises(Refused):
        r.replace(price=1)
    r.all(r.close())
    assert r.b.remaining == 10 and r.replace() == "RESERVED"
    for i in range(3):
        item = r.owner(i).process(r.p, delayed, 6)
        assert item["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.b.remaining == 3


def test_CLS_T02_accepted_before_expiry(r):
    cmd = r.start()
    for i in range(3):
        r.owner(i).process(r.p, cmd, 99)
    for i in range(3):
        r.b.receive("A", r.owner(i).status(r.p, 105))
    assert r.b.status("A", 105)["status"] == "SETTLED"
    assert r.b.remaining == 2
    with pytest.raises(Refused):
        r.replace(price=0)


def test_CLS_T03_both_orders_and_commit_failures(r):
    cmd = r.start()

    def before_commit(db, *args):
        db.execute("CREATE TABLE rolled_back (id)")
        raise RuntimeError("crash")

    with pytest.raises(RuntimeError):
        r.owner(0, apply=before_commit).process(r.p, cmd, 3)
    assert r.owner(0).status(r.p, 3)["receipt"]["disposition"] == "PENDING"

    def after_commit(msg):
        raise RuntimeError("lost reply")

    with pytest.raises(RuntimeError):
        r.owner(1, signer=after_commit).process(r.p, cmd, 4)
    close = r.close()
    assert r.send(0, close)["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.send(0, cmd)["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.send(1, close)["receipt"]["disposition"] == "EFFECT_FINAL"
    assert r.send(1, r.close(refund=0))["receipt"]["disposition"] == "EFFECT_REVERSED"


def test_CLS_T04_lookup_cannot_execute(r):
    lost = r.start()
    assert r.owner(0).status(r.p, 3)["receipt"]["disposition"] == "PENDING"
    retry = r.b.execute("A", r.auth, 4, retry=True)
    assert retry == lost
    assert r.send(0, retry)["receipt"]["disposition"] == "EFFECT_FINAL"
    close = r.close()
    with pytest.raises(Refused):
        r.b.execute("A", r.auth, 5, retry=True)
    assert r.send(1, close)["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.send(1, lost)["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.b.remaining == 2


def test_CLS_T05_alias_and_retention(r):
    old = r.start()
    with pytest.raises(Refused):
        r.b.execute("A", r.auth, 90, retry=True)
    r.all(r.close())
    alt = replace(r.p, intent=replace(r.p.intent, payload_cid="another-listing"))
    with pytest.raises(Refused):
        r.b.reserve(alt, "need", r.auth, 8, review_at=120)
    from wwaa_core.commerce import REQUEST, request

    changed = signed(request(alt, "EXECUTE", "retry"), REQUEST, r.sign("guest"))
    with pytest.raises(Refused):
        r.owner(0).process(alt, changed, 10)
    assert r.owner(0).process(r.p, old, 8)["receipt"]["disposition"] == "FENCED_UNUSED"


def test_CLS_T06_closed_child_set_and_omissions(r):
    r.p = replace(
        r.p,
        owners=r.p.owners
        + (
            Owner("child", "OTHER", "child-slot", 1, "A-ORDER"),
            Owner("payment", "OTHER", "payment-alias", 1, "A-PAYMENT"),
        ),
    )
    r.start()
    close = r.close()
    r.send(0, close)
    for i in [2, 1, 3, 4]:
        with pytest.raises(Refused):
            r.replace(price=0)
        r.send(i, close)
    assert r.b.remaining == 10
    with pytest.raises(Refused):
        r.owner(0).register_child(r.p, "too-late")
    # A downstream assignment registered while the close command is in flight
    # must survive in the owner receipt and block an incomplete manifest.
    r2_path = r.path / "more"
    r2_path.mkdir()
    other = Rig(r2_path)
    other.start()
    close = other.close()
    other.owner(0).register_child(other.p, "late-assignment")
    other.all(close)
    assert other.b.status("A", 11)["status"] == "REVIEW"
    assert other.b.remaining == 2


def test_CLS_T07_restored_writer_and_offline_reconnect(r):
    import shutil

    delayed = r.start()
    stale_dir = r.path / "old"
    stale_dir.mkdir()
    live = r.owner(0)
    shutil.copy2(live.path, stale_dir / "order.db")
    r.all(r.close())
    stale = OwnerJournal(
        stale_dir / "order.db",
        r.p.owners[0],
        r.sign("order"),
        r.verify,
        lambda o: False,
    )
    with pytest.raises(Refused):
        stale.process(r.p, delayed, 7)
    r.current = 2
    with pytest.raises(Refused):
        live.process(r.p, delayed, 8)
    r.current = 1
    shutil.copy2(live.path, stale.path)
    recovered = OwnerJournal(
        stale.path,
        r.p.owners[0],
        r.sign("order"),
        r.verify,
        lambda o: o.epoch == r.current,
    )
    assert (
        recovered.process(r.p, delayed, 9)["receipt"]["disposition"] == "FENCED_UNUSED"
    )


def test_CLS_T08_lost_closure_receipt_restart(r):
    r.start()
    close = r.close()
    for i in range(3):
        r.owner(i).process(r.p, close, 5)
        repeated = r.owner(i).process(r.p, close, 6)
        assert repeated == r.owner(i).status(r.p, 10)
        r.broker().receive("A", repeated)
        r.broker().receive("A", repeated)
    assert r.b.remaining == 10
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT returned FROM adjustments").fetchall() == [(8,)]


@pytest.mark.parametrize("capture_first", [False, True])
def test_CLS_T09_capture_void_race(r, capture_first):
    cmd = r.start()
    close = r.close()
    for i in (0, 1):
        r.send(i, close)
    if capture_first:
        r.send(2, cmd)
        assert r.send(2, close)["receipt"]["disposition"] == "EFFECT_FINAL"
        assert r.b.remaining == 2
        with pytest.raises(Refused):
            r.replace(price=0)
        r.send(2, r.close(refund=8))
    else:
        r.send(2, close)
        assert r.send(2, cmd)["receipt"]["disposition"] == "FENCED_UNUSED"
    assert r.b.remaining == 10


@pytest.mark.parametrize("restore,available", [(True, 8), (False, 2)])
def test_CLS_T10_partial_reversal(tmp_path, restore, available):
    r = Rig(tmp_path, restore_refunds=restore)
    cmd = r.start()
    charge = [r.owner(i).process(r.p, cmd, 4) for i in range(3)]
    remedy = r.close(refund=6)
    reversals = r.all(remedy)
    assert reversals[2]["proof"]["gross"] == 8 and reversals[2]["proof"]["refund"] == 6
    for item in reversed(charge + reversals):
        r.b.receive("A", item)
    assert r.b.remaining == available
    payment = r.b.status("A", 8)["outcomes"][2]
    assert (
        payment["observed"] == "EFFECT_REVERSED"
        and payment["gross"] == 8
        and payment["refund"] == 6
    )
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT returned,charged FROM adjustments").fetchall() == [
            (available - 2, 10 - available)
        ]


def test_old_charge_cannot_close_pending_remedy(r):
    charges = r.all(r.start())
    assert r.b.status("A", 6)["status"] == "SETTLED"
    remedy = r.close(refund=6)
    for item in charges:
        assert r.broker().receive("A", item) == "CLOSING"
    overdue = r.b.status("A", 121)
    assert overdue["remaining"] == 2 and overdue["overdue"]
    assert overdue["next_action"] == "REVIEW"
    for i in range(3):
        r.send(i, remedy, 122)
    assert r.b.status("A", 123)["status"] == "RELEASED"
    assert r.b.remaining == 8


@pytest.mark.parametrize("price", [0, 7])
def test_CLS_T11_competing_successors_and_offline_writer(tmp_path, price):
    r = Rig(tmp_path, 100)
    r.start()
    r.all(r.close())
    with pytest.raises(Refused, match="remaining need"):
        r.b.reserve(
            stay("B", price),
            "need",
            r.auth,
            7,
            predecessor="A",
            generation=1,
            review_at=120,
            remaining_need=lambda previous, current: False,
        )
    r.writer = False
    with pytest.raises(Refused, match="writer"):
        r.replace(r.broker(), "B", price)
    r.writer = True
    brokers = [r.broker(), r.broker()]
    gate = Barrier(2)

    def compete(i):
        gate.wait()
        try:
            return r.replace(brokers[i], ["B", "C"][i], price)
        except Refused:
            return "REFUSED"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(compete, [0, 1])) == ["REFUSED", "RESERVED"]


def test_CLS_T12_signature_authority_binding_and_versions(r):
    r.start()
    receipt = r.owner(0).process(r.p, r.close(), 3)
    for field in (
        "issuer_id",
        "provider_id",
        "role",
        "original_operation_id",
        "principal_scope",
        "owner_operation_id",
        "action_intent_digest",
        "owner_set_digest",
        "quote_digest",
        "term_cid",
        "slice_id",
        "owner_epoch",
        "fence_version",
    ):
        altered = deepcopy(receipt)
        body = altered["receipt"]
        del body["signature"]
        body[field] = "wrong"
        altered["receipt"] = signed(body, RECEIPT, r.sign("order"))
        with pytest.raises(Refused):
            r.b.receive("A", altered)
    for sig in ["SYNTHETIC-PLACEHOLDER-NO-SIGNATURE", r.sign("child")(b"unrelated")]:
        altered = deepcopy(receipt)
        altered["receipt"]["signature"] = sig
        with pytest.raises(Refused):
            r.b.receive("A", altered)
    assert r.b.remaining == 2


def test_CLS_T13_partial_and_stale_migration(r):
    key = bytes(range(32))
    r.start()
    snapshot = r.b.export(key)
    other = r.broker()
    with pytest.raises(InvalidTag):
        other.resume(snapshot[:-4], key)
    with pytest.raises(Refused):
        other.close("A", "import", allowed)
    r.all(r.close())
    r.replace()
    with pytest.raises(Refused):
        other.resume(snapshot, key)
    with pytest.raises(Refused):
        other.execute("B", r.auth, 8, remaining_need=allowed)
    other.resume(r.b.export(key), key)
    other.execute("B", r.auth, 9, remaining_need=allowed)
    with pytest.raises(Refused):
        r.b.execute("B", r.auth, 9, remaining_need=allowed)


def test_CLS_T14_conflicting_terminal_evidence(r):
    r.start()
    r.all(r.close())
    contrary = r.signed_receipt(0, "EFFECT_FINAL", 2)
    assert r.b.receive("A", contrary) == "REVIEW"
    assert r.b.remaining == 2
    with pytest.raises(Refused):
        r.replace(price=0)
    with sqlite3.connect(r.b.path) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM observations WHERE slot='A-ORDER'"
            ).fetchone()[0]
            == 2
        )
        assert db.execute("SELECT count(*) FROM adjustments").fetchone()[0] == 1


@pytest.mark.parametrize("budget,delegate", [(10, "other"), (100, "desk")])
@pytest.mark.parametrize("retry", [False, True])
def test_late_dispute_can_exhaust_root_or_delegate_before_dispatch(
    tmp_path, budget, delegate, retry
):
    r = Rig(tmp_path, budget)
    r.start()
    r.all(r.close())
    grant = replace(r.auth, delegate=delegate, budget=10)
    r.b.reserve(stay("B"), "other-need", grant, 6, review_at=120)
    if retry:
        r.b.execute("B", grant, 7)
    # A had released its 8. Its late contradiction puts those 8 back at risk.
    assert r.b.receive("A", r.signed_receipt(0, "EFFECT_FINAL", 2)) == "REVIEW"
    assert r.b.remaining == budget - 16
    with pytest.raises(Refused, match="budget"):
        r.broker().execute("B", grant, 8, retry=retry)
    status = r.b.status("B", 9)
    assert status["status"] == ("UNKNOWN" if retry else "RESERVED")
    assert status["exposure"] == 8


def test_dispute_between_outbox_commit_and_signing(r, monkeypatch):
    r.start()
    r.all(r.close())
    r.b.reserve(stay("B"), "other-need", r.auth, 6, review_at=120)
    command = r.b._command

    def before_signing(*args, **kwargs):
        r.broker().receive("A", r.signed_receipt(0, "EFFECT_FINAL", 2))
        return command(*args, **kwargs)

    monkeypatch.setattr(r.b, "_command", before_signing)
    with pytest.raises(Refused, match="budget"):
        r.b.execute("B", r.auth, 7)
    with sqlite3.connect(r.b.path) as db:
        assert not db.execute("SELECT 1 FROM signed_commands WHERE id='B'").fetchone()
    assert r.b.status("B", 8)["status"] == "UNKNOWN"


def test_choice_review_does_not_charge_closed_sibling_on_replay(r):
    r.start()
    r.all(r.close())
    contrary = r.signed_receipt(0, "EFFECT_FINAL", 2)
    r.replace()
    r.p = stay("B", 7)
    close = r.b.close("B", "close-B", allowed)
    receipts = [r.owner(i).process(r.p, close, 9) for i in range(3)]
    for item in receipts:
        r.b.receive("B", item)
    assert r.b.remaining == 10
    assert r.b.receive("A", contrary) == "REVIEW"
    for item in receipts:
        assert r.broker().receive("B", item) == "REVIEW"
    assert r.b.status("B", 10)["exposure"] == 0
    assert r.b.remaining == 2


def test_unsigned_remedy_may_not_leave_outbox_after_conflict(r):
    cmd = r.start()
    r.send(0, cmd)

    def offline(_):
        raise RuntimeError("offline")

    r.b.signer = offline
    with pytest.raises(RuntimeError, match="offline"):
        r.b.close("A", "refund", allowed, refund=8)
    receipt = r.signed_receipt(0, "FENCED_UNUSED", 1)
    assert r.b.receive("A", receipt) == "REVIEW"
    with pytest.raises(Refused):
        r.broker().close("A", "refund", allowed, refund=8)


@pytest.mark.parametrize("poll", [True, False])
def test_CLS_T15_exhausted_funding_preserves_claims(tmp_path, poll):
    current = [1, Q64]
    r = Rig(
        tmp_path,
        100,
        verify_funding=lambda p, c: c.lien_lot == "lien",
        funding_clock=lambda: current,
    )
    cover = Coverage(
        "backing", "lien", "8", "3", str(Q64 * 7 // 8), 6, 50, unused_credit=1
    )
    r.start(coverage=cover)
    close = r.close()
    r.send(0, close)
    r.send(1, close)
    with pytest.raises(Refused, match="reused"):
        r.b.reserve(
            stay("B"),
            "other",
            r.auth,
            3,
            review_at=120,
            coverage=replace(cover, backing_lot="other"),
        )
    current[:] = [50, Q64 * 3 // 4]
    if poll:
        assert r.b.check_horizon("A", *current) == {
            "principal": 6,
            "lien": "lien",
            "buyer_live": 6,
            "seller_live": 2,
            "unused_credit": 1,
        }
    assert r.b.status("A", 51)["coverage"] == "COVERAGE_BREACH"
    assert r.b.remaining == 92
    r.send(2, close, 55)
    assert r.b.remaining == 92
    with sqlite3.connect(r.b.path) as db:
        assert db.execute("SELECT breached FROM purchases").fetchall() == [(1,)]
        assert db.execute("SELECT count(*) FROM adjustments").fetchone()[0] == 0


def test_CLS_T16_unavailable_authority(r):
    r.start()
    close = r.close()
    r.send(0, close)
    r.send(1, close)
    for now in (121, 1000, 100000):
        s = r.b.status("A", now)
        assert s["exposure"] == 8 and s["overdue"] and s["missing"] == ["A-PAYMENT"]
        assert s["next_action"] == "REVIEW" and s["remaining"] == 2
        assert s["review_channel"] == "principal" and s["next_check_at"] == now + 60
        with pytest.raises(Refused):
            r.replace(price=0)


def test_denied_close_and_command_collision(r):
    r.start()
    with pytest.raises(Refused):
        r.b.close("A", "guest-close", lambda *_: False)
    r.close()
    with pytest.raises(Refused):
        r.b.close("A", "close-0", allowed, refund=4)
    assert r.b.remaining == 2


def test_reuse_retained_signatures_after_restart(r):
    cmd = r.start()
    restarted = r.broker()

    def offline(_):
        pytest.fail("should reuse the persisted signed bytes")

    restarted.signer = offline
    assert restarted.execute("A", r.auth, 4, retry=True) == cmd
    close = r.close()
    assert restarted.close("A", "close-0", allowed) == close


@pytest.mark.parametrize("kind", ["EXECUTE", "REVERSE"])
def test_owner_apply_false_vetoes_and_none_commits(r, kind):
    execute = r.start()
    command, now, before, after = execute, 3, "PENDING", "EFFECT_FINAL"
    if kind == "REVERSE":
        r.owner(0).process(r.p, execute, now)
        command, now, before, after = r.close(refund=0), 4, after, "EFFECT_REVERSED"

    def false_veto(db, *args):
        db.execute("CREATE TABLE business_effect (id TEXT)")
        return False

    with pytest.raises(Refused, match="application refused effect"):
        r.owner(0, apply=false_veto).process(r.p, command, now)
    assert r.owner(0).status(r.p, now)["receipt"]["disposition"] == before
    with sqlite3.connect(r.owner(0).path) as db:
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE name='business_effect'"
        ).fetchone() is None

    def write_only(db, *args):
        db.execute("CREATE TABLE business_effect (id TEXT)")

    result = r.owner(0, apply=write_only).process(r.p, command, now)
    assert result["receipt"]["disposition"] == after
    with sqlite3.connect(r.owner(0).path) as db:
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE name='business_effect'"
        ).fetchone() == ("business_effect",)
