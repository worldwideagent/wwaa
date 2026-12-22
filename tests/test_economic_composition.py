"""Local economic composition. No network, external payment or real credentials."""

import json
import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, replace
from threading import Barrier, Event

import pytest
from test_commerce import Rig, stay

from register_0_client.eigenvouch_local import Outcome, rank_outcomes
from wwaa_core.commerce import Coverage, Refused
from wwaa_core.vouch import (
    AUDIT_POOL,
    BUILTINS,
    ENDOWMENT,
    GENESIS_ACCOUNTS,
    RIGHTS_POOL,
    SHARE_ASSET,
    SPEC_POOL,
    ShareClaim,
    Vouch,
)

Q = 1 << 64


class Book:
    """Host-owned transaction and synthetic decision time for the public SDK."""

    def __init__(self, path, now=1):
        self.genesis = {"t0": 1}
        self.path, self.time = path, now
        self.conn = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.v = Vouch(self)

    def now(self):
        return self.time

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            yield self.conn

    def restart(self):
        self.conn.close()
        self.__init__(self.path, self.time)

    def check(self):
        # Independently rebuild every account from the original units and
        # raw postings. No receipt totals or SDK allocation helpers.
        balances = Counter(GENESIS_ACCOUNTS)
        totals = Counter()
        for op, account, change in self.conn.execute(
            "SELECT op_id,account,delta_shares FROM vouch_postings ORDER BY rowid"
        ):
            balances[account] += change
            assert balances[account] >= 0
            totals[op] += change
        assert set(totals) == {
            r[0] for r in self.conn.execute("SELECT op_id FROM vouch_ops")
        }
        assert not any(totals.values())
        assert dict(balances) == dict(
            self.conn.execute("SELECT account,shares FROM vouch_accounts")
        )
        assert sum(balances.values()) == 10**13
        snap = self.v.snapshot()
        index = int(snap["index_q64"])
        assert snap["active_holds_value"] == sum(
            n * index // Q for k, n in balances.items() if k.startswith("hold:")
        )
        assert (
            sum(n * index // Q for n in balances.values())
            + (snap["sub_unit_account_floor_dust"] + snap["endowment_micro_knc"])
            == 10**13
        )
        return balances


@pytest.fixture
def book(tmp_path):
    inventory = Book(tmp_path / "shares.db")
    try:
        yield inventory
    finally:
        inventory.conn.close()


CLAIM = ShareClaim("invoice/1", SPEC_POOL, "author", SHARE_ASSET, 103, 1, "terms-1")


def approve(batch, claim, phase, action):
    # Local authority for this source only, including explicit case decisions.
    return claim == CLAIM and batch in {"batch", "other"}


def test_CLEAR_prepared_exclusion_dispute_and_restart(book):
    with book.tx() as db:
        locked = book.v.clear(db, "batch", CLAIM, "PREPARE", approve)
    book.restart()
    assert book.check()["hold:clear:batch"] == 103
    with book.tx() as db:
        assert book.v.clear(db, "batch", CLAIM, "PREPARE", approve) == locked
        with pytest.raises(ValueError, match="already claimed"):
            book.v.clear(db, "other", CLAIM, "PREPARE", approve)
        with pytest.raises(ValueError, match="reserved"):
            book.v.transfer(db, "hold:clear:batch", "other", 1, "drain")
        with pytest.raises(ValueError, match="invalid hold"):
            book.v.open_hold(db, "clear:batch", SPEC_POOL, "other", 1)
        dispute = book.v.clear(db, "batch", CLAIM, "DISPUTE", approve)
    book.time = 3601
    book.restart()
    assert book.v.clear_status(book.conn, "batch")["phase"] == "DISPUTED"
    with book.tx() as db:
        for action in ("COMMIT", "ABORT"):
            with pytest.raises(ValueError, match="transition"):
                book.v.clear(db, "batch", CLAIM, action, approve)
        with pytest.raises(ValueError, match="authority"):
            book.v.clear(db, "batch", CLAIM, "RESOLVE_COMMIT", lambda *_: False)
    assert book.check()["author"] == 0
    with book.tx() as db:
        result = book.v.clear(db, "batch", CLAIM, "RESOLVE_COMMIT", approve)
    book.restart()
    with book.tx() as db:
        assert book.v.clear(db, "batch", CLAIM, "RESOLVE_COMMIT", approve) == result
        assert book.v.clear(db, "batch", CLAIM, "DISPUTE", approve) == dispute
        with pytest.raises(ValueError, match="already claimed"):
            book.v.clear(db, "other", CLAIM, "PREPARE", approve)
    assert book.v.clear_status(book.conn, "batch") == {
        "batch": "batch",
        "phase": "COMMITTED",
        "claim": asdict(CLAIM),
        "disputed": True,
    }
    assert book.check()["author"] == 103
    assert book.v.balance("author")["micro_knc"] == 102


def test_CLEAR_maturity_consent_rollback_and_abort(book):
    with book.tx() as db:
        for claim in (
            replace(CLAIM, matures_at=2),
            replace(CLAIM, asset="other:share"),
        ):
            with pytest.raises(ValueError):
                book.v.clear(db, "batch", claim, "PREPARE", lambda *_: True)
        with pytest.raises(ValueError, match="authority"):
            book.v.clear(db, "batch", CLAIM, "PREPARE", lambda *_: None)
    for action in ("PREPARE", "ABORT"):
        with pytest.raises(RuntimeError), book.tx() as db:
            book.v.clear(db, "batch", CLAIM, action, approve)
            raise RuntimeError("before local commit")
        book.restart()
        assert book.check()["hold:clear:batch"] == (0 if action == "PREPARE" else 103)
        with book.tx() as db:
            book.v.clear(db, "batch", CLAIM, action, approve)
    assert book.check()[SPEC_POOL] == GENESIS_ACCOUNTS[SPEC_POOL]
    with book.tx() as db:
        with pytest.raises(ValueError, match="transition"):
            book.v.clear(db, "batch", CLAIM, "COMMIT", approve)
        with pytest.raises(ValueError, match="already claimed"):
            book.v.clear(
                db, "other", replace(CLAIM, shares=104), "PREPARE", lambda *_: True
            )
        book.v.clear(db, "other", CLAIM, "PREPARE", approve)
        book.v.clear(db, "other", CLAIM, "COMMIT", approve)
    assert book.check()["author"] == 103


def test_CLEAR_two_operators_cannot_prepare_same_source(book):
    ready = Barrier(2)

    def reserve(batch):
        client = Book(book.path)
        try:
            ready.wait(timeout=5)
            with client.tx() as db:
                return client.v.clear(db, batch, CLAIM, "PREPARE", approve)["phase"]
        except ValueError as exc:
            assert "already claimed" in str(exc)
            return "REJECTED"
        finally:
            client.conn.close()

    with ThreadPoolExecutor(2) as threads:
        assert sorted(threads.map(reserve, ["batch", "other"])) == [
            "PREPARED",
            "REJECTED",
        ]
    book.restart()
    assert book.check()[SPEC_POOL] == GENESIS_ACCOUNTS[SPEC_POOL] - 103


@pytest.mark.parametrize("committed", [False, True], ids=["before", "after"])
def test_LIQ_T08_competing_writers_lost_reply_and_restart(book, committed):
    """Two authorized batches compete for one source slice on one D183 book."""
    ready, start, attempting = Event(), Event(), Event()

    def pay(client, batch):
        db = client.conn
        client.v.clear(db, batch, CLAIM, "PREPARE", approve)
        return client.v.clear(db, batch, CLAIM, "COMMIT", approve)

    def contender():
        client = Book(book.path)
        try:
            client.conn.set_trace_callback(
                lambda sql: attempting.set() if sql == "BEGIN IMMEDIATE" else None
            )
            ready.set()
            assert start.wait(5)
            with client.tx():
                return pay(client, "other")
        finally:
            client.conn.close()

    with ThreadPoolExecutor(1) as threads:
        other = threads.submit(contender)
        assert ready.wait(5)
        book.conn.execute("BEGIN IMMEDIATE")
        first = pay(book, "batch")
        start.set()
        assert attempting.wait(5)
        if committed:
            book.conn.commit()
        # Lose the connection before acknowledgement. SQLite rolls back any
        # open transaction. The other writer is already trying to acquire it.
        book.conn.close()
        if committed:
            with pytest.raises(ValueError, match="already claimed"):
                other.result(timeout=5)
            winner, loser, result = "batch", "other", first
        else:
            winner, loser, result = "other", "batch", other.result(timeout=5)

    book.restart()
    assert book.check()["author"] == 103
    assert book.v.clear_status(book.conn, loser) is None
    with book.tx() as db:
        assert pay(book, winner) == result
        with pytest.raises(ValueError, match="already claimed"):
            pay(book, loser)
        with pytest.raises(ValueError, match="different terms"):
            book.v.clear(db, winner, replace(CLAIM, shares=104), "COMMIT", approve)
    assert book.check()["author"] == 103
    assert book.conn.execute("SELECT count(*) FROM vouch_ops").fetchone()[0] == 2


def test_CLEAR_statement_failure_does_not_orphan_shares_inside_a_larger_transaction(
    book,
):
    with book.tx() as db:
        book.v.transfer(db, SPEC_POOL, "other", 4, "unrelated")
        db.execute("""CREATE TEMP TRIGGER reject_record BEFORE INSERT ON vouch_clear
                      BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic write failure"):
            book.v.clear(db, "batch", CLAIM, "PREPARE", approve)
    book.restart()
    assert book.v.clear_status(book.conn, "batch") is None
    balances = book.check()
    assert balances["other"] == 4
    assert balances["hold:clear:batch"] == 0
    with book.tx() as db:
        book.v.clear(db, "batch", CLAIM, "PREPARE", approve)
    assert book.v.clear_status(book.conn, "batch")["phase"] == "PREPARED"


@pytest.mark.parametrize(
    "action,expected",
    [("open_hold", "OPEN"), ("settle", "SETTLED"), ("cancel", "VOID")],
)
def test_vouch_hold_failure_preserves_prior_state_and_retry(book, action, expected):
    opening = action == "open_hold"
    if not opening:
        with book.tx() as db:
            book.v.open_hold(db, "a", SPEC_POOL, "seller", 7)

    def apply(db):
        if opening:
            return book.v.open_hold(db, "a", SPEC_POOL, "seller", 7)
        return getattr(book.v, action)(db, "a")

    def statuses():
        return dict(book.conn.execute("SELECT hold_id,status FROM vouch_holds"))

    with book.tx() as db:
        book.v.transfer(db, SPEC_POOL, "other", 4, "unrelated")
        statement = "INSERT" if opening else "UPDATE"
        db.execute(f"""CREATE TEMP TRIGGER reject_hold BEFORE {statement} ON vouch_holds
                       BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic write failure"):
            apply(db)
    book.restart()
    assert not book.conn.execute(
        "SELECT 1 FROM vouch_ops WHERE op_id=?", ("lock:a" if opening else "close:a",)
    ).fetchone()
    assert statuses() == ({} if opening else {"a": "OPEN"})
    balances = book.check()
    assert balances["other"] == 4
    assert balances["hold:a"] == (0 if opening else 7)
    assert balances["seller"] == 0
    with book.tx() as db:
        receipt = apply(db)
        assert apply(db) == receipt
    assert statuses() == {"a": expected}
    balances = book.check()
    assert balances["hold:a"] == (7 if opening else 0)
    assert balances["seller"] == (7 if action == "settle" else 0)


@pytest.mark.parametrize("action", ["transfer", "bounty"])
def test_vouch_second_posting_failure_rolls_back_only_this_event(book, action):
    def apply(db):
        if action == "transfer":
            return book.v.transfer(db, SPEC_POOL, "recipient", 7, "transfer")
        return book.v.bounty(db, "solver")

    with book.tx() as db:
        book.v.transfer(db, SPEC_POOL, "other", 4, "unrelated")
        book.time += 1
        db.execute("""CREATE TEMP TRIGGER reject_leg BEFORE INSERT ON vouch_postings
                      WHEN EXISTS (SELECT 1 FROM vouch_postings WHERE op_id=NEW.op_id)
                      BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="synthetic write failure"):
            apply(db)
    book.restart()
    assert [r[0] for r in book.conn.execute("SELECT op_id FROM vouch_ops")] == [
        "unrelated"
    ]
    assert book.conn.execute("SELECT stamp FROM vouch_clock").fetchone()[0] == 1
    assert book.check()["other"] == 4
    with book.tx() as db:
        receipt = apply(db)
        assert apply(db) == receipt
    balances = book.check()
    assert balances["recipient" if action == "transfer" else "acct:solver"] > 0


def test_vouch_requires_and_respects_outer_transaction(book):
    with pytest.raises(ValueError, match="VOUCH transaction"):
        book.v.open_hold(book.conn, "a", SPEC_POOL, "seller", 7)
    with pytest.raises(RuntimeError), book.tx() as db:
        book.v.open_hold(db, "a", SPEC_POOL, "seller", 7)
        raise RuntimeError("before outer commit")
    book.restart()
    assert not book.conn.execute("SELECT 1 FROM vouch_ops").fetchone()
    assert book.check()["hold:a"] == 0


def funded(book, tmp_path):
    with book.tx() as db:
        buyer = book.v.open_hold(db, "principal", SPEC_POOL, "seller", 6, 20)
        seller = book.v.open_hold(db, "lien", BUILTINS[0], "buyer", 2, 20)
    cover = Coverage(
        "principal",
        "lien",
        str(buyer["shares"]),
        str(seller["shares"]),
        str(Q * 99 // 100),
        6,
        20,
    )

    def verify(purchase, claim):
        # Test-only local funding observer. An external issuer would have
        # to authorize and fence these particular lots independently.
        if claim != cover or purchase.intent.amount != 8:
            return False
        active = dict(
            book.conn.execute(
                "SELECT hold_id,shares FROM vouch_holds WHERE status='OPEN' AND expected_end=20"
            )
        )
        return active == {"principal": buyer["shares"], "lien": seller["shares"]}

    def clock():
        snap = book.v.snapshot()
        return snap["timestamp"], int(snap["index_q64"])

    return Rig(tmp_path, 20, funding_clock=clock, verify_funding=verify), cover


@pytest.mark.parametrize("loss", ["lien", "horizon"])
def test_HOLD_backing_is_exclusive_and_lost_cover_stops_outbox(book, tmp_path, loss):
    rig, cover = funded(book, tmp_path)
    with pytest.raises(Refused, match="insufficient"):
        rig.b.reserve(
            rig.p,
            "one",
            rig.auth,
            1,
            review_at=120,
            coverage=replace(cover, seller_shares="2"),
        )
    rig.b.reserve(rig.p, "one", rig.auth, 1, review_at=120, coverage=cover)
    book.restart()
    rig.b = rig.broker()
    with pytest.raises(Refused, match="reused"):
        rig.b.reserve(stay("B"), "two", rig.auth, 1, review_at=120, coverage=cover)
    if loss == "lien":
        sign = rig.b.signer

        def withdraw_during_signing(payload):
            with book.tx() as db:
                book.v.cancel(db, "lien")
            return sign(payload)

        rig.b.signer = withdraw_during_signing
    else:
        book.time = 20
    with pytest.raises(Refused, match="funding"):
        rig.b.execute("A", rig.auth, 2)
    rig.b = rig.broker()
    assert rig.b.status("A", 20)["coverage"] == "COVERAGE_BREACH"
    assert rig.b.remaining == 12
    assert book.check()["hold:principal"] == 7
    assert book.check()["hold:lien"] == (0 if loss == "lien" else 3)
    with sqlite3.connect(rig.b.path) as journal:
        assert journal.execute("SELECT breached,stopped FROM purchases").fetchall() == [
            (1, 1)
        ]
        assert journal.execute("SELECT count(*) FROM signed_commands").fetchone() == (
            0,
        )


def test_HOLD_funded_execution_and_exact_d183_return(book, tmp_path):
    rig, cover = funded(book, tmp_path)
    book.time = 5
    rig.all(rig.start(coverage=cover))
    assert rig.broker().status("A", 5)["status"] == "SETTLED"
    with book.tx() as db:
        paid = book.v.settle(db, "principal")
        released = book.v.cancel(db, "lien")
    book.restart()
    with book.tx() as db:
        assert book.v.settle(db, "principal") == paid
        assert book.v.cancel(db, "lien") == released
    balances = book.check()
    assert balances["seller"] == 7
    assert balances[BUILTINS[0]] == GENESIS_ACCOUNTS[BUILTINS[0]]
    assert balances["hold:lien"] == balances["hold:principal"] == 0
    assert 7 * int(paid["index_q64"]) // Q == 6


def test_LIQ_T06_dispute_beyond_horizon_preserves_backing_and_endowment(book, tmp_path):
    rig, cover = funded(book, tmp_path)
    rig.start(coverage=cover)
    close = rig.close()
    rig.send(0, close)
    fence = rig.send(2, close)
    assert rig.b.receive("A", rig.signed_receipt(2, "EFFECT_FINAL", 2)) == "REVIEW"
    before = book.check()
    book.time = 3601
    index = 18446680900036646747  # D183 one-hour vector
    assert rig.b.check_horizon("A", book.time, index)["principal"] == 6
    book.restart()
    rig.b = rig.broker()
    rig.send(1, close, book.time)
    assert rig.b.receive("A", fence) == "REVIEW"
    state = rig.b.status("A", book.time)
    assert state["coverage"] == "COVERAGE_BREACH" and state["next_action"] == "REVIEW"
    assert state["exposure"] == 8 and state["remaining"] == 12
    with pytest.raises(Refused, match="prior commitment unresolved"):
        rig.replace(price=0)
    with book.tx() as db:
        for source in ("hold:principal", "hold:lien", ENDOWMENT):
            with pytest.raises(ValueError, match="reserved account|exempt endowment"):
                book.v.transfer(db, source, "other", 1, "divert")
    assert book.check() == before
    assert before["hold:principal"] == 7 and before["hold:lien"] == 3
    assert book.v.balance(ENDOWMENT)["micro_knc"] == 10**13 - 10**13 * index // Q


def test_HOLD_tariff_after_decay_preserves_integer_residue_and_replay(book):
    with book.tx() as db:
        locked = book.v.open_hold(db, "rights", SPEC_POOL, AUDIT_POOL, 100_003, 7201)
    book.time = 3601
    options = {"tariff": "rights", "recipients": ["alice", "bob", "alice"]}
    with book.tx() as db:
        paid = book.v.settle(db, "rights", **options)
    book.restart()
    with book.tx() as db:
        assert book.v.settle(db, "rights", **options) == paid
        with pytest.raises(ValueError, match="different terms"):
            book.v.settle(db, "rights", tariff="rights", recipients=["bob"])
    index = 18446680900036646747  # Independent one-hour D183 vector.
    payout = (100_003 * Q + index - 1) // index
    per_use, upstream = payout * 70 // 300, payout * 28 // 100
    balances = book.check()
    assert balances["alice"] == 2 * per_use and balances["bob"] == per_use
    assert balances[RIGHTS_POOL] == upstream
    assert balances[AUDIT_POOL] == payout - upstream - 3 * per_use
    assert balances[SPEC_POOL] == GENESIS_ACCOUNTS[SPEC_POOL] - payout
    assert paid["refund_shares"] == locked["shares"] - payout


def test_TRUST_scope_aliases_and_durable_evidence_replay(book, tmp_path):
    with book.tx() as db:
        lien = book.v.open_hold(db, "lien", BUILTINS[0], "desk", 10)
        book.v.clear(db, "batch", CLAIM, "PREPARE", approve)
        receipt = book.v.clear(db, "batch", CLAIM, "COMMIT", approve)
    # The observer supplies the label and operator mapping. Neither the
    # posting nor the bond decides the label on its own.
    live = Outcome(
        "desk",
        "domain/v1",
        receipt["op_id"],
        receipt["claim"]["source_slice"],
        lien["hold_id"],
        "a",
        "b",
        "EARNED",
    )
    other = replace(live, observer="other", target="c")
    before = book.check()
    path = tmp_path / "observer.json"
    path.write_text(json.dumps([asdict(r) for r in (live, other, live)]))
    book.restart()
    rows = [Outcome(**row) for row in json.loads(path.read_text())]
    scores, excluded = rank_outcomes("desk", "domain/v1", ["a"], rows)
    # Fixed point for one link with a dangling target, independently solved.
    assert scores == pytest.approx({"a": 1 / 1.85, "b": 0.85 / 1.85})
    assert not excluded
    assert rank_outcomes("other", "domain/v1", ["a"], rows)[0].keys() == {"a", "c"}
    assert rank_outcomes("desk", "domain/v2", ["a"], rows)[0] == {"a": 1}
    alias = replace(live, outcome="alias", source="alias-a", collateral="other")
    for change in (
        alias,
        replace(alias, origin="new", collateral="lien"),
        replace(live, sponsor="fund"),
    ):
        corrected, review = rank_outcomes("desk", "domain/v1", ["a"], [change, *rows])
        assert corrected == {"a": 1}
        assert set(review) == {live, change}
    assert book.check() == before


def test_TRUST_excludes_cycles_subsidy_and_pending_labels():
    rows = [
        Outcome(
            "desk",
            "scope",
            str(i),
            "o" + str(i),
            "lot" + str(i),
            source,
            target,
            "EARNED",
        )
        for i, (source, target) in enumerate(
            [("a", "b"), ("b", "c"), ("c", "a"), ("a", "a")]
        )
    ]
    rows.extend(
        [
            replace(rows[0], outcome="4", origin="o4", collateral="lot4", sponsor="s"),
            replace(
                rows[0], outcome="5", origin="o5", collateral="lot5", status="PENDING"
            ),
        ]
    )
    scores, review = rank_outcomes("desk", "scope", ["a"], reversed(rows))
    assert scores == {"a": 1}
    assert set(review) == set(rows)


def test_TRUST_sponsored_return_link_does_not_hide_a_cycle():
    rows = [
        Outcome("desk", "scope", "1", "event-1", "bond-1", "a", "b", "EARNED"),
        Outcome(
            "desk", "scope", "2", "event-2", "bond-2", "b", "a", "EARNED", "sponsor"
        ),
    ]
    scores, review = rank_outcomes("desk", "scope", ["a"], rows)
    assert scores == {"a": 1}
    assert set(review) == set(rows)
