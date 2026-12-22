"""Test-only orchestration for CLS-T17. The SDK owns all decisions and postings."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Barrier, Event, local
from unittest.mock import patch

from test_commerce import Rig, allowed, stay

from wwaa_core import commerce
from wwaa_core.commerce import OwnerJournal, Refused

TIMEOUT = 30


def rows(path, query):
    with closing(sqlite3.connect(path)) as db:
        return db.execute(query).fetchall()


class World(Rig):
    """Real SQLite owners with business-effect rows separate from protocol rows."""

    def __init__(self, path, *, single=False, budget=100, **options):
        super().__init__(path, budget, **options)
        self.single = single
        self.p = self.offer("A", 8)
        self.clients = {op: self.broker() for op in ("B", "C")}

    def offer(self, op, amount):
        p = stay(op, amount)
        if self.single:
            p = replace(p, owners=tuple(replace(o, issuer="order") for o in p.owners))
        return p

    def owner(self, i, *, p=None, signer=None, writer=None, before_commit=None):
        ref = (p or self.p).owners[i]
        path = self.path / (ref.role + ".db")

        def effect(db, purchase, kind, refund):
            # Deliberately no uniqueness constraint here. An extra invocation
            # of the real transactional callback must be visible to the oracle.
            db.execute("CREATE TABLE IF NOT EXISTS business(op, action, units)")
            value = purchase.intent.amount if kind == "EXECUTE" else -refund
            db.execute("INSERT INTO business VALUES(?,?,?)", (purchase.op, kind, value))
            if before_commit:
                before_commit()

        return OwnerJournal(
            path,
            ref,
            signer or self.sign(ref.issuer),
            self.verify,
            writer or (lambda o: o.epoch == self.current),
            effect,
        )

    def payments(self):
        path = self.path / "PAYMENT.db"
        if not rows(path, "SELECT 1 FROM sqlite_master WHERE name='business'"):
            return []
        return rows(path, "SELECT op,action,units FROM business ORDER BY rowid")

    def wait_payment(self):
        capture = self.start()
        void = self.close()
        for i in (0, 1):
            self.send(i, void)
            assert self.b.remaining == self.auth.budget - 8
        return capture, void

    def claim(self, op, price, **kwargs):
        return self.clients[op].reserve(
            self.offer(op, price),
            "need",
            self.auth,
            10,
            review_at=120,
            predecessor="A",
            generation=1,
            remaining_need=allowed,
            **kwargs,
        )

    def attempt(self, op, price):
        try:
            return self.claim(op, price)
        except Refused:
            return "REFUSED"

    def contend(self, price):
        barrier = Barrier(2, timeout=TIMEOUT)

        def claim(op):
            barrier.wait()
            return self.attempt(op, price)

        with ThreadPoolExecutor(max_workers=2) as workers:
            claims = {op: workers.submit(claim, op) for op in "BC"}
            return {op: f.result(timeout=TIMEOUT) for op, f in claims.items()}

    def dispatch(self, op):
        return self.clients[op].execute(op, self.auth, 11, remaining_need=allowed)


def projection(db):
    """Read the business invariants directly. No use of broker eligibility helpers."""
    return {
        "operations": [
            tuple(r)
            for r in db.execute(
                "SELECT op,generation,spent,state FROM purchases ORDER BY generation"
            )
        ],
        "adjustments": [
            tuple(r) for r in db.execute("SELECT op,returned,charged FROM adjustments")
        ],
        "evidence": [
            (receipt["role"], receipt["disposition"])
            for (wire,) in db.execute("SELECT package FROM observations WHERE op='A'")
            for receipt in [json.loads(wire)["receipt"]]
        ],
        "outbox": [
            tuple(r)
            for r in db.execute("SELECT op,sent FROM dispatch WHERE id=op ORDER BY op")
        ],
        "signed": [
            r[0]
            for r in db.execute(
                "SELECT id FROM signed_commands JOIN dispatch USING(id) WHERE id=op ORDER BY id"
            )
        ],
    }


def snapshot(world):
    with closing(sqlite3.connect(world.b.path)) as db:
        db.execute("BEGIN")
        return projection(db)


def oracle(facts, *, payment=None, winner=None, price=7, sent=False, retained=0):
    """Independent expected prefix for A and its one possible successor."""
    service = [("ORDER", "FENCED_UNUSED"), ("INVENTORY", "FENCED_UNUSED")]
    if payment in ("charge", "refund"):
        service.append(("PAYMENT", "EFFECT_FINAL"))
    if payment == "refund":
        service.append(("PAYMENT", "EFFECT_REVERSED"))
    if payment == "void":
        service.append(("PAYMENT", "FENCED_UNUSED"))
    assert sorted(facts["evidence"]) == sorted(service)
    released = payment in ("refund", "void")
    assert not winner or released
    assert not sent or winner
    assert facts["adjustments"] == ([("A", 8 - retained, retained)] if released else [])
    expected = [
        ("A", 1, retained if released else 8, "RELEASED" if released else "CLOSING")
    ]
    if winner:
        expected.append((winner, 2, price, "UNKNOWN" if sent else "RESERVED"))
    assert facts["operations"] == expected
    assert facts["outbox"] == [("A", 1)] + ([(winner, int(sent))] if winner else [])
    assert facts["signed"] == ["A"] + ([winner] if sent else [])


class Interleaving:
    """Observe actual SQLite serialization, with all waits outside transactions.

    X and V enter payment execution and void. B and C have both reached
    reserve() before R, the first decisive payment evidence, can commit.
    The wrapper neither supplies nor modifies any result of an SDK method.
    """

    def __init__(self, first, order):
        self.first = first
        self.order = order
        self.label = local()
        self.started = Barrier(4, timeout=TIMEOUT)
        self.payment_done = Barrier(2, timeout=TIMEOUT)
        self.ready = Barrier(3, timeout=TIMEOUT)
        self.done = {name: Event() for name in "XVRBC"}
        self.trace = []
        self.pay_order = []
        self.real = commerce.transaction

    def call(self, name, fn, *args):
        self.label.name = name
        try:
            return fn(*args)
        finally:
            self.label.name = None

    @contextmanager
    def transaction(self, path, writable=True):
        name = getattr(self.label, "name", None)
        if not name or not writable:
            with self.real(path, writable) as db:
                yield db
            return
        if name != "R":
            self.started.wait()
        if name in "XV":
            if self.first and self.first != name:
                assert self.done[self.first].wait(TIMEOUT)
        else:
            self.ready.wait()
            if self.order and (index := self.order.index(name)):
                assert self.done[self.order[index - 1]].wait(TIMEOUT)
        try:
            with self.real(path) as db:
                if name in "XV":
                    self.pay_order.append(name)
                    yield db
                else:
                    # BEGIN IMMEDIATE has returned, so this is actual writer
                    # order and the snapshot belongs to this transaction.
                    entry = {"worker": name, "before": projection(db)}
                    self.trace.append(entry)
                    try:
                        yield db
                    except Refused:
                        entry["result"] = "REFUSED"
                        raise
                    else:
                        entry["result"] = "COMMIT"
                        entry["after"] = projection(db)
        finally:
            self.done[name].set()


def run_race(world, price, *, first=None, order=None, launch="BCXV", diagnostics=None):
    """Run four independent workers. Never synthesize a winning claim or receipt."""
    capture, void = world.wait_payment()
    oracle(snapshot(world), price=price)
    gate = Interleaving(first, order)
    if diagnostics is not None:
        diagnostics.update(payment=gate.pay_order, transactions=gate.trace)
    owners = {tag: world.owner(2) for tag in "XV"}

    def payment(tag, command):
        item = gate.call(tag, owners[tag].process, world.p, command, 5)
        gate.payment_done.wait()
        if gate.pay_order[0] != tag:
            return item
        if tag == "X":
            assert world.b.receive("A", item) == "CLOSING"
            oracle(snapshot(world), price=price, payment="charge")
            remedy = world.close(refund=8)
            assert world.payments() == [("A", "EXECUTE", 8)]
            final = owners[tag].process(world.p, remedy, 7)
            oracle(snapshot(world), price=price, payment="charge")
        else:
            final = item
        assert gate.call("R", world.b.receive, "A", final) == "RELEASED"
        return item

    with (
        patch.object(commerce, "transaction", gate.transaction),
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        workers = {}
        for tag in launch:
            workers[tag] = (
                pool.submit(gate.call, tag, world.attempt, tag, price)
                if tag in "BC"
                else pool.submit(payment, tag, capture if tag == "X" else void)
            )
        results = {k: task.result(timeout=TIMEOUT * 2) for k, task in workers.items()}

    assert results["X"]["receipt"] == results["V"]["receipt"]
    actual = "".join(x["worker"] for x in gate.trace)
    assert sorted(actual) == ["B", "C", "R"]
    assert order is None or actual == order
    assert sorted(gate.pay_order) == ["V", "X"]
    assert first is None or gate.pay_order[0] == first
    captured = gate.pay_order[0] == "X"
    outcome = "refund" if captured else "void"
    prior = "charge" if captured else None
    winner = None
    for event in gate.trace:
        tag = event["worker"]
        oracle(event["before"], price=price, payment=prior, winner=winner)
        if tag == "R":
            prior = outcome
        elif prior != outcome or winner:
            assert results[tag] == event["result"] == "REFUSED"
            continue
        else:
            assert results[tag] == "RESERVED"
            winner = tag
        assert event["result"] == "COMMIT"
        oracle(event["after"], price=price, payment=prior, winner=winner)
    retry = {}
    if winner is None:
        assert actual.endswith("R")
        retry = world.contend(price)
        assert sorted(retry.values()) == ["REFUSED", "RESERVED"]
        winner = next(k for k, v in retry.items() if v == "RESERVED")
    assert world.payments() == (
        [("A", "EXECUTE", 8), ("A", "REVERSE", -8)] if captured else []
    )
    oracle(snapshot(world), price=price, payment=outcome, winner=winner)
    world.dispatch(winner)
    durable = snapshot(world)
    oracle(durable, price=price, payment=outcome, winner=winner, sent=True)
    assert world.b.remaining == world.auth.budget - price
    return {
        "payment": "".join(gate.pay_order),
        "transactions": actual,
        "claims": {op: results[op] for op in "BC"},
        "retry_claims": retry,
        "journal": {
            key: durable[key]
            for key in ("operations", "adjustments", "outbox", "signed")
        },
        "winner": winner,
        "retry": actual.endswith("R"),
        "price": price,
        "single": world.single,
        "observed": [
            {
                "worker": x["worker"],
                "purchase": x["before"]["operations"][0][3],
                "generation": len(x["before"]["operations"]),
                "result": x["result"],
            }
            for x in gate.trace
        ],
    }
