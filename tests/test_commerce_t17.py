"""CLS-T17: payment finality, successor admission and delivery as one history."""

import json
import os
import random
import shutil
import sqlite3
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from itertools import permutations
from pathlib import Path
from threading import Event
from unittest.mock import patch

import pytest
from commerce_schedule import TIMEOUT, World, oracle, rows, run_race, snapshot
from test_commerce import allowed

from wwaa_core import commerce
from wwaa_core.commerce import REQUEST, Owner, OwnerJournal, Refused, request, signed


def one_winner(world, price, payment, retained=0):
    result = world.contend(price)
    assert sorted(result.values()) == ["REFUSED", "RESERVED"]
    winner = next(k for k, v in result.items() if v == "RESERVED")
    oracle(
        snapshot(world), payment=payment, winner=winner, price=price, retained=retained
    )
    command = world.dispatch(winner)
    oracle(
        snapshot(world),
        payment=payment,
        winner=winner,
        price=price,
        retained=retained,
        sent=True,
    )
    assert world.b.remaining == world.auth.budget - retained - price
    return winner, command


@pytest.mark.parametrize("single", [True, False])
@pytest.mark.parametrize("price", [0, 7])
def test_CLS_T17_A_void_withheld_until_both_claims_fail(tmp_path, single, price):
    w = World(tmp_path, single=single)
    delayed, close = w.wait_payment()
    fence = w.owner(2).process(w.p, close, 5)
    assert fence["receipt"]["disposition"] == "FENCED_UNUSED"
    assert w.contend(price) == {"B": "REFUSED", "C": "REFUSED"}
    oracle(snapshot(w))
    assert w.broker().receive("A", fence) == "RELEASED"
    oracle(snapshot(w), payment="void")
    winner, command = one_winner(w, price, "void")
    replacement = w.offer(winner, price)
    for i in range(3):
        record = w.owner(i, p=replacement).process(replacement, command, 12)
        w.b.receive(winner, record)
    assert w.b.status(winner, 13)["status"] == "SETTLED"
    assert w.send(2, delayed, 14) == fence
    assert w.payments() == [(winner, "EXECUTE", price)]
    assert w.b.remaining == 100 - price


@pytest.mark.parametrize("single", [True, False])
@pytest.mark.parametrize("price", [0, 7])
def test_CLS_T17_B_capture_pending_remedy_and_final_refund(tmp_path, single, price):
    w = World(tmp_path, single=single)
    original, close = w.wait_payment()
    charge = w.send(2, original)
    assert w.send(2, close) == charge
    assert w.contend(price) == {"B": "REFUSED", "C": "REFUSED"}
    oracle(snapshot(w), payment="charge")
    remedy = w.close(refund=8)
    assert w.b.status("A", 6)["missing"] == ["A-PAYMENT"]
    assert w.contend(0) == {"B": "REFUSED", "C": "REFUSED"}
    refund = w.owner(2).process(w.p, remedy, 7)
    assert w.contend(price) == {"B": "REFUSED", "C": "REFUSED"}
    oracle(snapshot(w), payment="charge")
    assert w.b.receive("A", refund) == "RELEASED"
    assert w.payments() == [("A", "EXECUTE", 8), ("A", "REVERSE", -8)]
    one_winner(w, price, "refund")


@pytest.mark.parametrize("void_first", [False, True])
def test_CLS_T17_D_alias_duplicate_and_old_charge(tmp_path, void_first):
    w = World(tmp_path)
    send, close = w.wait_payment()
    owner = w.owner(2)
    proxy = w.owner(2)
    alias = signed(request(w.p, "EXECUTE", "alias"), REQUEST, w.sign("guest"))
    old = owner.process(w.p, close if void_first else send, 5)
    assert proxy.process(w.p, alias, 6) == old
    w.b.receive("A", old)
    if not void_first:
        final = w.send(2, w.close(refund=8), 7)
        assert final["receipt"]["disposition"] == "EFFECT_REVERSED"
    else:
        final = old
    for record in (
        old,
        final,
        proxy.process(w.p, alias, 8),
        owner.process(w.p, send, 9),
    ):
        assert w.broker().receive("A", record) == "RELEASED"
        oracle(snapshot(w), payment="void" if void_first else "refund")
    assert proxy.status(w.p, 9) == final
    assert w.payments() == (
        [] if void_first else [("A", "EXECUTE", 8), ("A", "REVERSE", -8)]
    )
    assert rows(owner.path, "SELECT count(*) FROM commerce_slots") == [(1,)]


def hold_after_read(world, update):
    """Pause a caller after observing eligibility and let an independent writer commit."""
    read, changed = Event(), Event()

    def stale_claim():
        assert world.clients["B"].status("A", 7)["status"] == "RELEASED"
        read.set()
        assert changed.wait(TIMEOUT)
        return world.attempt("B", 7)

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(stale_claim)
        assert read.wait(TIMEOUT)
        try:
            update()
        finally:
            changed.set()
        assert task.result(timeout=TIMEOUT) == "REFUSED"


def test_CLS_T17_C_stale_eligibility_after_competing_generation(tmp_path):
    w = World(tmp_path)
    _, close = w.wait_payment()
    w.send(2, close)
    hold_after_read(w, lambda: w.claim("C", 7))
    oracle(snapshot(w), payment="void", winner="C")


@pytest.mark.parametrize(
    "phase", ["before", "reserved", "outbox", "dispatched", "later"]
)
def test_CLS_T17_E_authenticated_conflict_is_scoped_and_sticky(
    tmp_path, phase, monkeypatch
):
    w = World(tmp_path)
    _, close = w.wait_payment()
    fence = w.send(2, close)
    contrary = w.signed_receipt(2, "EFFECT_FINAL", 1)

    def conflict():
        assert w.broker().receive("A", contrary) == "REVIEW"

    if phase == "before":
        hold_after_read(w, conflict)
    else:
        w.claim("B", 7)
        if phase == "outbox":
            broker = w.clients["B"]
            send = broker._command

            def intervene(*args, **kwargs):
                conflict()
                return send(*args, **kwargs)

            monkeypatch.setattr(broker, "_command", intervene)
            with pytest.raises(Refused):
                w.dispatch("B")
        else:
            if phase == "dispatched":
                w.dispatch("B")
            if phase == "later":
                offer = w.offer("B", 7)
                cancel = w.b.close("B", "stop-B", allowed)
                history = []
                for i in range(3):
                    proof = w.owner(i, p=offer).process(offer, cancel, 12)
                    history.append(proof)
                    w.b.receive("B", proof)
                w.b.reserve(
                    w.offer("C", 7),
                    "need",
                    w.auth,
                    13,
                    review_at=120,
                    predecessor="B",
                    generation=2,
                    remaining_need=allowed,
                )
            conflict()
        current = "C" if phase == "later" else "B"
        with pytest.raises(Refused):
            w.broker().execute(
                current,
                w.auth,
                14,
                retry=phase in ("outbox", "dispatched"),
                remaining_need=allowed,
            )
        assert w.b.status(current, 14)["status"] == "REVIEW"
        if phase == "later":
            for proof in history:
                assert w.broker().receive("B", proof) == "REVIEW"
            assert w.b.status("B", 14)["exposure"] == 0
    for packet in (fence, contrary):
        assert w.broker().receive("A", packet) == "REVIEW"
        assert w.b.remaining == (92 if phase == "before" else 85)
    stored = [
        json.loads(row[0])
        for row in rows(
            w.b.path, "SELECT package FROM observations WHERE slot='A-PAYMENT'"
        )
    ]
    assert len(stored) == 2 and fence in stored and contrary in stored
    assert snapshot(w)["signed"] == (["A", "B"] if phase == "dispatched" else ["A"])
    assert not w.payments()
    # Unrelated choices continue when the budget supports them.
    other = w.offer("D", 1)
    other = replace(other, intent=replace(other.intent, provider="hotel-C"))
    assert w.b.reserve(other, "second-need", w.auth, 15, review_at=120) == "RESERVED"
    assert w.b.execute("D", w.auth, 16)["command_id"] == "D"


@pytest.mark.parametrize("budget", [10, 100])
@pytest.mark.parametrize("net,retained", [(True, 2), (False, 8)])
def test_CLS_T17_F_partial_reversal_and_live_residual(tmp_path, budget, net, retained):
    w = World(tmp_path, budget=budget, restore_refunds=net)
    command = w.start()
    w.send(0, command)
    w.send(1, w.close())
    charge = w.send(2, command)
    remedy = w.close(refund=6)
    refund = w.send(2, remedy)
    assert w.payments() == [("A", "EXECUTE", 8), ("A", "REVERSE", -6)]
    assert w.contend(0) == {"B": "REFUSED", "C": "REFUSED"}
    assert w.b.remaining == budget - 8  # the stay is still active
    w.send(0, remedy)
    for item in (charge, refund, charge):
        assert w.broker().receive("A", item) == "RELEASED"
        assert w.b.remaining == budget - retained
        assert snapshot(w)["adjustments"] == [("A", 8 - retained, retained)]
    outcomes = w.contend(7)
    if budget == 10 and not net:
        assert outcomes == {"B": "REFUSED", "C": "REFUSED"}
        assert w.b.remaining == 2
    else:
        assert sorted(outcomes.values()) == ["REFUSED", "RESERVED"]
        assert w.b.remaining == budget - retained - 7
    assert w.payments() == [("A", "EXECUTE", 8), ("A", "REVERSE", -6)]


def test_CLS_T17_G_offline_grant_and_writer_transfer(tmp_path):
    w = World(tmp_path)
    child = Owner("child", "OTHER", "offline-allotment", parent="A-PAYMENT")
    w.p = replace(w.p, owners=w.p.owners + (child,))
    delayed, close = w.wait_payment()
    old = w.owner(3)
    copy = tmp_path / "offline-copy.db"
    shutil.copyfile(old.path, copy)
    w.send(2, close)
    assert w.b.status("A", 7)["missing"] == [child.key]
    assert w.contend(0) == {"B": "REFUSED", "C": "REFUSED"}
    key = bytes(range(32))
    stale = w.b.export(key)
    w.send(3, close)
    assert old.process(w.p, delayed, 8)["receipt"]["disposition"] == "FENCED_UNUSED"
    restored = OwnerJournal(
        copy, child, w.sign(child.issuer), w.verify, lambda o: False
    )
    with pytest.raises(Refused):
        restored.process(w.p, delayed, 9)
    # A lease handoff is a trusted authority input, never inferred from the snapshot.
    current = w.b.export(key)
    w.writer = False
    with pytest.raises(Refused):
        w.claim("C", 7)
    importer = commerce.ClosureBroker(
        w.b.path, w.auth, w.sign("guest"), w.verify, allowed
    )
    with pytest.raises(Refused):
        importer.resume(stale, key)
    with pytest.raises(Refused):
        w.replace(importer)
    importer.resume(current, key)
    assert w.replace(importer) == "RESERVED"
    assert importer.remaining == 93
    with pytest.raises(Refused):
        w.dispatch("B")


class InterruptedCommit(RuntimeError):
    """Test-only loss of a writer or its reply at the commit boundary."""


@contextmanager
def interrupt(path, after, ordinal=1):
    real = commerce.transaction
    count = 0

    @contextmanager
    def transaction(target, writable=True):
        nonlocal count
        match = target == path and writable
        if match:
            count += 1
        hit = match and count == ordinal
        with real(target, writable) as db:
            yield db
            if hit and not after:
                raise InterruptedCommit
        if hit:
            raise InterruptedCommit

    with (
        patch.object(commerce, "transaction", transaction),
        pytest.raises(InterruptedCommit),
    ):
        yield


@pytest.mark.parametrize("after", [False, True], ids=["rollback", "lost-ack"])
@pytest.mark.parametrize(
    "point", ["capture", "void", "refund", "receive", "reserve", "lease", "sign"]
)
def test_CLS_T17_H_reopen_on_both_sides_of_commit(tmp_path, point, after):
    w = World(tmp_path)
    capture, close = w.wait_payment()
    owner = w.owner(2)
    if point in {"capture", "void", "refund"}:
        if point == "refund":
            w.send(2, capture)
            cmd = w.close(refund=8)
        else:
            cmd = capture if point == "capture" else close
        with interrupt(owner.path, after):
            owner.process(w.p, cmd, 6)
        committed = {
            "capture": "EFFECT_FINAL",
            "void": "FENCED_UNUSED",
            "refund": "EFFECT_REVERSED",
        }[point]
        prior = "EFFECT_FINAL" if point == "refund" else "PENDING"
        assert w.owner(2).status(w.p, 7)["receipt"]["disposition"] == (
            committed if after else prior
        )
        payments = [] if point == "void" else [("A", "EXECUTE", 8)]
        if point == "refund":
            payments.append(("A", "REVERSE", -8))
        assert w.payments() == (payments if after else payments[:-1])
        assert w.contend(0) == {"B": "REFUSED", "C": "REFUSED"}
        replay = w.send(2, cmd, 8)
        assert w.owner(2).process(w.p, cmd, 9) == replay
        assert w.payments() == payments
        outcome = {"capture": "charge", "void": "void", "refund": "refund"}[point]
        oracle(snapshot(w), payment=outcome)
        return

    fence = owner.process(w.p, close, 5)
    if point == "receive":
        with interrupt(w.b.path, after):
            w.b.receive("A", fence)
        oracle(snapshot(w), payment="void" if after else None)
    assert w.broker().receive("A", fence) == "RELEASED"
    oracle(snapshot(w), payment="void")
    if point == "reserve":
        with interrupt(w.b.path, after):
            w.claim("B", 7)
        oracle(snapshot(w), payment="void", winner="B" if after else None)
    w.clients["B"] = w.broker()
    assert w.claim("B", 7) == "RESERVED"
    oracle(snapshot(w), payment="void", winner="B")
    if point in {"lease", "sign"}:
        with interrupt(w.b.path, after, 2 if point == "sign" else 1):
            w.dispatch("B")
        sent = point == "sign" or after
        facts = snapshot(w)
        assert facts["outbox"] == [("A", 1), ("B", int(sent))]
        assert facts["signed"] == (["A", "B"] if point == "sign" and after else ["A"])
        saved = rows(w.b.path, "SELECT envelope FROM signed_commands WHERE id='B'")
        envelope = w.broker().execute(
            "B", w.auth, 12, remaining_need=allowed, retry=sent
        )
        assert not saved or json.loads(saved[0][0]) == envelope
        assert (
            w.broker().execute("B", w.auth, 13, remaining_need=allowed, retry=True)
            == envelope
        )
        oracle(snapshot(w), payment="void", winner="B", sent=True)
        # Lose the delivery acknowledgement after a real charge, then retry.
        offer = w.offer("B", 7)
        receipt = w.owner(2, p=offer).process(offer, envelope, 14)
        assert w.owner(2, p=offer).process(offer, envelope, 15) == receipt
        assert w.payments() == [("B", "EXECUTE", 7)]
        assert w.b.remaining == 93


@pytest.mark.parametrize("table", ["adjustments", "dispatch"])
def test_CLS_T17_H_mid_transaction_abort_is_atomic(tmp_path, table):
    w = World(tmp_path)
    _, close = w.wait_payment()
    fence = w.owner(2).process(w.p, close, 5)
    if table == "dispatch":
        w.b.receive("A", fence)
    before = snapshot(w)
    with commerce.transaction(w.b.path) as db:
        db.execute(
            f"CREATE TRIGGER stop BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'interrupted'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="interrupted"):
        if table == "dispatch":
            w.claim("B", 7)
        else:
            w.b.receive("A", fence)
    assert snapshot(w) == before
    with commerce.transaction(w.b.path) as db:
        db.execute("DROP TRIGGER stop")
    assert w.broker().receive("A", fence) == "RELEASED"
    assert w.claim("C", 7) == "RESERVED"
    oracle(snapshot(w), payment="void", winner="C")


def test_CLS_T17_I_silence_after_deadlines_never_releases(tmp_path):
    w = World(tmp_path)
    delayed, close = w.wait_payment()
    for now in (121, 181, 241):
        status = w.broker().status("A", now)
        assert status["missing"] == ["A-PAYMENT"] and status["overdue"]
        assert (
            status["review_channel"] == "principal"
            and status["next_action"] == "REVIEW"
        )
        assert status["next_check_at"] == now + 60
        assert status["remaining"] == 92 and status["exposure"] == 8
        oracle(snapshot(w))

    def reserve(op, price, now):
        fresh = replace(w.offer(op, price), accept_until=500, retry_until=480)
        return w.broker().reserve(
            fresh,
            "need",
            w.auth,
            now,
            review_at=550,
            predecessor="A",
            generation=1,
            remaining_need=allowed,
        )

    for op, price in [("B", 7), ("C", 0)]:
        with pytest.raises(Refused):
            reserve(op, price, 245)
    fence = w.send(2, close, 250)
    assert w.send(2, delayed, 251) == fence
    assert reserve("B", 7, 255) == "RESERVED"
    w.broker().execute("B", w.auth, 256, remaining_need=allowed)
    oracle(snapshot(w), payment="void", winner="B", sent=True)
    assert not w.payments() and w.b.remaining == 93


def test_CLS_T17_current_authority_must_remain_verifiable(tmp_path):
    w = World(tmp_path)
    _, close = w.wait_payment()
    w.send(2, close)
    w.claim("B", 7)
    with pytest.raises(Refused):
        w.broker().execute("B", w.auth, 11, remaining_need=lambda *_: False)
    w.clients["B"].verify = lambda *_: False
    with pytest.raises(Refused):
        w.dispatch("B")
    oracle(snapshot(w), payment="void", winner="B")


def test_CLS_T17_oracle_rejects_invalid_shadow_histories(tmp_path):
    """Negative controls change only copied observations, never SDK behavior."""
    w = World(tmp_path)
    _, close = w.wait_payment()
    w.send(2, close)
    w.claim("B", 7)
    prefix = snapshot(w)
    oracle(prefix, payment="void", winner="B")
    for corrupt in (
        lambda s: s["evidence"].remove(("PAYMENT", "FENCED_UNUSED")),
        lambda s: s["adjustments"].append(("A", 8, 0)),
        lambda s: s["operations"].append(("C", 2, 7, "RESERVED")),
        lambda s: s["operations"].__setitem__(0, ("A", 1, 8, "RELEASED")),
        lambda s: s["operations"].__setitem__(1, ("B", 1, 7, "RESERVED")),
        lambda s: s["signed"].append("C"),
        lambda s: s["outbox"].pop(),
    ):
        shadow = deepcopy(prefix)
        corrupt(shadow)
        with pytest.raises(AssertionError):
            oracle(shadow, payment="void", winner="B")


@pytest.mark.parametrize("single", [True, False], ids=["single", "separate"])
@pytest.mark.parametrize("price", [0, 7], ids=["free", "paid"])
@pytest.mark.parametrize("first", ["V", "X"], ids=["void", "capture"])
@pytest.mark.parametrize("order", ["".join(p) for p in permutations("RBC")])
def test_CLS_T17_concurrent_payment_finality_and_successor_admission(
    tmp_path, single, price, first, order
):
    """T17-C. Force every ordering of first release evidence and the two claims."""
    run_race(World(tmp_path, single=single), price, first=first, order=order)


def test_CLS_T17_combined_stress(tmp_path):
    """Vary startup order. Let SQLite choose both orders independently of the oracle."""
    runs = int(os.getenv("WWAA_CLS_T17_RUNS", "100"))
    seed = int(os.getenv("WWAA_CLS_T17_SEED", "561017"))
    assert runs >= 100
    rng = random.Random(seed)
    report = {"seed": seed, "runs": runs, "schedules": []}
    output = os.getenv("WWAA_CLS_T17_REPORT")
    start = time.monotonic()
    try:
        for index in range(runs):
            launch = "".join(rng.sample("BCXV", 4))
            single, price = rng.choice([True, False]), rng.choice([0, 7])
            case = {"index": index, "launch": launch, "single": single, "price": price}
            details = {}
            tick = time.monotonic()
            with tempfile.TemporaryDirectory(dir=tmp_path) as directory:
                try:
                    result = run_race(
                        World(Path(directory), single=single),
                        price,
                        launch=launch,
                        diagnostics=details,
                    )
                except Exception as error:
                    report["failed"] = dict(case, trace=details)
                    error.add_note(f"seed={seed}, case={case}, trace={details}")
                    raise
            report["schedules"].append(
                dict(case, **result, seconds=round(time.monotonic() - tick, 4))
            )
    finally:
        data = report["schedules"]
        report["seconds"] = round(time.monotonic() - start, 3)
        report["distribution"] = {
            key: dict(Counter(str(row[key]) for row in data))
            for key in ("payment", "transactions", "winner", "retry", "price", "single")
        }
        print(
            "CLS-T17",
            json.dumps(
                {key: value for key, value in report.items() if key != "schedules"}
            ),
        )
        if output:
            Path(output).write_text(json.dumps(report, indent=2) + "\n")
