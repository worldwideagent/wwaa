"""Refusals by the seller, disputes, and the way back out of a review."""

import sqlite3

import pytest
from test_commerce import Rig, allowed, stay

from wwaa_core.commerce import (
    RECEIPT,
    Coverage,
    Owner,
    Q64,
    Refused,
    signed,
    statement,
)

ORDER, INVENTORY, PAYMENT = range(3)


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path)


def say(r, index, state, version=1, *, p=None, now=6, **details):
    """A statement signed by the real owner key, outside its journal."""
    p = p or r.p
    owner = p.owners[index]
    packet = statement(p, owner, state, version, now, **details)
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign(owner.issuer))
    return packet


def record_id(r, op, slot, state):
    return next(
        item["record_id"]
        for item in r.b.records(op)
        if item["slot"] == slot and item["receipt"]["disposition"] == state
    )


def buy_both(r):
    """A was closed, B replaced it and is settled."""
    r.start()
    r.all(r.close())
    r.replace()
    command = r.b.execute("B", r.auth, 8, remaining_need=allowed)
    r.p = stay("B", 7)
    for i in range(3):
        r.b.receive("B", r.owner(i).process(r.p, command, 9))
    r.p = stay()


def test_an_honest_refusal_by_every_owner_frees_the_budget(r):
    order = r.start()
    states = []
    for i in range(3):
        refusal = r.owner(i).refuse(r.p, order, 3, "SOLD_OUT")
        assert refusal["receipt"]["disposition"] == "FENCED_UNUSED"
        assert refusal["receipt"]["reason"] == "SOLD_OUT"
        assert "close_request_id" not in refusal["receipt"]
        states.append(r.b.receive("A", refusal))
    assert states == ["CLOSING", "CLOSING", "RELEASED"]
    assert r.b.remaining == 10
    assert r.owner(0).process(r.p, order, 4)["receipt"] == r.owner(0).status(r.p, 5)[
        "receipt"
    ]
    assert r.replace() == "RESERVED"


def test_the_order_refusal_published_on_folio_741_is_accepted(r):
    """No close request, epoch 0, version 1, REJECTED_BEFORE_ACCEPTANCE."""
    zero = [Owner(o.issuer, o.role, o.key, epoch=0) for o in r.p.owners]
    r.p = type(r.p)(
        r.p.principal,
        r.p.intent,
        r.p.quote_digest,
        tuple(zero),
        r.p.accept_until,
        r.p.retry_until,
    )
    r.current = 0
    order = r.start()
    packet = r.owner(ORDER).refuse(r.p, order, 3)
    body = packet["receipt"]
    assert (body["role"], body["disposition"], body["reason"]) == (
        "ORDER",
        "FENCED_UNUSED",
        "REJECTED_BEFORE_ACCEPTANCE",
    )
    assert (body["owner_epoch"], body["fence_version"]) == ("0", "1")
    assert body["effect_refs"] == [] and "close_request_id" not in body
    assert r.b.receive("A", packet) == "CLOSING"
    assert r.b.remaining == 2


def test_one_refusal_keeps_the_money_until_every_owner_is_closed(r):
    order = r.start()
    r.b.receive("A", r.owner(ORDER).refuse(r.p, order, 3))
    charge = r.owner(PAYMENT).process(r.p, order, 3)
    assert r.b.receive("A", charge) == "CLOSING"
    assert r.b.remaining == 2
    with pytest.raises(Refused):
        r.replace(price=0)


def test_a_refusal_never_replaces_an_effect_or_hides_handed_off_work(r):
    order = r.start()
    done = r.owner(ORDER).process(r.p, order, 3)
    assert r.owner(ORDER).refuse(r.p, order, 4) == done
    r.owner(INVENTORY).register_child(r.p, "cleaning-crew")
    waiting = r.owner(INVENTORY).refuse(r.p, order, 4)
    assert waiting["receipt"]["disposition"] == "PENDING"
    assert waiting["receipt"]["child_refs"] == ["cleaning-crew"]
    assert r.owner(INVENTORY).status(r.p, 4)["receipt"]["disposition"] == "PENDING"


def test_a_refusal_needs_the_order_and_a_current_lease(r):
    order = r.start()
    with pytest.raises(Refused, match="only an order"):
        r.owner(ORDER).refuse(r.p, r.close(), 3)
    r.current = 2
    with pytest.raises(Refused):
        r.owner(ORDER).refuse(r.p, order, 3)
    r.current = 1
    assert r.owner(ORDER).status(r.p, 4)["receipt"]["disposition"] == "PENDING"


def test_an_effect_reported_after_a_refusal_goes_to_review(r):
    order = r.start()
    r.b.receive("A", r.owner(ORDER).refuse(r.p, order, 3))
    assert r.b.receive("A", say(r, ORDER, "EFFECT_FINAL", 8)) == "REVIEW"
    assert r.b.remaining == 2


def test_any_positive_fence_version_is_valid(r):
    r.start()
    close = r.close()
    for i in range(3):
        packet = say(r, i, "FENCED_UNUSED", 7, close_id=close["command_id"])
        state = r.b.receive("A", packet)
    assert state == "RELEASED" and r.b.remaining == 10


def test_a_host_that_cancels_and_pays_everything_back_releases_the_money(r):
    r.all(r.start())
    assert r.b.receive("A", say(r, ORDER, "EFFECT_REVERSED", 2)) == "CLOSING"
    r.b.receive("A", say(r, INVENTORY, "EFFECT_REVERSED", 2))
    full = say(r, PAYMENT, "EFFECT_REVERSED", 2, refund=8)
    assert r.b.receive("A", full) == "RELEASED"
    assert r.b.remaining == 10


def test_a_host_cannot_cancel_alone_and_keep_the_money(r):
    r.all(r.start())
    for i in (ORDER, INVENTORY):
        r.b.receive("A", say(r, i, "EFFECT_REVERSED", 2))
    partial = say(r, PAYMENT, "EFFECT_REVERSED", 2, refund=5)
    assert r.b.receive("A", partial) == "REVIEW"
    assert r.b.remaining == 2
    seen = []

    def principal(purchase, decision):
        seen.append(decision)
        return True

    chosen = record_id(r, "A", "A-PAYMENT", "EFFECT_REVERSED")
    state = r.b.resolve_review("A", principal, "mail-17", accept=[chosen])
    assert state == "RELEASED" and r.b.remaining == 7
    assert seen[0]["accept"] == [chosen]


def test_only_a_partial_refund_can_be_accepted(r):
    r.start()
    r.all(r.close())
    r.b.receive("A", say(r, ORDER, "EFFECT_FINAL", 2))
    chosen = record_id(r, "A", "A-ORDER", "EFFECT_FINAL")
    with pytest.raises(Refused, match="smaller refund"):
        r.b.resolve_review("A", allowed, "note", accept=[chosen])
    assert r.b.remaining == 2


def test_the_guest_can_cancel_the_live_stay_while_the_old_one_is_disputed(r):
    buy_both(r)
    assert r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2)) == "REVIEW"
    assert r.b.status("B", 10)["status"] == "REVIEW"
    assert r.b.remaining == -5
    remedy = r.b.close("B", "cancel-B", allowed, refund=7)
    r.p = stay("B", 7)
    assert r.b.status("B", 10)["missing"] == [o.key for o in r.p.owners]
    for i in range(3):
        packet = r.owner(i).process(r.p, remedy, 11)
        assert packet["receipt"]["disposition"] == "EFFECT_REVERSED"
        assert r.b.receive("B", packet) == "REVIEW"
    # The refund is recorded, but nothing is freed while A is disputed.
    assert r.b.remaining == -5
    with pytest.raises(Refused, match="already closed"):
        r.b.close("B", "again", allowed)
    r.p = stay()
    contrary = record_id(r, "A", "A-PAYMENT", "EFFECT_FINAL")
    assert (
        r.b.resolve_review("A", allowed, "bank-letter", disregard=[contrary])
        == "RELEASED"
    )
    assert r.b.status("B", 12)["status"] == "RELEASED"
    assert r.b.remaining == 10


def test_a_disputed_purchase_can_be_closed_but_not_refunded(r):
    order = r.start()
    r.send(ORDER, order)
    assert r.b.receive("A", say(r, ORDER, "FENCED_UNUSED", 1)) == "REVIEW"
    close = r.close()
    assert close["kind"] == "CLOSE"
    assert r.b.status("A", 7)["status"] == "REVIEW"
    with pytest.raises(Refused, match="disputed") as refused:
        r.close(refund=8)
    assert refused.value.code == "UNDER_REVIEW"
    with pytest.raises(Refused):
        r.b.execute("A", r.auth, 7, retry=True)


def test_a_review_ends_only_when_the_remaining_evidence_agrees(r):
    r.start()
    r.all(r.close())
    charge = say(r, PAYMENT, "EFFECT_FINAL", 2)
    booked = say(r, ORDER, "EFFECT_FINAL", 2)
    r.b.receive("A", charge)
    r.b.receive("A", booked)
    first = record_id(r, "A", "A-PAYMENT", "EFFECT_FINAL")
    assert r.b.resolve_review("A", allowed, "call-1", disregard=[first]) == "REVIEW"
    assert r.b.remaining == 2
    second = record_id(r, "A", "A-ORDER", "EFFECT_FINAL")
    assert r.b.resolve_review("A", allowed, "call-2", disregard=[second]) == "RELEASED"
    assert r.b.remaining == 10
    # Both statements are still there, and replaying them changes nothing.
    assert len(r.b.records("A")) == 5
    assert r.broker().receive("A", charge) == "RELEASED"
    # A new contradiction opens the review again.
    assert r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 3)) == "REVIEW"
    assert r.b.remaining == 2


def test_believing_the_charge_keeps_the_money_and_allows_a_refund(r):
    r.start()
    r.all(r.close())
    assert r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2)) == "REVIEW"
    fence = record_id(r, "A", "A-PAYMENT", "FENCED_UNUSED")
    state = r.b.resolve_review("A", allowed, "bank-statement", disregard=[fence])
    assert state == "CLOSING" and r.b.remaining == 2
    remedy = r.close(refund=6)
    packet = say(
        r,
        PAYMENT,
        "EFFECT_REVERSED",
        3,
        close_id=remedy["command_id"],
        refund=6,
    )
    assert r.b.receive("A", packet) == "RELEASED"
    assert r.b.remaining == 8
    assert r.replace() == "RESERVED"


def test_a_review_decision_is_authorized_atomic_and_kept(r):
    r.start()
    r.all(r.close())
    r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2))
    chosen = record_id(r, "A", "A-PAYMENT", "EFFECT_FINAL")
    with pytest.raises(Refused, match="not authorized"):
        r.b.resolve_review("A", lambda *_: False, "note", disregard=[chosen])
    with pytest.raises(Refused, match="does not hold"):
        r.b.resolve_review("A", allowed, "note", disregard=["0" * 64])
    with pytest.raises(Refused, match="evidence"):
        r.b.resolve_review("A", allowed, " ", disregard=[chosen])
    assert r.b.status("A", 9)["status"] == "REVIEW"
    r.b.resolve_review("A", allowed, "note", disregard=[chosen])
    with sqlite3.connect(r.b.path) as db:
        ((decision,),) = db.execute("SELECT decision FROM reviews").fetchall()
    assert '"returned":8' in decision and '"state":"REVIEW"' in decision
    with pytest.raises(Refused, match="not under review"):
        r.b.resolve_review("A", allowed, "note")


def test_a_reserved_replacement_can_go_on_after_the_review(r):
    r.start()
    r.all(r.close())
    r.replace()
    r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2))
    with pytest.raises(Refused):
        r.b.execute("B", r.auth, 8, remaining_need=allowed)
    chosen = record_id(r, "A", "A-PAYMENT", "EFFECT_FINAL")
    r.b.resolve_review("A", allowed, "note", disregard=[chosen])
    assert r.b.status("B", 9)["status"] == "RESERVED"
    with pytest.raises(Refused, match="need"):
        r.b.execute("B", r.auth, 9)
    assert r.b.execute("B", r.auth, 9, remaining_need=allowed)["command_id"] == "B"


def test_a_funding_breach_ends_with_a_recorded_repair(tmp_path):
    funded = [True]
    r = Rig(
        tmp_path, verify_funding=lambda *_: funded[0], funding_clock=lambda: (2, Q64)
    )
    r.start(coverage=Coverage("backing", "lien", "6", "2", str(Q64), 6, 50))
    funded[0] = False
    r.b.check_horizon("A", 3, Q64)
    with pytest.raises(Refused, match="still missing"):
        r.b.resolve_review("A", allowed, "note", coverage_repaired=True)
    r.all(r.close())
    assert r.b.remaining == 2
    state = r.b.resolve_review("A", allowed, "lien-release", coverage_repaired=True)
    assert state == "RELEASED" and r.b.remaining == 10


def test_an_unreachable_key_directory_is_not_a_contradiction(r):
    order = r.start()
    packets = [r.owner(i).process(r.p, order, 3) for i in range(3)]
    r.b.receive("A", packets[ORDER])

    def directory_down(issuer, message, signature):
        if issuer == "order":
            raise ConnectionError("directory timeout")
        return r.verify(issuer, message, signature)

    r.b.verify = directory_down
    assert r.b.receive("A", packets[INVENTORY]) == "UNKNOWN"
    assert r.b.receive("A", packets[PAYMENT]) == "UNKNOWN"
    during = r.b.status("A", 5)
    assert during["evidence"] == "UNVERIFIABLE" and during["missing"] == ["A-ORDER"]
    assert during["remaining"] == 2
    r.b.verify = r.verify
    assert r.b.receive("A", packets[PAYMENT]) == "SETTLED"
    assert r.b.status("A", 6)["evidence"] == "CONSISTENT"
    r.all(r.close(refund=8))
    assert r.b.remaining == 10


def test_no_release_and_no_replacement_while_evidence_cannot_be_checked(r):
    r.start()
    close = r.close()
    packets = [r.owner(i).process(r.p, close, 3) for i in range(3)]
    for packet in packets[:2]:
        r.b.receive("A", packet)
    r.b.verify = lambda issuer, *rest: issuer != "order" and r.verify(issuer, *rest)
    assert r.b.receive("A", packets[2]) == "CLOSING"
    assert r.b.remaining == 2
    r.b.verify = r.verify
    assert r.b.receive("A", packets[2]) == "RELEASED"
    # A later outage neither takes the release back nor lets a successor out.
    r.b.verify = lambda issuer, *rest: issuer != "order" and r.verify(issuer, *rest)
    assert r.b.receive("A", packets[2]) == "RELEASED"
    with pytest.raises(Refused, match="no longer verifiable"):
        r.replace()
    r.b.verify = r.verify
    assert r.replace() == "RESERVED"
