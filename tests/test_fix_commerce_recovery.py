"""Ways back: lost keys, wrong decisions, renewals, crashes and races."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_commerce import Rig, allowed, stay
from test_fix_commerce_journal import make_format_2, poll, query
from test_fix_commerce_money import ride
from test_fix_commerce_review import INVENTORY, ORDER, PAYMENT, record_id, say

from wwaa_core.commerce import (
    RECEIPT,
    ClosureBroker,
    Refused,
    signed,
    statement,
)


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path)


def change_key(r, issuer):
    """The issuer signs with a new key and nobody can look up the old one."""
    r.keys[issuer] = Ed25519PrivateKey.generate()


def offline(_):
    raise OSError("signer offline")


def renew(r, carry_spend=False, **changes):
    root = replace(r.auth, policy_epoch=r.auth.policy_epoch + 1, **changes)
    r.b.renew(root, allowed, carry_spend=carry_spend)
    r.auth = root
    r.b = r.broker()


# An issuer changes its key


def test_a_late_charge_counts_even_if_the_old_refusal_cannot_be_checked(r):
    r.start()
    r.all(r.close())
    change_key(r, "payment")
    assert r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2)) == "REVIEW"
    assert r.b.remaining == 2


def test_a_higher_charge_counts_even_if_the_old_receipt_cannot_be_checked(r):
    ride(r)
    assert r.b.remaining == 5
    change_key(r, "payment")
    assert r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 1)) == "REVIEW"
    assert r.b.remaining == 2


def test_the_same_statement_with_a_new_signature_ends_the_wait(r):
    r.start()
    close = r.close()
    old = r.send(ORDER, close)
    change_key(r, "order")
    r.send(INVENTORY, close)
    r.send(PAYMENT, close)
    assert r.b.status("A", 6)["evidence"] == "UNVERIFIABLE"
    assert r.b.remaining == 2
    assert r.b.receive("A", r.owner(ORDER).status(r.p, 7)) == "RELEASED"
    assert r.b.remaining == 10
    # The first signature is kept, and it does not come back.
    ((kept,),) = query(r.b.path, "SELECT package FROM replaced_signatures")
    assert old["receipt"]["signature"] in kept
    with pytest.raises(Refused, match="signature"):
        r.b.receive("A", old)
    assert r.replace() == "RESERVED"


def test_a_good_signature_is_not_replaced(r):
    r.start()
    close = r.close()
    first = r.send(ORDER, close)
    r.b.receive("A", r.owner(ORDER).status(r.p, 9))
    assert query(r.b.path, "SELECT count(*) FROM replaced_signatures") == [(0,)]
    assert r.b.records("A")[0]["receipt"] == first["receipt"]


def test_an_older_statement_does_not_hold_up_a_newer_one(r):
    """The last word of each owner is checked. What it replaced is history."""
    order = r.start()
    r.b.receive("A", poll(r, ORDER, 3))
    change_key(r, "order")
    r.all(order)
    assert r.b.status("A", 6)["status"] == "SETTLED"
    change_key(r, "payment")
    r.all(r.close(refund=8))
    assert r.b.status("A", 7)["status"] == "RELEASED"
    assert r.b.remaining == 10


def test_a_slow_key_lookup_during_status_does_not_stop_a_purchase(r):
    r.start()
    r.b.receive("A", poll(r, ORDER, 3))

    def verify(*args):
        with closing(sqlite3.connect(r.b.path, timeout=0)) as other:
            other.execute("BEGIN EXCLUSIVE")  # fails while status holds a lock
        return r.verify(*args)

    r.b.verify = verify
    assert r.b.status("A", 4)["evidence"] == "CONSISTENT"


# Polls


def test_polls_that_name_an_unplanned_child_do_not_pile_up(r):
    r.start()
    r.owner(ORDER).register_child(r.p, "cleaning-crew")
    for now in range(3, 23):
        packet = r.owner(ORDER).status(r.p, now)
        assert r.b.receive("A", packet) == "REVIEW"
    assert query(r.b.path, "SELECT count(*) FROM observations") == [(1,)]
    assert query(r.b.path, "SELECT count(*) FROM superseded_polls") == [(19,)]
    assert r.b.status("A", 30)["evidence"] == "CONFLICT"


# Decisions about a dispute


def test_two_disputes_in_one_choice_leave_accounts_that_agree(tmp_path):
    r = Rig(tmp_path, 30)
    r.all(r.start())
    first, second = r.p, stay("B", 7)
    for i in (ORDER, INVENTORY):
        r.b.receive("A", say(r, i, "EFFECT_REVERSED", 2))
    r.b.receive("A", say(r, PAYMENT, "EFFECT_REVERSED", 2, refund=8))
    r.replace()
    order = r.b.execute("B", r.auth, 8, remaining_need=allowed)
    r.p = second
    for i in range(3):
        r.b.receive("B", r.owner(i).process(second, order, 9))
    # The payment owner now says it paid back only 5 for A, and denies B.
    r.b.receive("A", say(r, PAYMENT, "EFFECT_REVERSED", 3, p=first, refund=5))
    r.b.receive("B", say(r, PAYMENT, "FENCED_UNUSED", 1, p=second))
    by_refund = {
        item["proof"]["refund"]: item["record_id"]
        for item in r.b.records("A")
        if item["slot"] == "A-PAYMENT"
    }
    waiting = r.b.resolve_review(
        "A", allowed, "one", disregard=[by_refund[8]], accept=[by_refund[5]]
    )
    assert waiting == "REVIEW" and r.b.remaining == 30 - 8 - 7
    denial = record_id(r, "B", "B-PAYMENT", "FENCED_UNUSED")
    assert r.b.resolve_review("B", allowed, "two", disregard=[denial]) == "SETTLED"
    assert r.b.remaining == 30 - 3 - 7
    remedy = r.b.close("B", "undo", allowed, refund=7)
    for i in range(3):
        r.b.receive("B", r.owner(i).process(second, remedy, 11))
    # A third host is possible only if the accounts of A and B still agree.
    third = r.b.reserve(
        stay("C", 7),
        "need",
        r.auth,
        12,
        predecessor="B",
        generation=2,
        review_at=120,
        remaining_need=allowed,
    )
    assert third == "RESERVED" and r.b.remaining == 30 - 3 - 7


def disputed_charge(r):
    r.start()
    r.all(r.close())
    r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2))
    return (
        record_id(r, "A", "A-PAYMENT", "FENCED_UNUSED"),
        record_id(r, "A", "A-PAYMENT", "EFFECT_FINAL"),
    )


def test_a_wrong_decision_can_be_taken_back(r):
    refusal, charge = disputed_charge(r)
    r.b.resolve_review("A", allowed, "wrong", disregard=[refusal])
    assert r.b.remaining == 2
    state = r.b.resolve_review(
        "A", allowed, "corrected", disregard=[charge], restore=[refusal]
    )
    assert state == "RELEASED" and r.b.remaining == 10
    assert query(r.b.path, "SELECT count(*) FROM reviews") == [(2,)]


def test_taking_back_a_release_reserves_the_money_again(r):
    refusal, charge = disputed_charge(r)
    r.b.resolve_review("A", allowed, "wrong", disregard=[charge])
    r.replace()
    assert r.b.remaining == 3
    assert r.b.resolve_review("A", allowed, "it was paid", restore=[charge]) == "REVIEW"
    assert r.b.remaining == -5
    assert r.b.status("B", 9)["status"] == "REVIEW"
    assert r.b.resolve_review("A", allowed, "bank", disregard=[refusal]) == "CLOSING"
    assert r.b.status("B", 9)["status"] == "RESERVED"
    with pytest.raises(Refused, match="no longer verifiable"):
        r.b.execute("B", r.auth, 9, remaining_need=allowed)


def test_only_an_earlier_choice_can_be_taken_back(r):
    refusal, charge = disputed_charge(r)
    with pytest.raises(Refused, match="earlier decision"):
        r.b.resolve_review("A", allowed, "note", restore=[charge])
    r.b.resolve_review("A", allowed, "note", disregard=[charge])
    for options in (
        {"restore": [refusal]},
        {"restore": [charge], "accept": [charge]},
        {"restore": [charge], "disregard": [charge]},
    ):
        with pytest.raises(Refused):
            r.b.resolve_review("A", allowed, "note", **options)
    with pytest.raises(Refused, match="not authorized"):
        r.b.resolve_review("A", lambda *_: False, "note", restore=[charge])
    assert r.b.status("A", 9)["status"] == "RELEASED"


def test_nothing_is_decided_while_a_receipt_cannot_be_checked(r):
    _, charge = disputed_charge(r)
    r.b.verify = lambda issuer, *rest: issuer != "order" and r.verify(issuer, *rest)
    with pytest.raises(Refused, match="nothing was decided") as refused:
        r.b.resolve_review("A", allowed, "note", disregard=[charge])
    assert refused.value.code == "EVIDENCE_UNVERIFIABLE"
    assert query(r.b.path, "SELECT count(*) FROM reviews") == [(0,)]
    r.b.verify = r.verify
    assert r.b.status("A", 9)["status"] == "REVIEW" and r.b.remaining == 2
    r.b.resolve_review("A", allowed, "note", disregard=[charge])
    assert r.b.remaining == 10


def test_an_effect_after_the_deadline_goes_to_review(r):
    r.start()
    assert r.b.receive("A", say(r, ORDER, "EFFECT_FINAL", now=100)) == "REVIEW"
    assert r.b.remaining == 2


# Renewal


def test_a_charge_found_after_the_period_closed_counts_in_the_new_one(r):
    r.start()
    r.all(r.close())
    renew(r)
    assert r.b.remaining == 10
    r.b.receive("A", say(r, PAYMENT, "EFFECT_FINAL", 2))
    refusal = record_id(r, "A", "A-PAYMENT", "FENCED_UNUSED")
    r.b.resolve_review("A", allowed, "bank", disregard=[refusal])
    assert r.b.remaining == 2
    remedy = r.close(refund=2)
    done = say(
        r, PAYMENT, "EFFECT_REVERSED", 3, close_id=remedy["command_id"], refund=2
    )
    assert r.b.receive("A", done) == "RELEASED"
    assert r.b.remaining == 4
    renew(r)
    assert r.b.remaining == 10


def test_asking_for_an_old_refund_does_not_use_the_new_budget(r):
    r.all(r.start())
    renew(r)
    r.close(refund=8)
    assert r.b.status("A", 9)["exposure"] == 8
    assert r.b.remaining == 10


def test_a_delegate_can_move_to_another_place_in_the_next_period(tmp_path):
    r = Rig(tmp_path, 100)
    team = replace(r.auth, delegate="team", budget=8)
    bob = replace(r.auth, delegate="bob", budget=8)
    r.b.grant(team, authorize=allowed, max_depth=1)
    r.b.grant(bob, team, authorize=allowed)
    r.b.reserve(stay("C", 2), "old", bob, 3, review_at=120)
    renew(r)
    team, bob = (replace(m, policy_epoch=1) for m in (team, bob))
    r.b.grant(team, authorize=allowed)
    r.b.grant(bob, authorize=allowed)
    r.b.reserve(stay("A", 5), "one", bob, 3, review_at=120)
    # The open 2 were made under the team. The new 5 were not.
    with pytest.raises(Refused, match="budget"):
        r.b.reserve(stay("B", 7), "two", team, 3, review_at=120)
    assert r.b.reserve(stay("B", 6), "two", team, 3, review_at=120) == "RESERVED"


def test_a_renewal_between_marking_and_signing_leaves_a_way_to_close(r):
    r.b.reserve(r.p, "need", r.auth, 1, review_at=120)
    r.b.signer = offline
    with pytest.raises(OSError):
        r.b.execute("A", r.auth, 2)
    r.b.signer = r.sign("guest")
    old = r.auth
    renew(r)
    for mandate in (old, r.auth):
        with pytest.raises(Refused):
            r.b.execute("A", mandate, 3, retry=True)
    r.all(r.close())
    assert r.b.remaining == 10


def test_a_client_from_before_the_renewal_is_told_what_to_do(r):
    r.start()
    old = r.broker()
    renew(r)
    with pytest.raises(Refused, match="new mandate") as refused:
        old.close("A", "x", allowed)
    assert refused.value.code == "DIFFERENT_POLICY"


# Crashes and races


def test_a_refusal_survives_a_crash_before_its_signature(r):
    order = r.start()
    with pytest.raises(OSError):
        r.owner(PAYMENT, signer=offline).refuse(r.p, order, 3, "SOLD_OUT")
    again = r.owner(PAYMENT).process(r.p, order, 9)["receipt"]
    assert (again["disposition"], again["reason"]) == ("FENCED_UNUSED", "SOLD_OUT")
    assert again["effective_at"] == "1970-01-01T00:00:03Z"


def test_a_seller_that_loses_its_lease_does_not_store_a_refusal(r):
    order = r.start()
    owner, lease = r.owner(PAYMENT), iter([True, False])
    owner.current_writer = lambda _: next(lease)
    with pytest.raises(Refused, match="stale"):
        owner.refuse(r.p, order, 3)
    assert r.owner(PAYMENT).status(r.p, 4)["receipt"]["disposition"] == "PENDING"


def test_a_cancellation_during_a_review_survives_a_crash(r):
    r.send(ORDER, r.start())
    r.b.receive("A", say(r, ORDER, "FENCED_UNUSED", 1))
    r.b.signer = offline
    with pytest.raises(OSError):
        r.b.close("A", "stop", allowed)
    r.b = r.broker()
    assert r.b.close("A", "stop", allowed)["command_id"] == "stop"
    assert r.b.status("A", 7)["status"] == "REVIEW"


def test_yes_and_no_at_the_same_moment_give_one_answer(tmp_path):
    seen = set()
    for n in range(10):
        folder = tmp_path / str(n)
        folder.mkdir()
        r = Rig(folder)
        order, gate = r.start(), Barrier(2)

        def act(name, r=r, order=order, gate=gate):
            owner = r.owner(PAYMENT)
            gate.wait(10)
            return getattr(owner, name)(r.p, order, 3)["receipt"]

        with ThreadPoolExecutor(2) as pool:
            one, two = pool.map(act, ("refuse", "process"))
        assert one == two == r.owner(PAYMENT).status(r.p, 4)["receipt"]
        seen.add(one["disposition"])
    assert seen <= {"FENCED_UNUSED", "EFFECT_FINAL"}


def test_children_that_buy_at_once_share_one_allowance(tmp_path):
    r = Rig(tmp_path, 100)
    team = replace(r.auth, delegate="team", budget=8)
    r.b.grant(team, authorize=allowed, max_depth=1)
    children = [replace(team, delegate=f"child-{n}") for n in range(4)]
    for child in children:
        r.b.grant(child, team, authorize=allowed)
    gate = Barrier(4)

    def buy(n):
        client, plan = r.broker(), stay()
        plan = replace(plan, intent=replace(plan.intent, operation_id=f"op-{n}"))
        gate.wait(10)
        try:
            return client.reserve(plan, f"need-{n}", children[n], 3, review_at=120)
        except Refused as error:
            return error.code

    with ThreadPoolExecutor(4) as pool:
        results = sorted(pool.map(buy, range(4)))
    assert results == ["OVER_BUDGET"] * 3 + ["RESERVED"]


def test_a_crash_during_the_upgrade_changes_nothing(r, monkeypatch):
    r.start()
    make_format_2(r.b.path)
    before = query(r.b.path, "SELECT type,name,sql FROM sqlite_master ORDER BY name")

    def crash(*_):
        raise RuntimeError("power cut")

    with monkeypatch.context() as m:
        m.setattr(ClosureBroker, "_record_mandate", crash)
        with pytest.raises(RuntimeError):
            r.broker()
    after = query(r.b.path, "SELECT type,name,sql FROM sqlite_master ORDER BY name")
    assert after == before
    assert query(r.b.path, "SELECT version FROM closure_format") == [(2,)]


def test_two_programs_can_upgrade_the_same_journal_at_once(r):
    r.start()
    make_format_2(r.b.path)
    gate = Barrier(3)

    def start(_):
        gate.wait(10)
        return r.broker().remaining

    with ThreadPoolExecutor(3) as pool:
        assert list(pool.map(start, range(3))) == [2, 2, 2]


# Refusals say what to do


def test_execute_says_why_it_refuses(r):
    r.b.reserve(r.p, "need", r.auth, 1, review_at=120)
    with pytest.raises(Refused, match="without retry") as refused:
        r.b.execute("A", r.auth, 2, retry=True)
    assert refused.value.code == "RETRY_MISMATCH"
    r.b.execute("A", r.auth, 2)
    with pytest.raises(Refused, match="retry=True") as refused:
        r.b.execute("A", r.auth, 3)
    assert refused.value.code == "RETRY_MISMATCH"
    r.b.receive("A", say(r, ORDER, "FENCED_UNUSED", 1))
    with pytest.raises(Refused) as refused:
        r.b.execute("A", r.auth, 4, retry=True)
    assert refused.value.code == "ORDER_STOPPED"
    r.b.receive("A", say(r, ORDER, "EFFECT_FINAL", 1))
    with pytest.raises(Refused) as refused:
        r.b.execute("A", r.auth, 4, retry=True)
    assert refused.value.code == "UNDER_REVIEW"


def test_one_slice_name_has_to_be_in_a_tuple(r):
    with pytest.raises(Refused, match="tuple"):
        r.b.reserve(r.p, "need", r.auth, 1, review_at=120, slices="whole")


def test_a_statement_about_the_real_child_list_is_needed(r):
    """A refusal that lists an unplanned child never frees the money by itself."""
    r.start()
    close = r.close()
    owner = r.p.owners[ORDER]
    packet = statement(
        r.p,
        owner,
        "FENCED_UNUSED",
        1,
        4,
        children=["cleaning-crew"],
        close_id=close["command_id"],
    )
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign("order"))
    r.b.receive("A", packet)
    r.send(INVENTORY, close)
    r.send(PAYMENT, close)
    assert r.b.status("A", 6)["status"] == "REVIEW" and r.b.remaining == 2
    chosen = record_id(r, "A", "A-ORDER", "FENCED_UNUSED")
    with pytest.raises(Refused):
        r.b.resolve_review("A", allowed, "note", accept=[chosen])
    r.b.resolve_review("A", allowed, "note", disregard=[chosen])
    assert r.b.remaining == 2
    # The owner confirms, under a new version, that nothing else was started.
    r.b.receive("A", say(r, ORDER, "FENCED_UNUSED", 2, close_id=close["command_id"]))
    assert r.b.status("A", 7)["status"] == "RELEASED" and r.b.remaining == 10
