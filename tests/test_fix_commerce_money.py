"""Charges below the ceiling, funding references, refusal codes and recovery."""

import re
from dataclasses import replace
from pathlib import Path

import pytest
from test_commerce import Rig, allowed, stay

from wwaa_core.commerce import (
    RECEIPT,
    Charged,
    Coverage,
    Q64,
    Refused,
    signed,
    statement,
)

PAYMENT = 2


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path)


def metered(r, price):
    """A payment owner whose hook charges less than the approved amount."""

    def charge(db, purchase, kind, refund):
        db.execute("CREATE TABLE IF NOT EXISTS money(units)")
        units = price if kind == "EXECUTE" else -refund
        db.execute("INSERT INTO money VALUES(?)", (units,))
        return Charged(price) if kind == "EXECUTE" else None

    return r.owner(PAYMENT, apply=charge)


def ride(r, price=5):
    order = r.start()
    for i in (0, 1):
        r.send(i, order)
    packet = metered(r, price).process(r.p, order, 4)
    return packet, r.b.receive("A", packet)


# Metered prices


def test_a_ride_capped_at_eight_that_costs_five_holds_five(r):
    packet, state = ride(r)
    assert packet["proof"]["gross"] == 5
    assert state == "SETTLED" and r.b.remaining == 5
    assert r.b.status("A", 5)["outcomes"][PAYMENT]["gross"] == 5


def test_a_metered_ride_can_be_refunded_and_replaced(r):
    ride(r)
    remedy = r.close(refund=5)
    for i in (0, 1):
        r.send(i, remedy)
    refund = metered(r, 5).process(r.p, remedy, 6)
    assert (refund["proof"]["gross"], refund["proof"]["refund"]) == (5, 5)
    assert r.b.receive("A", refund) == "RELEASED"
    assert r.b.remaining == 10
    assert r.replace() == "RESERVED"


def test_a_refund_above_the_known_charge_is_not_sent(r):
    ride(r)
    with pytest.raises(Refused, match="only 5 was charged") as refused:
        r.close(refund=8)
    assert refused.value.code == "OVER_REFUND"
    assert r.b.status("A", 6)["status"] == "SETTLED" and r.b.remaining == 5


def test_a_refund_asked_for_before_the_charge_is_known_can_be_corrected(r):
    order = r.start()
    for i in (0, 1):
        r.owner(i).process(r.p, order, 3)
    metered(r, 5).process(r.p, order, 3)
    remedy = r.close(refund=8)
    for i in (0, 1):
        r.send(i, remedy)
    with pytest.raises(Refused, match="refund above the charge"):
        metered(r, 5).process(r.p, remedy, 5)
    charge = r.owner(PAYMENT).status(r.p, 6)
    assert charge["receipt"]["disposition"] == "EFFECT_FINAL"
    r.b.receive("A", charge)
    assert r.b.remaining == 2
    again = r.close(refund=5)
    assert r.b.receive("A", metered(r, 5).process(r.p, again, 7)) == "RELEASED"
    assert r.b.remaining == 10


@pytest.mark.parametrize("price", [-1, 9, True, "5"])
def test_a_charge_outside_the_approval_rolls_back(r, price):
    order = r.start()
    with pytest.raises(Refused, match="charge above"):
        metered(r, price).process(r.p, order, 4)
    owner = r.owner(PAYMENT)
    assert owner.status(r.p, 5)["receipt"]["disposition"] == "PENDING"


def test_only_the_payment_owner_reports_a_charge(r):
    order = r.start()
    with pytest.raises(Refused, match="payment owner"):
        r.owner(0, apply=lambda *_: Charged(5)).process(r.p, order, 4)


def test_a_reversal_cannot_rewrite_what_was_charged(r):
    """A charge of 8 followed by "charged 5, refunded 5" would free 3 units."""
    r.all(r.start())
    remedy = r.close(refund=5)
    for i in (0, 1):
        r.send(i, remedy)
    owner = r.p.owners[PAYMENT]
    packet = statement(
        r.p,
        owner,
        "EFFECT_REVERSED",
        2,
        6,
        close_id=remedy["command_id"],
        refund=5,
        gross=5,
    )
    packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign("payment"))
    assert r.b.receive("A", packet) == "REVIEW"
    assert r.b.remaining == 2


@pytest.mark.parametrize("member", ["payment_operation_id", "reservation_id"])
def test_the_optional_receipt_members_are_accepted(r, member):
    r.start()
    owner = r.p.owners[PAYMENT]
    for value, fits in (("rail-77", True), ("", False), (7, False)):
        packet = statement(r.p, owner, "EFFECT_FINAL", 1, 4)
        packet["receipt"][member] = value
        packet["receipt"] = signed(packet["receipt"], RECEIPT, r.sign("payment"))
        if fits:
            assert r.b.receive("A", packet) == "UNKNOWN"
            stored = r.b.records("A")[0]["receipt"]
            assert stored[member] == value
        else:
            with pytest.raises(Refused, match=member):
                r.b.receive("A", packet)


def test_a_receipt_at_the_full_price_keeps_its_bytes(r):
    owner = r.p.owners[PAYMENT]
    assert statement(r.p, owner, "EFFECT_FINAL", 1, 4) == statement(
        r.p, owner, "EFFECT_FINAL", 1, 4, gross=8
    )
    assert statement(r.p, owner, "EFFECT_FINAL", 1, 4)["proof"] == {
        "slot": "A-PAYMENT",
        "asset": "TEST",
        "gross": 8,
        "refund": 0,
        "sealed": True,
        "action": r.p.cid,
        "sequence": "1",
    }


# Funding. The numbers are the exact vector in Appendix BC.1.

DAY_30 = 18386196828133723619
BUYER = 1003293082
PRINCIPAL = 1_000_000_000


def lien(shares, **reference):
    return Coverage(
        "backing",
        "lien",
        str(BUYER),
        str(shares),
        str(DAY_30),
        PRINCIPAL,
        100,
        **reference,
    )


@pytest.mark.parametrize(
    "reference",
    [{"entry_index": str(Q64)}, {"refund_reference_num": str(BUYER * Q64)}],
)
def test_the_lien_covers_what_the_buyer_paid_in(reference):
    lien(3303926, **reference).check(PRINCIPAL, 1)
    with pytest.raises(Refused, match="refund reference") as refused:
        lien(3303925, **reference).check(PRINCIPAL, 1)
    assert refused.value.code == "LIEN_TOO_SMALL"


def test_a_funding_reference_must_be_one_plausible_number():
    for reference in (
        {"entry_index": str(DAY_30 - 1)},
        {"entry_index": str(Q64 + 1)},
        {"entry_index": "x"},
        {"refund_reference_num": "1"},
        {"entry_index": str(Q64), "refund_reference_num": str(BUYER * Q64)},
    ):
        with pytest.raises(Refused):
            lien(10**9, **reference).check(PRINCIPAL, 1)


def test_the_buyer_can_see_which_coverage_they_have(tmp_path):
    r = Rig(tmp_path, verify_funding=allowed, funding_clock=lambda: (1, Q64))
    plain = Coverage("backing", "lien", "6", "2", str(Q64), 6, 50)
    assert plain.record() == {
        "backing_lot": "backing",
        "lien_lot": "lien",
        "buyer_shares": "6",
        "seller_shares": "2",
        "floor_index": str(Q64),
        "principal": 6,
        "until": 50,
        "unused_credit": 0,
    }
    r.start(coverage=plain)
    assert r.b.status("A", 3)["coverage_kind"] == "PRINCIPAL_ONLY"
    full = replace(
        plain, backing_lot="b2", lien_lot="l2", principal=1, entry_index=str(Q64)
    )
    r.b.reserve(stay("B", 1), "other", r.auth, 3, review_at=120, coverage=full)
    assert r.b.status("B", 3)["coverage_kind"] == "BREACH_RESTITUTION"
    assert r.b.status("B", 3)["coverage"] == "FUNDED"


# Refusals say what failed


def test_each_refusal_has_its_own_code(tmp_path):
    r = Rig(tmp_path, 100)
    small = replace(r.auth, max_per_op=5, rights={"QUOTE"})
    plan = stay()
    offer = plan.intent
    cases = [
        (replace(plan, principal="other"), r.auth, "WRONG_PRINCIPAL"),
        (replace(plan, asset="EUR"), r.auth, "WRONG_ASSET"),
        (replace(plan, accept_until=3), r.auth, "QUOTE_EXPIRED"),
        (replace(plan, retry_until=3), r.auth, "RETRY_WINDOW_OVER"),
        (
            replace(plan, intent=replace(offer, provider="x")),
            r.auth,
            "RECIPIENT_NOT_ALLOWED",
        ),
        (
            replace(plan, intent=replace(offer, action="x")),
            r.auth,
            "ACTION_NOT_ALLOWED",
        ),
        (
            replace(plan, intent=replace(offer, rights=("QUOTE",))),
            r.auth,
            "RIGHTS_NOT_IN_MANDATE",
        ),
        (plan, replace(r.auth, max_per_op=5), "OVER_OPERATION_LIMIT"),
        (plan, replace(r.auth, expires_at=3), "EXPIRED"),
        (plan, replace(r.auth, budget=101), "OUTSIDE_PARENT_MANDATE"),
        (plan, small, "OUTSIDE_PARENT_MANDATE"),
    ]
    for purchase, mandate, code in cases:
        with pytest.raises(Refused) as refused:
            r.b.reserve(purchase, "need", mandate, 3, review_at=120)
        assert refused.value.code == code
        assert code in refused.value.reasons
        assert isinstance(refused.value, ValueError) and str(refused.value)
    assert r.b.remaining == 100
    r.b.reserve(stay("B", 95), "one", r.auth, 3, review_at=120)
    with pytest.raises(Refused, match="budget exceeded") as refused:
        r.b.reserve(plan, "need", r.auth, 3, review_at=120)
    assert refused.value.code == "OVER_BUDGET"


def test_a_plain_refusal_keeps_working():
    error = Refused("text")
    assert str(error) == "text" and error.code == "REFUSED"
    assert error.reasons == ("REFUSED",)


# The seller accepted the order and then failed


def test_recovery_after_an_accepted_order_uses_the_missing_list(r):
    order = r.start()
    assert r.send(0, order)["receipt"]["disposition"] == "EFFECT_FINAL"
    close = r.close()
    r.all(close)
    after_close = r.b.status("A", 6)
    assert after_close["status"] == "CLOSING" and r.b.remaining == 2
    assert after_close["missing"] == ["A-ORDER"]
    remedy = r.close(refund=0)
    owners = {o.key: i for i, o in enumerate(r.p.owners)}
    for slot in after_close["missing"]:
        r.send(owners[slot], remedy)
    assert r.b.status("A", 7)["status"] == "RELEASED" and r.b.remaining == 10
    with pytest.raises(Refused, match="remedy not applicable"):
        r.owner(1).process(r.p, remedy, 8)


def test_the_examples_in_the_guide_run_as_printed(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    guide = (Path(__file__).parents[1] / "COMMERCE.md").read_text(encoding="utf-8")
    examples = re.findall(r"```python\n(.*?)```", guide, re.S)
    assert len(examples) == 2
    names = {}
    for example in examples:
        exec(example, names)
    printed = capsys.readouterr().out.splitlines()
    promised = re.findall(r"^print\(.*# (.+)$", "\n".join(examples), re.M)
    assert printed == promised == ["SETTLED 2", "0 True", "RELEASED 2"]
