"""Independent checks that combine several Trade operations on one balance."""
from dataclasses import replace
import itertools
import json

from hypothesis import given, strategies as st
import pytest

from trade_support import UNIT, an_order, money, new_hold, part, refused, time, when, who
from wwaa.standard import trade
from wwaa.standard.accounts import Accounts, Purchase
from wwaa.standard.encoding import digest
from wwaa.standard.errors import Contradiction
from wwaa.standard.hold_history import HoldHistory
from wwaa.standard.identity import Delegation


def reopen(book):
    return Accounts.from_dict(json.loads(json.dumps(book.to_dict())))


def allowance(ceiling, overflow="share"):
    return dict(type="wwap.allowance", version=1, issuer="bank", owner="customer", payee="shop",
                ceiling=money(ceiling), issued_at=time(0), expires_at=time(3600), present_by=time(7200),
                overflow=overflow)


def purchase(price):
    return Purchase("acceptance", "customer", "shop", "bank", "quote", "operation", money(price),
                    [{"identity": "worker", "amount": str(price // 3)},
                     {"identity": "shop", "amount": str(price - price // 3)}])


def offline(source, sequence, amount, pays=None):
    return dict(type="wwap.offline-payment", version=1, payee="shop", issued_at=time(sequence), pays=pays,
                sequence=str(sequence), allowance_digest=digest(source), amount=money(amount))


def working(name="key", maximum=1000):
    return Delegation("customer", name, ({"purposes": ["spend"], "expires_at": time(80_000),
                                          "limits": [{**UNIT, "record_keeper": None,
                                                      "max_per_operation": str(maximum), "max_total": str(maximum)}]},))


@given(price=st.integers(3, 10**22), extras=st.lists(st.integers(1, 10**20), max_size=8),
       overflow=st.sampled_from(["share", "first"]), prepaid=st.booleans())
def test_a_lower_charge_and_later_competing_presentations_conserve_every_unit(price, extras, overflow, prepaid):
    ceiling = max(price, *extras) if extras else price
    opening = ceiling + price
    book = Accounts("bank", **UNIT, free={"customer": opening})
    source, order = allowance(ceiling, overflow), purchase(price)
    key = working(maximum=opening)
    book.allow(when(1), source, {"customer": key})
    if prepaid:
        book.reserve(when(2), order, key)
    first = offline(source, 3, price, "acceptance")
    # The third paid to the worker is retained. Everything else is available at settlement.
    assert book.present(when(4), first, purchase=order, delegation=key, amounts=[str(price // 3), "0"]) == "charged"
    book = reopen(book)
    assert book.present(when(5), first, purchase=order, delegation=key) == "charged"
    assert book.used("customer", key) == ceiling
    assert book.free["customer"] == price
    assert sum(book.free.values()) + book.allowances[digest(source)]["left"] == opening
    for number, amount in enumerate(extras, 6):
        payment = offline(source, number, amount)
        assert book.present(when(60), payment) == "presented"
        assert book.present(when(61), payment) == "presented"
    assert not book.settle(when(7199))
    settled = reopen(book)
    result = settled.settle(when(7200))[digest(source)]
    assert sum(result.paid.values()) + result.returned == ceiling
    assert result.paid[digest(first)] == price // 3
    assert result.total == price + sum(extras)
    assert settled.used("customer", key) == ceiling - result.returned
    assert sum(settled.free.values()) == opening
    assert settled.free["worker"] == price // 3
    assert settled.open_amounts("customer") == {}
    assert not reopen(settled).settle(when(7300))


@pytest.mark.parametrize("reserved", [False, True])
def test_bad_split_cannot_free_a_reservation_or_taint_a_later_charge(reserved):
    book = Accounts("bank", **UNIT, free={"customer": 200})
    source, order = allowance(100), purchase(60)
    book.allow(when(1), source, {"customer": None})
    if reserved:
        book.reserve(when(2), order)
    first = offline(source, 3, 60, "acceptance")
    before = book.to_dict()
    refused("BINDING_MISMATCH", book.present, when(4), first, purchase=order, amounts=["41", "0"])
    assert book.to_dict() == before
    assert book.present(when(5), first, purchase=order) == "charged"
    assert book.free == {"customer": 100, "worker": 20, "shop": 40}
    refused("BINDING_MISMATCH", book.reserve, when(6), replace(order, provider="somebody-else"))
    assert reopen(book).charge("acceptance") == "charged"


def test_buyer_and_issuer_see_partial_debt_reductions_at_the_time_that_counts():
    book = Accounts("bank", **UNIT, free={"customer": 101})
    source = allowance(101)
    book.allow(when(1), source, {"customer": None})
    debt = trade.Payable("customer", "shop", **UNIT, open=100)
    book.present(when(4), offline(source, 2, 90, "debt"), debt=debt)
    book.present(when(5), offline(source, 3, 60))
    assert book.paid_on_debt("debt", when(1)) == 0
    assert book.paid_on_debt("debt") == 90
    book.settle(when(7200))
    assert reopen(book).paid_on_debt("debt", when(7199)) == 90
    assert reopen(book).paid_on_debt("debt", when(7200)) == 61


def test_outgoing_limit_returns_once_and_late_evidence_cannot_reopen_it():
    book = Accounts("bank", **UNIT, free={"customer": 600})
    payment = dict(type="wwap.payment", version=1, payment_id="order", issuer="customer", record_keeper="bank",
                   payee="bank", amount=money(600), issued_at=time(0), expires_at=time(30),
                   extensions={"pay-out/1": who("instructions")}, critical_extensions=["pay-out/1"], **{"for": None})
    key, later = working(), working("also")
    assert book.pay(when(1), payment, delegation=key) is None
    assert book.pay(when(30), payment, delegation=later) is None
    assert book.used("customer", key) == book.used("customer", later) == 600
    end = 864_000 + 30
    assert not book.expire(when(end - 1))
    book = reopen(book)
    assert book.expire(when(end)) == [digest(payment)]
    assert book.used("customer", key) == book.used("customer", later) == 0
    assert book.pay(when(end + 1), payment) == "refused"
    refused("NOT_CURRENT", book.sent, when(end + 2), {"for": digest(payment)})
    assert book.free["customer"] == 600 and not book.expire(when(end + 3))


def test_hold_links_survive_real_record_round_trips_in_every_delivery_order():
    order = an_order(part("only", "maker", 60, deadline=3000), confirm_by=time(1000), expires_at=time(1000))
    first = new_hold(order, subject=digest(order))
    paused = first.pause(when(1), when(401))
    active = trade.Hold.from_dict(json.loads(json.dumps(paused.to_dict()))).confirm(when(402))
    paid = active.event(when(403), slice_id="only", issuer=order["caller"], result="met")
    records = [h.record() for h in (first, paused, active, paid)]
    for old, new in zip(records, records[1:]):
        assert new["previous"] == digest(old)
        trade.check_hold_change(old, new)
    def history():
        return HoldHistory(issuer=order["record_keeper"], subject=digest(order), payees={"only": who("maker")})
    for sequence in itertools.permutations(records):
        track = history()
        for record in sequence:
            track.add(record)
        track.add(records[0])
        assert track.claim(order["caller"]).consistent
        assert track.claim(who("maker")).owed == 60
        assert len(track.records) == 4
    track = history()
    track.add(records[-1])
    track.add(records[0])
    assert track.claim(who("maker")).consistent
    changed = {**records[-1], "previous": digest(records[0])}
    with pytest.raises(Contradiction):
        trade.check_hold_change(records[0], changed)
    track = history()
    track.add(records[0])
    track.add(changed)
    assert not track.claim(who("maker")).consistent
    changed["slices"].clear()
    assert track.claim(who("maker")).owed == 60
