"""An answer that was stored in time and reaches a separate record keeper after the keeper's own time.

The keeper replies with `NOT_AUTHORIZED`. The provider asks for the signed refusal that ends the
operation and frees the caller's money. Without the refusal the provider waits for a decision.
"""
import math
from datetime import timedelta

import pytest
from test_late_charge_and_refund import time_passes
from test_service import amounts, buyer, checks, credit, failing, net, seller, trio  # noqa: F401
from test_store import quick_signatures  # noqa: F401

from wwaa.standard.encoding import parse_time, unb64
from wwaa.standard.errors import Refused


def cut_off(trio, buyer, net):
    """The answer is stored in time, and the provider cannot reach the record keeper."""
    three = trio(checks(deliver_within=60))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    net.partition(["desk"], ["keeper"])
    reply = buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence())
    assert reply["operation"]["state"] == "unknown" and amounts(receipt) == (0, 0, 200)
    return three, acceptance, parse_time(acceptance["expires_at"]) + timedelta(seconds=60)


def until(net, instant):
    """Everybody stays reachable, so that no pause moves the time of the record keeper."""
    while net.clock.now() < instant:
        time_passes(net, min(15, math.ceil((instant - net.clock.now()).total_seconds())))


def state(three, acceptance):
    found = three.buyer.lookup(three.desk, acceptance)
    return found["operation"]["state"], found["content"] and unb64(found["content"])


def test_it_ends_failed_and_the_money_is_free(trio, buyer, net):
    three, acceptance, ends = cut_off(trio, buyer, net)
    until(net, ends + timedelta(seconds=310))
    assert state(three, acceptance) == ("unknown", None)
    net.heal()
    time_passes(net, 3_600)  # Nobody asks and nobody closes
    assert three.kept(buyer) == credit("20.00") and three.accounts.problems() == []
    assert state(three, acceptance) == ("failed", None)
    assert buyer.lookup(three.desk, acceptance)["operation"]["code"] == "CHARGE_REFUSED"
    [sale] = three.desk.sales()
    assert (sale.state, sale.charged, three.kept(three.seller.party)) == ("failed", credit("0"), credit("0"))


def test_a_signed_refusal_decides_even_while_the_clocks_can_differ(trio, buyer, net):
    three, acceptance, ends = cut_off(trio, buyer, net)
    until(net, ends + timedelta(seconds=30))
    net.heal()
    time_passes(net, 200)
    assert state(three, acceptance) == ("failed", None)
    time_passes(net, 3_600)
    assert state(three, acceptance) == ("failed", None) and three.kept(buyer) == credit("20.00")


def test_an_unsigned_error_is_not_enough_even_after_the_clocks_agree(trio, buyer, net, monkeypatch):
    three, acceptance, ends = cut_off(trio, buyer, net)
    until(net, ends + timedelta(seconds=310))
    net.heal()
    handle = three.keeper.desk.handle
    withheld = []

    def hide_refusal(operation, body):
        reply = handle(operation, body)
        if operation == "lookup" and reply["operation"] is not None:
            withheld.append(reply["operation"])
            return dict(reply, operation=None, receipt=None)
        return reply

    with monkeypatch.context() as patch:
        patch.setattr(three.keeper.desk, "handle", hide_refusal)
        time_passes(net, 600)
        assert state(three, acceptance) == ("unknown", None)
        assert withheld and all(item["state"] == "refused" for item in withheld)
    time_passes(net, 3600)
    assert state(three, acceptance) == ("failed", None)
    assert three.kept(buyer) == credit("20.00")


def refusing(three, monkeypatch, *, also_take=False):
    """The record keeper answers `NOT_AUTHORIZED` for a reason that has nothing to do with the time."""
    handle = three.keeper.desk.handle

    def refuses(operation, body):
        if operation == "submit" and body["record"]["type"] == "wwap.answer":
            if also_take:
                handle(operation, body)
            raise Refused("NOT_AUTHORIZED", "This key is not known yet")
        return handle(operation, body)
    monkeypatch.setattr(three.keeper.desk, "handle", refuses)


def test_a_clock_that_is_200_seconds_ahead_costs_the_provider_nothing(trio, buyer, net, monkeypatch):
    """By its own clock the time has passed, and at the record keeper it has not."""
    three, acceptance, ends = cut_off(trio, buyer, net)
    until(net, ends - timedelta(seconds=100))
    net.set_clock("desk", 200)
    net.heal()
    with monkeypatch.context() as patch:
        refusing(three, patch)
        time_passes(net, 45)
        assert state(three, acceptance) == ("unknown", None)
    until(net, ends - timedelta(seconds=5))
    assert state(three, acceptance) == ("ready", b"The north wall. (Which wall can carry the beam?)")
    assert three.kept(three.seller.party) == credit("2.00") and three.kept(buyer) == credit("18.00")


@pytest.mark.parametrize("known", [False, True])
def test_a_charge_whose_reply_was_lost_stays_paid(trio, buyer, net, monkeypatch, known):
    """The record keeper has charged. Long after its time the provider still gets `ready` and its price."""
    three = trio(checks(deliver_within=60))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    with monkeypatch.context() as patch:
        refusing(three, patch, also_take=True)
        if not known:  # The answer arrives, and the provider learns nothing about it for a long time
            net.drop_reply(sender="desk", to="keeper", operation="submit", times=1_000)
        buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence())
        assert three.keeper.desk.sales()[0].charged == credit("2.00")
        assert three.desk.sales()[0].charged == credit("2.00" if known else "0")
        until(net, parse_time(acceptance["expires_at"]) + timedelta(seconds=60 + 310))
        net.heal()
        time_passes(net, 3_600)
    assert state(three, acceptance) == ("ready", b"The north wall. (Which wall can carry the beam?)")
    assert three.kept(three.seller.party) == credit("2.00") and three.kept(buyer) == credit("18.00")


def test_a_time_that_moved_at_the_record_keeper_counts(trio, buyer, net, monkeypatch):
    """After an outage of the record keeper its receipt states the later time (WIR-057). Until then the price is not lost."""
    three, acceptance, ends = cut_off(trio, buyer, net)
    net.advance(7_200)  # One long step is an outage of everybody
    net.heal()
    with monkeypatch.context() as patch:
        refusing(three, patch)
        time_passes(net, 600)
        assert net.clock.now() > ends + timedelta(seconds=300)
        assert state(three, acceptance) == ("unknown", None)
    time_passes(net, 1_800)
    assert state(three, acceptance) == ("ready", b"The north wall. (Which wall can carry the beam?)")
    assert three.kept(three.seller.party) == credit("2.00")


def test_it_ends_once_after_a_crash_at_every_step(trio, buyer, net):
    three, acceptance, ends = cut_off(trio, buyer, net)
    until(net, ends + timedelta(seconds=310))
    net.heal()

    def check(point):
        time_passes(net, 1_800)
        assert state(three, acceptance) == ("failed", None), point
        assert three.kept(buyer) == credit("20.00") and three.accounts.problems() == [], point
    assert three.seller.crash_everywhere(lambda: time_passes(net, 1_200), check, three.keeper) > 3


def test_an_action_that_took_place_ends_the_same_way(trio, buyer, net):
    """The owner sees it in the sale. The caller learned nothing in time and pays nothing."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, _ = three.buy()
    net.partition(["desk"], ["keeper"])
    assert three.desk.deliver(buyer.id, acceptance["operation_key"], "Done").state == "unknown"
    until(net, parse_time(acceptance["expires_at"]) + timedelta(seconds=60 + 310))
    net.heal()
    time_passes(net, 3_600)
    assert three.desk.sales()[0].state == "failed" and three.kept(buyer) == credit("20.00")
