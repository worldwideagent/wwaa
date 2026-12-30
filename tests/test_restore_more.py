"""More cases of an open operation that a restored backup still holds (WIR-053)."""
import threading

import pytest
from test_restore_goes_on import lost, twice
from test_service import (  # noqa: F401
    Card,
    amounts,
    buyer,
    checks,
    credit,
    failing,
    net,
    quick_signatures,
    refused,
    restored,
    seller,
    trio,
)

from wwaa.service import CouldNotComplete
from wwaa.standard.records import Refused
from wwaa.store import SELLING, StoreError


def test_an_outside_rail_sale_in_the_backup_is_not_charged_while_records_are_missing(seller, buyer, net, tmp_path):
    """An OutsideRail (card) is also kept_here and must not charge."""
    card = Card()
    place_of = []
    set_up, calls = twice(place_of, tmp_path / "copy")
    place = seller(set_up, rails=[card])
    place_of.append(place)
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "failed" and amounts(reply["receipt"]) == (0, 0, 0)
    assert card.taken == {}
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    try:
        found = buyer.lookup(place.desk, acceptance)
    except Refused as error:
        assert error.code == "BUSY"
    else:
        assert found["receipt"] is None or amounts(found["receipt"])[0] == 0
    assert card.taken == {} and place.desk.sales()[0].charged == credit("0") and len(calls) == 1


def test_an_owner_cannot_deliver_silently_while_records_are_missing(seller, buyer, net, tmp_path):
    """Deliver() must refuse instead of storing the answer silently."""
    place = seller(failing(RuntimeError("The line broke"), "action"))
    quote, acceptance, _ = buyer.buy(place.desk)
    place.store.copy_to(tmp_path / "copy")
    place.desk.fail(buyer.id, acceptance["operation_key"])
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "failed"
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    with pytest.raises((StoreError, Refused)):
        place.desk.deliver(buyer.id, acceptance["operation_key"], "Order 17 was placed")
    assert place.store.row("SELECT answer FROM sales_operations")["answer"] is None
    assert place.desk.sales()[0].charged == credit("0")


def test_an_owner_cannot_fail_an_action_while_records_are_missing(seller, buyer, net, tmp_path):
    """Fail() must refuse while records are missing."""
    place = seller(failing(RuntimeError("The line broke"), "action"))
    quote, acceptance, _ = buyer.buy(place.desk)
    place.store.copy_to(tmp_path / "copy")
    place.desk.deliver(buyer.id, acceptance["operation_key"], "Order 17 was placed")
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "ready"
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    with pytest.raises((StoreError, Refused)):
        place.desk.fail(buyer.id, acceptance["operation_key"])
    sale = place.desk.sales()[0]
    assert (sale.state, sale.still_chargeable) == ("unknown", credit("2.00"))


def test_an_owner_cannot_refund_a_ready_sale_while_records_are_missing(seller, buyer, net, tmp_path):
    """Refund() on a ready backup sale must refuse while records are missing."""
    place = seller(checks())
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "ready" and amounts(reply["receipt"]) == (200, 0, 0)
    place.store.copy_to(tmp_path / "copy")
    place.desk.refund(buyer.id, acceptance["operation_key"], credit("1.00"))
    assert amounts(buyer.lookup(place.desk, acceptance)["receipt"]) == (200, 100, 0)
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    with pytest.raises((StoreError, Refused)):
        place.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    sale = place.desk.sales()[0]
    assert (sale.returned, sale.to_return) == (credit("0"), credit("0"))


def test_a_repeated_acceptance_does_not_charge_while_records_are_missing(seller, buyer, net, tmp_path):
    """Re-sending accept (hand_in) must not run or charge while records are missing."""
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    try:
        found = buyer.hand_in(place.desk, acceptance)
    except Refused as error:
        assert error.code == "BUSY"
    else:
        assert found["receipt"] is None or amounts(found["receipt"])[0] == 0
    assert place.desk.sales()[0].charged == credit("0") and len(calls) == 1


def test_a_sale_with_a_separate_record_keeper_goes_on_while_records_are_missing(trio, buyer, net, tmp_path):
    """A post-restart Clearing sale must go on while own records are missing."""
    three = trio(checks())
    three.seller.store.copy_to(tmp_path / "copy")
    three.buy()
    net.advance(10)
    restored(three.seller, tmp_path / "copy")
    assert three.seller.store.restart.pending(SELLING)
    net.clock.advance(1)
    buyer.by = "buyer-first"  # A working key has to be checked again after a loss
    quote, acceptance, reply = three.buy()
    assert (reply["operation"]["state"], amounts(reply["receipt"])) == ("ready", (200, 0, 0))


def test_a_waiting_sale_still_goes_on_after_ticks_and_rebuilt(seller, buyer, net, tmp_path):
    """Ticks during missing records must not clear todo."""
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    for _ in range(3):
        place.desk.tick()
        net.clock.advance(20)
    assert place.desk.sales()[0].charged == credit("0") and len(calls) == 1
    place.desk.rebuilt()
    for _ in range(3):
        place.desk.tick()
        net.clock.advance(20)
    sale = place.desk.sales()[0]
    assert (sale.state, sale.charged) == ("ready", credit("2.00")) and len(calls) == 2


def test_a_background_sale_goes_on_once_after_rebuilt(seller, buyer, net, tmp_path):
    """A background=True backup sale waits while missing and runs after rebuilt()."""
    begun, go_on, calls = threading.Event(), threading.Event(), []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), background=True)
        def check(question: str) -> str:
            calls.append(question)
            if len(calls) == 1:
                begun.set()
                assert go_on.wait(5)
                raise CouldNotComplete("no plan")
            return "The north wall."
    place = seller(set_up)
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "accepted"
    assert begun.wait(5)
    place.store.copy_to(tmp_path / "copy")
    go_on.set()
    place.desk.close()
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "failed"
    net.advance(10)
    restored(place, tmp_path / "copy")
    place.desk.tick()
    place.desk.close()
    assert place.desk.sales()[0].charged == credit("0") and len(calls) == 1
    place.desk.rebuilt()
    place.desk.tick()
    place.desk.close()
    sale = place.desk.sales()[0]
    assert (sale.state, sale.charged) == ("ready", credit("2.00")) and len(calls) == 2


def test_a_lookup_after_delivery_time_does_not_sign_failed_while_records_are_missing(seller, buyer, net, tmp_path):
    """WIR-053: passing deliver_within while records are missing must not sign a contrary 'failed' receipt.
    """
    place_of = []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), deliver_within=60)
        def check(question: str) -> str:
            if not (tmp_path / "copy").exists():
                place_of[0].store.copy_to(tmp_path / "copy")
            return "The north wall."
    place = seller(set_up)
    place_of.append(place)
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "ready" and amounts(reply["receipt"]) == (200, 0, 0)
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    net.clock.advance(120)
    try:
        found = buyer.lookup(place.desk, acceptance)
    except Refused as error:
        assert error.code == "BUSY"
    else:
        assert found["operation"]["state"] == "accepted" and found["receipt"]["revision"] == "1"
    assert place.desk.sales()[0].state == "accepted"


def test_an_open_sale_in_the_backup_goes_on_on_tick_after_its_buyer_shows_its_records(seller, buyer, net, tmp_path):
    """WIR-053: once every party of an operation has shown what it holds, the issuer goes on with it.
    """
    begun, go_on, calls = threading.Event(), threading.Event(), []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), background=True)
        def check(question: str) -> str:
            calls.append(question)
            if len(calls) == 1:
                begun.set()
                assert go_on.wait(5)
                raise CouldNotComplete("no plan")
            return "The north wall."
    place = seller(set_up)
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "accepted" and amounts(reply["receipt"]) == (0, 0, 200)
    assert begun.wait(5)
    place.store.copy_to(tmp_path / "copy")
    go_on.set()
    place.desk.close()
    net.advance(10)
    restored(place, tmp_path / "copy")
    place.desk.announce_loss()
    place.desk.tick()
    place.desk.close()
    assert place.desk.sales()[0].charged == credit("0") and len(calls) == 1
    papers = reply["receipt"], quote, acceptance, buyer.question(place.desk, acceptance)
    buyer.submit(place.desk, reply["operation"], *papers)
    place.desk.tick()
    place.desk.close()
    sale = place.desk.sales()[0]
    assert (sale.state, sale.charged) == ("ready", credit("2.00")) and len(calls) == 2
