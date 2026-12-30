"""WIR-053: a provider that is its own record keeper signs no receipt, no hold and no charge while records are missing.

A backup is often made while a service works. What the store decided after the backup is lost, and the separate restart
note shows that something is missing. An operation that the backup holds as accepted must not go on then: the provider may
have signed another end of it already.
"""
import itertools

import pytest
from test_service import (amounts, buyer, checks, credit, failing, net, quick_signatures, restored,  # noqa: F401
                          seller, trio)
from test_store import limit

from wwaa.errors import NoReply
from wwaa.service import CouldNotComplete
from wwaa.standard.encoding import digest
from wwaa.standard.errors import Refused
from wwaa.store import SELLING, StoreError
from wwaa.testing import crash_at


def twice(place_of, copy, second="The north wall."):
    """A service whose first run is interrupted by a backup and then fails. Every later run succeeds."""
    calls = []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"))
        def check(question: str) -> str:
            calls.append(question)
            if len(calls) == 1:
                place_of[0].store.copy_to(copy)
                raise CouldNotComplete("no plan")
            return second
    return set_up, calls


def lost(seller, buyer, net, tmp_path):
    """The buyer holds `failed` with a receipt of zero, and the store holds only the acceptance."""
    place_of = []
    set_up, calls = twice(place_of, tmp_path / "copy")
    place = seller(set_up)
    place_of.append(place)
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "failed" and amounts(reply["receipt"]) == (0, 0, 0)
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING) and "missing" in place.desk.problems()[0]
    return place, quote, acceptance, reply, calls


def test_a_sale_in_the_backup_is_not_charged_while_records_are_missing(seller, buyer, net, tmp_path):
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    sale = place.desk.sales()[0]
    assert sale.charged == credit("0"), f"Charged {sale.charged} in state {sale.state}, and the buyer holds a signed 'failed'"


def test_a_lookup_does_not_charge_while_records_are_missing(seller, buyer, net, tmp_path):
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    try:
        found = buyer.lookup(place.desk, acceptance)
    except Refused as error:
        assert error.code == "BUSY"
    else:
        assert found["receipt"] is None or amounts(found["receipt"])[0] == 0, "A second, contrary receipt was signed"
    assert place.desk.sales()[0].charged == credit("0")


def test_an_owner_cannot_deliver_while_records_are_missing(seller, buyer, net, tmp_path):
    """The owner has said that the action did not happen, the buyer holds that, and the backup does not know it."""
    place = seller(failing(RuntimeError("The line broke"), "action"))
    quote, acceptance, _ = buyer.buy(place.desk)
    place.store.copy_to(tmp_path / "copy")
    place.desk.fail(buyer.id, acceptance["operation_key"])
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "failed"
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    try:
        place.desk.deliver(buyer.id, acceptance["operation_key"], "Order 17 was placed")
    except (StoreError, Refused):
        pass
    place.desk.tick()
    assert place.desk.sales()[0].charged == credit("0"), "Charged although the buyer holds a signed 'failed'"


def test_the_sale_ends_as_it_was_signed_when_the_buyer_shows_its_records(seller, buyer, net, tmp_path):
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    place.desk.announce_loss()
    place.desk.tick()
    papers = reply["receipt"], quote, acceptance, buyer.question(place.desk, acceptance)
    assert buyer.submit(place.desk, reply["operation"], *papers) == [reply["operation"], reply["receipt"]]
    place.desk.tick()
    sale = place.desk.sales()[0]
    assert (sale.state, sale.charged) == ("failed", credit("0")) and len(calls) == 1
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00")


def test_the_sale_goes_on_once_when_the_owner_says_that_nothing_is_missing(seller, buyer, net, tmp_path):
    """The guard against a repair that goes too far: a sale that is only waiting is not forgotten."""
    place, quote, acceptance, reply, calls = lost(seller, buyer, net, tmp_path)
    place.desk.rebuilt()
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    sale = place.desk.sales()[0]
    assert (sale.state, sale.charged) == ("ready", credit("2.00")) and len(calls) == 2


# Open operations wait in every case, because their work can have been done after the backup

def actions(calls, price=None):
    """An action, for example a booking. It must take place once."""
    def set_up(desk):
        @desk.service("check", price=credit(price) if price else None, kind="action")
        def check(question: str) -> str:
            calls.append(question)
            return f"Booked, number {len(calls)}"
    return set_up


def crashed_after_the_acceptance(place, hand_in, calls, receipt=False):
    """The process ends when the acceptance is stored and the work has not begun.

    With `receipt` the store also has the receipt that says that the money is held elsewhere.
    """
    for point in itertools.count():
        with crash_at(place.store, point) as crash:
            try:
                hand_in()
            except NoReply:
                pass
        assert crash.reached and not calls, "The work began before a crash was possible"
        place.restart()
        for sale in place.desk.sales():
            if sale.state == "accepted":
                row = place.store.row("SELECT receipt FROM sales_operations WHERE state = 'accepted'")
                if not receipt or row["receipt"] is not None:
                    return
                place.desk.fail(sale.caller, sale.operation_key)  # Too early. Try the next point with a new sale


def handed_in(place, buyer, kept):
    def act():
        quote = buyer.quote(place.desk)
        acceptance = buyer.accept(quote)
        kept[:] = [quote, acceptance]
        buyer.hand_in(place.desk, acceptance)
    return act


def test_a_free_action_of_the_backup_does_not_run_again(seller, buyer, net, tmp_path):
    calls, kept = [], []
    place = seller(actions(calls))
    crashed_after_the_acceptance(place, handed_in(place, buyer, kept), calls)
    place.store.copy_to(tmp_path / "copy")  # The backup of the night, while the service is down
    place.desk.tick()
    first = buyer.lookup(place.desk, kept[1])
    assert first["operation"]["state"] == "ready" and len(calls) == 1
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    found = buyer.lookup(place.desk, kept[1])["operation"]
    assert len(calls) == 1, "The booking was made twice"
    assert found["state"] == "accepted" and int(found["revision"]) < int(first["operation"]["revision"])
    # The buyer shows what it holds, and the sale ends as it was signed.
    place.desk.announce_loss()
    buyer.submit(place.desk, first["operation"], kept[0], kept[1], buyer.question(place.desk, kept[1]))
    place.desk.tick()
    assert place.desk.sales()[0].state == "ready" and len(calls) == 1


def test_a_free_service_that_is_sold_after_the_restart_goes_on(seller, buyer, net, tmp_path):
    """The guard: only what was open in the backup waits."""
    calls = []
    place = seller(actions(calls))
    place.store.copy_to(tmp_path / "copy")
    buyer.quote(place.desk)
    net.advance(10)
    restored(place, tmp_path / "copy")
    assert place.store.restart.pending(SELLING)
    net.clock.advance(1)
    buyer.by = "buyer-first"  # A working key has to be checked again after a loss
    assert buyer.buy(place.desk)[2]["operation"]["state"] == "ready" and len(calls) == 1


def three_with_an_open_action(trio, buyer, net, tmp_path, receipt):
    calls, kept = [], []
    three = trio(actions(calls, "2.00"), recover=True)
    place = three.seller

    def act():
        kept[:] = three.order()
        receipt = three.set_aside(*kept)
        buyer.hand_in(place.desk, kept[1], receipt, evidence=three.evidence())
    # Each crash before the acceptance is stored leaves an amount set aside, so the buyer needs enough of it.
    crashed_after_the_acceptance(place, act, calls, receipt)
    place.store.copy_to(tmp_path / "copy")
    before = three.kept(buyer).amount
    place.desk.tick()
    first = buyer.lookup(place.desk, kept[1])
    assert first["operation"]["state"] == "ready" and len(calls) == 1
    net.advance(10)
    restored(place, tmp_path / "copy")
    place.keys.worker_of = {"recover": "desk-recovery"}
    assert place.store.restart.pending(SELLING)
    return three, place, kept, first, calls, before


@pytest.mark.parametrize("receipt", [False, True], ids=["no-receipt", "receipt"])
def test_an_action_does_not_run_again_when_another_party_keeps_the_record(trio, buyer, net, tmp_path, receipt):
    three, place, kept, first, calls, before = three_with_an_open_action(trio, buyer, net, tmp_path, receipt)
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    assert len(calls) == 1, "The booking was made twice"
    assert three.kept(buyer).amount == before


@pytest.mark.parametrize("receipt", [False, True], ids=["no-receipt", "receipt"])
def test_an_action_does_not_run_again_after_the_record_keepers_were_asked(trio, buyer, net, tmp_path, receipt):
    """`recover` gets the list of the record keeper, and there the sale is charged already."""
    three, place, kept, first, calls, before = three_with_an_open_action(trio, buyer, net, tmp_path, receipt)
    place.desk.recover()
    for _ in range(5):
        place.desk.tick()
        net.clock.advance(20)
    assert len(calls) == 1, "The booking was made twice, although the record keeper had charged for it"


def test_a_lookup_signs_no_new_end_while_records_are_missing(seller, buyer, net, tmp_path):
    """The delivery time of an open sale of the backup is over, but it can have been delivered in time."""
    calls, kept = [], []
    place = seller(actions(calls, "2.00"))
    crashed_after_the_acceptance(place, handed_in(place, buyer, kept), calls)
    place.store.copy_to(tmp_path / "copy")
    place.desk.tick()
    first = buyer.lookup(place.desk, kept[1])
    assert first["operation"]["state"] == "ready"
    net.advance(10)
    restored(place, tmp_path / "copy")
    net.clock.advance(3 * 3600)
    assert buyer.lookup(place.desk, kept[1])["operation"]["state"] == "accepted", "A new end was signed"
    place.desk.tick()
    assert place.desk.sales()[0].state == "accepted"


def test_an_old_receipt_is_shown_until_the_buyer_sends_a_later_one(seller, buyer, net, tmp_path):
    """The same record signed again is no new receipt, because its digest stays the same (WIR-038)."""
    place = seller(checks())
    quote, acceptance, reply = buyer.buy(place.desk)
    key = acceptance["operation_key"]
    place.store.copy_to(tmp_path / "copy")
    place.desk.refund(buyer.id, key, credit("0.50"))
    later = buyer.lookup(place.desk, acceptance)
    assert amounts(later["receipt"]) == (200, 50, 0)
    net.advance(10)
    restored(place, tmp_path / "copy")
    place.party.delegations.append(place.party.delegate("desk-second", delegation_id="another-delegation",
                                                        limits=[limit(5_000, 20_000)]))
    place.party.worker = "desk-second"
    shown = buyer.lookup(place.desk, acceptance)
    assert digest(shown["receipt"]) == digest(reply["receipt"])
    with pytest.raises(StoreError):  # It could have been paid already, as here
        place.desk.refund(buyer.id, key, credit("0.50"))
    place.desk.announce_loss()
    buyer.submit(place.desk, later["operation"], later["receipt"], quote, acceptance, buyer.question(place.desk, acceptance))
    assert digest(buyer.lookup(place.desk, acceptance)["receipt"]) == digest(later["receipt"])
    assert place.desk.refund(buyer.id, key, credit("0.50")).returned == credit("0.50")
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.50")


def test_a_refund_after_the_backup_is_not_paid_twice_by_another_record_keeper(trio, buyer, net, tmp_path):
    three = trio(checks(), recover=True)
    _, acceptance, _ = three.buy()
    key = acceptance["operation_key"]
    three.seller.store.copy_to(tmp_path / "copy")
    three.desk.refund(buyer.id, key, credit("0.50"))
    net.advance(60)
    assert three.kept(buyer) == credit("18.50")
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    assert three.seller.store.restart.pending(SELLING)
    try:
        three.desk.refund(buyer.id, key, credit("0.50"))  # `total` counts what was returned before
    except StoreError:
        pass
    net.advance(60)
    assert three.kept(buyer) == credit("18.50"), "The same refund was paid twice"


def test_a_refund_after_the_backup_is_not_paid_twice_after_the_record_keepers_were_asked(trio, buyer, net, tmp_path):
    three = trio(checks(), recover=True)
    _, acceptance, _ = three.buy()
    key = acceptance["operation_key"]
    three.seller.store.copy_to(tmp_path / "copy")
    three.desk.refund(buyer.id, key, credit("0.50"))
    net.advance(60)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    three.desk.recover()
    assert not three.seller.store.restart.pending(SELLING)
    three.desk.refund(buyer.id, key, credit("0.50"))
    net.advance(60)
    assert three.kept(buyer) == credit("18.50"), "The same refund was paid twice"
    three.desk.refund(buyer.id, key, credit("0.75"))  # More than before still goes back
    net.advance(60)
    assert three.kept(buyer) == credit("18.75")
