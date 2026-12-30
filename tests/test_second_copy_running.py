"""A copy of a store that runs beside the first one, seen by those who send messages (WIR-053).

Both copies have the same keys and the same restart note. The first one that decides moves the note
on. The other one has to answer `BUSY` from its first message on, and nothing that it signs may leave.
"""
import pytest
from test_service import (  # noqa: F401
    TERMS,
    amounts,
    buyer,
    checks,
    credit,
    listing,
    net,
    paying,
    quick_signatures,
    refused,
    seller,
    trio,
)

from wwaa.service import RecordKeeper, Service
from wwaa.standard.encoding import digest
from wwaa.store import DATABASE, NOTE, SELLING, FileNote, Store


class Counted:
    """A signer that notes what it signed."""

    def __init__(self, keys):
        self.keys, self.signed = keys, []

    def __getattr__(self, name):
        return getattr(self.keys, name)

    def sign(self, record, purpose):
        self.signed.append(record["type"])
        return self.keys.sign(record, purpose)


def second_copy(net, place, folder, make):
    """Start an exact copy of this place beside it, with the same keys and the same place for the note."""
    folder.mkdir()
    place.store.copy_to(folder / DATABASE)
    name, keys = f"{place.name}-2", Counted(place.keys)
    store = Store.open(folder, clock=net.clock_of(name), note=FileNote(place.folder / NOTE), flush_disk=False)
    desk = make(name=place.name, store=store, signer=keys, endpoints={"https": [net.locator(name)]},
                transport=net.transport(name))
    net.attach(name, desk)
    assert not store.restart.pending(SELLING)
    return desk, store, keys, name


def keeper(**details):
    return RecordKeeper(**details, terms=TERMS, assets={"test:credit": 2})


def busy(net, send, name, operation, body):
    assert refused("BUSY", send, net.locator(name), operation, body).members["retry_after_seconds"]


def submitted(three, record, *beside):
    return {"record": record, "with": list(beside), "objects": [], "evidence": three.evidence()}


@pytest.mark.parametrize("seconds", [0, 5])  # With 5, the keeper first notes that a message arrived (WIR-057)
def test_the_second_copy_of_a_record_keeper_sets_nothing_aside(trio, buyer, net, tmp_path, seconds):
    three = trio(checks(), paid_in="2.00")  # Enough for one of the two purchases
    (quote_1, first), (quote_2, second) = three.order(), three.order()
    desk, store, keys, name = second_copy(net, three.keeper, tmp_path / "second", keeper)
    try:
        receipt = three.set_aside(quote_1, first)
        assert amounts(receipt) == (0, 0, 200) and three.kept(buyer) == credit("0")
        before = len(keys.signed)
        for _ in range(3):  # Already the first request, and every later one
            net.advance(seconds)
            busy(net, buyer.transport.send, name, "submit", submitted(three, second, quote_2))
        assert store.restart.pending(SELLING)
        assert not store.rows("SELECT 1 FROM sales_operations WHERE acceptance_digest = ?", (digest(second),))
        assert not store.rows("SELECT 1 FROM sales_receipts")
        assert not {"wwap.receipt", "wwap.operation", "wwap.hold", "wwap.payment-result"} & set(keys.signed[before:])
        # The first copy goes on and charges
        reply = buyer.hand_in(three.desk, first, receipt, evidence=three.evidence())
        assert reply["operation"]["state"] == "ready" and amounts(reply["receipt"]) == (200, 0, 0)
        assert not three.keeper.store.restart.pending(SELLING) and three.accounts.problems() == []
    finally:
        store.close()


@pytest.mark.parametrize("seconds", [0, 5])
@pytest.mark.parametrize("operation", ["submit", "lookup", "close", "open-operations", "payment"])
def test_no_message_gets_something_signed_from_the_second_copy(trio, buyer, net, tmp_path, operation, seconds):
    three = trio(checks())
    (quote_1, first), (quote_2, second) = three.order(), three.order()
    three.set_aside(quote_1, first)
    desk, store, keys, name = second_copy(net, three.keeper, tmp_path / "second", keeper)
    try:
        three.set_aside(quote_2, second)  # The first copy goes on
        net.advance(seconds)
        before = len(keys.signed)
        if operation == "submit":
            body = submitted(three, first, quote_1)
        elif operation == "payment":
            body = submitted(three, paying(buyer, three.keeper.desk, three.seller.party.id, "1.00"))
        elif operation == "open-operations":
            body = listing(buyer, three.keeper.desk)
        else:
            body = {"record": buyer.question(three.keeper.desk, first, "wwap." + operation), "evidence": buyer.evidence()}
            if operation == "close":
                body["with"] = []
        kind = "submit" if operation == "payment" else operation
        try:
            reply = buyer.transport.send(net.locator(name), kind, body)
        except Exception as error:
            # After a loss, working keys that pay or close are first checked again with their identity
            assert getattr(error, "code", None) in ("BUSY", "NOT_CURRENT"), error
        else:  # What was signed before the copy was made can be shown again
            found = reply.get("records") or [reply["receipt"]]
            assert digest(found[0]) == digest(buyer.lookup(three.keeper.desk, first)["receipt"])
        assert not {"wwap.receipt", "wwap.operation", "wwap.payment-result", "wwap.open-operations-list"} & set(
            keys.signed[before:])
    finally:
        store.close()


@pytest.mark.parametrize("seconds", [0, 5])
def test_a_note_that_cannot_be_written_for_a_while_loses_nothing(trio, buyer, net, monkeypatch, seconds):
    """Only the place of the note is away. The same bytes get the result later, and once."""
    three = trio(checks())
    quote, acceptance = three.order()
    body, name = submitted(three, acceptance, quote), three.keeper.name

    def away(*_):
        raise OSError("The place of the note does not answer")
    with monkeypatch.context() as patch:
        for method in ("read", "write", "replace"):
            patch.setattr(FileNote, method, away, raising=False)
        for _ in range(3):
            busy(net, buyer.transport.send, name, "submit", body)
            net.advance(seconds)
    assert not three.keeper.store.restart.pending(SELLING)
    [receipt] = buyer.transport.send(net.locator(name), "submit", body)["records"]
    assert amounts(receipt) == (0, 0, 200) and three.kept(buyer) == credit("18.00")
    reply = buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence())
    assert reply["operation"]["state"] == "ready" and three.kept(buyer) == credit("18.00")


def test_the_second_copy_of_a_provider_does_no_work(seller, buyer, net, tmp_path):
    calls = []
    place = seller(checks(calls=calls))
    first, second = (buyer.accept(buyer.quote(place.desk, text=text)) for text in ("Which wall?", "Which door?"))

    def make(**details):
        desk = Service(**details)
        checks(calls=calls)(desk)
        return desk
    desk, store, keys, name = second_copy(net, place, tmp_path / "second", make)
    try:
        assert buyer.hand_in(place.desk, first)["operation"]["state"] == "ready" and len(calls) == 1
        busy(net, buyer.transport.send, name, "accept", {"record": second, "with": [], "evidence": buyer.evidence()})
        for _ in range(3):
            net.advance(20)
            desk.tick()
        assert len(calls) == 1, "The second copy did work for an acceptance that it may not answer"
        assert buyer.hand_in(place.desk, second)["operation"]["state"] == "ready" and len(calls) == 2
    finally:
        desk.close()
        store.close()
