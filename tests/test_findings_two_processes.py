"""Two processes and the money of one provider.

Each test is named after what should be true. It fails on the present code because of the
fault in FINDINGS.md, and passes once that fault is repaired.
"""
import pytest
from test_service import buyer, checks, credit, net, quick_signatures, seller, trio  # noqa: F401
from test_store import at, limit

from wwaa.rails import Charged, OutsideRail
from wwaa.signing import SignerUnreachable
from wwaa.standard.encoding import digest
from wwaa.standard.errors import Refused
from wwaa.store import StoreError


def test_real_money_on_an_outside_rail_needs_a_restart_note_on_other_storage(seller):
    """WIR-053, finding 1.

    The provider keeps the payment record of an outside rail, so it is the record keeper.
    A second process is not opened. The fault is that this one is allowed to start while
    the restart note lies in the same folder as the records.
    """

    class Card(OutsideRail):
        def __init__(self):
            super().__init__("https://pay.example/card/1", ["fiat:EUR"])

        def charge(self, payment):
            return Charged()

        def give_back(self, payment, total):
            return None

    with pytest.raises(StoreError, match="note"):
        seller(lambda desk: None, rails=[Card()])


def test_a_lost_refund_signature_is_signed_again_as_the_same_payment(trio, buyer, net):
    """WIR-034, TRD-042, finding 2.

    The signer stands for the other process (`python -m wwaa.signing`). It has its own
    count and shares no memory with the service. A second Service is not used: the store
    lock would refuse one.
    """
    three = trio(checks())
    _, acceptance, _ = three.buy()
    counted = {}
    lose = [True]
    honest = three.seller.keys.sign
    limit_units = 200

    def sign(record, purpose, beside=()):
        if record.get("type") == "wwap.payment":
            name = digest(record)
            amount = int(record["amount"]["amount"])
            if name not in counted and sum(counted.values()) + amount > limit_units:
                raise Refused("NOT_AUTHORIZED", "The total of the working key is too low")
            counted[name] = amount
            signed = honest(record, purpose, beside)
            if lose[0]:
                lose[0] = False
                raise SignerUnreachable(
                    "The signer counted the payment and the reply was lost.",
                    "Ask again for the same record.")
            return signed
        return honest(record, purpose, beside)

    three.seller.keys.sign = sign
    with pytest.raises(SignerUnreachable):
        three.desk.refund(buyer.id, acceptance["operation_key"])
    net.advance(30)
    assert three.kept(buyer) == credit("20.00")
    assert len(counted) == 1


def test_a_refused_refund_frees_the_key_so_the_caller_is_paid_back(trio, buyer, net):
    """TRD-042, WIR-034, finding 3.

    The signer is the other process. Its count is not the service's memory. A second
    Service on the same folder is not used. The seller's working key outlives the refund
    payment, so the record keeper can still sign `refused` after the payment has expired.
    """
    three = trio(checks())
    # Both keys outlive the 30 days of the payment, or the keeper can sign nothing any more.
    for party, worker in ((three.seller.party, "desk-long"), (three.keeper.party, "keeper-long")):
        party.worker = worker
        party.delegations = [party.delegate(worker, limits=[limit(5_000, 20_000)], expires_at=at(days=390))]
    _, acceptance, _ = three.buy()
    counted = {}
    honest = three.seller.keys.sign

    def sign(record, purpose, beside=()):
        if record.get("type") == "wwap.payment":
            name = digest(record)
            amount = int(record["amount"]["amount"])
            if name not in counted and sum(counted.values()) + amount > 200:
                raise Refused("NOT_AUTHORIZED", "Above the total of the working key")
            counted.setdefault(name, amount)
        return honest(record, purpose, beside)

    def settle_promise(record, reply, evidence, payment=None):
        if reply.get("result") == "refused":
            counted.pop(digest(record), None)

    three.seller.keys.sign = sign
    three.seller.keys.settle_promise = settle_promise
    net.stop("keeper")
    sale = three.desk.refund(buyer.id, acceptance["operation_key"])
    assert sale.to_return == credit("2.00") and len(counted) == 1
    net.advance(days=31)
    three.keeper.restart()
    for _ in range(6):
        with three.seller.store.transaction() as tx:
            tx.execute("UPDATE sales_operations SET try_after = NULL")
        three.desk.tick()
    assert three.kept(buyer) == credit("20.00")
    assert sum(counted.values()) <= 200
