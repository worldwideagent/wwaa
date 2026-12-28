"""A full answer in the wallet can still acquire a newer receipt."""
import asyncio

import pytest

from wwaa import LocalNetwork, Money
from wwaa.errors import NoReply, OperationNotFound
from wwaa.rails import Clearing
from wwaa.service import RecordKeeper


def credit(units):
    return Money.units(units, "test:credit", exponent=2)


def parties(net, separate=False):
    buyer = net.agent("buyer", limit=credit(500))
    seller = net.agent("seller")
    if separate:
        bank = net.agent("bank")
        keeper = RecordKeeper(name="bank", store=bank.store, signer=bank.signer,
                              terms="Local test credits only", assets={"test:credit": 2},
                              endpoints=bank.endpoints, transport=net.transport("bank"))
        net.attach("bank", keeper)
        seller.desk.add_rail(Clearing(keeper.identity, net.locator("bank"), ["test:credit"]))
        keeper.accounts.pay_in(buyer.identity, credit(500), name="test")
        buyer.add_account(net.locator("bank"))

    @seller.service("echo", price=credit(200))
    def echo(question: str) -> str:
        return question

    return buyer, seller


@pytest.mark.parametrize("separate", [False, True])
def test_refresh_payment_after_settlement_and_lost_lookup(separate):
    with LocalNetwork() as net:
        me, desk = parties(net, separate)
        answer = me.ask(desk, "echo", "one")
        key = answer.operation.operation_key
        assert answer.paid == credit(200) and answer.operation.settled
        desk.desk.refund(me.identity, key, credit(50))
        before = len(net.messages)
        assert me.result(key).paid == credit(200) and len(net.messages) == before
        net.drop_reply(operation="lookup")
        with pytest.raises(NoReply):
            me.refresh_payment(answer.operation)
        assert me.result(key).paid == credit(200)
        assert me.refresh_payment(key).spent == credit(150)
        assert me.result(key).text == "one"
        assert me.result(key).paid == credit(150)
        assert [m.operation for m in net.messages][before:] == ["lookup", "lookup"]

        for _ in range(2):
            desk.desk.refund(me.identity, key)
        if separate:
            net.stop("seller")
        me = net.restart("buyer")
        updated = asyncio.run(me.aio.refresh_payment(answer.operation))
        assert updated.spent == credit(0)
        assert me.refresh_payment(key) == updated
        assert me.result(key).paid == credit(0) and me.result(key).text == "one"
        assert len(me.history()) == 1 and not me.open_operations()
        assert sum(m.operation == "accept" for m in net.messages) == 1


def test_no_lookup_for_a_key_that_is_not_a_purchase():
    with LocalNetwork() as net:
        buyer = net.agent("buyer")
        with pytest.raises(OperationNotFound):
            buyer.refresh_payment("not-a-known-key")
        assert not net.messages


def test_a_late_reply_to_another_lookup_is_not_the_requested_refresh(monkeypatch):
    with LocalNetwork() as net:
        buyer, seller = parties(net)
        one, two = (buyer.ask(seller, "echo", q).operation for q in ("one", "two"))
        seller.desk.refund(buyer.identity, one.operation_key)
        send = buyer._send
        delayed = []

        def delay(party, operation, body):
            delayed.append(send(party, operation, body))
            raise NoReply("The first reply is late")

        with monkeypatch.context() as patch:
            patch.setattr(buyer, "_send", delay)
            with pytest.raises(NoReply):
                buyer.refresh_payment(one)
            patch.setattr(buyer, "_send", lambda *_: delayed.pop())
            with pytest.raises(NoReply, match="different acceptance"):
                buyer.refresh_payment(two)
        assert buyer.result(one).paid == buyer.result(two).paid == credit(200)
        assert buyer.refresh_payment(one).spent == credit(0)
        assert buyer.refresh_payment(two).spent == credit(200)
