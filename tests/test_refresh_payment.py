"""A full answer in the wallet can still acquire a newer receipt."""
import asyncio

import pytest

from wwaa import LocalNetwork, Money
from wwaa.errors import NoReply, OperationNotFound, OutcomeUnknown
from wwaa.rails import Clearing
from wwaa.service import RecordKeeper
from wwaa.standard.encoding import digest


def credit(units):
    return Money.units(units, "test:credit", exponent=2)


def parties(net, separate=False, *, kind="answer"):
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

    @seller.service("echo", price=credit(200), kind=kind)
    def echo(question: str) -> str:
        return question

    return buyer, seller


@pytest.mark.parametrize("lost,kind", [("none", "answer"), ("request", "answer"), ("reply", "action")])
def test_recover_can_show_a_stored_receipt_to_a_waiting_seller(lost, kind, monkeypatch):
    with LocalNetwork() as net:
        me, desk = parties(net, separate=True, kind=kind)
        net.drop_reply(sender="seller", to="bank", operation="submit")
        with pytest.raises(OutcomeUnknown) as waiting:
            me.ask(desk, "echo", "one", wait=0)
        operation = waiting.value.operation
        assert operation.state == "unknown"
        if kind == "action":
            assert operation.code is None  # An action is already unknown before the seller asks the keeper.
        if lost == "none":
            paid = me.refresh_payment(operation)
            assert paid.spent == credit(200) and paid.settled
            assert net.count("submit", sender="buyer", to="seller") == 0
            net.stop("bank")
        else:
            # Only the buyer can reach the record keeper.
            net.partition(["seller"], ["bank"])
            drop = net.drop_request if lost == "request" else net.drop_reply
            drop(sender="buyer", to="seller", operation="submit")
        shown = []
        handle = desk.handle

        def observe(method, body):
            if method == "submit":
                shown.append(body)
            return handle(method, body)

        monkeypatch.setattr(desk, "handle", observe)
        me = net.restart("buyer")
        before = net.count("accept")
        if lost == "request":
            pending, = me.recover(wait=0)
            assert pending.state == "unknown" and pending.spent == credit(200)
            net.stop("bank")
            me = net.restart("buyer")
        done, = me.recover(wait=0)
        assert done.state == "ready" and done.operation_key == operation.operation_key
        assert net.count("submit", sender="buyer", to="seller") == (2 if lost == "request" else 1)
        paper, = shown
        assert paper["record"] == me.result(done).receipt and paper["with"] == paper["objects"] == []
        identities = {r["identity"] or digest(r) for r in paper["evidence"]["identity_records"]}
        assert identities == {done.record_keeper}
        assert me.result(done).text == "one" and me.result(done).paid == credit(200)
        assert not me.recover(wait=0)
        assert net.count("accept") == before == 1
        assert net.count("submit", sender="buyer", to="bank") == 1


def test_recover_never_forwards_a_hold_as_a_charge():
    with LocalNetwork() as net:
        me, desk = parties(net, separate=True)
        net.drop_request(sender="seller", to="bank", operation="submit")
        with pytest.raises(OutcomeUnknown):
            me.ask(desk, "echo", "one", wait=0)
        net.partition(["seller"], ["bank"])
        pending, = me.recover(wait=0)
        assert pending.state == "unknown" and pending.held == credit(200)
        assert net.count("submit", sender="buyer", to="seller") == 0
        net.heal()
        done, = me.recover(wait=0)
        assert done.state == "ready" and me.result(done).paid == credit(200)
        assert net.count("submit", sender="buyer", to="seller") == 0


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


def test_the_keeper_can_name_the_same_acceptance_another_way(monkeypatch, another_name):
    """WIR-013, WIR-038. A refund names the stored acceptance using a second supported algorithm."""
    with LocalNetwork() as net:
        buyer, seller = parties(net)
        purchase = buyer.ask(seller, "echo", "one").operation
        acceptance = buyer.wallet.papers(purchase)["acceptance"]
        other = another_name(acceptance)
        seller.desk.refund(buyer.identity, purchase.operation_key, credit(50))
        handle = seller.handle

        def lookup(method, body):
            reply = handle(method, body)
            if method == "lookup":
                receipt = dict(reply["receipt"], acceptance_digest=other, signatures=[])
                reply["receipt"] = seller.signer.sign(receipt, "record-payment")
            return reply

        monkeypatch.setattr(seller, "handle", lookup)
        buyer = net.restart("buyer")
        assert buyer.refresh_payment(purchase).spent == credit(150)
        buyer = net.restart("buyer")
        found = buyer.result(purchase)
        assert found.text == "one" and found.paid == credit(150)
        assert found.receipt["acceptance_digest"] == other
        assert len(buyer.history()) == net.count("accept") == 1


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
